package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/cli/adminclient"
	"github.com/patrickdk77/kanebitsu/keyring"
)

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

type proposal struct {
	client *adminclient.Client
	chain  []api.SignedRecord
	trust  api.SignerSet
	out    string
}

func (a *App) trustFor(chain []api.SignedRecord, own *api.SignerSet) (api.SignerSet, error) {
	if len(chain) == 0 {
		if a.cfg.BootstrapSigners != nil {
			return *a.cfg.BootstrapSigners, nil
		}
		if own != nil {
			return *own, nil
		}
		return api.SignerSet{}, errors.New("no bootstrap signer set: pass --bootstrap-signers or set bootstrapSigners in the config")
	}
	parent, err := a.deps.Keyring.DecodeRecord(chain[len(chain)-1].Body)
	if err != nil {
		return api.SignerSet{}, fmt.Errorf("newest record: %w", err)
	}
	return parent.Signers, nil
}

func (a *App) startProposal(ctx context.Context, out string, own *api.SignerSet) (*proposal, error) {
	p := &proposal{out: out}
	err := a.primary(ctx, func(c *adminclient.Client) error {
		chain, err := c.Chain(ctx)
		if err != nil {
			return err
		}
		p.client, p.chain = c, chain
		return nil
	})
	if err != nil {
		return nil, err
	}
	if _, err = a.verifiedRecord(p.chain); err != nil {
		return nil, err
	}
	p.trust, err = a.trustFor(p.chain, own)
	if err != nil {
		return nil, err
	}
	if out == "" && p.trust.Threshold > 1 {
		return nil, fmt.Errorf("the signer threshold is %d: run with --out FILE, add signatures with record sign, then record push", p.trust.Threshold)
	}
	if _, err := a.signer(ctx); err != nil {
		return nil, err
	}
	return p, nil
}

func (a *App) finishProposal(ctx context.Context, p *proposal, req api.ProposeRequest) error {
	resp, err := p.client.Propose(ctx, req)
	if err != nil {
		return err
	}
	signed := resp.Signed
	if len(signed.Body) == 0 {
		if signed.Body, err = a.deps.Keyring.EncodeRecord(&resp.Record); err != nil {
			return err
		}
	}
	rec, err := a.checkExtends(p.chain, signed.Body)
	if err != nil {
		return fmt.Errorf("proposal from %s: %w", p.client.Name, err)
	}
	if err = a.checkRecordCluster(rec); err != nil {
		return fmt.Errorf("proposal from %s: %w", p.client.Name, err)
	}
	prev, err := a.newestRecord(p.chain)
	if err != nil {
		return err
	}
	changes, err := checkProposal(prev, rec, req)
	if err != nil {
		return fmt.Errorf("proposal from %s refused: %w", p.client.Name, err)
	}
	if err = a.printChanges(rec, changes); err != nil {
		return err
	}
	if err := a.addSignature(ctx, &signed); err != nil {
		return err
	}
	valid, _ := a.countValid(p.trust, signed)
	if p.out != "" {
		if err := writeSigned(p.out, signed); err != nil {
			return err
		}
		if _, werr := fmt.Fprintf(a.deps.Stdout, "wrote %s: generation %d, %d of %d signatures\n", p.out, rec.Generation, valid, p.trust.Threshold); werr != nil {
			return werr
		}
		return nil
	}
	if valid < p.trust.Threshold {
		return fmt.Errorf("generation %d has %d of %d valid signatures", rec.Generation, valid, p.trust.Threshold)
	}
	if err := p.client.Push(ctx, append(append([]api.SignedRecord{}, p.chain...), signed)); err != nil {
		return err
	}
	if _, werr := fmt.Fprintf(a.deps.Stdout, "pushed generation %d to %s\n", rec.Generation, p.client.Name); werr != nil {
		return werr
	}
	return nil
}

func (a *App) checkExtends(chain []api.SignedRecord, body []byte) (*api.Record, error) {
	rec, err := a.deps.Keyring.DecodeRecord(body)
	if err != nil {
		return nil, err
	}
	want := uint64(len(chain)) + 1
	if rec.Generation != want {
		return nil, fmt.Errorf("record has generation %d, the chain needs %d", rec.Generation, want)
	}
	if len(chain) == 0 {
		if rec.Parent != "" {
			return nil, errors.New("record 1 has a parent")
		}
		return rec, nil
	}
	if h := a.deps.Keyring.BodyHash(chain[len(chain)-1].Body); rec.Parent != h {
		return nil, fmt.Errorf("record parent %q does not match the newest record %q", rec.Parent, h)
	}
	return rec, nil
}

func (a *App) newestRecord(chain []api.SignedRecord) (*api.Record, error) {
	if len(chain) == 0 {
		return nil, nil
	}
	r, err := a.deps.Keyring.DecodeRecord(chain[len(chain)-1].Body)
	if err != nil {
		return nil, fmt.Errorf("newest record: %w", err)
	}
	return r, nil
}

func (a *App) printChanges(rec *api.Record, changes []string) error {
	if _, err := fmt.Fprintf(a.deps.Stdout, "generation %d of cluster %s:\n", rec.Generation, rec.Cluster); err != nil {
		return err
	}
	for _, c := range changes {
		if _, err := fmt.Fprintf(a.deps.Stdout, "  %s\n", c); err != nil {
			return err
		}
	}
	return nil
}

func (a *App) addSignature(ctx context.Context, sr *api.SignedRecord) error {
	s, err := a.signer(ctx)
	if err != nil {
		return err
	}
	sig, err := a.deps.Keyring.SignRecord(ctx, s, sr.Body)
	if err != nil {
		return err
	}
	kept := sr.Signatures[:0:0]
	for _, old := range sr.Signatures {
		if old.SignerID != sig.SignerID {
			kept = append(kept, old)
		}
	}
	kept = append(kept, sig)
	sr.Signatures = kept
	return nil
}

func (a *App) countValid(trust api.SignerSet, sr api.SignedRecord) (int, []string) {
	keys := map[string]api.SignerKey{}
	for _, k := range trust.Keys {
		keys[k.ID] = k
	}
	seen := map[string]bool{}
	var ids []string
	for _, sig := range sr.Signatures {
		k, ok := keys[sig.SignerID]
		if !ok || seen[sig.SignerID] {
			continue
		}
		if a.deps.Keyring.VerifySignature(k, api.NamespaceRecord, sr.Body, sig.Sig) == nil {
			seen[sig.SignerID] = true
			ids = append(ids, sig.SignerID)
		}
	}
	sort.Strings(ids)
	return len(ids), ids
}

func readSigned(path string) (api.SignedRecord, error) {
	var sr api.SignedRecord
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return sr, err
	}
	if err := json.Unmarshal(data, &sr); err != nil {
		return sr, fmt.Errorf("%s: %w", path, err)
	}
	if len(sr.Body) == 0 {
		return sr, fmt.Errorf("%s: no record body", path)
	}
	return sr, nil
}

func writeSigned(path string, sr api.SignedRecord) (err error) {
	data, err := json.MarshalIndent(sr, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer func() {
		if rerr := os.Remove(tmp.Name()); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
			err = errors.Join(err, rerr)
		}
	}()
	if _, err = tmp.Write(data); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if err = tmp.Sync(); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func passwordNames(spec *keyring.PolicySpec) []string {
	var names []string
	var walk func(p *keyring.PolicySpec)
	walk = func(p *keyring.PolicySpec) {
		if p == nil {
			return
		}
		if p.Slot != nil {
			if n := slotPasswordName(p.Slot); n != "" {
				names = append(names, n)
			}
		}
		for i := range p.Children {
			walk(&p.Children[i])
		}
	}
	walk(spec)
	return names
}

func slotPasswordName(s *keyring.SlotSpec) string {
	if s == nil || s.Type != api.SlotTypePassword {
		return ""
	}
	if s.Name != "" {
		return s.Name
	}
	return s.Params["name"]
}

func (a *App) newPassphrases(names []string) (map[string][]byte, error) {
	if len(names) == 0 {
		return nil, nil
	}
	out := map[string][]byte{}
	for _, n := range names {
		if _, ok := out[n]; ok {
			continue
		}
		pw, err := a.deps.Prompt.Password(fmt.Sprintf("New passphrase for password:%s: ", n))
		if err != nil {
			return nil, err
		}
		again, err := a.deps.Prompt.Password(fmt.Sprintf("Repeat passphrase for password:%s: ", n))
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(pw, again) {
			return nil, fmt.Errorf("password:%s: passphrases do not match", n)
		}
		if len(pw) == 0 {
			return nil, fmt.Errorf("password:%s: empty passphrase", n)
		}
		out[n] = pw
	}
	return out, nil
}

func (a *App) policyPassphrases(expr string) (map[string][]byte, error) {
	spec, err := a.deps.Keyring.ParsePolicy(expr)
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	return a.newPassphrases(passwordNames(spec))
}

func wipe(m map[string][]byte) {
	for _, v := range m {
		clear(v)
	}
}

func (a *App) propose(ctx context.Context, out string, own *api.SignerSet, build func() (api.ProposeRequest, error)) error {
	p, err := a.startProposal(ctx, out, own)
	if err != nil {
		return err
	}
	req, err := build()
	if err != nil {
		return err
	}
	defer wipe(req.Passphrases)
	return a.finishProposal(ctx, p, req)
}

func addOut(cmd *cobra.Command, out *string) {
	cmd.Flags().StringVar(out, "out", "", "write the record with this signature to FILE instead of pushing it")
}

func (a *App) simpleProposal(use, short, action string) *cobra.Command {
	var out string
	cmd := &cobra.Command{
		Use:   use + " ID",
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.propose(cmd.Context(), out, nil, func() (api.ProposeRequest, error) {
				return api.ProposeRequest{Action: action, KeyID: args[0]}, nil
			})
		},
	}
	addOut(cmd, &out)
	return cmd
}

func (a *App) initCmd() *cobra.Command {
	var policy, signersFile, out string
	cmd := &cobra.Command{
		Use:   "init --policy EXPR --signers FILE",
		Short: "Propose record 1 with the first key active",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var ss api.SignerSet
			if err := readJSONOrYAML(signersFile, &ss); err != nil {
				return err
			}
			if err := checkSignerSet(ss); err != nil {
				return fmt.Errorf("%s: %w", signersFile, err)
			}
			return a.propose(cmd.Context(), out, &ss, func() (api.ProposeRequest, error) {
				pw, err := a.policyPassphrases(policy)
				return api.ProposeRequest{Action: api.ProposeInit, Policy: policy, Signers: &ss, Passphrases: pw}, err
			})
		},
	}
	cmd.Flags().StringVar(&policy, "policy", "", "policy expression for the first key")
	cmd.Flags().StringVar(&signersFile, "signers", "", "signer set file (JSON or YAML)")
	for _, name := range []string{"policy", "signers"} {
		if err := cmd.MarkFlagRequired(name); err != nil {
			panic(err)
		}
	}
	addOut(cmd, &out)
	return cmd
}

func checkSignerSet(ss api.SignerSet) error {
	if ss.Threshold < 1 || ss.Threshold > len(ss.Keys) {
		return fmt.Errorf("threshold %d needs 1 to %d", ss.Threshold, len(ss.Keys))
	}
	seen := map[string]bool{}
	for _, k := range ss.Keys {
		if k.ID == "" || seen[k.ID] {
			return fmt.Errorf("signer IDs must be set and unique, %q is not", k.ID)
		}
		seen[k.ID] = true
	}
	return nil
}

func (a *App) keyCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "key", Short: "Stage, activate, retire, archive and drop keys"}

	var policy, out string
	stage := &cobra.Command{
		Use:   "stage --policy EXPR",
		Short: "Propose a new staged key",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.propose(cmd.Context(), out, nil, func() (api.ProposeRequest, error) {
				pw, err := a.policyPassphrases(policy)
				return api.ProposeRequest{Action: api.ProposeStage, Policy: policy, Passphrases: pw}, err
			})
		},
	}
	stage.Flags().StringVar(&policy, "policy", "", "policy expression")
	if err := stage.MarkFlagRequired("policy"); err != nil {
		panic(err)
	}
	addOut(stage, &out)

	var actOut string
	activate := &cobra.Command{
		Use:   "activate ID",
		Short: "Propose making a staged key active",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.checkLoadedEverywhere(cmd.Context(), args[0]); err != nil {
				return err
			}
			return a.propose(cmd.Context(), actOut, nil, func() (api.ProposeRequest, error) {
				return api.ProposeRequest{Action: api.ProposeActivate, KeyID: args[0]}, nil
			})
		},
	}
	addOut(activate, &actOut)

	cmd.AddCommand(stage, activate,
		a.simpleProposal("retire", "Propose moving a key to retiring", api.ProposeRetire),
		a.simpleProposal("archive", "Propose archiving a key under the active key", api.ProposeArchive),
		a.simpleProposal("drop", "Propose dropping a key", api.ProposeDrop),
	)
	return cmd
}

func (a *App) checkLoadedEverywhere(ctx context.Context, id string) error {
	cs, err := a.everyMaster()
	if err != nil {
		return err
	}
	var missing []string
	for _, c := range cs {
		st, err := c.Status(ctx)
		if err != nil {
			missing = append(missing, fmt.Sprintf("%s: %v", c.Name, err))
			continue
		}
		ks, ok := findKey(st, id)
		switch {
		case !ok:
			missing = append(missing, fmt.Sprintf("%s (%s): key not in its record", c.Name, st.Node))
		case !ks.Loaded:
			reason := "not loaded"
			if ks.Error != "" {
				reason += ": " + ks.Error
			}
			missing = append(missing, fmt.Sprintf("%s (%s): %s", c.Name, st.Node, reason))
		}
	}
	if len(missing) == 0 {
		return nil
	}
	for _, m := range missing {
		if _, werr := fmt.Fprintln(a.deps.Stdout, m); werr != nil {
			return werr
		}
	}
	return fmt.Errorf("key %s is not loaded on %d of %d masters", id, len(missing), len(cs))
}

func findKey(st api.Status, id string) (api.KeyStatus, bool) {
	for _, k := range st.Keys {
		if k.ID == id {
			return k, true
		}
	}
	return api.KeyStatus{}, false
}

func (a *App) slotCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "slot", Short: "Add and remove slots"}
	var parent, out string
	add := &cobra.Command{
		Use:   "add ID --parent NODEID SPEC",
		Short: "Propose adding a slot under a group of a loaded key",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			spec := strings.TrimSpace(args[1])
			return a.propose(cmd.Context(), out, nil, func() (api.ProposeRequest, error) {
				ss, err := a.deps.Keyring.ParseSlot(spec)
				if err != nil {
					return api.ProposeRequest{}, fmt.Errorf("slot: %w", err)
				}
				var names []string
				if n := slotPasswordName(ss); n != "" {
					names = append(names, n)
				}
				pw, err := a.newPassphrases(names)
				return api.ProposeRequest{Action: api.ProposeAddSlot, KeyID: args[0], ParentNode: parent, Slot: spec, Passphrases: pw}, err
			})
		},
	}
	add.Flags().StringVar(&parent, "parent", "", "policy node ID of the group, for example r.1")
	if err := add.MarkFlagRequired("parent"); err != nil {
		panic(err)
	}
	addOut(add, &out)

	var rmOut string
	remove := &cobra.Command{
		Use:   "remove ID SLOTID",
		Short: "Propose removing a slot",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.propose(cmd.Context(), rmOut, nil, func() (api.ProposeRequest, error) {
				return api.ProposeRequest{Action: api.ProposeRemoveSlot, KeyID: args[0], SlotID: args[1]}, nil
			})
		},
	}
	addOut(remove, &rmOut)
	cmd.AddCommand(add, remove)
	return cmd
}

func (a *App) nodeCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "node", Short: "Add and remove control-plane nodes"}
	var from, out string
	add := &cobra.Command{
		Use:   "add NAME --from URL",
		Short: "Propose adding a node, with its TPM keys fetched from its plugin",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			c, err := a.clientFor(from)
			if err != nil {
				return err
			}
			ni, err := c.NodeInfo(ctx)
			if err != nil {
				return err
			}
			if ni.Name == "" {
				ni.Name = args[0]
			}
			if ni.Name != args[0] {
				return fmt.Errorf("%s reports node name %q, not %q", from, ni.Name, args[0])
			}
			if ni.TPMWrapPub == "" || ni.TPMAKPub == "" {
				return fmt.Errorf("%s returned node info without TPM public keys", from)
			}
			return a.propose(ctx, out, nil, func() (api.ProposeRequest, error) {
				return api.ProposeRequest{Action: api.ProposeAddNode, Node: &ni}, nil
			})
		},
	}
	add.Flags().StringVar(&from, "from", "", "admin URL of the new node's plugin")
	if err := add.MarkFlagRequired("from"); err != nil {
		panic(err)
	}
	addOut(add, &out)

	var rmOut string
	remove := &cobra.Command{
		Use:   "remove NAME",
		Short: "Propose removing a node",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.propose(cmd.Context(), rmOut, nil, func() (api.ProposeRequest, error) {
				return api.ProposeRequest{Action: api.ProposeRemoveNode, Node: &api.NodeInfo{Name: args[0]}}, nil
			})
		},
	}
	addOut(remove, &rmOut)
	cmd.AddCommand(add, remove)
	return cmd
}

func (a *App) signersCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "signers", Short: "Change the signer set"}
	var out string
	set := &cobra.Command{
		Use:   "set FILE",
		Short: "Propose a new signer set",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var ss api.SignerSet
			if err := readJSONOrYAML(args[0], &ss); err != nil {
				return err
			}
			if err := checkSignerSet(ss); err != nil {
				return fmt.Errorf("%s: %w", args[0], err)
			}
			return a.propose(cmd.Context(), out, nil, func() (api.ProposeRequest, error) {
				return api.ProposeRequest{Action: api.ProposeSetSigners, Signers: &ss}, nil
			})
		},
	}
	addOut(set, &out)
	cmd.AddCommand(set)
	return cmd
}
