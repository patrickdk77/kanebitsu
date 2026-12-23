package app

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/patrickdk77/kanebitsu/api"
)

func (a *App) webhookCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "webhook", Short: "Approve unlock requests held by the webhook"}

	pending := &cobra.Command{
		Use:   "pending",
		Short: "List unlock requests waiting for approval",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			wh, _, err := a.webhookClient()
			if err != nil {
				return err
			}
			list, err := wh.Pending(cmd.Context())
			if err != nil {
				return a.webhookErr(err)
			}
			if len(list) == 0 {
				if _, werr := fmt.Fprintln(a.deps.Stdout, "no pending unlock requests"); werr != nil {
					return werr
				}
				return nil
			}
			tw := tabwriter.NewWriter(a.deps.Stdout, 2, 4, 2, ' ', 0)
			if _, werr := fmt.Fprintln(tw, "ID\tCLUSTER\tNODE\tKEY\tSLOT\tATTESTED\tRECEIVED\tREMOTE\tSIGNERS"); werr != nil {
				return werr
			}
			for _, p := range list {
				signers := strings.Join(p.Signers, ",")
				if signers == "" {
					signers = "-"
				}
				if _, werr := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%t\t%s\t%s\t%s\n", p.ID, p.Context.Cluster, p.Context.Node,
					p.Context.KeyID, p.Context.SlotID, p.Attested, p.Received.UTC().Format(time.RFC3339), p.Remote, signers); werr != nil {
					return werr
				}
			}
			return tw.Flush()
		},
	}

	var deny bool
	var ttl time.Duration
	var chainFile string
	var passwordSlots []string
	approve := &cobra.Command{
		Use:   "approve ID [--deny] [--ttl 10m] [--identity FILE...] [--password-slot ID...] [--chain FILE]",
		Short: "Sign and send an approval or denial, with age and password slots relayed to the node",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if ttl <= 0 {
				return fmt.Errorf("--ttl must be positive")
			}
			wh, _, err := a.webhookClient()
			if err != nil {
				return err
			}
			list, err := wh.Pending(ctx)
			if err != nil {
				return a.webhookErr(err)
			}
			idx := slices.IndexFunc(list, func(p api.PendingUnlock) bool { return p.ID == args[0] })
			if idx < 0 {
				return fmt.Errorf("%s is not pending at %s", args[0], a.cfg.Webhook.URL)
			}
			decision := api.DecisionApprove
			if deny {
				decision = api.DecisionDeny
			}
			entry := list[idx]
			if entry.Context.Cluster != "" && entry.Context.Cluster != a.cfg.Cluster {
				return fmt.Errorf("%s: the pending entry names cluster %q, the config names %q", args[0], entry.Context.Cluster, a.cfg.Cluster)
			}
			body := entry.Approval
			if len(body) > 0 {
				var ap api.Approval
				if err = json.Unmarshal(body, &ap); err != nil {
					return fmt.Errorf("%s: approval body from the webhook: %w", args[0], err)
				}
				if ap.ID != args[0] {
					return fmt.Errorf("%s: the webhook holds an approval body for %q", args[0], ap.ID)
				}
				if ap.Cluster != entry.Context.Cluster || ap.RequestHash != entry.RequestHash {
					return fmt.Errorf("%s: the webhook holds an approval body for cluster %q and request hash %q, the pending entry names cluster %q and request hash %q", args[0], ap.Cluster, ap.RequestHash, entry.Context.Cluster, entry.RequestHash)
				}
				if ap.Decision != decision {
					return fmt.Errorf("%s: the webhook already holds a %q decision signed by %s, and it accepts no other body for this request", args[0], ap.Decision, strings.Join(entry.Signers, ", "))
				}
				if limit := a.deps.Now().Add(ttl); ap.Expires.After(limit) {
					return fmt.Errorf("%s: the stored approval body expires at %s, after the --ttl limit of %s", args[0], ap.Expires.UTC().Format(time.RFC3339), limit.UTC().Format(time.RFC3339))
				}
			} else if body, err = json.Marshal(api.Approval{ID: args[0], Decision: decision, Expires: a.deps.Now().Add(ttl).UTC(), Cluster: entry.Context.Cluster, RequestHash: entry.RequestHash}); err != nil {
				return err
			}
			s, err := a.signer(ctx)
			if err != nil {
				return err
			}
			out := &progressWriter{w: a.deps.Stdout}
			var inputs []api.SealedInput
			if !deny && (len(passwordSlots) > 0 || len(a.cfg.Identities) > 0 && len(list[idx].Context.Operator) > 0) {
				if inputs, err = a.relayInputs(ctx, out, list[idx], chainFile, passwordSlots); err != nil {
					return err
				}
			}
			sig, err := a.deps.Keyring.SignApproval(ctx, s, body)
			if err != nil {
				return err
			}
			if err := wh.Approve(ctx, api.SignedApproval{Body: body, Signatures: []api.Signature{sig}, Inputs: inputs}); err != nil {
				return a.webhookErr(err)
			}
			msg := fmt.Sprintf("%s: %s sent as %s", args[0], decision, sig.SignerID)
			if len(inputs) > 0 {
				ids := make([]string, len(inputs))
				for i, in := range inputs {
					ids[i] = in.SlotID
				}
				msg += fmt.Sprintf(", with input for %s sealed to node %s", strings.Join(ids, ", "), list[idx].Context.Node)
			}
			out.printf("%s\n", msg)
			return out.err
		},
	}
	approve.Flags().BoolVar(&deny, "deny", false, "deny instead of approve")
	approve.Flags().DurationVar(&ttl, "ttl", 10*time.Minute, "how long the approval stays valid")
	approve.Flags().StringSliceVar(&passwordSlots, "password-slot", nil, "prompt for the passphrase of this password slot and relay it to the node (repeatable)")
	addChainFlag(approve, &chainFile)

	thumb := &cobra.Command{
		Use:   "thumbprint URL",
		Short: "Print the signing key thumbprints of a Tang or webhook advertisement",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			tc, err := a.thumbprintConfig(args[0])
			if err != nil {
				return err
			}
			tps, err := a.deps.Thumbprints(cmd.Context(), tc, args[0])
			if err != nil {
				return err
			}
			if len(tps) == 0 {
				return fmt.Errorf("%s advertises no signing keys", args[0])
			}
			kem, err := a.deps.KEMThumbprint(cmd.Context(), tc, args[0])
			if err != nil {
				return err
			}
			for _, tp := range tps {
				if _, werr := fmt.Fprintf(a.deps.Stdout, "thp %s\n", tp); werr != nil {
					return werr
				}
			}
			if kem == "" {
				kem = noneText
			}
			if _, werr := fmt.Fprintf(a.deps.Stdout, "kem %s\n", kem); werr != nil {
				return werr
			}
			return nil
		},
	}

	cmd.AddCommand(pending, approve, thumb)
	return cmd
}

func (a *App) signerCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "signer", Short: "Inspect the configured signer"}
	pub := &cobra.Command{
		Use:   "pubkey",
		Short: "Print the signer key JSON for a signer set",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := a.signer(cmd.Context())
			if err != nil {
				return err
			}
			k, err := s.SignerKey(cmd.Context())
			if err != nil {
				return err
			}
			data, err := json.MarshalIndent(k, "", "  ")
			if err != nil {
				return err
			}
			if _, werr := fmt.Fprintln(a.deps.Stdout, string(data)); werr != nil {
				return werr
			}
			return nil
		},
	}
	var keyType, out string
	keygen := &cobra.Command{
		Use:   "keygen --type mldsa --out FILE",
		Short: "Create a local signing key and print its signer key JSON",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.ToLower(keyType) != api.SignerTypeMLDSA {
				return fmt.Errorf("--type %q: only mldsa keys are generated here", keyType)
			}
			if out == "" {
				return fmt.Errorf("--out is required")
			}
			out = expandHome(out)
			if _, err := os.Lstat(out); err == nil {
				return fmt.Errorf("%s already exists", out)
			}
			pubB64, err := a.deps.GenerateMLDSAKey(out)
			if err != nil {
				return err
			}
			raw, err := base64.StdEncoding.DecodeString(pubB64)
			if err != nil {
				return fmt.Errorf("public key: %w", err)
			}
			id := a.cfg.Signer.ID
			if id == "" {
				id = Fingerprint(raw)
			}
			data, err := json.MarshalIndent(api.SignerKey{ID: id, Type: api.SignerTypeMLDSA, Public: pubB64, Alg: MLDSAAlg}, "", "  ")
			if err != nil {
				return err
			}
			if _, werr := fmt.Fprintln(a.deps.Stdout, string(data)); werr != nil {
				return werr
			}
			return nil
		},
	}
	keygen.Flags().StringVar(&keyType, "type", api.SignerTypeMLDSA, "key type")
	keygen.Flags().StringVar(&out, "out", "", "key file to create")
	cmd.AddCommand(pub, keygen)
	return cmd
}
