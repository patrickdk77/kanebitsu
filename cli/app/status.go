package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/cli/adminclient"
)

func (a *App) statusCmd() *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "status [--all]",
		Short: "Show keys, unlock state and pending operator slots",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if !all {
				return a.primary(ctx, func(c *adminclient.Client) error {
					st, err := c.Status(ctx)
					if err != nil {
						return err
					}
					return printStatus(a.deps.Stdout, c.Name, st)
				})
			}
			cs, err := a.everyMaster()
			if err != nil {
				return err
			}
			failed := 0
			for i, c := range cs {
				if i > 0 {
					if _, werr := fmt.Fprintln(a.deps.Stdout); werr != nil {
						return werr
					}
				}
				st, err := c.Status(ctx)
				if err != nil {
					failed++
					if _, werr := fmt.Fprintf(a.deps.Stdout, "%s: %v\n", c.Name, err); werr != nil {
						return werr
					}
					continue
				}
				if err = printStatus(a.deps.Stdout, c.Name, st); err != nil {
					return err
				}
			}
			if failed > 0 {
				return fmt.Errorf("%d of %d masters did not answer", failed, len(cs))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "ask every configured master")
	return cmd
}

func printStatus(w io.Writer, name string, st api.Status) error {
	active := st.Active
	if active == "" {
		active = "none loaded"
	}
	if _, err := fmt.Fprintf(w, "%s: node %s, cluster %s, generation %d, active %s\n", name, st.Node, st.Cluster, st.Generation, active); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "  KEY\tSTATE\tLOADED\tVIA\tERROR"); err != nil {
		return err
	}
	for _, k := range st.Keys {
		loaded := "no"
		if k.Loaded {
			loaded = "yes"
		}
		if _, err := fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\n", k.ID, k.State, loaded, strings.Join(k.UnlockedVia, ","), strings.ReplaceAll(k.Error, "\n", "; ")); err != nil {
			return err
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if len(st.Pending) > 0 {
		if _, err := fmt.Fprintln(w, "  pending operator slots:"); err != nil {
			return err
		}
		tw = tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
		for _, p := range st.Pending {
			if _, err := fmt.Fprintf(tw, "    %s\t%s\t%s\t%s\n", p.KeyID, p.SlotID, p.Type, slotLabel(p)); err != nil {
				return err
			}
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	return nil
}

func slotLabel(p api.PendingSlot) string {
	switch p.Type {
	case api.SlotTypePassword:
		return p.Params["name"]
	case api.SlotTypeAge:
		return p.Params["recipient"]
	}
	return ""
}

func (a *App) unlockCmd() *cobra.Command {
	var keyID, slotID string
	cmd := &cobra.Command{
		Use:   "unlock [--key ID] [--slot ID] [--identity FILE...]",
		Short: "Send passphrases and age-decrypted secrets for pending operator slots",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.unlock(cmd.Context(), keyID, slotID)
		},
	}
	cmd.Flags().StringVar(&keyID, "key", "", "only this key")
	cmd.Flags().StringVar(&slotID, "slot", "", "only this slot")
	return cmd
}

func (a *App) unlock(ctx context.Context, keyID, slotID string) error {
	cs, err := a.targets()
	if err != nil {
		return err
	}
	out := &progressWriter{w: a.deps.Stdout}
	inputs := map[string]*api.UnlockRequest{}
	skipped := map[string]error{}
	defer func() {
		for _, r := range inputs {
			clear(r.Passphrase)
			clear(r.Secret)
		}
	}()
	var problems []string
	matched := false
	for _, c := range cs {
		st, err := c.Status(ctx)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", c.Name, err))
			out.printf("%s: %v\n", c.Name, err)
			continue
		}
		sent := 0
		sentKeys := map[string]bool{}
		if ks, ok := findKey(st, keyID); keyID != "" && slotID == "" && ok && ks.Loaded {
			matched = true
		}
		var rec *api.Record
		var verifyErr error
		for _, ps := range st.Pending {
			if (keyID != "" && ps.KeyID != keyID) || (slotID != "" && ps.SlotID != slotID) {
				continue
			}
			matched = true
			if ks, ok := findKey(st, ps.KeyID); ok && ks.Loaded {
				continue
			}
			if rec == nil {
				if rec, verifyErr = a.unlockRecord(ctx, c, st); verifyErr != nil {
					break
				}
			}
			ref := ps.KeyID + "/" + ps.SlotID
			err, seen := skipped[ref]
			var req *api.UnlockRequest
			if !seen {
				req, err = a.operatorInput(inputs, rec, ps)
			}
			if err != nil {
				skipped[ref] = err
				out.printf("%s: %s: %v\n", c.Name, ref, err)
				continue
			}
			if req == nil {
				continue
			}
			resp, err := c.Unlock(ctx, *req)
			if err != nil {
				delete(inputs, ref)
				problems = append(problems, fmt.Sprintf("%s: %s: %v", c.Name, ref, err))
				out.printf("%s: %s: %v\n", c.Name, ref, err)
				continue
			}
			sent++
			sentKeys[ps.KeyID] = true
			out.printf("%s: sent %s (%s)\n", c.Name, ref, ps.Type)
			if resp.Status.Node != "" || len(resp.Status.Keys) > 0 {
				st = resp.Status
			}
		}
		if verifyErr != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", c.Name, verifyErr))
			out.printf("%s: %v\n", c.Name, verifyErr)
			continue
		}
		for _, k := range st.Keys {
			if keyID != "" && k.ID != keyID {
				continue
			}
			if k.State == api.KeyArchived {
				continue
			}
			state := "not loaded"
			if k.Loaded {
				state = "loaded via " + strings.Join(k.UnlockedVia, ",")
			} else {
				if k.Error != "" {
					state += ": " + k.Error
				}
				if keyID != "" || sentKeys[k.ID] {
					problems = append(problems, fmt.Sprintf("%s: %s is %s", c.Name, k.ID, state))
				}
			}
			out.printf("%s: %s %s\n", c.Name, k.ID, state)
		}
		if sent == 0 {
			out.printf("%s: nothing sent\n", c.Name)
		}
	}
	if (keyID != "" || slotID != "") && !matched && len(problems) == 0 {
		return errors.Join(errors.New("no pending operator slot matches"), out.err)
	}
	if len(problems) > 0 {
		return errors.Join(fmt.Errorf("unlock incomplete: %s", strings.Join(problems, "; ")), out.err)
	}
	return out.err
}

func (a *App) unlockRecord(ctx context.Context, c *adminclient.Client, st api.Status) (*api.Record, error) {
	if a.cfg.BootstrapSigners == nil {
		return nil, errors.New("unlock needs bootstrapSigners in the config or --bootstrap-signers, to verify the chain")
	}
	chain, err := c.Chain(ctx)
	if err != nil {
		return nil, fmt.Errorf("fetch the chain: %w", err)
	}
	rec, err := a.verifiedRecord(chain)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return nil, errors.New("the master serves no verified chain")
	}
	if st.Cluster != rec.Cluster {
		return nil, fmt.Errorf("the master reports cluster %q, its verified chain is for %q", st.Cluster, rec.Cluster)
	}
	return rec, nil
}

func recordSlot(rec *api.Record, keyID, slotID string) (*api.SlotEntry, error) {
	ki := keyIndex(rec.Keys, keyID)
	if ki < 0 || rec.Keys[ki].Policy == nil {
		return nil, fmt.Errorf("key %s has no policy in the verified record (generation %d)", keyID, rec.Generation)
	}
	_, leaf := findSlotParent(rec.Keys[ki].Policy, slotID)
	if leaf == nil {
		return nil, fmt.Errorf("key %s has no slot %s in the verified record (generation %d)", keyID, slotID, rec.Generation)
	}
	return leaf.Slot, nil
}

func (a *App) operatorInput(cache map[string]*api.UnlockRequest, rec *api.Record, ps api.PendingSlot) (*api.UnlockRequest, error) {
	ref := ps.KeyID + "/" + ps.SlotID
	if r, ok := cache[ref]; ok {
		return r, nil
	}
	req := &api.UnlockRequest{KeyID: ps.KeyID, SlotID: ps.SlotID}
	switch ps.Type {
	case api.SlotTypePassword:
		pw, err := a.deps.Prompt.Password(fmt.Sprintf("Passphrase for %s (password:%s): ", ref, ps.Params["name"]))
		if err != nil {
			return nil, err
		}
		if len(pw) == 0 {
			return nil, fmt.Errorf("empty passphrase, skipped")
		}
		req.Passphrase = pw
	case api.SlotTypeAge:
		if len(a.cfg.Identities) == 0 {
			return nil, fmt.Errorf("age slot skipped: no --identity given")
		}
		slot, err := recordSlot(rec, ps.KeyID, ps.SlotID)
		if err != nil {
			return nil, fmt.Errorf("age slot skipped: %w", err)
		}
		if slot.Type != api.SlotTypeAge {
			return nil, fmt.Errorf("age slot skipped: the verified record holds a %s slot %s", slot.Type, slot.ID)
		}
		secret, err := a.deps.AgeDecrypt(a.cfg.Identities, api.SlotRequest{
			Cluster: rec.Cluster,
			KeyID:   ps.KeyID,
			SlotID:  slot.ID,
			Params:  slot.Params,
		}, slot.Wrapped)
		if err != nil {
			return nil, fmt.Errorf("age slot skipped: %w", err)
		}
		req.Secret = secret
	default:
		return nil, nil
	}
	cache[ref] = req
	return req, nil
}

type progressWriter struct {
	w   io.Writer
	err error
}

func (p *progressWriter) printf(format string, args ...any) {
	if p.err != nil {
		return
	}
	_, p.err = fmt.Fprintf(p.w, format, args...)
}
