package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/cli/adminclient"
)

const noneText = "none"

func (a *App) recordCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "record", Short: "Show, verify, sign and push keyring records"}

	var all bool
	show := &cobra.Command{
		Use:   "show [--chain] [FILE]",
		Short: "Print the newest record, the whole chain, or a record file",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 {
				sr, err := readSigned(args[0])
				if err != nil {
					return err
				}
				return a.printRecord(sr)
			}
			chain, err := a.fetchChain(cmd.Context())
			if err != nil {
				return err
			}
			if len(chain) == 0 {
				if _, werr := fmt.Fprintln(a.deps.Stdout, "the chain is empty"); werr != nil {
					return werr
				}
				return nil
			}
			if !all {
				chain = chain[len(chain)-1:]
			}
			for _, sr := range chain {
				if err := a.printRecord(sr); err != nil {
					return err
				}
			}
			return nil
		},
	}
	show.Flags().BoolVar(&all, "chain", false, "print every record, oldest first")

	verify := &cobra.Command{
		Use:   "verify",
		Short: "Verify the chain from record 1 to the newest record",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			chain, err := a.fetchChain(cmd.Context())
			if err != nil {
				return err
			}
			if len(chain) == 0 {
				return fmt.Errorf("the chain is empty")
			}
			var bootstrap api.SignerSet
			source := "bootstrapSigners"
			if a.cfg.BootstrapSigners != nil {
				bootstrap = *a.cfg.BootstrapSigners
			} else {
				first, derr := a.deps.Keyring.DecodeRecord(chain[0].Body)
				if derr != nil {
					return fmt.Errorf("record 1: %w", derr)
				}
				bootstrap, source = first.Signers, "record 1's own signer set"
			}
			rec, err := a.deps.Keyring.VerifyChain(bootstrap, chain, &memGeneration{})
			if err != nil {
				return err
			}
			if err := a.checkGeneration(chain, rec); err != nil {
				return err
			}
			if _, werr := fmt.Fprintf(a.deps.Stdout, "chain ok: %d records, cluster %s, generation %d, active %s, record 1 checked against %s\n",
				len(chain), rec.Cluster, rec.Generation, activeKey(rec), source); werr != nil {
				return werr
			}
			return nil
		},
	}

	var signChain string
	sign := &cobra.Command{
		Use:   "sign FILE [--chain FILE]",
		Short: "Check a record file against the newest record and add the configured signer's signature",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sr, err := readSigned(args[0])
			if err != nil {
				return err
			}
			rec, err := a.deps.Keyring.DecodeRecord(sr.Body)
			if err != nil {
				return fmt.Errorf("%s: %w", args[0], err)
			}
			var chain []api.SignedRecord
			if rec.Generation > 1 || signChain != "" {
				if chain, err = a.loadChain(cmd.Context(), signChain); err != nil {
					return fmt.Errorf("the chain to compare %s with: %w", args[0], err)
				}
			}
			if _, err = a.verifiedRecord(chain); err != nil {
				return fmt.Errorf("the chain to compare %s with: %w", args[0], err)
			}
			if err = a.checkRecordCluster(rec); err != nil {
				return fmt.Errorf("%s: %w", args[0], err)
			}
			if _, err = a.checkExtends(chain, sr.Body); err != nil {
				return fmt.Errorf("%s: %w", args[0], err)
			}
			prev, err := a.newestRecord(chain)
			if err != nil {
				return err
			}
			req, err := inferRequest(prev, rec)
			if err != nil {
				return fmt.Errorf("%s refused: %w", args[0], err)
			}
			changes, err := checkProposal(prev, rec, req)
			if err != nil {
				return fmt.Errorf("%s refused: %w", args[0], err)
			}
			if err = a.printChanges(rec, changes); err != nil {
				return err
			}
			if err := a.addSignature(cmd.Context(), &sr); err != nil {
				return err
			}
			if err := writeSigned(args[0], sr); err != nil {
				return err
			}
			ids := make([]string, len(sr.Signatures))
			for i, s := range sr.Signatures {
				ids[i] = s.SignerID
			}
			if _, werr := fmt.Fprintf(a.deps.Stdout, "signed %s: generation %d, signatures from %s\n", args[0], rec.Generation, strings.Join(ids, ", ")); werr != nil {
				return werr
			}
			return nil
		},
	}

	addChainFlag(sign, &signChain)

	push := &cobra.Command{
		Use:   "push FILE",
		Short: "Push a record file once it has enough signatures",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			sr, err := readSigned(args[0])
			if err != nil {
				return err
			}
			return a.primary(ctx, func(c *adminclient.Client) error {
				chain, err := c.Chain(ctx)
				if err != nil {
					return err
				}
				if _, err = a.verifiedRecord(chain); err != nil {
					return err
				}
				rec, err := a.checkExtends(chain, sr.Body)
				if err != nil {
					return fmt.Errorf("%s: %w", args[0], err)
				}
				if err = a.checkRecordCluster(rec); err != nil {
					return fmt.Errorf("%s: %w", args[0], err)
				}
				trust, err := a.trustFor(chain, &rec.Signers)
				if err != nil {
					return err
				}
				valid, ids := a.countValid(trust, sr)
				if valid < trust.Threshold {
					return fmt.Errorf("%s: generation %d has %d of %d valid signatures (%s)", args[0], rec.Generation, valid, trust.Threshold, strings.Join(ids, ", "))
				}
				if err := c.Push(ctx, append(append([]api.SignedRecord{}, chain...), sr)); err != nil {
					return err
				}
				if _, werr := fmt.Fprintf(a.deps.Stdout, "pushed generation %d to %s\n", rec.Generation, c.Name); werr != nil {
					return werr
				}
				return nil
			})
		},
	}

	cmd.AddCommand(show, verify, sign, push)
	return cmd
}

func (a *App) fetchChain(ctx context.Context) ([]api.SignedRecord, error) {
	var chain []api.SignedRecord
	err := a.primary(ctx, func(c *adminclient.Client) error {
		var err error
		chain, err = c.Chain(ctx)
		return err
	})
	return chain, err
}

func addChainFlag(cmd *cobra.Command, file *string) {
	cmd.Flags().StringVar(file, "chain", "", "read the chain from FILE (GET /v1/chain output or a plugin's chain.json) instead of a master")
}

func (a *App) loadChain(ctx context.Context, file string) ([]api.SignedRecord, error) {
	if file == "" {
		return a.fetchChain(ctx)
	}
	data, err := os.ReadFile(expandHome(file))
	if err != nil {
		return nil, err
	}
	var chain []api.SignedRecord
	if trimmed := bytes.TrimSpace(data); len(trimmed) > 0 && trimmed[0] == '[' {
		err = json.Unmarshal(trimmed, &chain)
	} else {
		var cr api.ChainResponse
		err = json.Unmarshal(data, &cr)
		chain = cr.Chain
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return chain, nil
}

func (a *App) printRecord(sr api.SignedRecord) error {
	rec, err := a.deps.Keyring.DecodeRecord(sr.Body)
	if err != nil {
		return err
	}
	ids := make([]string, len(sr.Signatures))
	for i, s := range sr.Signatures {
		ids[i] = s.SignerID
	}
	signed := strings.Join(ids, ", ")
	if signed == "" {
		signed = "nobody"
	}
	if _, werr := fmt.Fprintf(a.deps.Stdout, "# generation %d, hash %s, signed by %s\n", rec.Generation, a.deps.Keyring.BodyHash(sr.Body), signed); werr != nil {
		return werr
	}
	var buf bytes.Buffer
	if err = json.Indent(&buf, sr.Body, "", "  "); err != nil {
		return err
	}
	buf.WriteByte('\n')
	_, err = a.deps.Stdout.Write(buf.Bytes())
	return err
}

func activeKey(r *api.Record) string {
	for _, k := range r.Keys {
		if k.State == api.KeyActive {
			return k.ID
		}
	}
	return noneText
}
