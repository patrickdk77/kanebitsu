package app

import (
	"errors"
	"fmt"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/restmapper"

	"github.com/patrickdk77/kanebitsu/cli/etcdscan"
	"github.com/patrickdk77/kanebitsu/cli/rewrite"
)

func (a *App) rewriteCmd() *cobra.Command {
	var resources []string
	var kubeconfig string
	cmd := &cobra.Command{
		Use:   "rewrite [--resources secrets,...] [--kubeconfig PATH]",
		Short: "Update every object unchanged so the apiserver encrypts it with the active key",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dyn, dc, err := a.deps.Kube(expandHome(kubeconfig))
			if err != nil {
				return err
			}
			groups, err := restmapper.GetAPIGroupResources(dc)
			if err != nil && (len(groups) == 0 || !discovery.IsGroupDiscoveryFailedError(err)) {
				return fmt.Errorf("discovery: %w", err)
			}
			mapper := restmapper.NewDiscoveryRESTMapper(groups)
			results, runErr := rewrite.Run(cmd.Context(), dyn, mapper, rewrite.Options{Resources: splitList(resources)})
			failed := 0
			tw := tabwriter.NewWriter(a.deps.Stdout, 2, 4, 2, ' ', 0)
			if _, werr := fmt.Fprintln(tw, "RESOURCE\tLISTED\tUPDATED\tGONE\tFAILED"); werr != nil {
				return errors.Join(werr, runErr)
			}
			for _, r := range results {
				if _, werr := fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\n", r.GVR.GroupResource(), r.Listed, r.Updated, r.Gone, r.Failed); werr != nil {
					return errors.Join(werr, runErr)
				}
				failed += r.Failed
			}
			if werr := tw.Flush(); werr != nil {
				return errors.Join(werr, runErr)
			}
			for _, r := range results {
				for _, e := range r.Errors {
					if _, werr := fmt.Fprintf(a.deps.Stdout, "failed %s %s\n", r.GVR.Resource, e); werr != nil {
						return errors.Join(werr, runErr)
					}
				}
			}
			if runErr != nil {
				return runErr
			}
			if failed > 0 {
				return fmt.Errorf("%d objects were not rewritten", failed)
			}
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&resources, "resources", []string{"secrets"}, "resources to rewrite")
	cmd.Flags().StringVar(&kubeconfig, "kubeconfig", "", "kubeconfig file (default: KUBECONFIG, ~/.kube/config, or in-cluster)")
	return cmd
}

func (a *App) scanEtcdCmd() *cobra.Command {
	var ec EtcdConfig
	var resources, want []string
	var provider string
	cmd := &cobra.Command{
		Use:   "scan-etcd --endpoints ... --cacert --cert --key [--resources secrets] [--provider kanebitsu] [--want ID]",
		Short: "Count objects in etcd per encryption key and list those not on --want",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) (err error) {
			ctx := cmd.Context()
			ec.Endpoints = splitList(ec.Endpoints)
			if len(ec.Endpoints) == 0 {
				return fmt.Errorf("--endpoints is required")
			}
			ec.CACert, ec.Cert, ec.Key = expandHome(ec.CACert), expandHome(ec.Cert), expandHome(ec.Key)
			ec.Timeout = a.timeout
			r, closer, err := a.deps.Etcd(ctx, ec)
			if err != nil {
				return err
			}
			defer func() {
				err = errors.Join(err, closer.Close())
			}()
			wantList := splitList(want)
			rep, err := etcdscan.Scan(ctx, r, etcdscan.Options{Resources: splitList(resources), Provider: provider, Want: wantList})
			if err != nil {
				return err
			}
			out := a.deps.Stdout
			for _, rr := range rep.Resources {
				if _, werr := fmt.Fprintf(out, "%s: %d objects under %s\n", rr.Resource, rr.Total, rr.Prefix); werr != nil {
					return werr
				}
				tw := tabwriter.NewWriter(out, 2, 4, 2, ' ', 0)
				for _, id := range rr.SortedIDs() {
					if _, werr := fmt.Fprintf(tw, "  %s\t%d\n", id, rr.Counts[id]); werr != nil {
						return werr
					}
				}
				if werr := tw.Flush(); werr != nil {
					return werr
				}
			}
			if len(wantList) == 0 {
				return nil
			}
			if len(rep.NotWanted) == 0 {
				if _, werr := fmt.Fprintln(out, "every object is on --want"); werr != nil {
					return werr
				}
				return nil
			}
			if _, werr := fmt.Fprintln(out, "not on --want:"); werr != nil {
				return werr
			}
			tw := tabwriter.NewWriter(out, 2, 4, 2, ' ', 0)
			for _, o := range rep.NotWanted {
				if _, werr := fmt.Fprintf(tw, "  %s\t%s\t%s\n", o.Key, o.KeyID, o.Err); werr != nil {
					return werr
				}
			}
			if werr := tw.Flush(); werr != nil {
				return werr
			}
			if len(rep.NotWanted) == 1 {
				return &exitError{code: 1, err: errors.New("1 object is not on --want")}
			}
			return &exitError{code: 1, err: fmt.Errorf("%d objects are not on --want", len(rep.NotWanted))}
		},
	}
	f := cmd.Flags()
	f.StringSliceVar(&ec.Endpoints, "endpoints", nil, "etcd endpoints")
	f.StringVar(&ec.CACert, "cacert", "", "CA for the etcd server certificates")
	f.StringVar(&ec.Cert, "cert", "", "etcd client certificate")
	f.StringVar(&ec.Key, "key", "", "etcd client key")
	f.StringSliceVar(&resources, "resources", []string{"secrets"}, "resources to scan")
	f.StringVar(&provider, "provider", etcdscan.DefaultProvider, "KMS v2 provider name in the EncryptionConfiguration")
	f.StringSliceVar(&want, "want", nil, "key IDs objects should be under (identity for plaintext)")
	return cmd
}
