package app

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/patrickdk77/kanebitsu/pqtls"
)

const (
	pkiCACert  = "ca.crt"
	pkiCAKey   = "ca.key"
	pkiTLSCert = "tls.crt"
	pkiTLSKey  = "tls.key"
	maxDays    = 100 * 365
)

type pkiFile struct {
	name string
	data []byte
	mode os.FileMode
}

func validity(days int) (time.Duration, error) {
	if days < 1 || days > maxDays {
		return 0, fmt.Errorf("--days %d: use 1 to %d", days, maxDays)
	}
	return time.Duration(days) * 24 * time.Hour, nil
}

func (a *App) pkiCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "pki", Short: "Create the ML-DSA certificates kanebitsu components use for TLS"}

	var caCN, caOut string
	var caDays int
	ca := &cobra.Command{
		Use:   "ca --cn NAME --out DIR [--days N]",
		Short: "Create an ML-DSA-65 CA certificate and key",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			v, err := validity(caDays)
			if err != nil {
				return err
			}
			certPEM, keyPEM, err := pqtls.NewCA(caCN, v)
			if err != nil {
				return err
			}
			defer clear(keyPEM)
			return a.writePKI(expandHome(caOut), []pkiFile{{pkiCACert, certPEM, 0o644}, {pkiCAKey, keyPEM, 0o600}})
		},
	}
	ca.Flags().StringVar(&caCN, "cn", "", "CA common name")
	ca.Flags().StringVar(&caOut, "out", "", "directory for ca.crt and ca.key")
	ca.Flags().IntVar(&caDays, "days", 3650, "days the CA certificate stays valid")
	for _, name := range []string{"cn", "out"} {
		if err := ca.MarkFlagRequired(name); err != nil {
			panic(err)
		}
	}

	var caDir, cn, out string
	var dns, ips []string
	var server, client bool
	var days int
	issue := &cobra.Command{
		Use:   "issue --ca DIR --cn NAME [--dns NAME] [--ip ADDR] [--server] [--client] --out DIR [--days N]",
		Short: "Issue an ML-DSA-65 certificate from a CA made with pki ca",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			v, err := validity(days)
			if err != nil {
				return err
			}
			req := pqtls.Request{CommonName: cn, DNSNames: splitList(dns), Server: server, Client: client, Validity: v}
			for _, s := range splitList(ips) {
				ip := net.ParseIP(s)
				if ip == nil {
					return fmt.Errorf("--ip %q is not an IP address", s)
				}
				req.IPs = append(req.IPs, ip)
			}
			dir := expandHome(caDir)
			caCert, err := os.ReadFile(filepath.Clean(filepath.Join(dir, pkiCACert)))
			if err != nil {
				return err
			}
			caKey, err := os.ReadFile(filepath.Clean(filepath.Join(dir, pkiCAKey)))
			if err != nil {
				return err
			}
			defer clear(caKey)
			certPEM, keyPEM, err := pqtls.Issue(caCert, caKey, req)
			if err != nil {
				return err
			}
			defer clear(keyPEM)
			return a.writePKI(expandHome(out), []pkiFile{{pkiTLSCert, certPEM, 0o644}, {pkiTLSKey, keyPEM, 0o600}, {pkiCACert, caCert, 0o644}})
		},
	}
	f := issue.Flags()
	f.StringVar(&caDir, "ca", "", "directory with ca.crt and ca.key from pki ca")
	f.StringVar(&cn, "cn", "", "certificate common name")
	f.StringSliceVar(&dns, "dns", nil, "DNS name for the certificate (repeatable, comma lists work)")
	f.StringSliceVar(&ips, "ip", nil, "IP address for the certificate (repeatable, comma lists work)")
	f.BoolVar(&server, "server", false, "allow TLS server use")
	f.BoolVar(&client, "client", false, "allow TLS client use")
	f.StringVar(&out, "out", "", "directory for tls.crt, tls.key and a copy of ca.crt")
	f.IntVar(&days, "days", 365, "days the certificate stays valid")
	for _, name := range []string{"ca", "cn", "out"} {
		if err := issue.MarkFlagRequired(name); err != nil {
			panic(err)
		}
	}

	cmd.AddCommand(ca, issue)
	return cmd
}

func (a *App) writePKI(dir string, files []pkiFile) (err error) {
	for _, f := range files {
		p := filepath.Join(dir, f.name)
		_, err = os.Lstat(p)
		if err == nil {
			return fmt.Errorf("%s already exists", p)
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if err = os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, root.Close())
	}()
	var written []string
	for _, f := range files {
		if err = writeNew(root, f.name, f.data, f.mode); err != nil {
			for _, w := range written {
				err = errors.Join(err, root.Remove(w))
			}
			return err
		}
		written = append(written, f.name)
	}
	for _, name := range written {
		if _, err = fmt.Fprintf(a.deps.Stdout, "wrote %s\n", filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return nil
}

func writeNew(root *os.Root, name string, data []byte, mode os.FileMode) error {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return errors.Join(err, root.Remove(name))
	}
	return nil
}

func readFileIn(dir, name string) (b []byte, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() {
		err = errors.Join(err, root.Close())
	}()
	return root.ReadFile(name)
}
