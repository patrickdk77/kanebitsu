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
	ca.MarkFlagRequired("cn")
	ca.MarkFlagRequired("out")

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
			caCert, err := os.ReadFile(filepath.Join(dir, pkiCACert))
			if err != nil {
				return err
			}
			caKey, err := os.ReadFile(filepath.Join(dir, pkiCAKey))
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
	issue.MarkFlagRequired("ca")
	issue.MarkFlagRequired("cn")
	issue.MarkFlagRequired("out")

	cmd.AddCommand(ca, issue)
	return cmd
}

func (a *App) writePKI(dir string, files []pkiFile) error {
	for _, f := range files {
		p := filepath.Join(dir, f.name)
		_, err := os.Lstat(p)
		if err == nil {
			return fmt.Errorf("%s already exists", p)
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	var written []string
	for _, f := range files {
		p := filepath.Join(dir, f.name)
		if err := writeNew(p, f.data, f.mode); err != nil {
			for _, w := range written {
				os.Remove(w)
			}
			return err
		}
		written = append(written, p)
	}
	for _, p := range written {
		fmt.Fprintf(a.deps.Stdout, "wrote %s\n", p)
	}
	return nil
}

func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}
