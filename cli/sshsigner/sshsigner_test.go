package sshsigner

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/hiddeco/sshsig"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/patrickdk77/kanebitsu/api"
)

func writeKey(t *testing.T, key any, passphrase string) string {
	t.Helper()
	var block *pem.Block
	var err error
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(key, "test key")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(key, "test key", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func checkWithSSHSig(t *testing.T, s *Signer, msg []byte) []byte {
	t.Helper()
	blob, err := s.Sign(context.Background(), api.NamespaceRecord, msg)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.ParseSignature(blob)
	if err != nil {
		t.Fatalf("blob does not parse as sshsig: %v", err)
	}
	if sig.HashAlgorithm != sshsig.HashSHA512 || sig.Namespace != api.NamespaceRecord {
		t.Fatalf("hash %s namespace %s", sig.HashAlgorithm, sig.Namespace)
	}
	if err := sshsig.Verify(bytes.NewReader(msg), sig, s.PublicKey(), sshsig.HashSHA512, api.NamespaceRecord); err != nil {
		t.Fatalf("sshsig.Verify: %v", err)
	}
	if err := sshsig.Verify(bytes.NewReader(msg), sig, s.PublicKey(), sshsig.HashSHA512, api.NamespaceApproval); err == nil {
		t.Fatal("verified under the wrong namespace")
	}
	if err := sshsig.Verify(bytes.NewReader(append(msg, '!')), sig, s.PublicKey(), sshsig.HashSHA512, api.NamespaceRecord); err == nil {
		t.Fatal("verified a changed message")
	}
	k, _ := s.SignerKey(context.Background())
	if err := Verify(k.Public, api.NamespaceRecord, msg, blob); err != nil {
		t.Fatalf("Verify with the authorized key line: %v", err)
	}
	return blob
}

func TestKeyFileSigners(t *testing.T) {
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 3072)
	msg := []byte(`{"format":1,"cluster":"prod","generation":2}`)
	for name, key := range map[string]any{"ed25519": edKey, "ecdsa": ecKey, "rsa": rsaKey} {
		t.Run(name, func(t *testing.T) {
			s, err := FromKeyFile("alice", writeKey(t, key, ""), nil)
			if err != nil {
				t.Fatal(err)
			}
			if s.ID() != "alice" {
				t.Fatalf("id %q", s.ID())
			}
			blob := checkWithSSHSig(t, s, msg)
			if name == "rsa" {
				sig, _ := sshsig.ParseSignature(blob)
				if sig.Signature.Format != ssh.KeyAlgoRSASHA512 {
					t.Fatalf("rsa signature format %s", sig.Signature.Format)
				}
			}
		})
	}
}

func TestEncryptedKeyFile(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	path := writeKey(t, key, "correct horse")
	if _, err := FromKeyFile("", path, nil); err == nil {
		t.Fatal("encrypted key opened without a passphrase")
	}
	asked := 0
	s, err := FromKeyFile("", path, func() ([]byte, error) { asked++; return []byte("correct horse"), nil })
	if err != nil || asked != 1 {
		t.Fatalf("err %v, asked %d", err, asked)
	}
	pub, _ := ssh.NewPublicKey(key.Public())
	if s.ID() != ssh.FingerprintSHA256(pub) {
		t.Fatalf("default id %q", s.ID())
	}
	checkWithSSHSig(t, s, []byte("msg"))
	if _, err := FromKeyFile("", path, func() ([]byte, error) { return []byte("wrong"), nil }); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
}

func serveAgent(t *testing.T, keys ...agent.AddedKey) string {
	t.Helper()
	kr := agent.NewKeyring()
	for _, k := range keys {
		if err := kr.Add(k); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(t.TempDir(), "agent.sock")
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		if cerr := ln.Close(); cerr != nil {
			t.Error(cerr)
		}
		wg.Wait()
	})
	wg.Go(func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				if !errors.Is(aerr, net.ErrClosed) {
					t.Error(aerr)
				}
				return
			}
			wg.Go(func() {
				if serr := agent.ServeAgent(kr, c); serr != nil && !errors.Is(serr, io.EOF) {
					t.Error(serr)
				}
				if cerr := c.Close(); cerr != nil {
					t.Error(cerr)
				}
			})
		}
	})
	return path
}

func TestAgentSigner(t *testing.T) {
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 3072)
	edPub, _ := ssh.NewPublicKey(edKey.Public())
	rsaPub, _ := ssh.NewPublicKey(rsaKey.Public())
	sock := serveAgent(t,
		agent.AddedKey{PrivateKey: edKey, Comment: "alice@yubikey"},
		agent.AddedKey{PrivateKey: rsaKey, Comment: "alice-rsa"},
	)
	t.Setenv("SSH_AUTH_SOCK", sock)

	fp := ssh.FingerprintSHA256(edPub)
	for _, sel := range []string{fp, strings.TrimPrefix(fp, "SHA256:"), "sha256:" + strings.TrimPrefix(fp, "SHA256:") + "=", "alice@yubikey", AuthorizedKey(edPub) + " comment", ssh.FingerprintLegacyMD5(edPub)} {
		s, err := FromAgent(t.Context(), "alice", sel)
		if err != nil {
			t.Fatalf("select %q: %v", sel, err)
		}
		if !bytes.Equal(s.PublicKey().Marshal(), edPub.Marshal()) {
			t.Fatalf("select %q picked the wrong key", sel)
		}
		checkWithSSHSig(t, s, []byte("approval body"))
		if cerr := s.Close(); cerr != nil {
			t.Fatal(cerr)
		}
	}

	s, err := FromAgent(t.Context(), "", "alice-rsa")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := s.Close(); cerr != nil {
			t.Error(cerr)
		}
	}()
	if s.ID() != ssh.FingerprintSHA256(rsaPub) {
		t.Fatalf("id %q", s.ID())
	}
	blob := checkWithSSHSig(t, s, []byte("record"))
	sig, _ := sshsig.ParseSignature(blob)
	if sig.Signature.Format != ssh.KeyAlgoRSASHA512 {
		t.Fatalf("agent rsa signature format %s", sig.Signature.Format)
	}

	if _, err := FromAgent(t.Context(), "", "SHA256:nope"); err == nil || !strings.Contains(err.Error(), "no key matches") {
		t.Fatalf("missing key: %v", err)
	}
	t.Setenv("SSH_AUTH_SOCK", "")
	if _, err := FromAgent(t.Context(), "", fp); err == nil {
		t.Fatal("no agent socket accepted")
	}
}

func TestSSHKeygenVerifies(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not installed")
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	s, err := FromKeyFile("alice", writeKey(t, key, ""), nil)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte(`{"generation":7}`)
	blob, err := s.Sign(context.Background(), api.NamespaceRecord, msg)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	sigPath := filepath.Join(dir, "msg.sig")
	if ferr := os.WriteFile(sigPath, sshsig.Armor(mustParse(t, blob)), 0o600); ferr != nil {
		t.Fatal(ferr)
	}
	allowed := filepath.Join(dir, "allowed")
	if ferr := os.WriteFile(allowed, []byte("alice "+AuthorizedKey(s.PublicKey())+"\n"), 0o600); ferr != nil {
		t.Fatal(ferr)
	}
	cmd := exec.CommandContext(t.Context(), keygen, "-Y", "verify", "-f", allowed, "-I", "alice", "-n", api.NamespaceRecord, "-s", sigPath) //nolint:gosec // runs ssh-keygen -Y verify on the test signature
	cmd.Stdin = bytes.NewReader(msg)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -Y verify: %v: %s", err, out)
	}
}

func mustParse(t *testing.T, blob []byte) *sshsig.Signature {
	t.Helper()
	sig, err := sshsig.ParseSignature(blob)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}
