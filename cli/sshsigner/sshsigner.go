package sshsigner

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/hiddeco/sshsig"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/patrickdk77/kanebitsu/api"
)

const Hash = sshsig.HashSHA512

type Signer struct {
	id     string
	signer ssh.Signer
	closer io.Closer
}

func New(id string, s ssh.Signer) *Signer {
	if id == "" {
		id = ssh.FingerprintSHA256(s.PublicKey())
	}
	return &Signer{id: id, signer: s}
}

func FromKeyFile(id, path string, passphrase func() ([]byte, error)) (*Signer, error) {
	pemBytes, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	s, err := ssh.ParsePrivateKey(pemBytes)
	var missing *ssh.PassphraseMissingError
	if errors.As(err, &missing) {
		if passphrase == nil {
			return nil, fmt.Errorf("%s: key is encrypted", path)
		}
		pw, perr := passphrase()
		if perr != nil {
			return nil, perr
		}
		s, err = ssh.ParsePrivateKeyWithPassphrase(pemBytes, pw)
		clear(pw)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return New(id, s), nil
}

func FromAgent(ctx context.Context, id, key string) (*Signer, error) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, errors.New("SSH_AUTH_SOCK is not set")
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", sock)
	if err != nil {
		return nil, fmt.Errorf("ssh-agent: %w", err)
	}
	s, err := FromAgentClient(id, agent.NewClient(conn), key)
	if err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	s.closer = conn
	return s, nil
}

func FromAgentClient(id string, ag agent.Agent, key string) (*Signer, error) {
	keys, err := ag.List()
	if err != nil {
		return nil, fmt.Errorf("ssh-agent: %w", err)
	}
	signers, err := ag.Signers()
	if err != nil {
		return nil, fmt.Errorf("ssh-agent: %w", err)
	}
	var found ssh.Signer
	for i, s := range signers {
		comment := ""
		if i < len(keys) && bytes.Equal(keys[i].Blob, s.PublicKey().Marshal()) {
			comment = keys[i].Comment
		}
		if !Matches(s.PublicKey(), comment, key) {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("ssh-agent: more than one key matches %q", key)
		}
		found = s
	}
	if found == nil {
		return nil, fmt.Errorf("ssh-agent: no key matches %q", key)
	}
	return New(id, found), nil
}

func Matches(pub ssh.PublicKey, comment, want string) bool {
	want = strings.TrimSpace(want)
	if want == "" {
		return false
	}
	if comment != "" && want == comment {
		return true
	}
	if p, _, _, _, err := ssh.ParseAuthorizedKey([]byte(want)); err == nil {
		return bytes.Equal(p.Marshal(), pub.Marshal())
	}
	sha := strings.TrimPrefix(ssh.FingerprintSHA256(pub), "SHA256:")
	w := want
	if len(w) > 7 && strings.EqualFold(w[:7], "SHA256:") {
		w = w[7:]
	}
	if strings.TrimRight(w, "=") == sha {
		return true
	}
	md5 := ssh.FingerprintLegacyMD5(pub)
	w = want
	if len(w) > 4 && strings.EqualFold(w[:4], "MD5:") {
		w = w[4:]
	}
	return strings.EqualFold(w, md5)
}

func (s *Signer) ID() string { return s.id }

func (s *Signer) PublicKey() ssh.PublicKey { return s.signer.PublicKey() }

func (s *Signer) Sign(ctx context.Context, namespace string, msg []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sig, err := sshsig.Sign(bytes.NewReader(msg), s.signer, Hash, namespace)
	if err != nil {
		return nil, err
	}
	return sig.Marshal(), nil
}

func (s *Signer) SignerKey(ctx context.Context) (api.SignerKey, error) {
	return api.SignerKey{
		ID:     s.id,
		Type:   api.SignerTypeSSH,
		Public: AuthorizedKey(s.signer.PublicKey()),
	}, nil
}

func (s *Signer) Close() error {
	if s.closer == nil {
		return nil
	}
	return s.closer.Close()
}

func AuthorizedKey(pub ssh.PublicKey) string {
	return pub.Type() + " " + base64.StdEncoding.EncodeToString(pub.Marshal())
}

func Verify(public, namespace string, msg, blob []byte) error {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(public))
	if err != nil {
		return fmt.Errorf("public key: %w", err)
	}
	sig, err := sshsig.ParseSignature(blob)
	if err != nil {
		return err
	}
	return sshsig.Verify(bytes.NewReader(msg), sig, pub, Hash, namespace)
}
