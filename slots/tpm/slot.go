package tpm

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"

	"github.com/patrickdk77/kanebitsu/api"
)

const (
	wrapVersion   byte = 1
	hybridVersion byte = 2

	hybridInfo    = "kanebitsu tpm hybrid v2"
	hybridRSALen  = 32
	rsaCipherLen  = 2048 / 8
	gcmOverhead   = 12 + 16
	hybridMinSize = 1 + rsaCipherLen + mlkem.CiphertextSize768 + gcmOverhead
)

type publicSlot struct{}

func PublicSlot() api.Slot { return publicSlot{} }

func (publicSlot) Type() string { return api.SlotTypeTPM }

func (publicSlot) Wrap(_ context.Context, req api.SlotRequest, secret []byte, _ *api.OperatorInput) ([]byte, error) {
	return wrap(req, secret)
}

func (publicSlot) Unwrap(context.Context, api.SlotRequest, []byte, *api.OperatorInput) ([]byte, error) {
	return nil, api.ErrNotThisNode
}

type nodeSlot struct{ t *TPM }

func (nodeSlot) Type() string { return api.SlotTypeTPM }

func (nodeSlot) Wrap(_ context.Context, req api.SlotRequest, secret []byte, _ *api.OperatorInput) ([]byte, error) {
	return wrap(req, secret)
}

func (s nodeSlot) Unwrap(ctx context.Context, req api.SlotRequest, wrapped []byte, _ *api.OperatorInput) ([]byte, error) {
	if req.Params["node"] != s.t.node {
		return nil, api.ErrNotThisNode
	}
	if p := req.Params["pub"]; p != "" {
		want, _ := base64.StdEncoding.DecodeString(s.t.info.TPMWrapPub)
		got, err := base64.StdEncoding.DecodeString(p)
		if err != nil || !bytes.Equal(got, want) {
			return nil, errors.New("tpm: slot was wrapped to a different key than this node's TPM key")
		}
	}
	if len(wrapped) < 2 {
		return nil, errors.New("tpm: unknown wrapped format")
	}
	switch wrapped[0] {
	case wrapVersion:
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return s.t.decrypt(wrapped[1:], oaepLabel(req.AAD()))
	case hybridVersion:
		if k := req.Params["kem"]; k != "" {
			got, err := base64.StdEncoding.DecodeString(k)
			if err != nil || !bytes.Equal(got, s.t.kem.EncapsulationKey) {
				return nil, errors.New("tpm: slot was wrapped to a different ML-KEM key than this node's")
			}
		}
		if len(wrapped) < hybridMinSize {
			return nil, errors.New("tpm: hybrid wrapped bytes are too short")
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		rsaCT := wrapped[1 : 1+rsaCipherLen]
		kemCT := wrapped[1+rsaCipherLen : 1+rsaCipherLen+mlkem.CiphertextSize768]
		sealed := wrapped[1+rsaCipherLen+mlkem.CiphertextSize768:]
		return s.t.unwrapHybrid(rsaCT, kemCT, sealed, req.AAD())
	default:
		return nil, errors.New("tpm: unknown wrapped format")
	}
}

// oaepLabel: TPM2_RSA_Decrypt rejects a label whose last octet is not zero,
// hashes the label including that zero, and caps it at sizeof(TPMT_HA)
// (34 to 66 bytes depending on the TPM). The AAD is longer than that, so the
// label is SHA-256(AAD) followed by one zero octet.
func oaepLabel(aad []byte) []byte {
	h := sha256.Sum256(aad)
	return append(h[:], 0)
}

func wrap(req api.SlotRequest, secret []byte) ([]byte, error) {
	if req.Params["node"] == "" {
		return nil, errors.New("tpm: slot params need node")
	}
	pub, err := parseWrapPub(req.Params["pub"])
	if err != nil {
		return nil, err
	}
	if k := req.Params["kem"]; k != "" {
		ek, kerr := parseKEMPub(k)
		if kerr != nil {
			return nil, kerr
		}
		return wrapHybrid(req.AAD(), secret, pub, ek)
	}
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, secret, oaepLabel(req.AAD()))
	if err != nil {
		return nil, fmt.Errorf("tpm: wrap: %w", err)
	}
	return append([]byte{wrapVersion}, ct...), nil
}

func parseWrapPub(s string) (*rsa.PublicKey, error) {
	if s == "" {
		return nil, errors.New("tpm: slot params need pub")
	}
	der, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("tpm: pub is not base64: %w", err)
	}
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("tpm: pub is not DER SPKI: %w", err)
	}
	pub, ok := k.(*rsa.PublicKey)
	if !ok || pub.N.BitLen() < 2048 {
		return nil, errors.New("tpm: pub is not an RSA key of at least 2048 bits")
	}
	return pub, nil
}

func wrapHybrid(aad, secret []byte, pub *rsa.PublicKey, ek *mlkem.EncapsulationKey768) ([]byte, error) {
	if pub.Size() != rsaCipherLen {
		return nil, fmt.Errorf("tpm: hybrid wrap needs an RSA-2048 pub, got %d bits", pub.N.BitLen())
	}
	rv := make([]byte, hybridRSALen)
	defer clear(rv)
	rand.Read(rv)
	rsaCT, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, rv, oaepLabel(aad))
	if err != nil {
		return nil, fmt.Errorf("tpm: wrap: %w", err)
	}
	shared, kemCT := ek.Encapsulate()
	defer clear(shared)
	aead, err := hybridAEAD(rv, shared)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 1+len(rsaCT)+len(kemCT)+gcmOverhead+len(secret))
	out = append(out, hybridVersion)
	out = append(out, rsaCT...)
	out = append(out, kemCT...)
	return aead.Seal(out, nil, secret, aad), nil //nolint:gosec // a NewGCMWithRandomNonce AEAD draws its own nonce and takes nil
}

func hybridAEAD(rv, shared []byte) (cipher.AEAD, error) {
	ikm := make([]byte, 0, len(rv)+len(shared))
	ikm = append(append(ikm, rv...), shared...)
	defer clear(ikm)
	key, err := hkdf.Key(sha256.New, ikm, nil, hybridInfo, 32)
	if err != nil {
		return nil, fmt.Errorf("tpm: derive hybrid key: %w", err)
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func parseKEMPub(s string) (*mlkem.EncapsulationKey768, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("tpm: kem is not base64: %w", err)
	}
	ek, err := mlkem.NewEncapsulationKey768(b)
	if err != nil {
		return nil, fmt.Errorf("tpm: kem is not an ML-KEM-768 encapsulation key: %w", err)
	}
	return ek, nil
}

func (t *TPM) unwrapHybrid(rsaCT, kemCT, sealed, aad []byte) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, errClosed
	}
	seed, err := t.unsealLocked()
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	dk, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		return nil, fmt.Errorf("tpm: sealed ML-KEM seed: %w", err)
	}
	if !bytes.Equal(dk.EncapsulationKey().Bytes(), t.kem.EncapsulationKey) {
		return nil, errors.New("tpm: sealed ML-KEM key does not match the encapsulation key in the state file")
	}
	shared, err := dk.Decapsulate(kemCT)
	if err != nil {
		return nil, fmt.Errorf("tpm: ML-KEM decapsulate: %w", err)
	}
	defer clear(shared)
	rv, err := t.decryptLocked(rsaCT, oaepLabel(aad))
	if err != nil {
		return nil, err
	}
	defer clear(rv)
	if len(rv) != hybridRSALen {
		return nil, fmt.Errorf("tpm: RSA half is %d bytes, want %d", len(rv), hybridRSALen)
	}
	aead, err := hybridAEAD(rv, shared)
	if err != nil {
		return nil, err
	}
	secret, err := aead.Open(nil, nil, sealed, aad)
	if err != nil {
		return nil, fmt.Errorf("tpm: open hybrid slot: %w", err)
	}
	return secret, nil
}

func (t *TPM) unsealLocked() (seed []byte, err error) {
	h, err := t.load(t.kem.keyBlob)
	if err != nil {
		return nil, fmt.Errorf("tpm: load ML-KEM sealed object: %w", err)
	}
	defer func() {
		if ferr := t.flush(h.Handle); ferr != nil {
			clear(seed)
			seed, err = nil, errors.Join(err, fmt.Errorf("tpm: flush ML-KEM sealed object: %w", ferr))
		}
	}()
	rsp, err := tpm2.Unseal{
		ItemHandle: tpm2.AuthHandle{Handle: h.Handle, Name: h.Name, Auth: t.objectAuth()},
	}.Execute(t.tpm)
	if err != nil {
		return nil, fmt.Errorf("tpm: Unseal ML-KEM key: %w", err)
	}
	return rsp.OutData.Buffer, nil
}

func oaepScheme() tpm2.TPMTRSADecrypt {
	return tpm2.TPMTRSADecrypt{
		Scheme:  tpm2.TPMAlgOAEP,
		Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgOAEP, &tpm2.TPMSEncSchemeOAEP{HashAlg: tpm2.TPMAlgSHA256}),
	}
}

func (t *TPM) decrypt(ct, label []byte) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, errClosed
	}
	return t.decryptLocked(ct, label)
}

func (t *TPM) decryptLocked(ct, label []byte) (pt []byte, err error) {
	h, err := t.load(t.wrap)
	if err != nil {
		return nil, fmt.Errorf("tpm: load decryption key: %w", err)
	}
	defer func() {
		if ferr := t.flush(h.Handle); ferr != nil {
			clear(pt)
			pt, err = nil, errors.Join(err, fmt.Errorf("tpm: flush decryption key: %w", ferr))
		}
	}()

	rsp, err := tpm2.RSADecrypt{
		KeyHandle:  tpm2.AuthHandle{Handle: h.Handle, Name: h.Name, Auth: t.objectAuth()},
		CipherText: tpm2.TPM2BPublicKeyRSA{Buffer: ct},
		InScheme:   oaepScheme(),
		Label:      tpm2.TPM2BData{Buffer: label},
	}.Execute(t.tpm)
	if err != nil {
		return nil, fmt.Errorf("tpm: RSA_Decrypt: %w", err)
	}
	return rsp.Message.Buffer, nil
}

func (t *TPM) objectAuth() tpm2.Session {
	enc := make([]tpm2.AuthOption, 0, 3)
	enc = append(enc, tpm2.AESEncryption(128, tpm2.EncryptOut), tpm2.Salted(t.srk.Handle, t.srkPub))
	if len(t.pcrs) > 0 {
		sel := pcrSelection(t.pcrs)
		return tpm2.Policy(tpm2.TPMAlgSHA256, 16, func(tp transport.TPM, s tpm2.TPMISHPolicy, _ tpm2.TPM2BNonce) error {
			_, err := tpm2.PolicyPCR{PolicySession: s, Pcrs: sel}.Execute(tp)
			return err
		}, enc...)
	}
	return tpm2.HMAC(tpm2.TPMAlgSHA256, 16, append(enc, tpm2.Auth(nil))...)
}
