package tpm

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"slices"

	"github.com/google/go-tpm/tpm2"

	"github.com/patrickdk77/kanebitsu/api"
)

const PCRAlgSHA256 = "sha256"

type attester struct{ t *TPM }

func (a attester) Node() string { return a.t.node }

func (a attester) Attest(ctx context.Context, nonce []byte) (_ api.Attestation, err error) {
	if err = ctx.Err(); err != nil {
		return api.Attestation{}, err
	}
	t := a.t
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return api.Attestation{}, errClosed
	}
	h, err := t.load(t.ak)
	if err != nil {
		return api.Attestation{}, fmt.Errorf("tpm: load attestation key: %w", err)
	}
	defer func() {
		if ferr := t.flush(h.Handle); ferr != nil {
			err = errors.Join(err, fmt.Errorf("tpm: flush attestation key: %w", ferr))
		}
	}()

	qd := sha256.Sum256(nonce)
	for range 3 {
		vals, err := t.readPCRs(t.pcrs)
		if err != nil {
			return api.Attestation{}, err
		}
		rsp, err := tpm2.Quote{
			SignHandle:     h,
			QualifyingData: tpm2.TPM2BData{Buffer: qd[:]},
			InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
			PCRSelect:      pcrSelection(t.pcrs),
		}.Execute(t.tpm)
		if err != nil {
			return api.Attestation{}, fmt.Errorf("tpm: quote: %w", err)
		}
		attest, err := rsp.Quoted.Contents()
		if err != nil {
			return api.Attestation{}, fmt.Errorf("tpm: parse quote: %w", err)
		}
		info, err := attest.Attested.Quote()
		if err != nil {
			return api.Attestation{}, fmt.Errorf("tpm: parse quote: %w", err)
		}
		if !bytes.Equal(info.PCRDigest.Buffer, pcrDigest(t.pcrs, vals)) {
			continue
		}
		sig, err := ecdsaDER(rsp.Signature)
		if err != nil {
			return api.Attestation{}, err
		}
		att := api.Attestation{Node: t.node, Quote: rsp.Quoted.Bytes(), Sig: sig}
		if len(vals) > 0 {
			att.PCRs, att.PCRAlg = vals, PCRAlgSHA256
		}
		return att, nil
	}
	return api.Attestation{}, errors.New("tpm: PCR values kept changing during quote")
}

func ecdsaDER(sig tpm2.TPMTSignature) ([]byte, error) {
	ecc, err := sig.Signature.ECDSA()
	if err != nil {
		return nil, fmt.Errorf("tpm: quote signature: %w", err)
	}
	return asn1.Marshal(struct{ R, S *big.Int }{
		new(big.Int).SetBytes(ecc.SignatureR.Buffer),
		new(big.Int).SetBytes(ecc.SignatureS.Buffer),
	})
}

func (t *TPM) readPCRs(pcrs []int) (map[int][]byte, error) {
	out := make(map[int][]byte, len(pcrs))
	remaining := slices.Clone(pcrs)
	for len(remaining) > 0 {
		rsp, err := tpm2.PCRRead{PCRSelectionIn: pcrSelection(remaining)}.Execute(t.tpm)
		if err != nil {
			return nil, fmt.Errorf("tpm: read PCRs: %w", err)
		}
		got, err := selectedPCRs(rsp.PCRSelectionOut)
		if err != nil {
			return nil, err
		}
		if len(got) == 0 || len(got) != len(rsp.PCRValues.Digests) {
			return nil, errors.New("tpm: TPM returned no SHA-256 PCR values")
		}
		for i, p := range got {
			out[p] = rsp.PCRValues.Digests[i].Buffer
		}
		remaining = slices.DeleteFunc(remaining, func(p int) bool { return slices.Contains(got, p) })
	}
	return out, nil
}

func selectedPCRs(sel tpm2.TPMLPCRSelection) ([]int, error) {
	var out []int
	for _, s := range sel.PCRSelections {
		var idx []int
		for i, b := range s.PCRSelect {
			for bit := range 8 {
				if b&(1<<bit) != 0 {
					idx = append(idx, i*8+bit)
				}
			}
		}
		if len(idx) == 0 {
			continue
		}
		if s.Hash != tpm2.TPMAlgSHA256 || out != nil {
			return nil, errors.New("tpm: only a single SHA-256 PCR bank is supported")
		}
		out = idx
	}
	return out, nil
}

func pcrDigest(pcrs []int, vals map[int][]byte) []byte {
	h := sha256.New()
	for _, p := range pcrs {
		h.Write(vals[p])
	}
	return h.Sum(nil)
}

type VerifierConfig struct {
	ExpectedPCRs map[int][]byte
}

type verifier struct {
	expected map[int][]byte
}

func NewVerifier() api.AttestationVerifier { return &verifier{} }

func NewVerifierWithConfig(cfg VerifierConfig) api.AttestationVerifier {
	return &verifier{expected: maps.Clone(cfg.ExpectedPCRs)}
}

func (v *verifier) Verify(att api.Attestation, nonce []byte, node api.NodeInfo) error {
	if att.Node != node.Name {
		return fmt.Errorf("tpm: attestation is from node %q, not %q", att.Node, node.Name)
	}
	ak, err := parseAKPub(node.TPMAKPub)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(att.Quote)
	if !ecdsa.VerifyASN1(ak, digest[:], att.Sig) {
		return errors.New("tpm: quote signature does not verify with the node's attestation key")
	}
	attest, err := tpm2.Unmarshal[tpm2.TPMSAttest](att.Quote)
	if err != nil {
		return fmt.Errorf("tpm: parse quote: %w", err)
	}
	if attest.Magic != tpm2.TPMGeneratedValue {
		return errors.New("tpm: quote magic is not TPM_GENERATED_VALUE")
	}
	if attest.Type != tpm2.TPMSTAttestQuote {
		return fmt.Errorf("tpm: attestation type %#x is not a quote", uint16(attest.Type))
	}
	qd := sha256.Sum256(nonce)
	if subtle.ConstantTimeCompare(attest.ExtraData.Buffer, qd[:]) != 1 {
		return errors.New("tpm: quote qualifying data does not match the nonce")
	}
	info, err := attest.Attested.Quote()
	if err != nil {
		return fmt.Errorf("tpm: parse quote info: %w", err)
	}
	sel, err := selectedPCRs(info.PCRSelect)
	if err != nil {
		return err
	}
	if len(sel) > 0 && att.PCRAlg != PCRAlgSHA256 {
		return fmt.Errorf("tpm: PCR algorithm %q, want %q", att.PCRAlg, PCRAlgSHA256)
	}
	if len(att.PCRs) != len(sel) {
		return fmt.Errorf("tpm: attestation carries %d PCR values but the quote covers %d", len(att.PCRs), len(sel))
	}
	for _, p := range sel {
		if len(att.PCRs[p]) != sha256.Size {
			return fmt.Errorf("tpm: PCR %d value missing or not %d bytes", p, sha256.Size)
		}
	}
	if !bytes.Equal(pcrDigest(sel, att.PCRs), info.PCRDigest.Buffer) {
		return errors.New("tpm: PCR values do not match the quoted PCR digest")
	}
	for _, p := range slices.Sorted(maps.Keys(v.expected)) {
		got, ok := att.PCRs[p]
		if !ok {
			return fmt.Errorf("tpm: quote does not cover expected PCR %d", p)
		}
		if !bytes.Equal(got, v.expected[p]) {
			return fmt.Errorf("tpm: PCR %d does not have the expected value", p)
		}
	}
	return nil
}

func parseAKPub(s string) (*ecdsa.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("tpm: attestation key is not base64: %w", err)
	}
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("tpm: attestation key is not DER SPKI: %w", err)
	}
	pub, ok := k.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, errors.New("tpm: attestation key is not an ECDSA P-256 key")
	}
	return pub, nil
}
