package keyring

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"

	"github.com/hiddeco/sshsig"
	"golang.org/x/crypto/ssh"

	"github.com/patrickdk77/kanebitsu/api"
)

var ErrNotEnoughSignatures = errors.New("not enough valid signatures")

type cloudAlg struct {
	hash     crypto.Hash
	curve    elliptic.Curve
	rsaBits  int
	rawEC    bool
	mlParams mldsa.Parameters
	rawPub   bool
	spkiPub  bool
}

func (a cloudAlg) isMLDSA() bool { return a.mlParams != (mldsa.Parameters{}) }

var cloudAlgs = map[string]map[string]cloudAlg{
	api.SignerTypeAWSKMS: {
		"ECDSA_SHA_256":      {hash: crypto.SHA256, curve: elliptic.P256()},
		"ECDSA_SHA_384":      {hash: crypto.SHA384, curve: elliptic.P384()},
		"RSASSA_PSS_SHA_256": {hash: crypto.SHA256},
		"ML_DSA_SHAKE_256":   {hash: crypto.SHA512, mlParams: mldsa.MLDSA65(), spkiPub: true},
	},
	api.SignerTypeGCPKMS: {
		"EC_SIGN_P256_SHA256":      {hash: crypto.SHA256, curve: elliptic.P256()},
		"EC_SIGN_P384_SHA384":      {hash: crypto.SHA384, curve: elliptic.P384()},
		"RSA_SIGN_PSS_2048_SHA256": {hash: crypto.SHA256, rsaBits: 2048},
		"RSA_SIGN_PSS_3072_SHA256": {hash: crypto.SHA256, rsaBits: 3072},
		"RSA_SIGN_PSS_4096_SHA256": {hash: crypto.SHA256, rsaBits: 4096},
		"PQ_SIGN_ML_DSA_44":        {hash: crypto.SHA512, mlParams: mldsa.MLDSA44(), rawPub: true, spkiPub: true},
		"PQ_SIGN_ML_DSA_65":        {hash: crypto.SHA512, mlParams: mldsa.MLDSA65(), rawPub: true, spkiPub: true},
		"PQ_SIGN_ML_DSA_87":        {hash: crypto.SHA512, mlParams: mldsa.MLDSA87(), rawPub: true, spkiPub: true},
	},
	api.SignerTypeAzureKV: {
		"ES256": {hash: crypto.SHA256, curve: elliptic.P256(), rawEC: true},
		"ES384": {hash: crypto.SHA384, curve: elliptic.P384(), rawEC: true},
		"PS256": {hash: crypto.SHA256},
	},
	api.SignerTypeMLDSA: {
		"ML-DSA-65": {hash: crypto.SHA512, mlParams: mldsa.MLDSA65(), rawPub: true},
	},
}

func lookupCloudAlg(keyType, alg string) (cloudAlg, error) {
	algs, ok := cloudAlgs[keyType]
	if !ok {
		return cloudAlg{}, fmt.Errorf("signer type %q has no algorithms", keyType)
	}
	a, ok := algs[alg]
	if !ok {
		return cloudAlg{}, fmt.Errorf("unsupported %s signing algorithm %q", keyType, alg)
	}
	return a, nil
}

func SignatureDigest(keyType, alg, namespace string, msg []byte) ([]byte, error) {
	a, err := lookupCloudAlg(keyType, alg)
	if err != nil {
		return nil, err
	}
	h := a.hash.New()
	h.Write([]byte(namespace))
	h.Write([]byte{0})
	h.Write(msg)
	return h.Sum(nil), nil
}

func parseSignerPublic(key api.SignerKey) (any, []byte, error) {
	switch key.Type {
	case api.SignerTypeSSH:
		pub, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(key.Public))
		if err != nil {
			return nil, nil, fmt.Errorf("signer %s: parse ssh key: %w", key.ID, err)
		}
		if len(bytes.TrimSpace(rest)) != 0 {
			return nil, nil, fmt.Errorf("signer %s: more than one ssh key", key.ID)
		}
		return pub, pub.Marshal(), nil
	case api.SignerTypeAWSKMS, api.SignerTypeGCPKMS, api.SignerTypeAzureKV, api.SignerTypeMLDSA:
		a, err := lookupCloudAlg(key.Type, key.Alg)
		if err != nil {
			return nil, nil, fmt.Errorf("signer %s: %w", key.ID, err)
		}
		der, err := base64.StdEncoding.DecodeString(key.Public)
		if err != nil {
			return nil, nil, fmt.Errorf("signer %s: public key is not base64: %w", key.ID, err)
		}
		if a.isMLDSA() {
			pub, perr := parseMLDSAPublic(a, key.Alg, der)
			if perr != nil {
				return nil, nil, fmt.Errorf("signer %s: %w", key.ID, perr)
			}
			return pub, pub.Bytes(), nil
		}
		pub, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return nil, nil, fmt.Errorf("signer %s: parse public key: %w", key.ID, err)
		}
		if a.curve != nil {
			ec, ok := pub.(*ecdsa.PublicKey)
			if !ok || ec.Curve != a.curve {
				return nil, nil, fmt.Errorf("signer %s: %s needs an ECDSA %s key", key.ID, key.Alg, a.curve.Params().Name)
			}
		} else {
			r, ok := pub.(*rsa.PublicKey)
			switch {
			case !ok:
				return nil, nil, fmt.Errorf("signer %s: %s needs an RSA key", key.ID, key.Alg)
			case a.rsaBits != 0 && r.N.BitLen() != a.rsaBits:
				return nil, nil, fmt.Errorf("signer %s: %s needs a %d-bit RSA key, got %d bits", key.ID, key.Alg, a.rsaBits, r.N.BitLen())
			case r.N.BitLen() < 2048:
				return nil, nil, fmt.Errorf("signer %s: %s needs an RSA key of at least 2048 bits", key.ID, key.Alg)
			}
		}
		return pub, der, nil
	}
	return nil, nil, fmt.Errorf("signer %s: unknown type %q", key.ID, key.Type)
}

func parseMLDSAPublic(a cloudAlg, alg string, b []byte) (*mldsa.PublicKey, error) {
	if a.rawPub && len(b) == a.mlParams.PublicKeySize() {
		return mldsa.NewPublicKey(a.mlParams, b)
	}
	if !a.spkiPub {
		return nil, fmt.Errorf("%s needs a %d-byte %s public key, got %d bytes", alg, a.mlParams.PublicKeySize(), a.mlParams, len(b))
	}
	pub, err := x509.ParsePKIXPublicKey(b)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	p, ok := pub.(*mldsa.PublicKey)
	if !ok || p.Parameters() != a.mlParams {
		return nil, fmt.Errorf("%s needs an %s key", alg, a.mlParams)
	}
	return p, nil
}

func VerifySignature(key api.SignerKey, namespace string, msg, sig []byte) error {
	pub, _, err := parseSignerPublic(key)
	if err != nil {
		return err
	}
	if key.Type == api.SignerTypeSSH {
		s, serr := sshsig.ParseSignature(sig)
		if serr != nil {
			return fmt.Errorf("signer %s: %w", key.ID, serr)
		}
		if err = sshsig.Verify(bytes.NewReader(msg), s, pub.(ssh.PublicKey), sshsig.HashSHA512, namespace); err != nil {
			return fmt.Errorf("signer %s: %w", key.ID, err)
		}
		return nil
	}
	a, err := lookupCloudAlg(key.Type, key.Alg)
	if err != nil {
		return err
	}
	digest, err := SignatureDigest(key.Type, key.Alg, namespace, msg)
	if err != nil {
		return err
	}
	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		ok := false
		if a.rawEC {
			size := (p.Curve.Params().BitSize + 7) / 8
			if len(sig) == 2*size {
				r := new(big.Int).SetBytes(sig[:size])
				s := new(big.Int).SetBytes(sig[size:])
				ok = ecdsa.Verify(p, digest, r, s)
			}
		} else {
			ok = ecdsa.VerifyASN1(p, digest, sig)
		}
		if !ok {
			return fmt.Errorf("signer %s: bad signature", key.ID)
		}
	case *mldsa.PublicKey:
		if err := mldsa.Verify(p, digest, sig, nil); err != nil {
			return fmt.Errorf("signer %s: bad signature: %w", key.ID, err)
		}
	case *rsa.PublicKey:
		if err := rsa.VerifyPSS(p, a.hash, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}); err != nil {
			return fmt.Errorf("signer %s: bad signature: %w", key.ID, err)
		}
	default:
		return fmt.Errorf("signer %s: unsupported public key type %T", key.ID, pub)
	}
	return nil
}

func ValidateSignerSet(ss api.SignerSet) error {
	if ss.Threshold < 1 || ss.Threshold > len(ss.Keys) {
		return fmt.Errorf("threshold %d with %d keys", ss.Threshold, len(ss.Keys))
	}
	ids := map[string]bool{}
	pubs := map[string]string{}
	for _, k := range ss.Keys {
		if k.ID == "" {
			return errors.New("signer with empty id")
		}
		if ids[k.ID] {
			return fmt.Errorf("duplicate signer id %q", k.ID)
		}
		ids[k.ID] = true
		pub, _, err := parseSignerPublic(k)
		if err != nil {
			return err
		}
		c, err := canonicalKey(pub)
		if err != nil {
			return fmt.Errorf("signer %s: %w", k.ID, err)
		}
		if other, ok := pubs[c]; ok {
			return fmt.Errorf("signers %s and %s share one public key", other, k.ID)
		}
		pubs[c] = k.ID
	}
	return nil
}

func canonicalKey(pub any) (string, error) {
	if sk, ok := pub.(ssh.PublicKey); ok {
		if cp, ok := sk.(ssh.CryptoPublicKey); ok {
			if der, err := x509.MarshalPKIXPublicKey(cp.CryptoPublicKey()); err == nil {
				return "pkix\x00" + string(der), nil
			}
		}
		return "ssh\x00" + string(sk.Marshal()), nil
	}
	if p, ok := pub.(*mldsa.PublicKey); ok {
		return "mldsa\x00" + string(p.Bytes()), nil
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	return "pkix\x00" + string(der), nil
}

func countSigners(trust api.SignerSet, namespace string, body []byte, sigs []api.Signature) error {
	if err := ValidateSignerSet(trust); err != nil {
		return fmt.Errorf("signer set: %w", err)
	}
	keys := map[string]api.SignerKey{}
	for _, k := range trust.Keys {
		keys[k.ID] = k
	}
	good := map[string]bool{}
	var errs []error
	for _, s := range sigs {
		k, ok := keys[s.SignerID]
		if !ok || good[s.SignerID] {
			continue
		}
		if err := VerifySignature(k, namespace, body, s.Sig); err != nil {
			errs = append(errs, err)
			continue
		}
		good[s.SignerID] = true
	}
	if len(good) < trust.Threshold {
		err := fmt.Errorf("%w: %d of %d needed", ErrNotEnoughSignatures, len(good), trust.Threshold)
		if len(errs) > 0 {
			return errors.Join(append([]error{err}, errs...)...)
		}
		return err
	}
	return nil
}

func SignRecord(ctx context.Context, s api.Signer, body []byte) (api.Signature, error) {
	return sign(ctx, s, api.NamespaceRecord, body)
}

func SignApproval(ctx context.Context, s api.Signer, body []byte) (api.Signature, error) {
	return sign(ctx, s, api.NamespaceApproval, body)
}

func sign(ctx context.Context, s api.Signer, namespace string, body []byte) (api.Signature, error) {
	if s == nil {
		return api.Signature{}, errors.New("nil signer")
	}
	id := s.ID()
	if id == "" {
		return api.Signature{}, errors.New("signer has no id")
	}
	sig, err := s.Sign(ctx, namespace, body)
	if err != nil {
		return api.Signature{}, fmt.Errorf("sign as %s: %w", id, err)
	}
	return api.Signature{SignerID: id, Sig: sig}, nil
}

func VerifyRecord(trust api.SignerSet, sr api.SignedRecord) (*api.Record, error) {
	if err := countSigners(trust, api.NamespaceRecord, sr.Body, sr.Signatures); err != nil {
		return nil, err
	}
	r, err := DecodeRecord(sr.Body)
	if err != nil {
		return nil, err
	}
	if err := ValidateRecord(r); err != nil {
		return nil, err
	}
	return r, nil
}

func VerifyChain(bootstrap api.SignerSet, chain []api.SignedRecord, gen api.GenerationStore) (*api.Record, error) {
	if len(chain) == 0 {
		return nil, errors.New("empty chain")
	}
	var prev *api.Record
	var prevBody []byte
	for i, sr := range chain {
		trust := bootstrap
		if prev != nil {
			trust = prev.Signers
		}
		r, err := VerifyRecord(trust, sr)
		if err != nil {
			return nil, fmt.Errorf("record %d: %w", i+1, err)
		}
		if r.Generation != uint64(i)+1 {
			return nil, fmt.Errorf("record %d: generation %d", i+1, r.Generation)
		}
		if prev == nil {
			if r.Parent != "" {
				return nil, errors.New("record 1: parent must be empty")
			}
		} else {
			if want := BodyHash(prevBody); r.Parent != want {
				return nil, fmt.Errorf("record %d: parent %q, want %q", i+1, r.Parent, want)
			}
			if r.Cluster != prev.Cluster {
				return nil, fmt.Errorf("record %d: cluster %q, chain is for %q", i+1, r.Cluster, prev.Cluster)
			}
			if r.Format != prev.Format {
				return nil, fmt.Errorf("record %d: format changed", i+1)
			}
		}
		prev = r
		prevBody = sr.Body
	}
	if gen != nil {
		cur, err := gen.Load()
		if err != nil {
			return nil, fmt.Errorf("load generation: %w", err)
		}
		if cur > prev.Generation {
			return nil, fmt.Errorf("%w: chain ends at %d, store holds %d", api.ErrRollback, prev.Generation, cur)
		}
		if err := gen.Store(prev.Generation); err != nil {
			return nil, fmt.Errorf("store generation: %w", err)
		}
	}
	return prev, nil
}

func VerifyApproval(trust api.SignerSet, sa api.SignedApproval) (*api.Approval, error) {
	if err := countSigners(trust, api.NamespaceApproval, sa.Body, sa.Signatures); err != nil {
		return nil, err
	}
	var a api.Approval
	if err := decodeStrict(sa.Body, &a); err != nil {
		return nil, fmt.Errorf("decode approval: %w", err)
	}
	if a.ID == "" {
		return nil, errors.New("approval has no id")
	}
	if a.Decision != api.DecisionApprove && a.Decision != api.DecisionDeny {
		return nil, fmt.Errorf("approval decision %q", a.Decision)
	}
	return &a, nil
}
