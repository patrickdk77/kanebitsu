package soft

import (
	"bytes"
	"crypto"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

func namespacedDigest(algs map[string]crypto.Hash, alg, namespace string, msg []byte) ([]byte, error) {
	h, ok := algs[alg]
	if !ok {
		return nil, fmt.Errorf("unsupported signing algorithm %q", alg)
	}
	d := h.New()
	d.Write([]byte(namespace))
	d.Write([]byte{0})
	d.Write(msg)
	return d.Sum(nil), nil
}

func bindAAD(aad, secret []byte) ([]byte, error) {
	if len(aad) > math.MaxUint16 {
		return nil, errors.New("AAD too long")
	}
	pt := make([]byte, 0, 2+len(aad)+len(secret))
	pt = binary.BigEndian.AppendUint16(pt, uint16(len(aad)))
	pt = append(pt, aad...)
	return append(pt, secret...), nil
}

func openAAD(pt, aad []byte) ([]byte, error) {
	if len(pt) < 2 {
		return nil, errors.New("plaintext too short")
	}
	n := int(binary.BigEndian.Uint16(pt))
	if len(pt) < 2+n {
		return nil, errors.New("plaintext too short")
	}
	if subtle.ConstantTimeCompare(pt[2:2+n], aad) != 1 {
		return nil, errors.New("slot binding does not match this cluster, key and slot")
	}
	return bytes.Clone(pt[2+n:]), nil
}
