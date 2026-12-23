package keyring

import (
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/group/edwards25519"
	"go.dedis.ch/kyber/v4/share"
	"go.dedis.ch/kyber/v4/util/random"
)

var suite = edwards25519.NewBlakeSHA256Ed25519()

const shareSize = 32

func randomScalar() kyber.Scalar {
	return suite.Scalar().Pick(random.New())
}

func scalarBytes(s kyber.Scalar) []byte {
	b, err := s.MarshalBinary()
	if err != nil {
		panic(err)
	}
	return b
}

func decodeShare(b []byte) (kyber.Scalar, error) {
	if len(b) != shareSize {
		return nil, errors.New("share has the wrong length")
	}
	s := suite.Scalar()
	if c, ok := s.(interface{ IsCanonical([]byte) bool }); ok && !c.IsCanonical(b) {
		return nil, errors.New("share is not a canonical scalar")
	}
	if err := s.UnmarshalBinary(b); err != nil {
		return nil, err
	}
	return s, nil
}

// Coefficients come from the group secret and the node ID, not from fresh
// randomness, so any holder of a group secret can rebuild the whole
// polynomial and evaluate a new share point under any group, including
// groups that Unlock never visited.
func groupPoly(secret kyber.Scalar, nodeID string, t int) (*share.PriPoly, error) {
	if t < 0 || t > math.MaxUint32 {
		return nil, fmt.Errorf("group %s: threshold %d is out of range", nodeID, t)
	}
	sb := scalarBytes(secret)
	seed, err := hkdf.Key(sha256.New, sb, nil, "kanebitsu poly v1\x00"+nodeID, 32)
	clear(sb)
	if err != nil {
		panic(err)
	}
	xof := suite.XOF(seed)
	clear(seed)
	return share.NewPriPoly(suite, uint32(t), secret.Clone(), xof), nil
}

func childShare(secret kyber.Scalar, nodeID string, t int, idx uint32) (kyber.Scalar, error) {
	p, err := groupPoly(secret, nodeID, t)
	if err != nil {
		return nil, err
	}
	v := p.Eval(idx).V
	wipePoly(p)
	return v, nil
}

func wipePoly(p *share.PriPoly) {
	if p == nil {
		return
	}
	for _, c := range p.Coefficients() {
		c.Zero()
	}
}

func rootKey(s kyber.Scalar) []byte {
	sb := scalarBytes(s)
	defer clear(sb)
	k, err := hkdf.Key(sha256.New, sb, nil, "kanebitsu root v1", 32)
	if err != nil {
		panic(err)
	}
	return k
}
