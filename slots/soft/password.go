package soft

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"

	"github.com/patrickdk77/kanebitsu/api"
)

const (
	passwordVersion  = 1
	passwordTime     = 3
	passwordMemory   = 64 * 1024
	passwordThreads  = 4
	passwordSaltLen  = 16
	passwordNonceLen = 12
	passwordKeyLen   = 32
	passwordHeader   = 1 + 4 + 4 + 1 + passwordSaltLen + passwordNonceLen
)

var errPasswordOpen = errors.New("password slot: wrong passphrase or damaged data")

type passwordSlot struct{}

func NewPasswordSlot() api.Slot { return passwordSlot{} }

func (passwordSlot) Type() string { return api.SlotTypePassword }

func passwordAEAD(pass, salt []byte, t, m uint32, p uint8) (cipher.AEAD, error) {
	key := argon2.IDKey(pass, salt, t, m, p, passwordKeyLen)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (passwordSlot) Wrap(ctx context.Context, req api.SlotRequest, secret []byte, op *api.OperatorInput) ([]byte, error) {
	if op == nil || len(op.Passphrase) == 0 {
		return nil, api.ErrOperatorRequired
	}
	out := make([]byte, passwordHeader, passwordHeader+len(secret)+16)
	out[0] = passwordVersion
	binary.BigEndian.PutUint32(out[1:5], passwordTime)
	binary.BigEndian.PutUint32(out[5:9], passwordMemory)
	out[9] = passwordThreads
	salt := out[10 : 10+passwordSaltLen]
	nonce := out[10+passwordSaltLen : passwordHeader]
	if _, err := rand.Read(out[10:passwordHeader]); err != nil {
		return nil, fmt.Errorf("password slot: random: %w", err)
	}
	aead, err := passwordAEAD(op.Passphrase, salt, passwordTime, passwordMemory, passwordThreads)
	if err != nil {
		return nil, fmt.Errorf("password slot: %w", err)
	}
	return aead.Seal(out, nonce, secret, req.AAD()), nil
}

func (passwordSlot) Unwrap(ctx context.Context, req api.SlotRequest, wrapped []byte, op *api.OperatorInput) ([]byte, error) {
	if op == nil || len(op.Passphrase) == 0 {
		return nil, api.ErrOperatorRequired
	}
	if len(wrapped) < passwordHeader {
		return nil, errors.New("password slot: wrapped data too short")
	}
	if wrapped[0] != passwordVersion {
		return nil, fmt.Errorf("password slot: unknown version %d", wrapped[0])
	}
	t := binary.BigEndian.Uint32(wrapped[1:5])
	m := binary.BigEndian.Uint32(wrapped[5:9])
	p := wrapped[9]
	if t < 1 || p < 1 {
		return nil, errors.New("password slot: bad Argon2id parameters")
	}
	salt := wrapped[10 : 10+passwordSaltLen]
	nonce := wrapped[10+passwordSaltLen : passwordHeader]
	aead, err := passwordAEAD(op.Passphrase, salt, t, m, p)
	if err != nil {
		return nil, fmt.Errorf("password slot: %w", err)
	}
	pt, err := aead.Open(nil, nonce, wrapped[passwordHeader:], req.AAD())
	if err != nil {
		return nil, errPasswordOpen
	}
	return pt, nil
}
