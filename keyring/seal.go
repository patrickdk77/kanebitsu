package keyring

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
)

var ErrCheckMismatch = errors.New("check value does not match")

const nonceSize = 12

func newKeyID() (string, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "k" + time.Now().UTC().Format("20060102") + "-" + hex.EncodeToString(b[:]), nil
}

func checkValue(k []byte, id string) []byte {
	m := hmac.New(sha256.New, k)
	m.Write([]byte("kanebitsu check v1\x00" + id))
	return m.Sum(nil)
}

func deriveKey(k []byte, info string) []byte {
	out, err := hkdf.Key(sha256.New, k, nil, info, 32)
	if err != nil {
		panic(err)
	}
	return out
}

func gcmSeal(key, plaintext, aad []byte) ([]byte, error) {
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, nonceSize, nonceSize+len(plaintext)+aead.Overhead())
	if _, err := rand.Read(out); err != nil {
		return nil, err
	}
	return aead.Seal(out, out[:nonceSize], plaintext, aad), nil
}

func gcmOpen(key, ciphertext, aad []byte) ([]byte, error) {
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < nonceSize+aead.Overhead() {
		return nil, errors.New("ciphertext too short")
	}
	return aead.Open(nil, ciphertext[:nonceSize], ciphertext[nonceSize:], aad)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func (u *Unlocked) Seal(plaintext, aad []byte) ([]byte, error) {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if u.wiped {
		return nil, errWiped
	}
	return gcmSeal(u.sealKey, plaintext, aad)
}

func (u *Unlocked) Open(ciphertext, aad []byte) ([]byte, error) {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if u.wiped {
		return nil, errWiped
	}
	pt, err := gcmOpen(u.sealKey, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("open with key %s: %w", u.keyID, err)
	}
	return pt, nil
}

func archiveAAD(cluster, oldID string) []byte {
	return []byte("kanebitsu-archive-v1\x00" + cluster + "\x00" + oldID)
}

func Archive(active *Unlocked, cluster string, old *Unlocked) (*api.Archived, error) {
	if active == nil || old == nil {
		return nil, errors.New("archive needs the active and the old key")
	}
	if active == old || active.KeyID() == old.KeyID() {
		return nil, errors.New("cannot archive a key under itself")
	}
	active.mu.RLock()
	defer active.mu.RUnlock()
	old.mu.RLock()
	defer old.mu.RUnlock()
	if active.wiped || old.wiped {
		return nil, errWiped
	}
	key := deriveKey(active.k, "kanebitsu archive v1")
	defer clear(key)
	sealed, err := gcmSeal(key, old.k, archiveAAD(cluster, old.keyID))
	if err != nil {
		return nil, err
	}
	return &api.Archived{WrappedBy: active.keyID, Sealed: sealed}, nil
}

func Unarchive(active *Unlocked, cluster string, entry api.KeyEntry) (*Unlocked, error) {
	if active == nil {
		return nil, errors.New("unarchive needs the active key")
	}
	if entry.Archive == nil {
		return nil, fmt.Errorf("key %s has no archive blob", entry.ID)
	}
	if entry.Archive.WrappedBy != active.KeyID() {
		return nil, fmt.Errorf("key %s is wrapped by %s, not %s", entry.ID, entry.Archive.WrappedBy, active.KeyID())
	}
	active.mu.RLock()
	if active.wiped {
		active.mu.RUnlock()
		return nil, errWiped
	}
	key := deriveKey(active.k, "kanebitsu archive v1")
	active.mu.RUnlock()
	defer clear(key)
	k, err := gcmOpen(key, entry.Archive.Sealed, archiveAAD(cluster, entry.ID))
	if err != nil {
		return nil, fmt.Errorf("unarchive key %s: %w", entry.ID, err)
	}
	if len(k) != 32 {
		clear(k)
		return nil, fmt.Errorf("unarchive key %s: key has %d bytes", entry.ID, len(k))
	}
	if !hmac.Equal(checkValue(k, entry.ID), entry.Check) {
		clear(k)
		return nil, fmt.Errorf("unarchive key %s: %w", entry.ID, ErrCheckMismatch)
	}
	return newUnlocked(entry.ID, k, nil, nil, UnlockReport{KeyID: entry.ID}), nil
}
