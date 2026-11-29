// Package vault seals secrets that WeiStack must keep but must not store
// in clear text, such as the secret keys of IAM users' access keys:
// signature checks need them back, so they cannot be hashed like
// passwords.
//
// Sealing is AES-256-GCM. Each sealed value is bound to a label, such as
// its access key, so a sealed value copied to another record does not
// open there.
//
// The vault key also yields keys for other purposes, such as signing the
// audit log's checkpoints, through Derive. Each purpose gets its own key,
// so no key is ever used by two algorithms.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
)

// KeyLen is the length of a vault key in bytes.
const KeyLen = 32

// Vault seals and opens secrets with one key. It is safe for concurrent
// use.
type Vault struct {
	aead cipher.AEAD
	// prk is the HKDF pseudorandom key extracted from the vault key: the
	// root of every derived key.
	prk []byte
}

// New returns a vault that uses key, which must be KeyLen bytes.
func New(key []byte) (*Vault, error) {
	if len(key) != KeyLen {
		return nil, fmt.Errorf("vault: the key has %d bytes, want %d", len(key), KeyLen)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	prk, err := hkdf.Extract(sha256.New, key, nil)
	if err != nil {
		return nil, err
	}
	return &Vault{aead: aead, prk: prk}, nil
}

// Derive returns a KeyLen-byte key for the purpose label names, such as
// "weistack:audit:checkpoint", with HKDF-SHA-256 (no salt, label as the
// info). The same vault key and label always give the same key, so data
// signed with it stays verifiable across restarts; different labels give
// unrelated keys.
func (v *Vault) Derive(label string) []byte {
	key, err := hkdf.Expand(sha256.New, v.prk, label, KeyLen)
	if err != nil {
		// HKDF-SHA-256 fails only for outputs longer than 8,160 bytes.
		panic("vault: " + err.Error())
	}
	return key
}

// NewKey generates a random vault key.
func NewKey() ([]byte, error) {
	key := make([]byte, KeyLen)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}

// Seal encrypts secret, bound to label. The result holds the nonce
// followed by the ciphertext.
func (v *Vault) Seal(secret, label string) ([]byte, error) {
	nonce := make([]byte, v.aead.NonceSize(), v.aead.NonceSize()+len(secret)+v.aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return v.aead.Seal(nonce, nonce, []byte(secret), []byte(label)), nil
}

// ErrOpen is returned for a value that was not sealed by this vault's key
// with this label, or was altered.
var ErrOpen = errors.New("vault: cannot open the sealed value")

// Open decrypts a value Seal returned for label.
func (v *Vault) Open(sealed []byte, label string) (string, error) {
	n := v.aead.NonceSize()
	if len(sealed) < n {
		return "", ErrOpen
	}
	plain, err := v.aead.Open(nil, sealed[:n], sealed[n:], []byte(label))
	if err != nil {
		return "", ErrOpen
	}
	return string(plain), nil
}
