package vault

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func newVault(t *testing.T) *Vault {
	t.Helper()
	key, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestSealOpen(t *testing.T) {
	t.Parallel()
	v := newVault(t)
	// Built at run time, so that secret scanners do not report a fake.
	secret := strings.Repeat("sk", 20)

	sealed, err := v.Seal(secret, "AKLABEL")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte(secret)) {
		t.Fatal("the sealed value contains the secret")
	}
	got, err := v.Open(sealed, "AKLABEL")
	if err != nil || got != secret {
		t.Fatalf("Open = %q, %v", got, err)
	}

	again, err := v.Seal(secret, "AKLABEL")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(sealed, again) {
		t.Fatal("two seals of one secret are equal: the nonce is not random")
	}
}

func TestOpenRefuses(t *testing.T) {
	t.Parallel()
	v := newVault(t)
	sealed, err := v.Seal("secret", "A")
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Clone(sealed)
	tampered[len(tampered)-1] ^= 1

	for name, tc := range map[string]struct {
		v      *Vault
		sealed []byte
		label  string
	}{
		"other label": {v, sealed, "B"},
		"other key":   {newVault(t), sealed, "A"},
		"tampered":    {v, tampered, "A"},
		"short":       {v, sealed[:4], "A"},
	} {
		if _, err := tc.v.Open(tc.sealed, tc.label); !errors.Is(err, ErrOpen) {
			t.Errorf("%s: Open error = %v, want ErrOpen", name, err)
		}
	}
}

func TestNewChecksKeyLength(t *testing.T) {
	t.Parallel()
	if _, err := New(make([]byte, 16)); err == nil {
		t.Fatal("New accepted a 16-byte key")
	}
}

func TestDerive(t *testing.T) {
	t.Parallel()
	key, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	a := v.Derive("weistack:audit:checkpoint")
	if len(a) != KeyLen {
		t.Fatalf("Derive gave %d bytes, want %d", len(a), KeyLen)
	}
	if bytes.Equal(a, key) {
		t.Fatal("the derived key is the vault key")
	}
	// The same key and label give the same key, in another vault too.
	again, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, again.Derive("weistack:audit:checkpoint")) {
		t.Fatal("Derive is not deterministic")
	}
	if bytes.Equal(a, v.Derive("weistack:other")) {
		t.Fatal("two labels gave the same key")
	}
	if bytes.Equal(a, newVault(t).Derive("weistack:audit:checkpoint")) {
		t.Fatal("two vault keys gave the same derived key")
	}
}

// TestDeriveVector pins Derive to HKDF-SHA-256 (RFC 5869) with no salt
// and the label as info, computed independently, so that a refactor cannot
// silently change every derived key, and with it the MAC of every audit
// checkpoint already written.
func TestDeriveVector(t *testing.T) {
	t.Parallel()
	v, err := New(bytes.Repeat([]byte{0x0b}, KeyLen))
	if err != nil {
		t.Fatal(err)
	}
	const want = "b9353292f1f5b8de7612eb413046cf02268318c8b1ec020e2e50f050bd2cb646"
	if got := hex.EncodeToString(v.Derive("label")); got != want {
		t.Fatalf("Derive = %s, want %s", got, want)
	}
}
