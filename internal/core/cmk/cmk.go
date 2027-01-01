// Package cmk is how services that encrypt with KMS keys (OBS's SSE-KMS,
// encrypted disks, encrypted RDS storage) reach them. KMS implements
// Keys; a service depends on this interface, not on KMS.
package cmk

import (
	"context"
	"errors"
	"strings"

	"github.com/victor-akande/weistack/internal/core/policy"
)

// Errors a service maps to its own documented codes.
var (
	// ErrNotFound is a key that does not exist, or is not the caller's.
	ErrNotFound = errors.New("cmk: the key does not exist")
	// ErrDisabled is a key that is disabled or pending deletion.
	ErrDisabled = errors.New("cmk: the key is disabled")
)

// DataKey is a fresh data key: in clear, to encrypt with now, and sealed
// by its master key, to keep beside what it encrypted.
type DataKey struct {
	// KeyID is the master key's ID; KeyURN its full name,
	// <region>:<account-id>:key/<key-id>, as OBS shows it.
	KeyID, KeyURN string
	Plain, Sealed []byte
}

// Keys gives services the KMS keys of the caller (the account ctx
// acts for). A key ID of "" names the service's default key
// (<service>/default), which is made on first use.
type Keys interface {
	// NewDataKey makes a data key under a key of the caller's project in
	// region.
	NewDataKey(ctx context.Context, region, keyID, service string) (DataKey, error)
	// OpenDataKey opens a sealed data key, whoever asks: the service has
	// already authorized the request for what the key protects.
	OpenDataKey(ctx context.Context, region string, sealed []byte) ([]byte, error)
	// Check returns the ID of a usable key of the caller's project, as
	// NewDataKey would use it.
	Check(ctx context.Context, region, projectID, keyID, service string) (string, error)
	// ResolveAlias returns the ID of the key with the given alias in the
	// caller's project in region, or ErrNotFound.
	ResolveAlias(ctx context.Context, region, alias string) (string, error)
}

// Resolver resolves the key NewDataKey would use for service (its default
// key when keyID is empty) to the KMS resource URN that authorization
// checks. Unlike NewDataKey it is a pure lookup: it creates no default key
// and rotates nothing, so a refused request changes nothing. A default key
// that does not exist yet resolves to the URN with key ID "*".
type Resolver interface {
	Resolve(ctx context.Context, region, keyID, service string) (string, error)
}

// Sealer seals a data key that the caller made, so that a service can use
// one before it knows that its default key is to be made.
type Sealer interface {
	// SealDataKey is NewDataKey for the data key plain, of 32 bytes.
	SealDataKey(ctx context.Context, region, keyID, service string, plain []byte) (DataKey, error)
}

// DefaultFinder finds a service's default key without making it.
type DefaultFinder interface {
	// DefaultKeyID returns the ID of the service's default key in the
	// project, or "" when it does not exist yet.
	DefaultKeyID(ctx context.Context, region, projectID, service string) (string, error)
}

// BareID takes the key ID out of OBS's longer form,
// <region>:<account-id>:key/<key-id>, which Keys also accepts.
func BareID(id string) string {
	if _, after, ok := strings.Cut(id, ":key/"); ok {
		return after
	}
	return id
}

// ConditionID is the key ID that policy conditions on an encryption key
// (ecs:KmsKeyId, evs:KmsKeyId) compare for a request naming keyID, or
// naming none for the service's default key. It is a pure lookup, so that
// a refused request changes nothing: a default key that does not exist
// yet is policy.UnknownValue, which the evaluator refuses to guess.
// A named key is given as named, usable or not: the operation refuses one
// that is not.
func ConditionID(ctx context.Context, keys Keys, region, projectID, keyID, service string) (string, error) {
	if keyID != "" {
		return BareID(keyID), nil
	}
	if f, ok := keys.(DefaultFinder); ok {
		id, err := f.DefaultKeyID(ctx, region, projectID, service)
		if err != nil {
			return "", err
		}
		if id != "" {
			return id, nil
		}
	}
	return policy.UnknownValue, nil
}
