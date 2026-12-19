package obs

import (
	"bytes"
	"context"
	"errors"

	"github.com/victor-akande/weistack/internal/core/store"
)

// Errors of WriteObject, for the services that deliver into a bucket.
var (
	// ErrBucketGone: the bucket no longer exists.
	ErrBucketGone = errors.New("obs: the bucket does not exist")
	// ErrNotAccountBucket: the bucket is not the account's.
	ErrNotAccountBucket = errors.New("obs: the bucket is not the account's")
	// ErrBucketKMS: the bucket encrypts new objects with a KMS key by
	// default, which a delivery has no permission to use.
	ErrBucketKMS = errors.New("obs: the bucket encrypts new objects with a KMS key")
	// ErrTooLarge: the body is over the object size limit.
	ErrTooLarge = errors.New("obs: the object is too large")
)

// WriteObject stores body as an object of a bucket of account, as
// another service delivering into the bucket does (Config's snapshots).
// It goes through the same store as PutObject, so the object lists,
// downloads and counts against the data budget like any other. A bucket
// with no account (created with a key WeiStack does not know) is written
// only when keyless is true, as -iam=accept allows.
func (s *Service) WriteObject(ctx context.Context, account, bucket, key string, body []byte, contentType string, keyless bool) error {
	b, err := s.buckets().Get(ctx, bucket)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrBucketGone
		}
		return err
	}
	owner := s.bucketAccount(b.Owner)
	// A keyless bucket (owner "") is the account's only when keyless.
	mine := owner == account || owner == "" && keyless
	if account == "" || !mine {
		return ErrNotAccountBucket
	}
	if b.Encryption != nil && b.Encryption.Algorithm == sseKMS {
		return ErrBucketKMS
	}
	if len(key) > maxKeyBytes {
		return errKeyTooLong
	}
	if int64(len(body)) > s.maxObjectSize {
		return ErrTooLarge
	}
	var enc *sse
	if b.Encryption != nil {
		enc = &sse{Algorithm: sseOBS}
	}
	blob := s.ids.UUID()
	size, sum, err := s.blobs.put(blob, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if contentType == "" {
		contentType = defaultContentType
	}
	obj := Object{Key: key, Blob: blob, Size: size, ETag: sum, ContentType: contentType, Modified: s.now().UTC(), SSE: enc}
	if err := s.putObject(ctx, bucket, obj); err != nil {
		s.discard(ctx, blob)
		return err
	}
	return nil
}
