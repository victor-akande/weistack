package obs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/victor-akande/weistack/internal/core/store"
)

// Releases up to v0.7 could store an object or an upload under the name of a
// bucket that had just been deleted. A backup of such data brings it back.
// It belongs to nobody, and must not show in the next bucket of that name.

// storeNewBucket stores the record of a new bucket, and removes, in the same
// transaction, whatever is still stored under its name. Then it removes the
// bodies of what it removed. The caller holds s.mu for writing, and has found
// that no bucket has the name; the transaction makes sure again.
func (s *Service) storeNewBucket(ctx context.Context, b Bucket) error {
	objects, err := s.store.List(ctx, objectScope(b.Name))
	if err != nil {
		return err
	}
	uploads, err := s.store.List(ctx, uploadScope(b.Name))
	if err != nil {
		return err
	}
	if len(objects)+len(uploads) == 0 {
		return s.buckets().Create(ctx, b.Name, b)
	}

	unused := map[string]bool{}
	bodiesOf(objects, uploads, func(blob string) { unused[blob] = true })
	// Every body has one record. Should the data say otherwise, a body that
	// an existing bucket uses stays.
	others, err := s.buckets().List(ctx, nil)
	if err != nil {
		return err
	}
	for _, o := range others {
		inUse, err := s.store.List(ctx, objectScope(o.Name))
		if err != nil {
			return err
		}
		parts, err := s.store.List(ctx, uploadScope(o.Name))
		if err != nil {
			return err
		}
		bodiesOf(inUse, parts, func(blob string) { delete(unused, blob) })
	}

	data, err := json.Marshal(b)
	if err != nil {
		return fmt.Errorf("obs: storing bucket %s: %w", b.Name, err)
	}
	err = s.store.UpdateTx(ctx, func(tx store.Tx) error {
		if _, err := tx.Get(bucketScope, b.Name); err == nil {
			return store.ErrExists
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		for _, rec := range objects {
			if err := tx.Delete(objectScope(b.Name), rec.ID); err != nil {
				return err
			}
		}
		for _, rec := range uploads {
			if err := tx.Delete(uploadScope(b.Name), rec.ID); err != nil {
				return err
			}
		}
		_, err := tx.Put(bucketScope, b.Name, data)
		return err
	})
	if err != nil {
		return err
	}
	for blob := range unused {
		s.discard(ctx, blob)
	}
	s.log.InfoContext(ctx, "removed what a deleted bucket of the same name had left behind",
		"bucket", b.Name, "objects", len(objects), "uploads", len(uploads), "bodies", len(unused))
	return nil
}

// bodiesOf calls fn with the body of every object and part in the records. A
// record that cannot be read names none.
func bodiesOf(objects, uploads []store.Record, fn func(blob string)) {
	for _, rec := range objects {
		var o Object
		if json.Unmarshal(rec.Data, &o) == nil && o.Blob != "" {
			fn(o.Blob)
		}
	}
	for _, rec := range uploads {
		var u Upload
		if json.Unmarshal(rec.Data, &u) != nil {
			continue
		}
		for _, p := range u.Parts {
			if p.Blob != "" {
				fn(p.Blob)
			}
		}
	}
}
