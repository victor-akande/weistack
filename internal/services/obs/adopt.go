package obs

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/victor-akande/weistack/internal/core/adoption"
	"github.com/victor-akande/weistack/internal/core/auth"
	"github.com/victor-akande/weistack/internal/core/store"
)

// In accept mode, a request without a key makes buckets owned by
// "anonymous", and a key WeiStack does not know makes buckets of its own.
// Under -iam=enforce nobody can call as either, so nobody reaches them.
// The administrator may adopt them (#300): the record then names the
// account they belong to, and keeps its owner, so earlier releases still
// read it. An adoption is final: a key that becomes known later has no
// claim on the bucket.

var bucketScope = store.Scope{Region: globalRegion, ProjectID: store.Global, Kind: kindBucket}

// AdoptBuckets implements server.BucketAdopter: it gives req.Account the
// buckets req names, all or none, or every bucket that can be adopted.
func (s *Service) AdoptBuckets(ctx context.Context, req adoption.Request) ([]adoption.Bucket, error) {
	if req.Account == "" {
		return nil, errors.New("obs: adopting buckets needs an account")
	}
	// No bucket is created, deleted or adopted meanwhile.
	s.mu.Lock()
	defer s.mu.Unlock()

	seen, err := s.standing(store.Reading(ctx, s.store), req.Buckets, req.All)
	if err != nil {
		return nil, err
	}
	picked := make([]adoption.Bucket, 0, len(seen))
	for _, b := range seen {
		switch {
		case b.Status == adoption.WouldAdopt:
			picked = append(picked, b)
		case req.All:
		case b.Status == adoption.NotFound:
			return nil, fmt.Errorf("%w: %q", adoption.ErrNotFound, b.Name)
		default:
			return nil, refused(b)
		}
	}
	if len(picked) == 0 {
		return picked, nil
	}
	if req.Announce != nil {
		if err := req.Announce(picked); err != nil {
			return nil, err
		}
	}
	at := s.now().UTC()
	// The transaction decides again, on the bucket and on IAM's access
	// keys as they are at the write: a key an account was given since the
	// look above keeps its bucket from being adopted.
	err = s.store.UpdateTx(ctx, func(tx store.Tx) error {
		for i := range picked {
			b, err := readBucket(tx, picked[i].Name)
			if err != nil {
				return err
			}
			now, err := s.stands(tx, b)
			if err != nil {
				return err
			}
			if now.Status != adoption.WouldAdopt {
				return refused(now)
			}
			b.AdoptedBy, b.AdoptedAt = req.Account, &at
			data, err := json.Marshal(b)
			if err != nil {
				return fmt.Errorf("obs: adopting bucket %s: %w", b.Name, err)
			}
			if _, err := tx.Put(bucketScope, b.Name, data); err != nil {
				return fmt.Errorf("obs: adopting bucket %s: %w", b.Name, err)
			}
			if picked[i], err = s.stands(tx, b); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return picked, nil
}

// PreviewAdoption implements server.BucketAdopter: it says where the
// named buckets stand, or, with no names, every bucket made without a
// key or with one WeiStack did not know. It only reads.
func (s *Service) PreviewAdoption(ctx context.Context, names []string) ([]adoption.Bucket, error) {
	return s.standing(store.Reading(ctx, s.store), names, len(names) == 0)
}

func refused(b adoption.Bucket) error {
	return fmt.Errorf("%w: %q: %s", adoption.ErrRefused, b.Name, b.Reason)
}

// standing says where the named buckets stand, or all those no account
// made, by name.
func (s *Service) standing(r store.Reader, names []string, all bool) ([]adoption.Bucket, error) {
	out := []adoption.Bucket{}
	if !all {
		for _, name := range slices.Compact(slices.Sorted(slices.Values(names))) {
			b, err := readBucket(r, name)
			if errors.Is(err, store.ErrNotFound) {
				out = append(out, adoption.Bucket{Name: name, Status: adoption.NotFound, Reason: "there is no such bucket"})
				continue
			}
			if err != nil {
				return nil, err
			}
			st, err := s.stands(r, b)
			if err != nil {
				return nil, err
			}
			out = append(out, st)
		}
		return out, nil
	}
	recs, err := r.List(bucketScope)
	if err != nil {
		return nil, err
	}
	for _, rec := range recs {
		b, err := decodeBucket(rec)
		if err != nil {
			return nil, err
		}
		st, err := s.stands(r, b)
		if err != nil {
			return nil, err
		}
		if st.Status != adoption.AccountOwned {
			out = append(out, st)
		}
	}
	slices.SortFunc(out, func(a, b adoption.Bucket) int { return cmp.Compare(a.Name, b.Name) })
	return out, nil
}

// stands says where b stands: only a bucket nobody signed for, or one of
// a key that is still no account's, can be adopted.
func (s *Service) stands(r store.Reader, b Bucket) (adoption.Bucket, error) {
	out := adoption.Bucket{
		Name: b.Name, Owner: b.Owner, Region: b.Region, Created: b.Created, AdoptedBy: b.AdoptedBy, AdoptedAt: b.AdoptedAt,
	}
	switch {
	case b.AdoptedBy != "":
		out.Status, out.Reason = adoption.Adopted, "an account has adopted it"
		return out, nil
	case strings.HasPrefix(b.Owner, auth.AccountOwnerPrefix):
		out.Status, out.Reason = adoption.AccountOwned, "an account made it"
		return out, nil
	case b.Owner == anonymous:
		out.Status, out.Reason = adoption.WouldAdopt, "it was made without a key"
		return out, nil
	case s.bucketAccount(b.Owner) != "":
		out.Status, out.Reason = adoption.KeyActive, "the key that made it is now an account's"
		return out, nil
	}
	if s.keyHeld != nil {
		held, err := s.keyHeld(r, b.Owner)
		if err != nil {
			return out, fmt.Errorf("obs: looking up the key of bucket %s: %w", b.Name, err)
		}
		if held {
			out.Status, out.Reason = adoption.KeyInactive, "the key that made it is an account's inactive key"
			return out, nil
		}
	}
	out.Status, out.Reason = adoption.WouldAdopt, "it was made with a key no account has"
	return out, nil
}

func readBucket(r store.Reader, name string) (Bucket, error) {
	rec, err := r.Get(bucketScope, name)
	if err != nil {
		return Bucket{}, fmt.Errorf("obs: reading bucket %q: %w", name, err)
	}
	return decodeBucket(rec)
}

func decodeBucket(rec store.Record) (Bucket, error) {
	var b Bucket
	if err := json.Unmarshal(rec.Data, &b); err != nil {
		return Bucket{}, fmt.Errorf("obs: decoding bucket %q: %w", rec.ID, err)
	}
	return b, nil
}
