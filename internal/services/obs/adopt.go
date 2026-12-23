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

// AdoptBuckets implements server.BucketAdopter: it gives req.Account the
// buckets req names, all or none, or every bucket that can be adopted.
func (s *Service) AdoptBuckets(ctx context.Context, req adoption.Request) ([]adoption.Bucket, error) {
	if req.Account == "" {
		return nil, errors.New("obs: adopting buckets needs an account")
	}
	// No bucket is created or deleted meanwhile.
	s.mu.Lock()
	defer s.mu.Unlock()

	picked, err := s.adoptable(ctx, req)
	if err != nil {
		return nil, err
	}
	if !req.DryRun && len(picked) > 0 {
		if err := s.adopt(ctx, req.Account, picked); err != nil {
			return nil, err
		}
	}
	out := make([]adoption.Bucket, 0, len(picked))
	for _, b := range picked {
		out = append(out, adoption.Bucket{
			Name: b.Name, Owner: b.Owner, Region: b.Region, Created: b.Created, AdoptedBy: b.AdoptedBy, AdoptedAt: b.AdoptedAt,
		})
	}
	return out, nil
}

// adoptable returns the buckets req asks for, by name. The caller holds
// s.mu.
func (s *Service) adoptable(ctx context.Context, req adoption.Request) ([]Bucket, error) {
	var picked []Bucket
	if req.All {
		all, err := s.buckets().List(ctx, nil)
		if err != nil {
			return nil, err
		}
		for _, b := range all {
			reason, err := s.notAdoptable(ctx, b)
			if err != nil {
				return nil, err
			}
			if reason == "" {
				picked = append(picked, b)
			}
		}
	} else {
		names := slices.Compact(slices.Sorted(slices.Values(req.Buckets)))
		for _, name := range names {
			b, err := s.buckets().Get(ctx, name)
			if errors.Is(err, store.ErrNotFound) {
				return nil, fmt.Errorf("%w: %q", adoption.ErrNotFound, name)
			}
			if err != nil {
				return nil, err
			}
			reason, err := s.notAdoptable(ctx, b)
			if err != nil {
				return nil, err
			}
			if reason != "" {
				return nil, fmt.Errorf("%w: %q %s", adoption.ErrRefused, name, reason)
			}
			picked = append(picked, b)
		}
	}
	slices.SortFunc(picked, func(a, b Bucket) int { return cmp.Compare(a.Name, b.Name) })
	return picked, nil
}

// notAdoptable says why b cannot be adopted, or "": only a bucket nobody
// signed for, or one of a key that is still no account's, can be.
func (s *Service) notAdoptable(ctx context.Context, b Bucket) (string, error) {
	switch {
	case b.AdoptedBy != "":
		return "is adopted already", nil
	case strings.HasPrefix(b.Owner, auth.AccountOwnerPrefix):
		return "belongs to an account", nil
	case b.Owner == anonymous:
		return "", nil
	case s.bucketAccount(b.Owner) != "":
		return "was made with a key that is now an account's", nil
	}
	if s.keyHeld != nil {
		held, err := s.keyHeld(ctx, b.Owner)
		if err != nil {
			return "", fmt.Errorf("obs: looking up the key of bucket %s: %w", b.Name, err)
		}
		if held {
			return "was made with a key that is an account's, though inactive", nil
		}
	}
	return "", nil
}

// adopt records in one transaction that account adopts picked, and
// updates picked. A key that became known since adoptable looked still
// refuses its bucket.
func (s *Service) adopt(ctx context.Context, account string, picked []Bucket) error {
	scope := store.Scope{Region: globalRegion, ProjectID: store.Global, Kind: kindBucket}
	at := s.now().UTC()
	return s.store.UpdateTx(ctx, func(tx store.Tx) error {
		for i := range picked {
			name := picked[i].Name
			rec, err := tx.Get(scope, name)
			if err != nil {
				return fmt.Errorf("obs: adopting bucket %s: %w", name, err)
			}
			// Read again: its encryption may have changed.
			var b Bucket
			if err := json.Unmarshal(rec.Data, &b); err != nil {
				return fmt.Errorf("obs: adopting bucket %s: %w", name, err)
			}
			if b.Owner != anonymous && s.bucketAccount(b.Owner) != "" {
				return fmt.Errorf("%w: %q was made with a key that is now an account's", adoption.ErrRefused, name)
			}
			b.AdoptedBy, b.AdoptedAt = account, &at
			data, err := json.Marshal(b)
			if err != nil {
				return fmt.Errorf("obs: adopting bucket %s: %w", name, err)
			}
			if _, err := tx.Put(scope, name, data); err != nil {
				return fmt.Errorf("obs: adopting bucket %s: %w", name, err)
			}
			picked[i] = b
		}
		return nil
	})
}
