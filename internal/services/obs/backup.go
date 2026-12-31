package obs

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"strings"

	"github.com/victor-akande/weistack/internal/core/store"
)

// A backup copies the database first and the bodies after it, while objects
// change. The copied records name bodies that may have been replaced or
// deleted since, so none is removed while a backup runs (KeepBodies), and the
// backup asks which bodies it must hold (BodiesIn).

// The kinds of records that name bodies, each followed by the bucket's name.
const (
	kindObjectPrefix = "obs.object."
	kindUploadPrefix = "obs.upload."
)

// KeepBodies keeps the body of every object and part that is replaced or
// deleted from now on, until the returned function is called. Call it before
// copying the database, and the function when the bodies are copied.
func (s *Service) KeepBodies() (done func()) {
	release := s.blobs.keep()
	return func() {
		if err := release(); err != nil {
			s.log.Warn("removing the object bodies kept for a backup failed; the next start tries again", "error", err)
		}
	}
}

// Bodies are the files that a database's records name.
type Bodies struct {
	// Files are their paths under the object data directory, separated by
	// slashes, each with what it is the body of, for people.
	Files map[string]string
	// Unreadable counts records that cannot be read: Files lacks theirs.
	Unreadable int
}

// LostBodies says what to do about records whose bodies are missing.
const LostBodies = "delete these objects or upload them again, and abort these unfinished uploads (deleting the key does not abort one)"

// BodiesIn returns the bodies that records name. records calls fn with every
// record whose kind starts with prefix, as store.Snapshot's Records does.
func BodiesIn(records func(prefix string, fn func(store.Scope, store.Record) error) error) (Bodies, error) {
	out := Bodies{Files: map[string]string{}}
	add := func(blob, what string) {
		switch {
		case blob == "":
		case len(blob) < 2:
			out.Unreadable++
		default:
			out.Files[path.Join(blob[:2], blob)] = what
		}
	}
	err := records(kindObjectPrefix, func(sc store.Scope, rec store.Record) error {
		var o Object
		if json.Unmarshal(rec.Data, &o) != nil {
			out.Unreadable++
			return nil //nolint:nilerr // counted
		}
		add(o.Blob, fmt.Sprintf("the object %q in the bucket %s", rec.ID, strings.TrimPrefix(sc.Kind, kindObjectPrefix)))
		return nil
	})
	if err != nil {
		return Bodies{}, err
	}
	err = records(kindUploadPrefix, func(sc store.Scope, rec store.Record) error {
		var u Upload
		if json.Unmarshal(rec.Data, &u) != nil {
			out.Unreadable++
			return nil //nolint:nilerr // counted
		}
		for n, p := range u.Parts {
			add(p.Blob, fmt.Sprintf("part %d of the unfinished upload %s of %q in the bucket %s",
				n, rec.ID, u.Key, strings.TrimPrefix(sc.Kind, kindUploadPrefix)))
		}
		return nil
	})
	if err != nil {
		return Bodies{}, err
	}
	return out, nil
}

// removeLeftKept removes the bodies that were kept for a backup when an
// earlier process was killed. A body that a record names stays: a machine
// that lost power can have lost the change that made the body unused.
func (s *Service) removeLeftKept(ctx context.Context) error {
	left, err := s.blobs.leftKept()
	if err != nil || len(left) == 0 {
		return err
	}
	named, err := s.namedBodies(ctx)
	if err != nil {
		return err
	}
	for _, id := range left {
		if named(id) {
			err = s.blobs.unmark(id)
		} else {
			err = s.blobs.deleteKept(id)
		}
		if err != nil {
			return err
		}
	}
	s.log.InfoContext(ctx, "removed the object bodies that were kept for a backup when WeiStack was stopped", "bodies", len(left))
	return nil
}

// namedBodies returns whether a record names a body now. It fails if a record
// cannot be read, as then no body is known to be unused.
func (s *Service) namedBodies(ctx context.Context) (func(id string) bool, error) {
	named, err := s.bodiesNow(ctx)
	if err != nil {
		return nil, err
	}
	if named.Unreadable > 0 {
		return nil, fmt.Errorf("obs: %d records cannot be read, so it is not known which bodies are unused", named.Unreadable)
	}
	return func(id string) bool {
		_, ok := named.Files[path.Join(id[:2], id)]
		return ok
	}, nil
}

// bodiesNow returns the bodies that the store's records name.
func (s *Service) bodiesNow(ctx context.Context) (Bodies, error) {
	all, err := s.store.Dump(ctx)
	if err != nil {
		return Bodies{}, err
	}
	return BodiesIn(func(prefix string, fn func(store.Scope, store.Record) error) error {
		for key, recs := range all {
			sc, err := store.ParseScope(key)
			if err != nil {
				return err
			}
			if !strings.HasPrefix(sc.Kind, prefix) {
				continue
			}
			for _, rec := range recs {
				if err := fn(sc, rec); err != nil {
					return err
				}
			}
		}
		return nil
	})
}
