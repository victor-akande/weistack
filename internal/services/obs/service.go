// Package obs emulates Huawei Cloud Object Storage Service.
//
// OBS is S3-compatible with its own dialect: "x-obs-" headers instead of
// "x-amz-", an "OBS" authorization scheme and its own XML namespace.
// Both dialects are served, chosen per request, because Huawei's SDKs
// use either depending on configuration and plain S3 tools are common.
//
// Bucket and object metadata live in the store; object bodies are files
// under a data directory and are always streamed, never held in memory.
package obs

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/victor-akande/weistack/internal/core/budget"
	"github.com/victor-akande/weistack/internal/core/cmk"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/quota"
	"github.com/victor-akande/weistack/internal/core/store"
)

// Buckets share one namespace across every region and account, so their
// records are not scoped by region or project.
const (
	globalRegion = "_"
	kindBucket   = "obs.bucket"
)

// Deps are the dependencies of the service.
type Deps struct {
	// Quotas are the per-project limits (internal/core/quota).
	Quotas quota.Limits
	Store  store.Store
	IDs    *ids.Generator
	Logger *slog.Logger
	// DataDir is where object bodies are kept. It is created if missing.
	DataDir string
	// Keys are KMS's, for SSE-KMS. Nil leaves SSE-KMS unimplemented.
	Keys cmk.Keys
	// Budget limits the data WeiStack keeps (-max-data-bytes); uploads
	// stop when they would pass it. Nil is no limit.
	Budget *budget.Budget
	// AccountOf returns the account of an access key, if it is known
	// (IAM's directory). Nil leaves buckets without an account.
	AccountOf func(accessKey string) (string, bool)
	// KeyHeld reports whether an account holds an access key AccountOf
	// does not know: an inactive one. Its buckets are never adopted. It
	// reads through r only, which may be a transaction. Nil is none.
	KeyHeld func(r store.Reader, accessKey string) (bool, error)
	// Now defaults to time.Now.
	Now func() time.Time
}

// Service is the OBS emulator.
type Service struct {
	quotas    quota.Limits
	store     store.Store
	ids       *ids.Generator
	log       *slog.Logger
	now       func() time.Time
	blobs     *blobStore
	keys      cmk.Keys
	accountOf func(string) (string, bool)
	keyHeld   func(store.Reader, string) (bool, error)

	// maxObjectSize bounds a single upload, object or part.
	maxObjectSize int64

	// configs answers reads of bucket configuration; see config.go.
	configs map[string]handlerFunc

	// mu serialises bucket creation, deletion and adoption, which check
	// then write. Whoever reads or changes what a bucket holds has it for
	// reading (inBucket), so that the bucket stays the same one meanwhile.
	// It is never held while a body is transferred, and is taken before
	// objectMu and uploadMu.
	mu sync.RWMutex
	// objectMu serialises changes to object records, so that each change
	// knows the body it replaces, and so that nothing comes between the
	// question whether a change was approved and the change. It is held
	// only while records are read and written, and is taken after mu.
	objectMu sync.Mutex
	// uploadMu serialises changes to multipart upload records. It is
	// held only while a record is read and written, never while a body
	// is transferred.
	uploadMu sync.Mutex
}

// DefaultMaxObjectSize is the largest object or part one request may
// upload: 5 GB, as in OBS. Larger objects are uploaded in parts.
const DefaultMaxObjectSize = 5 << 30

// New returns the OBS service.
func New(d Deps) (*Service, error) {
	if d.Store == nil || d.IDs == nil || d.Logger == nil || d.DataDir == "" {
		return nil, errors.New("obs: Store, IDs, Logger and DataDir are required")
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	blobs, err := newBlobStore(d.DataDir, d.Budget)
	if err != nil {
		return nil, err
	}
	s := &Service{
		quotas: d.Quotas, store: d.Store, ids: d.IDs, log: d.Logger, now: d.Now, blobs: blobs, keys: d.Keys,
		accountOf: d.AccountOf, keyHeld: d.KeyHeld, maxObjectSize: DefaultMaxObjectSize,
	}
	s.configs = s.configReads()
	if err := s.removeLeftKept(context.Background()); err != nil {
		s.log.Warn("the object bodies that were kept for a backup stay for now", "error", err)
	}
	return s, nil
}

// Name implements server.Service.
func (s *Service) Name() string { return "obs" }

// Version implements server.Service.
func (s *Service) Version() string { return "S3-compatible" }

// MaxBodyBytes implements server.BodyLimiter: uploads are unlimited and
// streamed to disk.
func (s *Service) MaxBodyBytes() int64 { return 0 }

// Reset implements server.Resetter: when the store is wiped, the object
// bodies go too. Clients may have stored objects since, and their bodies stay.
func (s *Service) Reset(ctx context.Context) error {
	s.mu.Lock() // no record that names a body is written meanwhile
	defer s.mu.Unlock()
	named, err := s.namedBodies(ctx)
	if err != nil {
		return err
	}
	return s.blobs.reset(named)
}

func (s *Service) buckets() store.Collection[Bucket] {
	return store.Of[Bucket](s.store, bucketScope)
}
