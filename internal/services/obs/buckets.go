package obs

import (
	"context"
	"encoding/xml"
	"errors"
	"sort"
	"time"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/auth"
	"github.com/victor-akande/weistack/internal/core/quota"
	"github.com/victor-akande/weistack/internal/core/store"
)

// timeLayout is the timestamp format of OBS XML responses.
const timeLayout = "2006-01-02T15:04:05.000Z"

// Bucket is the stored record of a bucket.
type Bucket struct {
	Name string `json:"name"`
	// ID tells the bucket from any other made under its name, before or
	// after. Buckets made by v0.7 and earlier have none.
	ID string `json:"id,omitempty"`
	// Owner is who created the bucket, as caller names them. It never
	// changes.
	Owner string `json:"owner"`
	// Region is the bucket's location.
	Region  string    `json:"region"`
	Created time.Time `json:"created"`
	// Encryption is the bucket's default encryption, if any.
	Encryption *bucketSSE `json:"encryption,omitempty"`
	// AdoptedBy is the account that adopted the bucket, at AdoptedAt
	// (adopt.go). The bucket is then that account's, whatever Owner says:
	// read the owner through owner().
	AdoptedBy string     `json:"adopted_by,omitempty"`
	AdoptedAt *time.Time `json:"adopted_at,omitempty"`
}

// owner is who the bucket belongs to: the account that adopted it, or
// whoever created it.
func (b Bucket) owner() string {
	if b.AdoptedBy != "" {
		return auth.AccountOwnerPrefix + b.AdoptedBy
	}
	return b.Owner
}

// CanCreateBucket returns the error that CreateBucket would give now, nil
// if it would make the bucket. full says that the error is the quota's; the
// caller records it if the request is refused for it. It writes nothing and
// takes no lock.
func (s *Service) CanCreateBucket(ctx context.Context, owner, name string) (full bool, err error) {
	if !validBucketName(name) {
		return false, errInvalidBucketName
	}
	existing, err := s.buckets().Get(ctx, name)
	switch {
	case err == nil && existing.owner() == owner:
		return false, errBucketOwnedByYou
	case err == nil:
		return false, errBucketExists
	case !errors.Is(err, store.ErrNotFound):
		return false, err
	}
	owned, err := s.buckets().List(ctx, func(b Bucket) bool { return b.owner() == owner })
	if err != nil {
		return false, err
	}
	if !s.quotas.Allows(quota.OBSBuckets, len(owned), 1) {
		return true, errTooManyBuckets
	}
	return false, nil
}

// CreateBucket creates a bucket owned by owner in region.
func (s *Service) CreateBucket(ctx context.Context, owner, region, name string) (Bucket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	full, err := s.CanCreateBucket(ctx, owner, name)
	if full {
		quota.Refuse(ctx, quota.OBSBuckets)
	}
	if err != nil {
		return Bucket{}, err
	}
	b := Bucket{Name: name, ID: s.ids.UUID(), Owner: owner, Region: region, Created: s.now().UTC()}
	if err := s.storeNewBucket(ctx, b); err != nil {
		return Bucket{}, err
	}
	return b, nil
}

// bucketFor returns a bucket the caller owns. A bucket of another owner
// is reported as access denied, a missing one as NoSuchBucket.
func (s *Service) bucketFor(ctx context.Context, owner, name string) (Bucket, error) {
	b, err := s.buckets().Get(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		return Bucket{}, errNoSuchBucket
	}
	if err != nil {
		return Bucket{}, err
	}
	if b.owner() != owner {
		return Bucket{}, errAccessDenied
	}
	return b, nil
}

// inBucket runs fn, which reads or changes what the bucket b holds, if b,
// which owner was found to own earlier in the request, still exists and is
// still owner's. No bucket is created, deleted or adopted while fn runs. A
// bucket made again under b's name since then is another bucket, even if it
// is the same owner's: the request is not for it, and fails as on a bucket
// that is gone. fn must not take s.mu.
func (s *Service) inBucket(ctx context.Context, owner string, b Bucket, fn func() error) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now, err := s.buckets().Get(ctx, b.Name)
	switch {
	case errors.Is(err, store.ErrNotFound), err == nil && now.ID != b.ID:
		return errNoSuchBucket
	case err != nil:
		return err
	case now.owner() != owner:
		return errAccessDenied
	}
	return fn()
}

// BucketAccount reports whether a bucket exists and the account that
// owns it: "" when its owner is an access key WeiStack does not know.
// Other services (CTS's trackers) use it to check a bucket they are
// given.
func (s *Service) BucketAccount(ctx context.Context, name string) (account string, ok bool, err error) {
	b, err := s.buckets().Get(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return s.bucketAccount(b.owner()), true, nil
}

// ListBuckets returns the buckets owned by owner, sorted by name.
func (s *Service) ListBuckets(ctx context.Context, owner string) ([]Bucket, error) {
	out, err := s.buckets().List(ctx, func(b Bucket) bool { return b.owner() == owner })
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// DeleteBucket removes an empty bucket. While it has s.mu for writing, no
// object is written or removed.
func (s *Service) DeleteBucket(ctx context.Context, owner, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	b, err := s.bucketFor(ctx, owner, name)
	if err != nil {
		return err
	}
	// OBS also refuses to delete a bucket that holds parts of uploads in
	// progress; they must be completed or aborted first.
	for _, scope := range []store.Scope{objectScope(name), uploadScope(name)} {
		if held, err := s.store.Any(ctx, scope); err != nil {
			return err
		} else if held {
			return errBucketNotEmpty
		}
	}
	if err := approval.Confirm(ctx, actionDeleteBucket, []string{BucketURN(name)}, bucketEntries(b)); err != nil {
		return err
	}
	return s.buckets().Delete(ctx, name)
}

// XML bodies. Element names are those of the S3 API, which OBS shares.

type xmlOwner struct {
	ID          string `xml:"ID"`
	DisplayName string `xml:"DisplayName,omitempty"`
}

type xmlBucket struct {
	Name         string `xml:"Name"`
	CreationDate string `xml:"CreationDate"`
	// Location and BucketType are OBS extensions.
	Location   string `xml:"Location,omitempty"`
	BucketType string `xml:"BucketType,omitempty"`
}

type listBucketsResult struct {
	XMLName xml.Name    `xml:"ListAllMyBucketsResult"`
	XMLNS   string      `xml:"xmlns,attr"`
	Owner   xmlOwner    `xml:"Owner"`
	Buckets []xmlBucket `xml:"Buckets>Bucket"`
}

// createBucketConfiguration is the optional body of a bucket creation.
// OBS names the element Location, S3 LocationConstraint.
type createBucketConfiguration struct {
	Location           string `xml:"Location"`
	LocationConstraint string `xml:"LocationConstraint"`
}

// A location response has two forms. In the OBS dialect it is a bare
// <Location>. In the S3 dialect OBS wraps the value in a
// <CreateBucketConfiguration>, unlike Amazon S3, whose response is a
// bare <LocationConstraint>; Huawei's SDK requires the wrapped form.
type locationOBS struct {
	XMLName xml.Name `xml:"Location"`
	XMLNS   string   `xml:"xmlns,attr"`
	Value   string   `xml:",chardata"`
}

type locationS3 struct {
	XMLName            xml.Name `xml:"CreateBucketConfiguration"`
	XMLNS              string   `xml:"xmlns,attr"`
	LocationConstraint string   `xml:"LocationConstraint"`
}
