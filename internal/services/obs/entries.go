package obs

import (
	"context"
	"errors"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/store"
)

// BucketEntry is the entry of a bucket that a call on the target of uses,
// for the listers of other services. A bucket made again under its name
// has another creation time. ok is false when there is none. It takes no
// lock.
func (s *Service) BucketEntry(ctx context.Context, name, of string) (entry approval.Target, ok bool, err error) {
	b, err := s.buckets().Get(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		return approval.Target{}, false, nil
	}
	if err != nil {
		return approval.Target{}, false, err
	}
	return approval.Target{
		URN: BucketURN(b.Name), Of: of, Effect: approval.EffectUses, ID: b.Name, Name: "bucket " + b.Name, Created: b.Created,
	}, true, nil
}
