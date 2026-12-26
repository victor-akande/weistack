package kps

import (
	"context"
	"errors"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/store"
)

// KeyPairEntry is the entry of a key pair that a call on the target of
// uses, for the listers of other services. The call names it by its name,
// which another one can take, with the same ID even. So its Hash is that
// of the public key. ok is false when there is none, or none that the
// caller may see. It takes no lock.
func (s *Service) KeyPairEntry(ctx context.Context, w approval.Where, name, of string) (entry approval.Target, ok bool, err error) {
	kp, err := s.keypairs(Tenant{Region: w.Region, ProjectID: w.ProjectID}).Get(ctx, name)
	if errors.Is(err, store.ErrNotFound) || err == nil && !s.isVisible(ctx, kp) {
		return approval.Target{}, false, nil
	}
	if err != nil {
		return approval.Target{}, false, err
	}
	return approval.Target{
		URN: KeyPairURN(w.Region, w.AccountID, kp.Name), Of: of, Effect: approval.EffectUses, Hash: approval.HashOf(kp.PublicKey),
		ID: kp.Name, Name: "key pair " + kp.Name, Created: unixMilli(kp.CreatedAt),
	}, true, nil
}
