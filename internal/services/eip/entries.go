package eip

import (
	"context"
	"errors"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/store"
)

// attachAction is what binding an EIP by itself is checked as.
const attachAction = "eip:publicIps:associateInstance"

// AttachEntry is the entry of an EIP that a call on the target of attaches
// to something, for the listers of other services. The call names the EIP
// by its ID or its address. ok is false when the project has none such.
// It takes no lock.
func (s *Service) AttachEntry(ctx context.Context, w approval.Where, idOrAddress, of string) (entry approval.Target, ok bool, err error) {
	t := Tenant{Region: w.Region, ProjectID: w.ProjectID}
	if idOrAddress == "" {
		return approval.Target{}, false, nil
	}
	pip, err := s.publicips(t).Get(ctx, idOrAddress)
	if errors.Is(err, store.ErrNotFound) {
		id, found, err := s.PublicIPByAddress(ctx, t, idOrAddress)
		if err != nil || !found {
			return approval.Target{}, false, err
		}
		return s.AttachEntry(ctx, w, id, of)
	}
	if err != nil {
		return approval.Target{}, false, err
	}
	return approval.Target{
		Action: attachAction, URN: PublicIPURN(w.Region, w.AccountID, pip.ID), Of: of, Effect: approval.EffectAttached,
		ID: pip.ID, Name: pip.Address, Created: pip.CreatedAt,
	}, true, nil
}
