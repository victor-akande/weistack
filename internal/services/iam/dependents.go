package iam

import (
	"context"
	"errors"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/store"
)

// The actions that delete a user, and those that delete one of a user's
// access keys, in the classic API and in v5.
const (
	actionDeleteUser   = "iam:users:delete"
	actionDeleteKey    = "iam::deleteAccessKey"
	actionDeleteUserV5 = "iam:users:deleteUserV5"
	actionDeleteKeyV5  = "iam:credentials:deleteCredentialV5"
)

// ApprovalListers implements approval.DependentLister.
func (s *Service) ApprovalListers() map[string]approval.Lister {
	return map[string]approval.Lister{
		actionDeleteUser:   s.listUserDelete(actionDeleteKey),
		actionDeleteUserV5: s.listUserDelete(actionDeleteKeyV5),
	}
}

// listUserDelete lists the access keys that go with the user in the path.
func (s *Service) listUserDelete(keyAction string) approval.Lister {
	return func(ctx context.Context, w approval.Where, _ approval.Request, t approval.Target) ([]approval.Target, error) {
		u, err := s.users(ctx).Get(ctx, chi.URLParamFromCtx(ctx, "user_id"))
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil // the handler refuses the call
		}
		if err != nil {
			return nil, err
		}
		keys, err := s.keyEntries(ctx, w, u, keyAction, t.URN)
		return approval.Listed(t, keys), err
	}
}

// keyEntries has u's access keys. A key is named as its user, so the hash
// of its ID tells it from the others.
func (s *Service) keyEntries(ctx context.Context, w approval.Where, u user, action, of string) ([]approval.Target, error) {
	keys, err := s.keysOf(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	out := make([]approval.Target, len(keys))
	for i, k := range keys {
		out[i] = approval.Target{
			Action: action, URN: UserURN(w.AccountID, u.Name), Of: of, Effect: approval.EffectDeleted,
			Hash: approval.HashOf(k.ID), ID: k.ID, Name: k.ID, Created: k.CreatedAt,
		}
	}
	return out, nil
}

// confirmUserDelete is called with s.mu held, before the first delete. The
// user is read again: it may have another name since the check. The classic
// check names no user.
func (s *Service) confirmUserDelete(ctx context.Context, id, action, keyAction string) error {
	u, err := s.users(ctx).Get(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	w := authz.Where(ctx, "", "")
	of := ""
	if action == actionDeleteUserV5 {
		of = UserURN(w.AccountID, u.Name)
	}
	keys, err := s.keyEntries(ctx, w, u, keyAction, of)
	if err != nil {
		return err
	}
	return approval.Confirm(ctx, action, []string{of}, keys)
}
