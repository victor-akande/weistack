package ecs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/victor-akande/weistack/internal/core/store"
)

// Cloud-init user data often carries secrets, so a server's user_data is
// kept sealed by the vault (Server.SealedUserData) and opened only to
// serve it back. Releases before v0.5.0 kept it in clear text in
// Server.UserData; such records are still read, and Resume seals them.

// userDataLabel binds a sealed user_data to its server, so a sealed value
// copied to another server's record does not open there.
func userDataLabel(serverID string) string {
	return "weistack:ecs:user_data:" + serverID
}

// setUserData stores data on srv, sealed. Empty data clears it.
func (s *Service) setUserData(srv *Server, data string) error {
	srv.UserData = ""
	srv.SealedUserData = nil
	if data == "" {
		return nil
	}
	sealed, err := s.vault.Seal(data, userDataLabel(srv.ID))
	if err != nil {
		return fmt.Errorf("ecs: sealing the user data of server %s: %w", srv.ID, err)
	}
	srv.SealedUserData = sealed
	return nil
}

// userData returns the user data of srv, or nil if it has none. A sealed
// value that does not open, for example under another vault key, is
// logged and left out, so the rest of the server is still served.
func (s *Service) userData(ctx context.Context, srv Server) *string {
	if len(srv.SealedUserData) > 0 {
		data, err := s.vault.Open(srv.SealedUserData, userDataLabel(srv.ID))
		if err != nil {
			s.log.ErrorContext(ctx, "cannot open the user data of a server", "server_id", srv.ID, "error", err)
			return nil
		}
		return &data
	}
	if srv.UserData != "" {
		data := srv.UserData
		return &data
	}
	return nil
}

// sealLegacyUserData seals the clear-text user data that releases before
// v0.5.0 stored, so it leaves the store and later backups. The value
// served back does not change.
func (s *Service) sealLegacyUserData(ctx context.Context) error {
	dump, err := s.store.Dump(ctx)
	if err != nil {
		return fmt.Errorf("ecs: sealing user data: %w", err)
	}
	for key, recs := range dump {
		scope, err := store.ParseScope(key)
		if err != nil || scope.Kind != kindServer {
			continue
		}
		t := Tenant{Region: scope.Region, ProjectID: scope.ProjectID}
		for _, rec := range recs {
			var srv Server
			if err := json.Unmarshal(rec.Data, &srv); err != nil {
				return fmt.Errorf("ecs: decoding %s/%s: %w", key, rec.ID, err)
			}
			if srv.UserData == "" {
				continue
			}
			_, err := s.servers(t).Update(ctx, srv.ID, func(srv *Server) error {
				if srv.UserData == "" {
					return nil
				}
				return s.setUserData(srv, srv.UserData)
			})
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("ecs: sealing the user data of server %s: %w", srv.ID, err)
			}
		}
	}
	return nil
}
