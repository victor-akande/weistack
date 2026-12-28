package kps

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/services/ecs"
)

// The actions that KPS's listers and Confirm calls know. The last one is
// that of ECS's own route to delete a key pair.
const (
	actionBind       = "kps:SSHKeyPair:bind"
	actionDelete     = "kps:SSHKeyPair:delete"
	actionNovaDelete = "ecs:serverKeypairs:delete"
)

// ApprovalListers implements approval.DependentLister.
func (s *Service) ApprovalListers() map[string]approval.Lister {
	return map[string]approval.Lister{
		actionBind:       s.listBind,
		actionDelete:     s.listDelete,
		actionNovaDelete: s.listDelete,
	}
}

func tenantOf(w approval.Where) Tenant { return Tenant{Region: w.Region, ProjectID: w.ProjectID} }

// unread stands for something that the call names and that was not found,
// or for a body that is not what the handler reads: it makes the call one
// that cannot be approved.
func unread(of string) approval.Target { return approval.Target{Of: of} }

// listDelete lists the key pair itself, as another one can take its name.
func (s *Service) listDelete(ctx context.Context, w approval.Where, _ approval.Request, t approval.Target) ([]approval.Target, error) {
	u, _ := authz.ParseURN(t.URN)
	kp, err := s.getKeypair(ctx, tenantOf(w), u.Path)
	if errors.Is(err, errNotFound) {
		return []approval.Target{unread(t.URN)}, nil
	}
	if err != nil {
		return nil, err
	}
	return deleteEntries(kp, t.URN), nil
}

// deleteEntries are for a delete of kp, whose own URN is urn.
func deleteEntries(kp Keypair, urn string) []approval.Target {
	return []approval.Target{{
		URN: urn, Of: urn, Effect: approval.EffectDeleted, Hash: approval.HashOf(kp.PublicKey),
		ID: kp.Name, Name: "key pair " + kp.Name, Created: unixMilli(kp.CreatedAt),
	}}
}

// listBind lists the key pair, and the servers that the call puts it on.
func (s *Service) listBind(ctx context.Context, w approval.Where, r approval.Request, t approval.Target) ([]approval.Target, error) {
	reqs, ok := readBinds(ctx, r)
	if !ok {
		return []approval.Target{unread(t.URN)}, nil
	}
	u, _ := authz.ParseURN(t.URN)
	servers := serversFor(reqs, u.Path)
	if len(servers) == 0 {
		return approval.Nothing(t), nil // the handler does none of them
	}
	return s.bindEntries(ctx, w, u.Path, servers, t.URN)
}

// readBinds decodes a body as the handler of its route does.
func readBinds(ctx context.Context, r approval.Request) (reqs []associateKeypairRequest, ok bool) {
	dec := json.NewDecoder(bytes.NewReader(r.Body))
	if rc := chi.RouteContext(ctx); rc != nil && strings.HasSuffix(rc.RoutePattern(), "/batch-associate") {
		var batch batchAssociateRequest
		if dec.Decode(&batch) != nil {
			return nil, false
		}
		return batch.BatchKeypairs, true
	}
	var one associateKeypairRequest
	if dec.Decode(&one) != nil {
		return nil, false
	}
	return []associateKeypairRequest{one}, true
}

// serversFor returns the servers that the valid ones of reqs put the key
// pair on, each once.
func serversFor(reqs []associateKeypairRequest, name string) []string {
	var ids []string
	for _, req := range reqs {
		if req.KeypairName == name && validateAssociateRequest(req) == nil && !slices.Contains(ids, req.Server.ID) {
			ids = append(ids, req.Server.ID)
		}
	}
	return ids
}

// bindEntries are the key pair, by its public key, and what each server
// has now. They vouch for the call only if all of it was found. It takes
// no lock.
func (s *Service) bindEntries(ctx context.Context, w approval.Where, name string, servers []string, of string) ([]approval.Target, error) {
	key, ok, err := s.KeyPairEntry(ctx, w, name, of)
	if err != nil {
		return nil, err
	}
	if !ok {
		return []approval.Target{unread(of)}, nil
	}
	out := []approval.Target{key}
	for _, id := range servers {
		entry, err := s.serverEntry(ctx, w, id, of)
		if err != nil {
			return nil, err
		}
		out = append(out, entry)
	}
	return out, nil
}

// serverEntry says which key pair a server has now. That one is known by
// its public key too, as its name can come to mean another.
func (s *Service) serverEntry(ctx context.Context, w approval.Where, id, of string) (approval.Target, error) {
	if s.servers == nil {
		return unread(of), nil
	}
	name, ok, err := s.servers.ServerExists(ctx, w.Region, w.ProjectID, id)
	if err != nil || !ok {
		return unread(of), err
	}
	bound, err := s.servers.ServerKeyName(ctx, w.Region, w.ProjectID, id)
	if err != nil {
		return approval.Target{}, err
	}
	has, hash := "no key pair", approval.HashOf(id)
	if bound != "" {
		kp, err := s.keypairs(tenantOf(w)).Get(ctx, bound)
		switch {
		case errors.Is(err, store.ErrNotFound):
			has, hash = "key pair "+bound+" (deleted since)", approval.HashOf(id, bound)
		case err != nil:
			return approval.Target{}, err
		default:
			has, hash = "key pair "+bound, approval.HashOf(id, bound, kp.PublicKey)
		}
	}
	return approval.Target{
		URN: ecs.ServerURN(w.Region, w.AccountID, id), Of: of, Effect: approval.EffectUses, Hash: hash,
		ID: id, Name: "server " + name + ", which has " + has,
	}, nil
}

// confirmBinds is called with s.mu held, with the binds that are about to
// be stored: all of them, before the first.
func (s *Service) confirmBinds(ctx context.Context, t Tenant, reqs []associateKeypairRequest) error {
	w := authz.Where(ctx, t.Region, t.ProjectID)
	var on []string
	var entries []approval.Target
	for _, req := range reqs {
		urn := KeyPairURN(w.Region, w.AccountID, req.KeypairName)
		if slices.Contains(on, urn) {
			continue
		}
		on = append(on, urn)
		found, err := s.bindEntries(ctx, w, req.KeypairName, serversFor(reqs, req.KeypairName), urn)
		if err != nil {
			return err
		}
		entries = append(entries, found...)
	}
	if len(on) == 0 {
		return nil
	}
	return approval.Confirm(ctx, actionBind, on, entries)
}
