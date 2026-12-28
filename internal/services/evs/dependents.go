package evs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/budget"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

// The actions that delete a disk or a snapshot, make a disk, and attach
// one to a server.
const (
	actionDeleteVolume   = "evs:volumes:delete"
	actionDeleteSnapshot = "evs:snapshots:delete"
	actionCreateVolume   = "evs:volumes:create"
	actionAttachVolume   = "ecs:cloudServers:attach"
)

// ApprovalListers implements approval.DependentLister.
func (s *Service) ApprovalListers() map[string]approval.Lister {
	return map[string]approval.Lister{
		actionDeleteVolume: s.listVolumeDelete,
		actionCreateVolume: s.listVolumeCreate,
	}
}

// listVolumeDelete lists the snapshots that go with a disk.
func (s *Service) listVolumeDelete(ctx context.Context, w approval.Where, _ approval.Request, t approval.Target) ([]approval.Target, error) {
	u, _ := authz.ParseURN(t.URN)
	snaps, err := s.snapshotsOf(ctx, Tenant{Region: w.Region, ProjectID: w.ProjectID}, u.Path)
	return approval.Listed(t, snapshotEntries(w, snaps, t.URN)), err
}

// listVolumeCreate lists what goes with a new disk. A body that the handler cannot read makes nothing.
func (s *Service) listVolumeCreate(ctx context.Context, w approval.Where, r approval.Request, t approval.Target) ([]approval.Target, error) {
	var body createVolumeRequestBody
	if !reads(r.Body, &body) {
		return []approval.Target{{Action: actionAttachVolume, Of: t.URN}}, nil // cannot be approved
	}
	entries, err := s.createEntries(ctx, w, &body, t.URN)
	return approval.Listed(t, entries), err
}

// reads decodes a body as the handler does. The handler refuses one that
// it cannot read.
func reads(body []byte, dst any) bool {
	return json.NewDecoder(bytes.NewReader(body)).Decode(dst) == nil
}

// createEntries have the server that a new disk goes to, if any, and the
// KMS key that the call makes, if it does.
func (s *Service) createEntries(ctx context.Context, w approval.Where, body *createVolumeRequestBody, of string) ([]approval.Target, error) {
	var out []approval.Target
	if srv := s.getServers(); body.ServerID != "" && srv != nil {
		out = append(out, approval.Target{
			Action: actionAttachVolume, URN: srv.ServerURN(w.Region, w.AccountID, body.ServerID), Of: of, Effect: approval.EffectAttached,
		})
	}
	if body.Volume == nil {
		return out, nil
	}
	makes, err := s.makesKey(ctx, Tenant{Region: w.Region, ProjectID: w.ProjectID}, body.Volume.Metadata)
	if makes {
		out = append(out, approval.Target{
			Of: of, Effect: approval.EffectCreated, Hash: approval.HashOf("evs/default"), Name: "KMS key evs/default, for encrypted disks",
		})
	}
	return out, err
}

func (s *Service) snapshotsOf(ctx context.Context, t Tenant, volumeID string) ([]snapshot, error) {
	return s.snapshots(t).List(ctx, func(sn snapshot) bool { return sn.VolumeID == volumeID })
}

func snapshotEntries(w approval.Where, snaps []snapshot, of string) []approval.Target {
	out := make([]approval.Target, 0, len(snaps))
	for _, sn := range snaps {
		out = append(out, approval.Target{
			Action: actionDeleteSnapshot, URN: SnapshotURN(w.Region, w.AccountID, sn.ID), Of: of, Effect: approval.EffectDeleted,
		})
	}
	return out
}

// ServerSet has the disks that a server's delete deletes. The others are
// only detached.
type ServerSet struct {
	gone      []volume
	snapshots []snapshot // of those
}

// Volumes are the IDs of the disks that go.
func (g ServerSet) Volumes() []string {
	ids := make([]string, len(g.gone))
	for i, v := range g.gone {
		ids[i] = v.ID
	}
	return ids
}

// Snapshots are the IDs of the snapshots that go with them.
func (g ServerSet) Snapshots() []string {
	ids := make([]string, len(g.snapshots))
	for i, sn := range g.snapshots {
		ids[i] = sn.ID
	}
	return ids
}

// Entries are the set for a person who approves the call on the target of.
func (g ServerSet) Entries(w approval.Where, of string) []approval.Target {
	out := make([]approval.Target, 0, len(g.gone)+len(g.snapshots))
	for _, v := range g.gone {
		out = append(out, approval.Target{
			Action: actionDeleteVolume, URN: VolumeURN(w.Region, w.AccountID, v.ID), Of: of, Effect: approval.EffectDeleted,
		})
	}
	return append(out, snapshotEntries(w, g.snapshots, of)...)
}

// SetOfServer works out what deleting a server does to its disks now. with
// are all servers that the same call deletes: a disk that only they share
// goes with the last of them. It takes no lock, as listers must not.
func (s *Service) SetOfServer(ctx context.Context, t Tenant, serverID string, with []string, deleteVolumes bool) (ServerSet, error) {
	vols, err := s.volumes(t).List(ctx, func(v volume) bool { return v.goesWith(serverID, deleteVolumes) })
	if err != nil {
		return ServerSet{}, err
	}
	var g ServerSet
	for _, v := range vols {
		if slices.ContainsFunc(v.Attachments, func(a attachment) bool { return a.ServerID != serverID && !slices.Contains(with, a.ServerID) }) {
			continue
		}
		snaps, err := s.snapshotsOf(ctx, t, v.ID)
		if err != nil {
			return ServerSet{}, err
		}
		g.gone, g.snapshots = append(g.gone, v), append(g.snapshots, snaps...)
	}
	return g, nil
}

// pendingFor reports whether the disk is being attached to, or detached
// from, a server.
func (v volume) pendingFor(serverID string) bool {
	return v.Pending != nil && v.Pending.ServerID == serverID && (v.Pending.Op == "attach" || v.Pending.Op == "detach")
}

// goesWith reports whether the disk is a server's to delete: its system
// disk, or a data disk that the request or its own setting says to delete.
func (v volume) goesWith(serverID string, deleteVolumes bool) bool {
	i := slices.IndexFunc(v.Attachments, func(a attachment) bool { return a.ServerID == serverID })
	if i < 0 || v.pendingFor(serverID) {
		return false
	}
	return v.Attachments[i].BootIndex == 0 || deleteVolumes || v.Attachments[i].DeleteOnTermination
}

// Pinned are the disks and snapshots that a server's delete was accepted
// with. It deletes nothing else.
type Pinned struct{ Volumes, Snapshots []string }

// allows reports whether the disk and all its snapshots are in p. Nil, for
// a delete that was accepted before there were such sets, allows any.
func (s *Service) allows(ctx context.Context, t Tenant, p *Pinned, volumeID string) (bool, error) {
	if p == nil {
		return true, nil
	}
	if !slices.Contains(p.Volumes, volumeID) {
		return false, nil
	}
	snaps, err := s.snapshotsOf(ctx, t, volumeID)
	return err == nil && !slices.ContainsFunc(snaps, func(sn snapshot) bool { return !slices.Contains(p.Snapshots, sn.ID) }), err
}

// deleteVolume starts deleting a disk, and returns the job. A disk that is
// being deleted takes no new snapshots, so the ones confirmed here are the
// ones that go.
func (s *Service) deleteVolume(ctx context.Context, t Tenant, id string) (job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	v, err := s.volumes(t).Get(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return job{}, errVolumeNotFound
	}
	if err != nil {
		return job{}, err
	}
	if !canDeleteVolume(v) {
		return job{}, errDeleteInvalidStatus
	}
	snaps, err := s.snapshotsOf(ctx, t, id)
	if err != nil {
		return job{}, err
	}
	w := authz.Where(ctx, t.Region, t.ProjectID)
	urn := VolumeURN(w.Region, w.AccountID, id)
	if err := approval.Confirm(ctx, actionDeleteVolume, []string{urn}, snapshotEntries(w, snaps, urn)); err != nil {
		return job{}, err
	}
	j, err := s.newVolumeJob(budget.Unlimited(ctx), t, jobTypeDeleteVolume, v)
	if err != nil {
		return job{}, err
	}
	now := s.now().UTC().Format(volumeTimeLayout)
	_, err = s.volumes(t).Update(ctx, id, func(cur *volume) error {
		cur.Status = statusDeleting
		cur.Pending = &pending{Op: "delete", JobID: j.JobID}
		cur.UpdatedAt = now
		return nil
	})
	if err != nil {
		rctx, cancel := reqctx.Rollback(ctx)
		defer cancel()
		if derr := s.jobs(t).Delete(rctx, j.JobID); derr != nil && !errors.Is(derr, store.ErrNotFound) {
			s.log.ErrorContext(rctx, "rolling back delete volume job failed", "volume_id", id, "job_id", j.JobID, "error", derr)
		}
		return job{}, err
	}
	return j, nil
}
