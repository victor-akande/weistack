package ecs

import (
	"context"
	"net/http"
	"slices"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/cmk"
)

// Condition keys on disk encryption (#195). Huawei lists no KMS action
// among the dependencies of createServers or attach (usermanual-permissions
// iam_11_0007): a policy restricts the key on the ECS action itself, with
// ecs:KmsKeyId (multivalued) and evs:Encrypted (api-ecs ecs_06_0032,
// usermanual-permissions iam_11_0013).

// diskKeys gathers the condition keys of the disks of one request.
type diskKeys struct{ encrypted, kmsKeyIDs []string }

// add records a disk, encrypted with keyID if that is not empty.
func (d *diskKeys) add(keyID string) {
	enc := "false"
	if keyID != "" {
		enc = "true"
		if !slices.Contains(d.kmsKeyIDs, keyID) {
			d.kmsKeyIDs = append(d.kmsKeyIDs, keyID)
		}
	}
	if !slices.Contains(d.encrypted, enc) {
		d.encrypted = append(d.encrypted, enc)
	}
}

func (d *diskKeys) keys() map[string][]string {
	keys := map[string][]string{"evs:Encrypted": d.encrypted}
	if len(d.kmsKeyIDs) > 0 {
		keys["ecs:KmsKeyId"] = d.kmsKeyIDs
	}
	return keys
}

// createDiskKeys are the keys of a server create: those of its system disk
// and of every data disk. It creates no default key. Over maxDataVolumes,
// the count is refused before any disk is made: it presents none.
func (s *Service) createDiskKeys(r *http.Request, t Tenant, opt *CreateServerOption) (map[string][]string, error) {
	if !authz.Enforced(r) || opt == nil || opt.RootVolume == nil || len(opt.DataVolumes) > maxDataVolumes {
		return nil, nil
	}
	var d diskKeys
	for _, m := range diskMetadata(*opt) {
		keyID := ""
		if m != nil && m.Encrypted == "1" {
			var err error
			if keyID, err = cmk.ConditionID(r.Context(), s.keys, t.Region, t.ProjectID, m.CMKID, "evs"); err != nil {
				return nil, err
			}
		}
		d.add(keyID)
	}
	return d.keys(), nil
}

// diskMetadata is that of the system disk, if there is one, and of every
// data disk.
func diskMetadata(opt CreateServerOption) []*VolumeMetadata {
	var out []*VolumeMetadata
	if opt.RootVolume != nil {
		out = append(out, opt.RootVolume.Metadata)
	}
	for _, dv := range opt.DataVolumes {
		out = append(out, dv.Metadata)
	}
	return out
}

// makesKey reports whether a server create makes the project's evs/default
// key: a disk is to be encrypted with it, and there is none.
func (s *Service) makesKey(ctx context.Context, t Tenant, opt CreateServerOption) (bool, error) {
	if s.keys == nil || !slices.ContainsFunc(diskMetadata(opt), func(m *VolumeMetadata) bool {
		return m != nil && m.Encrypted == "1" && m.CMKID == ""
	}) {
		return false, nil
	}
	id, err := cmk.ConditionID(ctx, s.keys, t.Region, t.ProjectID, "", "evs")
	return id == keyToMake, err
}

// checkAttach authorizes ecs:cloudServers:attach on the path's server,
// with the encryption of the volume the body names. A volume that does not
// exist presents no keys.
func (s *Service) checkAttach(r *http.Request, t Tenant, serverID string, opt *attachVolumeOption) error {
	req := authz.Request{Resources: []authz.Resource{{Type: "instance", Path: serverID}}}
	if authz.Enforced(r) && opt != nil && opt.VolumeID != "" {
		keyID, found, err := s.volumes.KeyOf(r.Context(), t.evs(), opt.VolumeID)
		if err != nil {
			return err
		}
		if found {
			var d diskKeys
			d.add(keyID)
			req.Keys = d.keys()
		}
	}
	return authz.CheckRequest(r, "ecs:cloudServers:attach", req)
}
