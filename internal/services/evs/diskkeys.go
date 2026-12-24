package evs

import (
	"errors"
	"net/http"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/cmk"
	"github.com/victor-akande/weistack/internal/core/store"
)

// createDiskKeys are the condition keys evs:Encrypted and evs:KmsKeyId of
// a volume create (#195). Huawei lists no KMS action among the
// dependencies of evs:volumes:create: a policy restricts the key on the
// EVS action itself (usermanual-permissions iam_11_0013). A volume made
// from a snapshot has its source's encryption (api-evs evs_04_2003). It
// creates no default key.
func (s *Service) createDiskKeys(r *http.Request, t Tenant, opt *createVolumeOption) (map[string][]string, error) {
	if !authz.Enforced(r) || opt == nil {
		return nil, nil
	}
	ctx, keyID := r.Context(), ""
	switch {
	case opt.Metadata[metaEncryptedKey] == "1":
		id, err := cmk.ConditionID(ctx, s.keys, t.Region, t.ProjectID, opt.Metadata[metaCMKIDKey], "evs")
		if err != nil {
			return nil, err
		}
		keyID = id
	case opt.SnapshotID != "":
		snap, err := s.snapshots(t).Get(ctx, opt.SnapshotID)
		if errors.Is(err, store.ErrNotFound) {
			break // refused once authorized
		}
		if err != nil {
			return nil, err
		}
		if keyID, err = s.snapshotKey(ctx, t, snap); err != nil {
			return nil, err
		}
	}
	if keyID == "" {
		return map[string][]string{"evs:Encrypted": {"false"}}, nil
	}
	return map[string][]string{"evs:Encrypted": {"true"}, "evs:KmsKeyId": {keyID}}, nil
}
