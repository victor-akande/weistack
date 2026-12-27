package kps

import (
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"golang.org/x/crypto/ssh"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/cmk"
	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/store"
)

const (
	vaultPrivateKeyLabel = "weistack:kps:private-key"
	maxBatchKeypairs     = 10
	maxSealedDataKeyLen  = 1 << 20
)

func verifyKeyPairMatch(pubKeyStr, privPEM string) error {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pubKeyStr))
	if err != nil {
		return errParam
	}
	signer, err := ssh.ParsePrivateKey([]byte(privPEM))
	if err != nil {
		return errKeyMismatch
	}
	if !bytes.Equal(signer.PublicKey().Marshal(), pub.Marshal()) {
		return errKeyMismatch
	}
	return nil
}

func kmsKeyResource(urn string) authz.Resource {
	region, rest, _ := strings.Cut(urn, ":")
	account, id, _ := strings.Cut(rest, ":key/")
	return authz.Resource{URN: "kms:" + region + ":" + account + ":KeyId:" + id}
}

func (s *Service) resolveKMSKeyID(ctx context.Context, t Tenant, enc *encryptionWire) (string, error) {
	switch {
	case enc.KMSKeyID != "":
		return enc.KMSKeyID, nil
	case enc.KMSKeyName == "kps/default":
		return "", nil
	default:
		resolved, err := s.keys.ResolveAlias(ctx, t.Region, enc.KMSKeyName)
		if err != nil {
			return "", errEncryptFailed
		}
		return resolved, nil
	}
}

// kmsChecked carries the KMS permissions already verified in a call's
// combined authz.CheckAll so sealPrivateKey does not ask a second time unless
// the key actually used differs from what was checked.
type kmsChecked struct {
	keyID    string
	hasKeyID bool
	keyURNs  map[string]bool
	list     bool
}

func (s *Service) resolveKMSCreateAuthz(ctx context.Context, t Tenant, enc *encryptionWire) (keyID, resolvedURN string, ok bool, err error) {
	if enc == nil || enc.Type != "kms" {
		return "", "", false, nil
	}
	if enc.KMSKeyID == "" && enc.KMSKeyName == "" {
		return "", "", false, errParam
	}
	if s.keys == nil {
		return "", "", false, errEncryptFailed
	}
	keyID, err = s.resolveKMSKeyID(ctx, t, enc)
	if err != nil {
		return "", "", false, err
	}
	resolver, hasResolver := s.keys.(cmk.Resolver)
	if !hasResolver {
		return keyID, "", false, nil
	}
	resolvedURN, err = resolver.Resolve(ctx, t.Region, keyID, "kps")
	if err != nil {
		return "", "", false, errEncryptFailed
	}
	return keyID, resolvedURN, true, nil
}

func (s *Service) sealPrivateKey(ctx context.Context, r *http.Request, t Tenant, kp *Keypair, privatePEM string, enc *encryptionWire, checked kmsChecked) error {
	if enc == nil {
		return errParam
	}
	encType := enc.Type
	if encType == "" {
		encType = "default"
	}
	switch encType {
	case "default":
		sealed, err := s.vault.Seal(privatePEM, vaultPrivateKeyLabel)
		if err != nil {
			return errEncryptFailed
		}
		kp.Protection = "default"
		kp.KMSKeyID = ""
		kp.SealedKey = sealed
		return nil
	case "kms":
		if enc.KMSKeyID == "" && enc.KMSKeyName == "" {
			return errParam
		}
		if s.keys == nil {
			return errEncryptFailed
		}
		keyID := checked.keyID
		if !checked.hasKeyID {
			var err error
			keyID, err = s.resolveKMSKeyID(ctx, t, enc)
			if err != nil {
				return err
			}
		}
		checkedURNs := checked.keyURNs
		checkedList := checked.list
		if r != nil {
			if resolver, ok := s.keys.(cmk.Resolver); ok {
				resolved, resolveErr := resolver.Resolve(ctx, t.Region, keyID, "kps")
				if resolveErr != nil {
					return errEncryptFailed
				}
				if !checkedURNs[resolved] {
					if err := authz.CheckDependency(r, "kms", "kms:cmk:createDataKey", authz.Resource{URN: resolved}); err != nil {
						return err
					}
					if checkedURNs == nil {
						checkedURNs = map[string]bool{}
					}
					checkedURNs[resolved] = true
				}
			}
		}
		dk, err := s.keys.NewDataKey(ctx, t.Region, keyID, "kps")
		if err != nil {
			return errEncryptFailed
		}
		defer clear(dk.Plain)

		if r != nil {
			actualRes := kmsKeyResource(dk.KeyURN)
			if !checkedURNs[actualRes.URN] {
				if err := authz.CheckDependency(r, "kms", "kms:cmk:createDataKey", actualRes); err != nil {
					return err
				}
			}
			if !checkedList {
				if err := authz.CheckDependency(r, "kms", "kms:cmk:list"); err != nil {
					return err
				}
			}
		}

		if len(dk.Sealed) == 0 || len(dk.Sealed) > maxSealedDataKeyLen {
			return errEncryptFailed
		}
		gcmPayload, err := encryptAESGCM(dk.Plain, []byte(privatePEM), []byte(vaultPrivateKeyLabel))
		if err != nil {
			return errEncryptFailed
		}
		packed := make([]byte, 4+len(dk.Sealed)+len(gcmPayload))
		binary.BigEndian.PutUint32(packed[:4], uint32(len(dk.Sealed))) //nolint:gosec // length bounded by maxSealedDataKeyLen
		copy(packed[4:], dk.Sealed)
		copy(packed[4+len(dk.Sealed):], gcmPayload)

		kp.Protection = "kms"
		kp.KMSKeyID = dk.KeyID
		kp.SealedKey = packed
		return nil
	default:
		return errParam
	}
}

func (s *Service) openPrivateKey(ctx context.Context, r *http.Request, t Tenant, kp Keypair, checkedKeyURNs map[string]bool) (string, error) {
	if len(kp.SealedKey) == 0 {
		return "", errNoPrivateKey
	}
	switch kp.Protection {
	case "default":
		plain, err := s.vault.Open(kp.SealedKey, vaultPrivateKeyLabel)
		if err != nil {
			return "", errEncryptFailed
		}
		return plain, nil
	case "kms":
		if s.keys == nil {
			return "", errEncryptFailed
		}
		if r != nil {
			res := authz.Resource{URN: "kms:" + t.Region + ":" + s.accountID(ctx) + ":KeyId:" + kp.KMSKeyID}
			if !checkedKeyURNs[res.URN] {
				if err := authz.CheckDependency(r, "kms", "kms:cmk:decryptDataKey", res); err != nil {
					return "", err
				}
			}
		}
		if len(kp.SealedKey) < 4 {
			return "", errEncryptFailed
		}
		dkLen := int(binary.BigEndian.Uint32(kp.SealedKey[:4]))
		if dkLen <= 0 || len(kp.SealedKey)-4 < dkLen {
			return "", errEncryptFailed
		}
		dkSealed := kp.SealedKey[4 : 4+dkLen]
		gcmPayload := kp.SealedKey[4+dkLen:]

		plainKey, err := s.keys.OpenDataKey(ctx, t.Region, dkSealed)
		if err != nil {
			return "", errEncryptFailed
		}
		defer clear(plainKey)

		plain, err := decryptAESGCM(plainKey, gcmPayload, []byte(vaultPrivateKeyLabel))
		if err != nil {
			return "", errEncryptFailed
		}
		return string(plain), nil
	default:
		return "", errNoPrivateKey
	}
}

func encryptAESGCM(key, plaintext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, plaintext, aad), nil
}

func decryptAESGCM(key, payload, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	n := aead.NonceSize()
	if len(payload) < n {
		return nil, errors.New("kps: truncated ciphertext")
	}
	return aead.Open(nil, payload[:n], payload[n:], aad)
}

func (s *Service) handleImportPrivateKey(w http.ResponseWriter, r *http.Request, t Tenant) error {
	var req importPrivateKeyRequest
	if err := httpx.DecodeJSON(r, &req); err != nil || req.Keypair == nil {
		return cmp.Or(checkKeypairs(r, "kps:SSHKeyPair:importPrivateKey"), error(errParam))
	}
	reportKeypair(r, req.Keypair.Name)

	ctx := r.Context()
	items := []authz.Item{keypairAuthItem("kps:SSHKeyPair:importPrivateKey", req.Keypair.Name)}
	var (
		kp      Keypair
		checked kmsChecked
		invalid error
	)
	if req.Keypair.Name == "" ||
		req.Keypair.KeyProtection == nil ||
		req.Keypair.KeyProtection.PrivateKey == "" ||
		req.Keypair.KeyProtection.Encryption == nil {
		invalid = errParam
	}
	if invalid == nil {
		var err error
		kp, err = s.getKeypair(ctx, t, req.Keypair.Name)
		if err != nil {
			invalid = err
		}
	}
	if invalid == nil {
		if err := verifyKeyPairMatch(kp.PublicKey, req.Keypair.KeyProtection.PrivateKey); err != nil {
			invalid = err
		}
	}
	if invalid == nil && req.Keypair.KeyProtection.Encryption.Type == "kms" {
		keyID, resolvedURN, ok, err := s.resolveKMSCreateAuthz(ctx, t, req.Keypair.KeyProtection.Encryption)
		if err != nil {
			invalid = err
		} else if ok {
			items = append(items,
				authz.Item{Action: "kms:cmk:createDataKey", Service: "kms", Resources: []authz.Resource{{URN: resolvedURN}}},
				authz.Item{Action: "kms:cmk:list", Service: "kms"},
			)
			checked = kmsChecked{
				keyID:    keyID,
				hasKeyID: true,
				keyURNs:  map[string]bool{resolvedURN: true},
				list:     true,
			}
		}
	}
	if err := authz.CheckAll(r, items...); err != nil {
		return err
	}
	if invalid != nil {
		return invalid
	}

	next := kp
	if err := s.sealPrivateKey(ctx, r, t, &next, req.Keypair.KeyProtection.PrivateKey, req.Keypair.KeyProtection.Encryption, checked); err != nil {
		return err
	}

	now := s.clock().UTC().UnixMilli()
	_, err := s.keypairs(t).Update(ctx, kp.Name, func(cur *Keypair) error {
		if !s.isVisible(ctx, *cur) {
			return errNotFound
		}
		cur.Protection = next.Protection
		cur.KMSKeyID = next.KMSKeyID
		cur.SealedKey = next.SealedKey
		cur.UpdatedAt = now
		return nil
	})
	if errors.Is(err, store.ErrNotFound) {
		return errNotFound
	}
	if err != nil {
		return err
	}

	return httpx.WriteJSON(w, http.StatusOK, importPrivateKeyResponse{
		Keypair: importPrivateKeyAction{Name: kp.Name},
	})
}

func (s *Service) handleExportPrivateKey(w http.ResponseWriter, r *http.Request, t Tenant) error {
	var req exportPrivateKeyRequest
	if err := httpx.DecodeJSON(r, &req); err != nil || req.Keypair == nil || req.Keypair.Name == "" {
		return cmp.Or(checkKeypairs(r, "kps:SSHKeyPair:exportPrivateKey"), error(errParam))
	}
	reportKeypair(r, req.Keypair.Name)

	ctx := r.Context()
	items := []authz.Item{keypairAuthItem("kps:SSHKeyPair:exportPrivateKey", req.Keypair.Name)}
	kp, lookupErr := s.getKeypair(ctx, t, req.Keypair.Name)
	var checkedKeys map[string]bool
	if lookupErr == nil && len(kp.SealedKey) > 0 && kp.Protection == "kms" && s.keys != nil {
		keyURN := "kms:" + t.Region + ":" + s.accountID(ctx) + ":KeyId:" + kp.KMSKeyID
		items = append(items, authz.Item{Action: "kms:cmk:decryptDataKey", Service: "kms", Resources: []authz.Resource{{URN: keyURN}}})
		checkedKeys = map[string]bool{keyURN: true}
	}
	if err := authz.CheckAll(r, items...); err != nil {
		return err
	}
	if lookupErr != nil {
		return lookupErr
	}

	privPEM, err := s.openPrivateKey(ctx, r, t, kp, checkedKeys)
	if err != nil {
		return err
	}

	return httpx.WriteJSON(w, http.StatusOK, exportPrivateKeyResponse{
		Keypair: exportPrivateKeyResp{
			Name:       kp.Name,
			PrivateKey: privPEM,
		},
	})
}

func (s *Service) handleClearPrivateKey(w http.ResponseWriter, r *http.Request, t Tenant) error {
	name := chi.URLParam(r, "keypair_name")
	ctx := r.Context()
	kp, err := s.getKeypair(ctx, t, name)
	if err != nil {
		return err
	}

	now := s.clock().UTC().UnixMilli()
	_, err = s.keypairs(t).Update(ctx, kp.Name, func(cur *Keypair) error {
		if !s.isVisible(ctx, *cur) {
			return errNotFound
		}
		cur.Protection = ""
		cur.KMSKeyID = ""
		cur.SealedKey = nil
		cur.UpdatedAt = now
		return nil
	})
	if errors.Is(err, store.ErrNotFound) {
		return errNotFound
	}
	if err != nil {
		return err
	}

	w.WriteHeader(http.StatusOK)
	return nil
}

func formatFailedReason(err error) string {
	ae := apierr.From(err)
	raw, encErr := json.Marshal(struct {
		ErrorCode string `json:"error_code"`
		ErrorMsg  string `json:"error_msg"`
	}{
		ErrorCode: ae.Code,
		ErrorMsg:  ae.Message,
	})
	if encErr != nil {
		return `{"error_code":"KPS.0002","error_msg":"parameter error."}`
	}
	return string(raw)
}

func (s *Service) handleBatchImportKeypair(w http.ResponseWriter, r *http.Request, t Tenant) error {
	var items []createKeypairRequest
	if err := httpx.DecodeJSON(r, &items); err != nil || len(items) == 0 || len(items) > maxBatchKeypairs {
		return cmp.Or(checkKeypairs(r, "kps:SSHKeyPair:create"), error(errParam))
	}
	names := make([]string, len(items))
	for i, item := range items {
		if item.Keypair != nil {
			names[i] = item.Keypair.Name
		}
	}

	ctx := r.Context()
	authItems := []authz.Item{keypairAuthItem("kps:SSHKeyPair:create", names...)}
	itemKeyIDs := make([]string, len(items))
	itemHasKeyID := make([]bool, len(items))
	checkedURNs := map[string]bool{}
	needList := false
	for i, item := range items {
		if item.Keypair == nil || item.Keypair.KeyProtection == nil || item.Keypair.KeyProtection.Encryption == nil {
			continue
		}
		enc := item.Keypair.KeyProtection.Encryption
		if enc.Type != "kms" || (enc.KMSKeyID == "" && enc.KMSKeyName == "") {
			continue
		}
		keyID, resolvedURN, ok, err := s.resolveKMSCreateAuthz(ctx, t, enc)
		if err != nil || !ok {
			continue
		}
		itemKeyIDs[i] = keyID
		itemHasKeyID[i] = true
		if !checkedURNs[resolvedURN] {
			checkedURNs[resolvedURN] = true
			authItems = append(authItems, authz.Item{Action: "kms:cmk:createDataKey", Service: "kms", Resources: []authz.Resource{{URN: resolvedURN}}})
		}
		needList = true
	}
	if needList {
		authItems = append(authItems, authz.Item{Action: "kms:cmk:list", Service: "kms"})
	}
	if err := authz.CheckAll(r, authItems...); err != nil {
		return err
	}

	resp := batchImportResponse{
		FailedKeypairs:    []failedKeypairWire{},
		SucceededKeypairs: []createKeypairResponse{},
	}

	for i, item := range items {
		if item.Keypair == nil {
			resp.FailedKeypairs = append(resp.FailedKeypairs, failedKeypairWire{
				KeypairName:  "",
				FailedReason: formatFailedReason(errParam),
			})
			continue
		}
		var checked kmsChecked
		if itemHasKeyID[i] {
			checked = kmsChecked{
				keyID:    itemKeyIDs[i],
				hasKeyID: true,
				keyURNs:  checkedURNs,
				list:     needList,
			}
		}
		kp, privKey, err := s.createKeypair(ctx, r, t, *item.Keypair, checked)
		if err != nil {
			if apierr.From(err).Status == http.StatusForbidden {
				return err
			}
			resp.FailedKeypairs = append(resp.FailedKeypairs, failedKeypairWire{
				KeypairName:  item.Keypair.Name,
				FailedReason: formatFailedReason(err),
			})
			continue
		}
		resp.SucceededKeypairs = append(resp.SucceededKeypairs, createKeypairResponse{
			Keypair: createKeypairResp{
				Name:        kp.Name,
				Type:        kp.Type,
				PublicKey:   kp.PublicKey,
				PrivateKey:  privKey,
				Fingerprint: kp.Fingerprint,
				UserID:      kp.UserID,
			},
		})
	}

	return httpx.WriteJSON(w, http.StatusOK, resp)
}

func (s *Service) handleBatchExportPrivateKey(w http.ResponseWriter, r *http.Request, t Tenant) error {
	var items []batchExportItem
	if err := httpx.DecodeJSON(r, &items); err != nil || len(items) == 0 || len(items) > maxBatchKeypairs {
		return cmp.Or(checkKeypairs(r, "kps:SSHKeyPair:exportPrivateKey"), error(errParam))
	}
	names := make([]string, len(items))
	for i, item := range items {
		if item.Keypair != nil {
			names[i] = item.Keypair.Name
		}
	}

	ctx := r.Context()
	authItems := []authz.Item{keypairAuthItem("kps:SSHKeyPair:exportPrivateKey", names...)}
	loaded := make([]Keypair, 0, len(items))
	checkedKeys := map[string]bool{}
	var invalid error
	for _, item := range items {
		if item.Keypair == nil || item.Keypair.Name == "" {
			invalid = errParam
			break
		}
		kp, err := s.getKeypair(ctx, t, item.Keypair.Name)
		if err != nil {
			invalid = err
			break
		}
		if len(kp.SealedKey) == 0 {
			invalid = errNoPrivateKey
			break
		}
		if kp.Protection == "kms" && s.keys != nil {
			keyURN := "kms:" + t.Region + ":" + s.accountID(ctx) + ":KeyId:" + kp.KMSKeyID
			if !checkedKeys[keyURN] {
				checkedKeys[keyURN] = true
				authItems = append(authItems, authz.Item{Action: "kms:cmk:decryptDataKey", Service: "kms", Resources: []authz.Resource{{URN: keyURN}}})
			}
		}
		loaded = append(loaded, kp)
	}
	if err := authz.CheckAll(r, authItems...); err != nil {
		return err
	}
	if invalid != nil {
		return invalid
	}

	type exportedEntry struct {
		name string
		pem  string
	}
	entries := make([]exportedEntry, 0, len(loaded))
	seen := make(map[string]struct{}, len(loaded))
	for _, kp := range loaded {
		privPEM, err := s.openPrivateKey(ctx, r, t, kp, checkedKeys)
		if err != nil {
			return err
		}
		if _, dup := seen[kp.Name]; dup {
			continue
		}
		seen[kp.Name] = struct{}{}
		entries = append(entries, exportedEntry{name: kp.Name, pem: privPEM})
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, entry := range entries {
		fw, err := zw.Create(entry.name + ".pem")
		if err != nil {
			return fmt.Errorf("creating zip entry: %w", err)
		}
		if _, err := io.WriteString(fw, entry.pem); err != nil {
			return fmt.Errorf("writing zip entry: %w", err)
		}
	}
	if err := zw.Close(); err != nil {
		return fmt.Errorf("closing zip archive: %w", err)
	}

	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="keypairs.zip"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
	return nil
}
