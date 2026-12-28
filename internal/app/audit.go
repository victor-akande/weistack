package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/core/vault"
)

const (
	// auditDir holds the audit log's segments, in the data directory.
	auditDir = "audit"
	// checkpointLabel derives the key that signs the log's checkpoints
	// from the vault key.
	checkpointLabel = "weistack:audit:checkpoint"
	// restoredFile, in auditDir, is left by weistack restore for the next
	// start to record audit.restored: restoring writes files only, and
	// the log is written by the WeiStack that owns it.
	restoredFile = "restored.json"
)

// openAudit opens the audit log: in the data directory with -persist,
// anchored in st, otherwise in a temporary directory removed at exit, as
// OBS bodies are. The returned function removes that directory, once the
// log is closed.
func openAudit(cfg config.Config, vlt *vault.Vault, st store.Store, log *slog.Logger, now func() time.Time) (*audit.Log, func(), error) {
	dir := filepath.Join(cfg.DataDir, auditDir)
	cleanup := func() {}
	var anchors audit.AnchorStore
	if cfg.Persist {
		anchors = storeAnchors{st}
	} else {
		tmp, err := os.MkdirTemp("", "weistack-audit-")
		if err != nil {
			return nil, nil, fmt.Errorf("creating a temporary directory for the audit log: %w", err)
		}
		dir, cleanup = filepath.Join(tmp, auditDir), func() { _ = os.RemoveAll(tmp) }
	}
	l, err := audit.Open(audit.Options{
		Dir:           dir,
		Sync:          cfg.AuditSync,
		Retention:     cfg.AuditRetention,
		CheckpointKey: vlt.Derive(checkpointLabel),
		Anchors:       anchors,
		AcceptLoss:    cfg.AuditAcceptLoss,
		Logger:        log,
		Now:           now,
	})
	if err != nil {
		cleanup()
		e := &exitError{kind: "data", code: exitData, err: fmt.Errorf("opening the audit log in %s: %w", dir, err)}
		var lost *audit.LossError
		switch {
		case errors.Is(err, audit.ErrNewerFormat):
			e.hint = "the audit log was written by a newer WeiStack: run that release, or restore a backup made by this one"
		case errors.As(err, &lost):
			e.hint = "the audit log was deleted, cut or rewritten since WeiStack last wrote it: restore it from a backup, " +
				"or start once with -audit-accept-loss to go on without it (the loss is recorded in the log)"
		}
		return nil, nil, e
	}
	return l, cleanup, nil
}

// anchorScope and anchorID address the audit log's anchor in the store.
var anchorScope = store.Scope{Region: store.Global, ProjectID: store.Global, Kind: "audit.anchor"}

const anchorID = "head"

// storeAnchors keeps the audit log's anchor in the state database.
type storeAnchors struct{ st store.Store }

func (s storeAnchors) LoadAnchor(ctx context.Context) (audit.Anchor, bool, error) {
	rec, err := s.st.Get(ctx, anchorScope, anchorID)
	if errors.Is(err, store.ErrNotFound) {
		return audit.Anchor{}, false, nil
	}
	if err != nil {
		return audit.Anchor{}, false, err
	}
	var a audit.Anchor
	if err := json.Unmarshal(rec.Data, &a); err != nil {
		return audit.Anchor{}, false, fmt.Errorf("the audit log's anchor: %w", err)
	}
	return a, true, nil
}

func (s storeAnchors) SaveAnchor(ctx context.Context, a audit.Anchor) error {
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	_, err = s.st.Put(ctx, anchorScope, anchorID, b)
	return err
}

// restoredMark is the contents of restoredFile.
type restoredMark struct {
	Archive      string    `json:"archive"`
	AuditLastSeq uint64    `json:"audit_last_seq"`
	Time         time.Time `json:"time"`
}

// markRestored leaves restoredFile in the restored data directory.
func markRestored(dataDir string, m restoredMark) error {
	dir := filepath.Join(dataDir, auditDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, restoredFile), append(b, '\n'), 0o600)
}

// recordRestored records audit.restored, as the next event after the
// restored chain, when weistack restore left its mark, then removes the
// mark. The event is on disk before the mark goes, so a crash between
// the two can only record it twice, never lose it.
func recordRestored(ctx context.Context, cfg config.Config, l *audit.Log) error {
	if !cfg.Persist {
		return nil
	}
	path := filepath.Join(cfg.DataDir, auditDir, restoredFile)
	m, err := readJSON[restoredMark](path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return dataError(fmt.Errorf("reading %s: %w", path, err))
	}
	e := audit.System("audit.restored", fmt.Sprintf("archive=%s audit_last_seq=%d", m.Archive, m.AuditLastSeq))
	e.Time = m.Time
	if err := l.Record(ctx, e); err != nil {
		return dataError(fmt.Errorf("recording the restore in the audit log: %w", err))
	}
	if err := l.Flush(ctx); err != nil {
		return dataError(fmt.Errorf("recording the restore in the audit log: %w", err))
	}
	if err := os.Remove(path); err != nil {
		return dataError(err)
	}
	return nil
}

// auditKey returns the checkpoint key of the data in cfg.DataDir, for
// commands that read the log offline. It reads the vault key as the
// server does (in the data directory, or -vault-key-file) and never
// creates one.
func auditKey(cfg config.Config) ([]byte, error) {
	path, err := vaultKeyPath(cfg)
	if err != nil {
		return nil, dataError(err)
	}
	k, err := readJSON[vaultKey](path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, &exitError{kind: "data", code: exitData,
			err:  fmt.Errorf("no vault key at %s, so the audit log's checkpoints cannot be checked", path),
			hint: "give the key the data was sealed with: -vault-key-file FILE, as WeiStack is started"}
	}
	if err != nil {
		return nil, dataError(fmt.Errorf("reading %s: %w", path, err))
	}
	if !k.valid() {
		return nil, dataError(fmt.Errorf("%s does not hold a valid key", path))
	}
	v, err := vault.New(k.Key)
	if err != nil {
		return nil, dataError(err)
	}
	return v.Derive(checkpointLabel), nil
}
