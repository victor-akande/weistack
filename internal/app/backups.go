package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/victor-akande/weistack/internal/backup"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/authority"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/server"
	"github.com/victor-akande/weistack/internal/services/obs"
	"github.com/victor-akande/weistack/internal/version"
)

const (
	// backupsDir keeps the archives taken before resets, in the data
	// directory.
	backupsDir = "backups"
	// resetBackupPrefix names those archives; resetBackupsKept are kept.
	resetBackupPrefix = "reset-"
	resetBackupsKept  = 3
)

// backupSource describes the data directory to archive, with the
// database copied by snapshot.
// The audit log's lock file is left out; its segments go in, and
// auditLastSeq is the newest event already on disk. The approval rules
// are left out too (authorityExcludes); approvalRules says that there are
// some.
func backupSource(cfg config.Config, snapshot func(func(store.Snapshot) error) error, auditLastSeq uint64, approvalRules bool) backup.Source {
	return backup.Source{
		Dir: cfg.DataDir, Database: databaseFile, Snapshot: snapshot, VaultKey: vaultKeyFile,
		Exclude:      append([]string{backupsDir, objectsDir + "/" + obs.TempDir, auditDir + "/" + audit.LockFile}, authorityExcludes(cfg)...),
		Version:      version.Version,
		AuditLastSeq: auditLastSeq, ApprovalRules: approvalRules, Named: objectBodies,
	}
}

// objectBodies returns the object bodies that a copied database names.
func objectBodies(s store.Snapshot) (backup.Named, error) {
	b, err := obs.BodiesIn(s.Records)
	return backup.Named{Under: objectsDir, Files: b.Files, Holds: obs.HoldsBodies, Remedy: obs.LostBodies, Partial: b.Unreadable > 0}, err
}

// imageTLSDir is where the container image keeps the TLS directory, in
// the data directory.
const imageTLSDir = "tls"

// authorityExcludes returns the authority's directory where it lies in
// the data directory, so that an old archive never brings back old
// approval rules. Its witness goes into the archive: what is restored
// from it does not start without a word that the rules are gone.
//
// The image's place is always left out: a backup made from outside the
// container may name the data directory only.
func authorityExcludes(cfg config.Config) []string {
	out := []string{imageTLSDir + "/" + authority.DirName}
	dir := tlsDir(cfg)
	if dir == "" {
		return out
	}
	add := func(data, tls string) {
		rel, err := filepath.Rel(data, filepath.Join(tls, authority.DirName))
		if err == nil && filepath.IsLocal(rel) {
			out = append(out, filepath.ToSlash(rel))
		}
	}
	data, derr := filepath.Abs(cfg.DataDir)
	tls, terr := filepath.Abs(dir)
	if derr != nil || terr != nil {
		return out
	}
	add(data, tls)
	// The same directories by their real names, if a link leads to them.
	if d, err := filepath.EvalSymlinks(data); err == nil {
		data = d
	}
	if d, err := filepath.EvalSymlinks(tls); err == nil {
		tls = d
	}
	add(data, tls)
	return out
}

// auditTrail is what a backup asks of the audit log.
type auditTrail interface {
	Flush(ctx context.Context) error
	LastSeq() uint64
	KeepSegments() (done func())
}

// dataBackups archives a running WeiStack's persisted data.
type dataBackups struct {
	cfg   config.Config
	db    *store.Bolt
	audit auditTrail
	// bodies are what the database names outside itself.
	bodies *obs.Service
	rules  *authority.Authority
	log    *slog.Logger
	now    func() time.Time
	// writing is held by Write, and resetting by BeforeReset. Each snapshot
	// that is open lets the database file grow, so there is one of each at
	// most. They are apart because Write lasts as long as its client likes.
	writing, resetting sync.Mutex
}

// Write implements server.Backups. A second backup is refused, not queued:
// the client of the first can stop reading.
func (b *dataBackups) Write(ctx context.Context, w io.Writer, allowMissing bool) error {
	if !b.writing.TryLock() {
		return server.ErrBackupRunning
	}
	defer b.writing.Unlock()
	m, err := b.write(ctx, w, allowMissing)
	if err == nil && m.MissingCount > 0 {
		b.log.WarnContext(ctx, "made a backup without the data that is missing", "count", m.MissingCount, "missing", m.MissingItems(false))
	}
	return err
}

// write flushes the audit log before the snapshot, so that the archive
// holds every event recorded before it and the manifest can say which.
// Until it returns, object bodies and segments of the audit log that go
// out of use stay on disk: the archive needs them.
func (b *dataBackups) write(ctx context.Context, w io.Writer, allowMissing bool) (backup.Manifest, error) {
	defer b.bodies.KeepBodies()()
	defer b.audit.KeepSegments()()
	if err := b.audit.Flush(ctx); err != nil {
		return backup.Manifest{}, fmt.Errorf("backup: flushing the audit log: %w", err)
	}
	rules, _, _ := b.rules.Current()
	src := backupSource(b.cfg, b.db.Snapshot, b.audit.LastSeq(), rules != nil)
	src.Now, src.AllowMissing = b.now, allowMissing
	return backup.Write(w, src)
}

// resetMissingShown is how many missing items the answer of a reset names.
const resetMissingShown = 10

// BeforeReset archives the data into the backups directory, keeping the
// newest few.
func (b *dataBackups) BeforeReset(ctx context.Context) (server.ResetBackup, error) {
	b.resetting.Lock() // another reset writes to this machine's disk, no client is waited for
	defer b.resetting.Unlock()
	dir := filepath.Join(b.cfg.DataDir, backupsDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return server.ResetBackup{}, err
	}
	path := filepath.Join(dir, resetBackupPrefix+b.now().UTC().Format("20060102T150405.000Z")+".tar.gz")
	var m backup.Manifest
	err := writeArchive(path, func(w io.Writer) (err error) {
		m, err = b.write(ctx, w, true)
		return err
	}, func(err error) {
		b.log.WarnContext(ctx, "the backup made before the reset may not survive a power loss yet", "error", err)
	})
	if err != nil {
		return server.ResetBackup{}, err
	}
	if err := backup.Prune(dir, resetBackupPrefix, resetBackupsKept); err != nil {
		b.log.WarnContext(ctx, "removing old reset backups", "error", err)
	}
	return server.ResetBackup{
		Path: path, MissingCount: m.MissingCount, Missing: m.Missing[:min(len(m.Missing), resetMissingShown)],
	}, nil
}

// writeArchive writes a file that appears complete or not at all. warn is
// told if it is there, and it is not known whether its name is on disk.
func writeArchive(path string, write func(io.Writer) error, warn func(error)) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".backup-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // harmless once renamed
	if err := write(tmp); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := errors.Join(tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		warn(err)
	}
	return nil
}

// checkDataDir refuses a data directory other users may write to: they
// could change WeiStack's data, or the vault key kept with it. Inside a
// container, where a mounted volume's mode is often widened to fit the
// container's user, it only warns. Windows has no such mode bits.
func checkDataDir(cfg config.Config, log *slog.Logger) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	info, err := os.Stat(cfg.DataDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil // created private
	}
	if err != nil {
		return fmt.Errorf("the data directory: %w", err)
	}
	if info.Mode().Perm()&0o022 == 0 {
		return nil
	}
	msg := fmt.Sprintf("the data directory %s can be written by other users (mode %04o): they could change WeiStack's data and its vault key", cfg.DataDir, info.Mode().Perm())
	fix := "chmod go-w " + cfg.DataDir
	if cfg.InContainer {
		log.Warn(msg, "fix", fix)
		return nil
	}
	return fmt.Errorf("%s; run %s", msg, fix)
}
