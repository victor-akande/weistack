package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/victor-akande/weistack/internal/backup"
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/store"
)

type backupOutput struct {
	File    string `json:"file"`
	DataDir string `json:"data_dir"`
	From    string `json:"from"`
}

type restoreOutput struct {
	DataDir  string `json:"data_dir"`
	MadeBy   string `json:"made_by"`
	MadeAt   string `json:"made_at"`
	VaultKey bool   `json:"vault_key"`
	// AuditLastSeq is the newest audit event the archive's manifest
	// names; 0 for archives made before v0.5.
	AuditLastSeq uint64 `json:"audit_last_seq"`
}

// backupCommand archives the data directory: weistack backup [FILE]
// [flags], FILE "-" for stdout. A data directory no WeiStack has open is
// read directly; one in use is archived by the WeiStack running on it,
// through its admin API.
func backupCommand(ctx context.Context, env Env) error {
	cfg, rest, help, err := loadConfigArgs(env.Args[1:], env)
	if help {
		return nil
	}
	if err != nil {
		return err
	}
	if len(rest) > 1 {
		return usageError(fmt.Errorf("usage: weistack backup [FILE] [flags]; unexpected argument %q", rest[1]))
	}
	var file string
	if len(rest) == 1 {
		file = rest[0]
	}
	if file == "-" && cfg.Output == config.OutputJSON {
		return usageError(errors.New("backup: cannot write archive to stdout (-) with -output json"))
	}
	if file == "" {
		file = "weistack-backup-" + time.Now().UTC().Format("20060102T150405Z") + ".tar.gz"
	}
	db := filepath.Join(cfg.DataDir, databaseFile)
	if _, err := os.Stat(db); err != nil {
		return dataError(fmt.Errorf("backup: no WeiStack data in %s (-data-dir): %w", cfg.DataDir, err))
	}

	from := "directory"
	write := func(w io.Writer) error {
		snapshot := func(fn func(store.Snapshot) error) error { return store.SnapshotFile(db, fn) }
		lastSeq, err := audit.LastSeqIn(filepath.Join(cfg.DataDir, auditDir))
		if err != nil {
			return fmt.Errorf("backup: the audit log: %w", err)
		}
		_, err = backup.Write(w, backupSource(cfg, snapshot, lastSeq))
		return err
	}
	if err := probeOffline(db); errors.Is(err, store.ErrInUse) {
		from = "server"
		if cfg.Output != config.OutputJSON {
			fmt.Fprintf(env.Stderr, "%s is in use; asking the WeiStack on port %d for the backup\n", db, cfg.Port)
		}
		write = func(w io.Writer) error { return backupFromServer(ctx, cfg, env, w) }
	} else if err != nil {
		return dataError(err)
	}

	if file == "-" {
		return dataError(write(env.Stdout))
	}
	if err := writeArchive(file, write); err != nil {
		return dataError(fmt.Errorf("backup: %w", err))
	}
	if cfg.Output == config.OutputJSON {
		return writeJSON(env.Stdout, backupOutput{
			File:    file,
			DataDir: cfg.DataDir,
			From:    from,
		})
	}
	fmt.Fprintf(env.Stderr, "backed up %s to %s\n", cfg.DataDir, file)
	return nil
}

// probeOffline reports store.ErrInUse when a process has db open.
func probeOffline(db string) error {
	return store.SnapshotFile(db, func(store.Snapshot) error { return nil })
}

func backupFromServer(ctx context.Context, cfg config.Config, env Env, w io.Writer) error {
	res, err := adminRequest(ctx, cfg, env, http.MethodGet, adminPrefixPath+"/backup", "")
	if err != nil {
		return fmt.Errorf("backup: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		out, _ := io.ReadAll(io.LimitReader(res.Body, 1<<16))
		return apiError(res.StatusCode, out, res.Header.Get(apierr.HintHeader),
			fmt.Errorf("backup: the WeiStack on port %d answered %s: %s", cfg.Port, res.Status, bytes.TrimSpace(out)))
	}
	_, err = io.Copy(w, res.Body)
	return err
}

// restoreCommand unpacks an archive into the data directory, which must
// be missing or empty: weistack restore FILE [flags].
func restoreCommand(env Env) error {
	cfg, rest, help, err := loadConfigArgs(env.Args[1:], env)
	if help {
		return nil
	}
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return usageError(errors.New("usage: weistack restore FILE [flags]; the data goes to -data-dir, which must be missing or empty"))
	}
	file := rest[0]
	var r io.Reader = os.Stdin
	if file != "-" {
		f, err := os.Open(file) //nolint:gosec // the operator's archive
		if err != nil {
			return dataError(fmt.Errorf("restore: %w", err))
		}
		defer func() { _ = f.Close() }()
		r = f
	}
	m, err := backup.Restore(r, cfg.DataDir, store.FormatVersion)
	if err != nil {
		return dataError(err)
	}
	archive := filepath.Base(file)
	if file == "-" {
		archive = "stdin"
	}
	if err := markRestored(cfg.DataDir, restoredMark{Archive: archive, AuditLastSeq: m.AuditLastSeq, Time: time.Now().UTC()}); err != nil {
		return dataError(fmt.Errorf("restore: marking the restore for the audit log: %w", err))
	}
	if cfg.Output == config.OutputJSON {
		return writeJSON(env.Stdout, restoreOutput{
			DataDir:  cfg.DataDir,
			MadeBy:   m.Version,
			MadeAt:   m.Created.UTC().Format(time.RFC3339),
			VaultKey: m.VaultKey,
			// Add-only: older scripts ignore it.
			AuditLastSeq: m.AuditLastSeq,
		})
	}
	fmt.Fprintf(env.Stderr, "restored a backup made by WeiStack %s on %s into %s; start WeiStack with -persist -data-dir %s\n",
		m.Version, m.Created.Format(time.RFC3339), cfg.DataDir, cfg.DataDir)
	if !m.VaultKey {
		fmt.Fprintln(env.Stderr, "the backup holds no vault key: it was kept apart (-vault-key-file); start WeiStack with that same key file")
	}
	return nil
}
