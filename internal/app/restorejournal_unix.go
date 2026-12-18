//go:build unix

package app

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

const (
	restoreJournalFile    = "restore.json"
	restoreLockFile       = "restore.lock"
	restoreJournalVersion = 1

	restorePhasePrepared = "prepared"
	restorePhaseSwapped  = "swapped"
	restorePhaseStarted  = "started"
	restorePhaseUndone   = "undone"
)

var (
	errRestoreLockBusy = errors.New("another restore is running")

	// Injectable hook for tests to simulate crashes or inspect chown calls.
	restoreChownFile = func(f *os.File, uid, gid int) error {
		if os.Geteuid() != 0 || uid < 0 || gid < 0 {
			return nil
		}
		return f.Chown(uid, gid)
	}
)

type restoreJournal struct {
	V     int    `json:"v"`
	Stamp string `json:"stamp"`
	Phase string `json:"phase"`
}

func validRestoreStamp(stamp string) bool {
	if !serviceStampRE.MatchString(stamp) {
		return false
	}
	_, err := time.Parse("20060102T150405Z", stamp)
	return err == nil
}

func validRestorePhase(phase string) bool {
	switch phase {
	case restorePhasePrepared, restorePhaseSwapped, restorePhaseStarted, restorePhaseUndone:
		return true
	default:
		return false
	}
}

func syncDir(dir string) error {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: dir, Err: err}
	}
	if fd < 0 {
		return fmt.Errorf("open %s: invalid file descriptor %d", dir, fd)
	}
	f := os.NewFile(uintptr(fd), dir)
	syncErr := f.Sync()
	closeErr := f.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

// writeRestoreJournal atomically writes <state>/restore.json with mode 0600
// (and ownership uid:gid when running as root), using a temporary file opened
// with O_EXCL|O_NOFOLLOW, fsynced, renamed, and followed by fsync of stateDir.
func writeRestoreJournal(stateDir string, j restoreJournal, uid, gid int) error {
	if j.V != restoreJournalVersion || !validRestoreStamp(j.Stamp) || !validRestorePhase(j.Phase) {
		return fmt.Errorf("invalid restore journal: %+v", j)
	}
	raw, err := json.Marshal(j)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("generating temp name for restore journal: %w", err)
	}
	tmpPath := filepath.Join(stateDir, ".restore.json.tmp."+hex.EncodeToString(rnd[:]))
	fd, err := unix.Open(tmpPath, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return &os.PathError{Op: "open", Path: tmpPath, Err: err}
	}
	if fd < 0 {
		return fmt.Errorf("open %s: invalid file descriptor %d", tmpPath, fd)
	}
	f := os.NewFile(uintptr(fd), tmpPath)
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	if err := restoreChownFile(f, uid, gid); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	destPath := filepath.Join(stateDir, restoreJournalFile)
	if err := os.Rename(tmpPath, destPath); err != nil {
		return err
	}
	cleanup = false
	return syncDir(stateDir)
}

// readRestoreJournal reads and validates <state>/restore.json without following
// symlinks. When the file does not exist it returns (zero, false, nil).
func readRestoreJournal(stateDir string) (restoreJournal, bool, error) {
	journalPath := filepath.Join(stateDir, restoreJournalFile)
	fd, err := unix.Open(journalPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return restoreJournal{}, false, nil
		}
		return restoreJournal{}, true, &os.PathError{Op: "open", Path: journalPath, Err: err}
	}
	if fd < 0 {
		return restoreJournal{}, true, fmt.Errorf("open %s: invalid file descriptor %d", journalPath, fd)
	}
	f := os.NewFile(uintptr(fd), journalPath)
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return restoreJournal{}, true, err
	}
	if !info.Mode().IsRegular() {
		return restoreJournal{}, true, fmt.Errorf("%s is not a regular file", journalPath)
	}
	data, err := io.ReadAll(io.LimitReader(f, 64*1024))
	if err != nil {
		return restoreJournal{}, true, err
	}

	var j restoreJournal
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&j); err != nil {
		return restoreJournal{}, true, fmt.Errorf("invalid restore journal %s: %w", journalPath, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return restoreJournal{}, true, fmt.Errorf("invalid restore journal %s: trailing data", journalPath)
	}
	if j.V != restoreJournalVersion {
		return restoreJournal{}, true, fmt.Errorf("unsupported restore journal version %d in %s", j.V, journalPath)
	}
	if !validRestoreStamp(j.Stamp) {
		return restoreJournal{}, true, fmt.Errorf("invalid restore journal stamp %q in %s", j.Stamp, journalPath)
	}
	if !validRestorePhase(j.Phase) {
		return restoreJournal{}, true, fmt.Errorf("invalid restore journal phase %q in %s", j.Phase, journalPath)
	}
	return j, true, nil
}

func removeRestoreJournal(stateDir string) error {
	journalPath := filepath.Join(stateDir, restoreJournalFile)
	if err := os.Remove(journalPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDir(stateDir)
}

type restoreLock struct {
	f *os.File
}

// acquireRestoreLock opens <state>/restore.lock with O_CREAT|O_NOFOLLOW (mode
// 0600, owned by uid:gid when root) and takes an exclusive non-blocking flock.
// When another process holds the lock, it returns errRestoreLockBusy.
func acquireRestoreLock(stateDir string, uid, gid int) (*restoreLock, error) {
	lockPath := filepath.Join(stateDir, restoreLockFile)
	fd, err := unix.Open(lockPath, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: lockPath, Err: err}
	}
	if fd < 0 {
		return nil, fmt.Errorf("open %s: invalid file descriptor %d", lockPath, fd)
	}
	f := os.NewFile(uintptr(fd), lockPath)

	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%s is not a regular file", lockPath)
	}
	if err := restoreChownFile(f, uid, gid); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, errRestoreLockBusy
		}
		return nil, fmt.Errorf("locking %s: %w", lockPath, err)
	}
	return &restoreLock{f: f}, nil
}

func (l *restoreLock) Release() error {
	if l == nil || l.f == nil {
		return nil
	}
	f := l.f
	l.f = nil
	unlockErr := unix.Flock(int(f.Fd()), unix.LOCK_UN)
	closeErr := f.Close()
	if unlockErr != nil {
		return unlockErr
	}
	return closeErr
}

type reconcileResult struct {
	Rule    string // "", "rule1", "rule2", "rule3", "c008-1", "rule4", "rule5"
	Warning string
	Hint    string
}

func interruptedRestoreError(stateDir, detail string) error {
	journalPath := filepath.Join(stateDir, restoreJournalFile)
	if detail == "" {
		return fmt.Errorf("a restore was interrupted; see %s", journalPath)
	}
	return fmt.Errorf("a restore was interrupted (%s); see %s", detail, journalPath)
}

// reconcileRestoreState reconciles <state>/restore.json against the on-disk
// directories in stateDir. Callers MUST hold <state>/restore.lock.
//
// Rules in order (first match wins):
//  1. phase prepared|swapped, data.before-restore-STAMP exists, data exists:
//     roll back (data -> data.failed-restore-STAMP, before -> data), fsync
//     stateDir, set phase to undone, log both names.
//  2. phase prepared|swapped, data.before-restore-STAMP exists, data missing:
//     crash between renames; rename before -> data, fsync stateDir, leave
//     data.restoring-STAMP in place, set phase to undone.
//  3. phase prepared|swapped, no data.before-restore-STAMP, data exists:
//     - C-008-1 check first: if data.failed-restore-STAMP exists, rollback
//     completed but its phase write was lost; treat as undone: log warning
//     naming data.failed-restore-STAMP, keep it, remove journal.
//     - Rule 3 proper: nothing was swapped; remove data.restoring-STAMP if it
//     exists, then remove journal.
//  4. phase started, data exists:
//     keep data, return hint to run `weistack restore -service -review STAMP`,
//     leave journal in place.
//  5. phase undone, data exists:
//     old data is back; keep data.failed-restore-STAMP (if present), log
//     warning naming it, remove journal.
//  6. Anything else refuses (exit 5), leaving directories untouched.
func reconcileRestoreState(stateDir string, uid, gid int) (reconcileResult, error) {
	j, exists, err := readRestoreJournal(stateDir)
	if !exists {
		return reconcileResult{}, nil
	}
	if err != nil {
		return reconcileResult{}, interruptedRestoreError(stateDir, err.Error())
	}

	dataDir := filepath.Join(stateDir, "data")
	beforeName := "data.before-restore-" + j.Stamp
	restoringName := "data.restoring-" + j.Stamp
	failedName := "data.failed-restore-" + j.Stamp
	beforeDir := filepath.Join(stateDir, beforeName)
	restoringDir := filepath.Join(stateDir, restoringName)
	failedDir := filepath.Join(stateDir, failedName)

	hasData, err := pathExists(dataDir)
	if err != nil {
		return reconcileResult{}, interruptedRestoreError(stateDir, err.Error())
	}
	hasBefore, err := pathExists(beforeDir)
	if err != nil {
		return reconcileResult{}, interruptedRestoreError(stateDir, err.Error())
	}
	hasRestoring, err := pathExists(restoringDir)
	if err != nil {
		return reconcileResult{}, interruptedRestoreError(stateDir, err.Error())
	}
	hasFailed, err := pathExists(failedDir)
	if err != nil {
		return reconcileResult{}, interruptedRestoreError(stateDir, err.Error())
	}

	switch j.Phase {
	case restorePhasePrepared, restorePhaseSwapped:
		// Rule 1: before exists and data exists -> roll back.
		if hasBefore && hasData {
			if hasFailed {
				return reconcileResult{}, interruptedRestoreError(stateDir, fmt.Sprintf("%s already exists alongside %s and data", failedName, beforeName))
			}
			// Mark phase prepared before mutating directories so a concurrent
			// daemon start cannot treat a stale swapped phase as ready.
			if j.Phase == restorePhaseSwapped {
				if err := writeRestoreJournal(stateDir, restoreJournal{
					V:     restoreJournalVersion,
					Stamp: j.Stamp,
					Phase: restorePhasePrepared,
				}, uid, gid); err != nil {
					return reconcileResult{}, interruptedRestoreError(stateDir, fmt.Sprintf("updating journal before rollback: %v", err))
				}
			}
			if err := os.Rename(dataDir, failedDir); err != nil {
				return reconcileResult{}, interruptedRestoreError(stateDir, fmt.Sprintf("moving data to %s: %v", failedName, err))
			}
			if err := os.Rename(beforeDir, dataDir); err != nil {
				_ = os.Rename(failedDir, dataDir)
				return reconcileResult{}, interruptedRestoreError(stateDir, fmt.Sprintf("restoring %s to data: %v", beforeName, err))
			}
			if err := syncDir(stateDir); err != nil {
				return reconcileResult{}, interruptedRestoreError(stateDir, fmt.Sprintf("syncing %s: %v", stateDir, err))
			}
			if err := writeRestoreJournal(stateDir, restoreJournal{
				V:     restoreJournalVersion,
				Stamp: j.Stamp,
				Phase: restorePhaseUndone,
			}, uid, gid); err != nil {
				return reconcileResult{}, interruptedRestoreError(stateDir, fmt.Sprintf("recording undone phase: %v", err))
			}
			return reconcileResult{
				Rule:    "rule1",
				Warning: fmt.Sprintf("rolled back unproved restore %s: moved unproved data to %s and restored %s", j.Stamp, failedName, beforeName),
			}, nil
		}

		// Rule 2: before exists and data does not -> crash between renames.
		if hasBefore && !hasData {
			if err := os.Rename(beforeDir, dataDir); err != nil {
				return reconcileResult{}, interruptedRestoreError(stateDir, fmt.Sprintf("restoring %s to data: %v", beforeName, err))
			}
			if err := syncDir(stateDir); err != nil {
				return reconcileResult{}, interruptedRestoreError(stateDir, fmt.Sprintf("syncing %s: %v", stateDir, err))
			}
			if err := writeRestoreJournal(stateDir, restoreJournal{
				V:     restoreJournalVersion,
				Stamp: j.Stamp,
				Phase: restorePhaseUndone,
			}, uid, gid); err != nil {
				return reconcileResult{}, interruptedRestoreError(stateDir, fmt.Sprintf("recording undone phase: %v", err))
			}
			warn := fmt.Sprintf("recovered interrupted restore %s: restored %s to data", j.Stamp, beforeName)
			if hasRestoring {
				warn += fmt.Sprintf("; left %s in place", restoringName)
			}
			return reconcileResult{
				Rule:    "rule2",
				Warning: warn,
			}, nil
		}

		// Rule 3 (with C-008-1 check first): no before, and data exists.
		if !hasBefore && hasData {
			if hasFailed {
				// C-008-1: rollback completed but its phase write was lost.
				if err := removeRestoreJournal(stateDir); err != nil {
					return reconcileResult{}, interruptedRestoreError(stateDir, fmt.Sprintf("removing restore journal: %v", err))
				}
				return reconcileResult{
					Rule:    "c008-1",
					Warning: fmt.Sprintf("previous restore %s was rolled back; failed restored data kept in %s", j.Stamp, failedName),
				}, nil
			}
			if hasRestoring {
				if err := os.RemoveAll(restoringDir); err != nil {
					return reconcileResult{}, interruptedRestoreError(stateDir, fmt.Sprintf("removing %s: %v", restoringName, err))
				}
			}
			if err := removeRestoreJournal(stateDir); err != nil {
				return reconcileResult{}, interruptedRestoreError(stateDir, fmt.Sprintf("removing restore journal: %v", err))
			}
			return reconcileResult{Rule: "rule3"}, nil
		}

	case restorePhaseStarted:
		// Rule 4: started with data present -> keep data and ask for review.
		if hasData {
			return reconcileResult{
				Rule: "rule4",
				Hint: fmt.Sprintf("restore %s succeeded but its review never ran; run: weistack restore -service -review %s", j.Stamp, j.Stamp),
			}, nil
		}

	case restorePhaseUndone:
		// Rule 5: undone with data present -> old data is back, log warning, remove journal.
		if hasData {
			if err := removeRestoreJournal(stateDir); err != nil {
				return reconcileResult{}, interruptedRestoreError(stateDir, fmt.Sprintf("removing restore journal: %v", err))
			}
			warn := fmt.Sprintf("previous restore %s was rolled back; old data is active", j.Stamp)
			if hasFailed {
				warn = fmt.Sprintf("previous restore %s was rolled back; failed restored data kept in %s", j.Stamp, failedName)
			} else if hasRestoring {
				warn = fmt.Sprintf("previous restore %s was rolled back; unpacked archive kept in %s", j.Stamp, restoringName)
			}
			return reconcileResult{
				Rule:    "rule5",
				Warning: warn,
			}, nil
		}
	}

	// Rule 6: anything else refuses; nothing empty is ever served.
	return reconcileResult{}, interruptedRestoreError(stateDir, fmt.Sprintf("phase=%s data=%v before=%v restoring=%v", j.Phase, hasData, hasBefore, hasRestoring))
}

// reconcileDaemonRestore runs during daemon start-up (serve) when dataDir is
// "<state>/data" and either restore.json or restore.lock exists in <state>.
func reconcileDaemonRestore(dataDir string, log *slog.Logger) error {
	clean := filepath.Clean(dataDir)
	if filepath.Base(clean) != "data" {
		return nil
	}
	stateDir := filepath.Dir(clean)
	journalExists, err := pathExists(filepath.Join(stateDir, restoreJournalFile))
	if err != nil {
		return err
	}
	lockExists, err := pathExists(filepath.Join(stateDir, restoreLockFile))
	if err != nil {
		return err
	}
	if !journalExists && !lockExists {
		return nil
	}

	lock, err := acquireRestoreLock(stateDir, -1, -1)
	if err != nil {
		if errors.Is(err, errRestoreLockBusy) {
			// A restore parent currently holds restore.lock. Allow start-up
			// only when the parent has finished swapping and is waiting for
			// the daemon to start and answer proof/review (swapped, undone, or
			// started) with data present and no in-flight swap.
			j, ok, jerr := readRestoreJournal(stateDir)
			if ok && jerr == nil {
				hasData, derr := pathExists(clean)
				hasRestoring, rerr := pathExists(filepath.Join(stateDir, "data.restoring-"+j.Stamp))
				if derr == nil && rerr == nil && hasData {
					switch j.Phase {
					case restorePhaseSwapped:
						if !hasRestoring {
							return nil
						}
					case restorePhaseUndone, restorePhaseStarted:
						return nil
					}
				}
			}
			return fmt.Errorf("a restore is in progress in %s; refusing to start until it finishes", stateDir)
		}
		return err
	}
	defer func() { _ = lock.Release() }()

	res, err := reconcileRestoreState(stateDir, -1, -1)
	if err != nil {
		return err
	}
	if log != nil {
		if res.Warning != "" {
			log.Warn(res.Warning)
		}
		if res.Hint != "" {
			log.Warn(res.Hint)
		}
	}
	return nil
}
