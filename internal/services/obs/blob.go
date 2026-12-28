package obs

import (
	"crypto/md5" //nolint:gosec // ETags are MD5 by protocol, not for security
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/victor-akande/weistack/internal/core/budget"
)

// blobStore keeps object bodies as files under one directory. A body is
// immutable once stored: overwriting an object stores a new blob, so a
// download in progress keeps reading the old file undisturbed.
type blobStore struct {
	dir string
	// used is the size of the stored blobs, which the data budget
	// counts; uploads in progress count as they stream.
	used   atomic.Int64
	budget *budget.Budget

	// While a backup copies the bodies (keepers > 0), those to remove stay
	// where they are, and go when the last backup ends. They count against
	// the budget until then: they do take the space.
	keepMu  sync.Mutex
	keepers int
	kept    map[string]struct{}
}

const blobTempDir = TempDir

// keptPrefix starts the name of the empty file in TempDir that says that a
// body is only kept for a backup. The next start removes the body if this
// process ends before the backup does.
const keptPrefix = "kept-"

// TempDir holds uploads in progress, under the object data directory.
// Backups leave it out.
const TempDir = "tmp"

// HoldsBodies reports whether a directory, by its slash-separated path under
// the object data directory, is of a kind that holds bodies or uploads. The
// disk may have others, such as lost+found, which WeiStack may not read.
func HoldsBodies(dir string) bool {
	return dir == "." || dir == blobTempDir || len(dir) == 2 && !strings.Contains(dir, "/")
}

// walk is filepath.WalkDir over the data directory. It passes over
// directories that hold no bodies and cannot be read.
func (b *blobStore) walk(fn fs.WalkDirFunc) error {
	return filepath.WalkDir(b.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil && d != nil && d.IsDir() {
			if rel, rerr := filepath.Rel(b.dir, p); rerr == nil && !HoldsBodies(filepath.ToSlash(rel)) {
				return fs.SkipDir
			}
		}
		return fn(p, d, err)
	})
}

func newBlobStore(dir string, b *budget.Budget) (*blobStore, error) {
	if err := os.MkdirAll(filepath.Join(dir, blobTempDir), 0o700); err != nil {
		return nil, fmt.Errorf("obs: creating data directory: %w", err)
	}
	// The directory may be a link, to a larger disk for example. A walk does
	// not follow one.
	if to, err := filepath.EvalSymlinks(dir); err == nil {
		dir = to
	}
	bs := &blobStore{dir: dir, budget: b, kept: map[string]struct{}{}}
	var used int64
	err := bs.walk(func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && p == filepath.Join(dir, blobTempDir):
			return filepath.SkipDir
		case d.Type().IsRegular():
			info, err := d.Info()
			if err != nil {
				return err
			}
			used += info.Size()
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("obs: measuring object data: %w", err)
	}
	bs.used.Store(used)
	b.Track(bs.used.Load)
	return bs, nil
}

// path spreads blobs over 256 subdirectories by the first two characters
// of their ID, so no directory grows without bound.
func (b *blobStore) path(id string) string {
	return filepath.Join(b.dir, id[:2], id)
}

// put streams body into a new blob named id and returns its size and
// hex MD5. The body is written to a temporary file and moved into place
// only when complete, so a failed or aborted upload leaves nothing.
func (b *blobStore) put(id string, body io.Reader) (size int64, sum string, err error) {
	return b.putThrough(id, body, nil)
}

// putThrough is put with the bytes written through wrap (an encrypting
// writer), when given. The size and MD5 are the body's as given.
func (b *blobStore) putThrough(id string, body io.Reader, wrap func(io.Writer) io.Writer) (size int64, sum string, err error) {
	tmp, err := os.CreateTemp(filepath.Join(b.dir, blobTempDir), "upload-*")
	if err != nil {
		return 0, "", fmt.Errorf("obs: creating upload file: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()

	hash := md5.New() //nolint:gosec // see import
	dst := b.budget.Writer(tmp)
	if wrap != nil {
		dst = wrap(tmp)
	}
	if size, err = io.Copy(io.MultiWriter(dst, hash), body); err != nil {
		return 0, "", err // the client's fault as often as ours: returned as is
	}
	if err = tmp.Close(); err != nil {
		return 0, "", fmt.Errorf("obs: closing upload file: %w", err)
	}
	if err = b.install(tmp.Name(), id); err != nil {
		return 0, "", err
	}
	return size, hex.EncodeToString(hash.Sum(nil)), nil
}

// install moves a finished temporary file into place as blob id.
func (b *blobStore) install(tmpName, id string) error {
	dst := b.path(id)
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return fmt.Errorf("obs: creating blob directory: %w", err)
	}
	info, err := os.Stat(tmpName)
	if err != nil {
		return fmt.Errorf("obs: storing blob: %w", err)
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return fmt.Errorf("obs: storing blob: %w", err)
	}
	b.used.Add(info.Size())
	return nil
}

// link makes blob dst share the content of blob src. Blobs are
// immutable, so a hard link is a safe, instant copy; if the filesystem
// refuses, the bytes are copied.
func (b *blobStore) link(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(b.path(dst)), 0o700); err != nil {
		return fmt.Errorf("obs: creating blob directory: %w", err)
	}
	if err := os.Link(b.path(src), b.path(dst)); err == nil {
		// Counted as a copy, as removing either counts it out.
		if info, err := os.Stat(b.path(dst)); err == nil {
			b.used.Add(info.Size())
		}
		return nil
	}
	in, err := b.open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	_, _, err = b.put(dst, in)
	return err
}

// open returns a blob for reading.
func (b *blobStore) open(id string) (*os.File, error) {
	f, err := os.Open(b.path(id))
	if err != nil {
		return nil, fmt.Errorf("obs: opening blob: %w", err)
	}
	return f, nil
}

// remove deletes a blob, or leaves that to the end of the backups that run.
// The caller has changed the record that named it before: a backup that
// starts later does not need it. A blob that is already gone is not an error.
func (b *blobStore) remove(id string) error {
	if b.keepForBackup(id) {
		return nil
	}
	return b.delete(id)
}

func (b *blobStore) keepForBackup(id string) bool {
	b.keepMu.Lock()
	defer b.keepMu.Unlock()
	if b.keepers == 0 {
		return false
	}
	b.kept[id] = struct{}{}
	// Without this file a crash now would leave the body for good, which
	// costs space and nothing else.
	if f, err := os.OpenFile(b.keptMark(id), os.O_WRONLY|os.O_CREATE, 0o600); err == nil {
		_ = f.Close()
	}
	return true
}

// has reports whether a blob is there and to stay.
func (b *blobStore) has(id string) bool {
	b.keepMu.Lock()
	_, leaving := b.kept[id]
	b.keepMu.Unlock()
	if leaving {
		return false
	}
	_, err := os.Stat(b.path(id))
	return err == nil
}

func (b *blobStore) keptMark(id string) string {
	return filepath.Join(b.dir, blobTempDir, keptPrefix+id)
}

// keep makes remove leave every blob in place until the returned function,
// which removes those that are due if no other caller of keep is left.
func (b *blobStore) keep() (done func() error) {
	b.keepMu.Lock()
	defer b.keepMu.Unlock()
	b.keepers++
	return sync.OnceValue(func() error {
		b.keepMu.Lock()
		b.keepers--
		var due []string
		if b.keepers == 0 {
			due = slices.Collect(maps.Keys(b.kept)) // in kept until they are gone, for has
		}
		b.keepMu.Unlock()
		// A backup that starts now does not need these.
		var errs []error
		for _, id := range due {
			err := b.deleteKept(id)
			errs = append(errs, err)
			if err == nil {
				b.keepMu.Lock()
				delete(b.kept, id)
				b.keepMu.Unlock()
			}
		}
		return errors.Join(errs...)
	})
}

// deleteKept deletes a blob and then its mark, which stays if that fails.
func (b *blobStore) deleteKept(id string) error {
	if err := b.delete(id); err != nil {
		return err
	}
	return b.unmark(id)
}

func (b *blobStore) unmark(id string) error {
	if err := os.Remove(b.keptMark(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("obs: removing the mark of a blob: %w", err)
	}
	return nil
}

// leftKept returns the blobs that an earlier process kept for a backup and
// did not remove.
func (b *blobStore) leftKept() ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(b.dir, blobTempDir))
	if err != nil {
		return nil, fmt.Errorf("obs: reading data directory: %w", err)
	}
	var out []string
	for _, e := range entries {
		if id, ok := strings.CutPrefix(e.Name(), keptPrefix); ok && len(id) >= 2 {
			out = append(out, id)
		}
	}
	return out, nil
}

func (b *blobStore) delete(id string) error {
	info, statErr := os.Stat(b.path(id))
	if err := os.Remove(b.path(id)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("obs: removing blob: %w", err)
	}
	if statErr == nil {
		b.used.Add(-info.Size())
	}
	return nil
}

// reset removes every stored body that is not named, or leaves that to the
// end of the backups that run, and ends uploads in progress.
func (b *blobStore) reset(named func(id string) bool) error {
	temp := filepath.Join(b.dir, blobTempDir)
	err := b.walk(func(p string, d fs.DirEntry, err error) error {
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return nil // an upload that has just ended
		case err != nil:
			return err
		case d.IsDir() || strings.HasPrefix(d.Name(), keptPrefix):
			return nil // an upload may be about to use the directory
		case len(d.Name()) < 2 || p != b.path(d.Name()): // an upload, or no body at all
			if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) { //nolint:gosec // in WeiStack's own directory, as every body
				return err
			}
			return nil
		case named(d.Name()):
			return nil
		}
		return b.remove(d.Name())
	})
	if err != nil {
		return fmt.Errorf("obs: clearing data directory: %w", err)
	}
	if err := os.MkdirAll(temp, 0o700); err != nil {
		return fmt.Errorf("obs: recreating data directory: %w", err)
	}
	return nil
}
