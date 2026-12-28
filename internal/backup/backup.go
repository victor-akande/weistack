// Package backup writes and restores archives of a WeiStack data
// directory: a consistent copy of the database, taken while WeiStack
// runs, and the files beside it (the account, the project ID, object
// data and, when it is kept with the data, the vault key).
//
// An archive is a gzipped tar whose first entry is a manifest naming the
// release and the store format that wrote it. A release restores archives
// of its own format and older ones, which it then migrates on start like
// any older data directory; it refuses archives of a newer format.
package backup

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/victor-akande/weistack/internal/core/store"
)

// ManifestName is the archive's first entry.
const ManifestName = "weistack-backup.json"

// Manifest describes an archive.
type Manifest struct {
	Version  string    `json:"weistack_version"`
	Format   uint64    `json:"store_format"`
	Created  time.Time `json:"created"`
	VaultKey bool      `json:"vault_key_included"`
	// AuditLastSeq is the newest audit event on disk when the archive was
	// made: every event up to it is in the archive (events recorded while
	// it was written may follow). 0 in archives made before v0.5.
	AuditLastSeq uint64 `json:"audit_last_seq,omitempty"`
	// ApprovalRules says that approval rules were in use when the archive
	// was made. The archive never holds them.
	ApprovalRules bool `json:"approval_rules,omitempty"`
	// MissingCount is how many files that the database names were missing,
	// and are missing in the archive (Source.AllowMissing). Missing says
	// what they are of, as many as there is room for.
	MissingCount int      `json:"missing_count,omitempty"`
	Missing      []string `json:"missing,omitempty"`
}

// MissingItems says what the archive lacks, or "": at most missingShown
// items, or all that m names.
func (m Manifest) MissingItems(all bool) string {
	of := m.Missing
	if !all && len(of) > missingShown {
		of = of[:missingShown]
	}
	out := strings.Join(of, ", ")
	if n := m.MissingCount - len(of); n > 0 {
		out += fmt.Sprintf(", and %d more", n)
	}
	return out
}

// Named are the files under one directory that the database names.
type Named struct {
	// Under is the directory in the data directory, and Files the paths in
	// it, slash-separated, each with what the file is of, for people.
	Under string
	Files map[string]string
	// Holds reports whether a directory under Under, by its slash-separated
	// path in it, can hold named files. One that cannot, and cannot be read,
	// is passed over. Nil if every directory can.
	Holds func(dir string) bool
	// Remedy says how to make the database name no missing file.
	Remedy string
	// Partial says that Files may lack some, so that files under Under
	// that it does not name are archived as well.
	Partial bool
}

// Source is a data directory to archive.
type Source struct {
	// Dir is the data directory.
	Dir string
	// Database is the database's file name in Dir, and Snapshot copies
	// it: the open store's Snapshot, or store.SnapshotFile's.
	Database string
	Snapshot func(func(store.Snapshot) error) error
	// VaultKey is the vault key's file name in Dir.
	VaultKey string
	// Exclude are paths in Dir, slash-separated, left out with
	// everything under them.
	Exclude []string
	// Version is the release writing the archive.
	Version string
	// AuditLastSeq is the newest audit event already on disk, for the
	// manifest: the caller flushes the log first.
	AuditLastSeq uint64
	// ApprovalRules is for the manifest.
	ApprovalRules bool
	// Named returns what the copied database names. All of it must be there,
	// or there is no archive, unless AllowMissing; other files under that directory are left out.
	// The caller sees to it that none is deleted until Write returns. Nil
	// when the database names no files.
	Named func(store.Snapshot) (Named, error)
	// AllowMissing makes an archive without the named files that are
	// missing. The manifest says which.
	AllowMissing bool
	Now          func() time.Time
}

// Write writes an archive of src to w.
func Write(w io.Writer, src Source) (Manifest, error) {
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	now := time.Now
	if src.Now != nil {
		now = src.Now
	}
	m := Manifest{
		Version: src.Version, Created: now().UTC().Truncate(time.Second),
		AuditLastSeq: src.AuditLastSeq, ApprovalRules: src.ApprovalRules,
	}
	// The data directory may be a link. A walk does not follow one.
	if dir, err := filepath.EvalSymlinks(src.Dir); err == nil {
		src.Dir = dir
	}
	if _, err := os.Stat(filepath.Join(src.Dir, src.VaultKey)); err == nil {
		m.VaultKey = true
	}
	// The database first, inside its snapshot, which holds up writers
	// that grow the file: the other files are copied after it. They are
	// listed before anything is written, so that a backup that cannot be
	// complete fails with nothing on w.
	var files []file
	err := src.Snapshot(func(s store.Snapshot) error {
		m.Format = s.Format
		var missing []string
		var err error
		if files, missing, err = listFiles(src, s); err != nil {
			return err
		}
		m.MissingCount, m.Missing = len(missing), fitting(missing)
		manifest, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			return err
		}
		if err := writeEntry(tw, ManifestName, m.Created, int64(len(manifest)), func(w io.Writer) error {
			_, err := w.Write(manifest)
			return err
		}); err != nil {
			return err
		}
		return writeEntry(tw, src.Database, m.Created, s.Size, func(w io.Writer) error {
			_, err := s.WriteTo(w)
			return err
		})
	})
	if err != nil {
		return Manifest{}, fmt.Errorf("backup: %w", err)
	}
	for _, f := range files {
		if err := addFile(tw, src.Dir, f); err != nil {
			return Manifest{}, fmt.Errorf("backup: %w", err)
		}
	}
	if err := tw.Close(); err != nil {
		return Manifest{}, err
	}
	return m, gz.Close()
}

// maxMissing bounds the names of missing items in a manifest, in bytes.
// Restore reads manifests of up to maxManifest.
const (
	maxManifest = 1 << 16
	maxMissing  = maxManifest / 2
)

// fitting returns as many of the names as a manifest has room for.
func fitting(names []string) []string {
	size := 0
	for i, n := range names {
		b, _ := json.Marshal(n) // a string always can
		if size += len(b) + len(",\n    "); size > maxMissing {
			return names[:i]
		}
	}
	return names
}

// file is a file to archive: its path in the data directory and, if the
// database names it, what it is of.
type file struct{ rel, of string }

// listFiles returns the regular files in src.Dir, but the database, excluded
// paths and what the database could name and does not, in a stable order. It
// also returns what the database names and is not there, if src allows that.
func listFiles(src Source, s store.Snapshot) (files []file, missing []string, err error) {
	var named Named
	if src.Named != nil {
		if named, err = src.Named(s); err != nil {
			return nil, nil, fmt.Errorf("reading what the database names: %w", err)
		}
	}
	skip := func(rel string) bool {
		if rel == src.Database || strings.HasPrefix(rel, src.Database+".") { // the database, its upgrade backups
			return true
		}
		for _, e := range src.Exclude {
			if rel == e || strings.HasPrefix(rel, e+"/") {
				return true
			}
		}
		return false
	}
	left := maps.Clone(named.Files)
	var walk func(root, at string) error
	visit := func(rel, p string, d fs.DirEntry) error {
		if skip(rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if rel == named.Under && d.Type()&fs.ModeSymlink != 0 {
			// The directory of the named files may be on another disk.
			to, err := filepath.EvalSymlinks(p)
			if err != nil {
				return err
			}
			return walk(to, rel)
		}
		if !d.Type().IsRegular() {
			return nil // directories are implied, other links are not followed
		}
		f := file{rel: rel}
		if in, ok := strings.CutPrefix(rel, named.Under+"/"); ok && named.Under != "" {
			if f.of = named.Files[in]; f.of != "" {
				delete(left, in)
			} else if !named.Partial {
				return nil // unused, or stored since the database was copied
			}
		}
		files = append(files, f)
		return nil
	}
	walk = func(root, at string) error {
		return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			rel, rerr := filepath.Rel(root, p)
			if rerr != nil {
				return errors.Join(err, rerr)
			}
			rel = path.Join(at, filepath.ToSlash(rel))
			if err != nil {
				in, ok := strings.CutPrefix(rel, named.Under+"/")
				unused := ok && named.Holds != nil && !named.Holds(in)
				// The data directory may be the root of a disk, too.
				if d != nil && d.IsDir() && (unused || rel == "lost+found") {
					return fs.SkipDir
				}
				return err
			}
			if p == root {
				return nil
			}
			return visit(rel, p, d)
		})
	}
	if err := walk(src.Dir, ""); err != nil {
		return nil, nil, fmt.Errorf("reading %s: %w", src.Dir, err)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].rel < files[j].rel })
	missing = slices.Sorted(maps.Values(left))
	if len(missing) > 0 && !src.AllowMissing {
		m := Manifest{MissingCount: len(missing), Missing: missing}
		return nil, nil, fmt.Errorf("the data of %d stored items is missing from %s, so a backup would not be complete: %s; "+
			"%s, and then make the backup, or make it without them with -allow-missing",
			len(missing), filepath.Join(src.Dir, named.Under), m.MissingItems(false), named.Remedy)
	}
	return files, missing, nil
}

// missingShown is how many missing items a message names.
const missingShown = 10

func addFile(tw *tar.Writer, dir string, file file) error {
	f, err := os.Open(filepath.Join(dir, filepath.FromSlash(file.rel))) //nolint:gosec // a file in the data directory
	if errors.Is(err, fs.ErrNotExist) && file.of == "" {
		return nil // deleted since the walk, and nothing names it
	}
	if err != nil {
		if file.of != "" {
			return fmt.Errorf("%s: %w", file.of, err)
		}
		return err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	return writeEntry(tw, file.rel, info.ModTime(), info.Size(), func(w io.Writer) error {
		_, err := io.CopyN(w, f, info.Size())
		return err
	})
}

func writeEntry(tw *tar.Writer, name string, mod time.Time, size int64, body func(io.Writer) error) error {
	hdr := &tar.Header{Name: name, Mode: 0o600, Size: size, ModTime: mod, Typeflag: tar.TypeReg, Format: tar.FormatPAX}
	if err := tw.WriteHeader(hdr); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if err := body(tw); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// Restore unpacks the archive in r into dir, which must be missing or
// empty: an existing data directory is never overwritten. It refuses an
// archive of a store format newer than maxFormat, and one that is damaged or
// cut off. prepare, unless nil, may add to the unpacked data, in the
// directory it is given, before that becomes dir. dir appears complete, and
// on disk, or not at all.
func Restore(r io.Reader, dir string, maxFormat uint64, prepare func(dir string, m Manifest) error) (Manifest, error) {
	if err := mustBeEmpty(dir); err != nil {
		return Manifest{}, err
	}
	parent := filepath.Dir(filepath.Clean(dir))
	if err := os.MkdirAll(parent, 0o750); err != nil {
		return Manifest{}, fmt.Errorf("restore: %w", err)
	}
	tmp, err := os.MkdirTemp(parent, partialPrefix(dir))
	if err != nil {
		return Manifest{}, fmt.Errorf("restore: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmp) }() // harmless once renamed
	m, err := unpack(r, tmp, maxFormat)
	if err != nil {
		return Manifest{}, err
	}
	if prepare != nil {
		if err := prepare(tmp, m); err != nil {
			return Manifest{}, fmt.Errorf("restore: %w", err)
		}
	}
	if err := syncTree(tmp); err != nil {
		return Manifest{}, fmt.Errorf("restore: writing the data to disk: %w", err)
	}
	// An empty directory is replaced; mustBeEmpty checked it.
	if err := os.Remove(dir); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return Manifest{}, fmt.Errorf("restore: %w", err)
	}
	if err := os.Rename(tmp, dir); err != nil {
		return Manifest{}, fmt.Errorf("restore: %w", err)
	}
	if err := syncDir(parent); err != nil {
		return Manifest{}, fmt.Errorf("restore: the data is in %s, but may not survive a power loss yet: %w", dir, err)
	}
	return m, nil
}

func partialPrefix(dir string) string { return "." + filepath.Base(dir) + ".restoring-" }

// Partial returns the directories that restores into dir left beside it when
// they were killed. A restore that still runs has one too.
func Partial(dir string) []string {
	parent := filepath.Dir(filepath.Clean(dir))
	entries, err := os.ReadDir(parent)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), partialPrefix(dir)) {
			out = append(out, filepath.Join(parent, e.Name()))
		}
	}
	return out
}

func mustBeEmpty(dir string) error {
	entries, err := os.ReadDir(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("restore: %w", err)
	case len(entries) > 0:
		return fmt.Errorf("restore: %s is not empty; move it aside or choose another -data-dir: restoring never overwrites data", dir)
	}
	return nil
}

// maxTrailing bounds what is read, and thrown away, between the end of the
// tar and the end of the compressed data. WeiStack writes nothing there.
const maxTrailing = 64 << 10

// unpack unpacks the archive and checks it to its end. What follows the
// compressed data in r is not read.
func unpack(r io.Reader, dir string, maxFormat uint64) (Manifest, error) {
	gz, err := gzip.NewReader(r)
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return Manifest{}, damaged(err)
	}
	if err != nil {
		return Manifest{}, errors.New("restore: not a WeiStack backup (not gzip)")
	}
	gz.Multistream(false)
	src := &stream{r: gz}
	m, err := unpackTar(src, dir, maxFormat)
	if err == nil {
		// The checksum is compared at the end of the compressed data, which
		// the end of the tar is not.
		var n int64
		if n, err = io.CopyN(io.Discard, src, maxTrailing+1); errors.Is(err, io.EOF) {
			return m, nil
		}
		if n > maxTrailing {
			err = errors.New("restore: not a WeiStack backup (more data follows its end)")
		}
	}
	if src.err != nil {
		return Manifest{}, damaged(src.err)
	}
	return Manifest{}, err
}

// damaged says that an archive cannot be used, and what to do.
func damaged(err error) error {
	return fmt.Errorf("restore: the backup is damaged or cut off (%w), so nothing was restored; "+
		"copy it again from where it was made, or use another backup", err)
}

// stream reads the uncompressed archive and keeps the error that ended it,
// which tells a damaged archive from a disk that cannot be written.
type stream struct {
	r   io.Reader
	err error
}

func (s *stream) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		s.err = err
	}
	return n, err
}

// ReadManifest returns the manifest of the archive in r, of which it reads
// the start only.
func ReadManifest(r io.Reader) (Manifest, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return Manifest{}, err
	}
	return readManifest(tar.NewReader(gz))
}

func readManifest(tr *tar.Reader) (Manifest, error) {
	hdr, err := tr.Next()
	if err != nil || hdr.Name != ManifestName || hdr.Size > maxManifest {
		return Manifest{}, errors.New("restore: not a WeiStack backup (no manifest)")
	}
	var m Manifest
	if err := json.NewDecoder(io.LimitReader(tr, maxManifest)).Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("restore: reading the manifest: %w", err)
	}
	return m, nil
}

func unpackTar(r io.Reader, dir string, maxFormat uint64) (Manifest, error) {
	tr := tar.NewReader(r)
	m, err := readManifest(tr)
	if err != nil {
		return Manifest{}, err
	}
	if m.Format > maxFormat {
		return Manifest{}, fmt.Errorf("restore: the backup is store format %d, made by WeiStack %s, and this release reads up to format %d; restore it with that release or a newer one",
			m.Format, m.Version, maxFormat)
	}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return m, nil
		}
		if err != nil {
			return Manifest{}, fmt.Errorf("restore: %w", err)
		}
		if err := extract(tr, hdr, dir); err != nil {
			return Manifest{}, err
		}
	}
}

// extract writes one regular file, refusing names that would land
// outside dir and every other kind of entry.
func extract(tr *tar.Reader, hdr *tar.Header, dir string) error {
	name := path.Clean(hdr.Name)
	if hdr.Typeflag != tar.TypeReg || name == "." || name == ManifestName || path.IsAbs(name) ||
		name == ".." || strings.HasPrefix(name, "../") || strings.Contains(hdr.Name, "\\") {
		return fmt.Errorf("restore: the backup holds an entry WeiStack does not write: %q", hdr.Name)
	}
	dst := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // checked to be inside dir
	if err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	if _, err := io.CopyN(f, tr, hdr.Size); err != nil {
		_ = f.Close()
		return fmt.Errorf("restore: %s: %w", name, err)
	}
	return f.Close()
}

// Prune deletes all but the newest keep files in dir whose names start
// with prefix. Names carry a sortable timestamp.
func Prune(dir, prefix string, keep int) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() && strings.HasPrefix(e.Name(), prefix) {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	var errs []error
	for len(names) > keep {
		errs = append(errs, os.Remove(filepath.Join(dir, names[0])))
		names = names[1:]
	}
	return errors.Join(errs...)
}
