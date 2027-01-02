package authority

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Names in the TLS directory.
const (
	// DirName is the authority's directory, which backups leave out.
	DirName = "authority"
	// WitnessName is the witness, which backups keep: it says that there
	// was a record.
	WitnessName = "authority.created"
	// PasskeyWitnessName is the second witness: it says that this machine
	// was in passkey mode. Backups keep it too.
	PasskeyWitnessName = "authority.passkey"

	newDirPrefix = "authority.new-" // a directory being made
)

// Names in the authority's directory.
const (
	recordName  = "authority.json"
	rulesName   = "rules.json"
	nextName    = "rules.json.next"
	removedName = "rules.json.removed"
	lockName    = "authority.lock"
)

// tmpMark is in the name of every file being written.
const tmpMark = ".tmp-"

const (
	dirMode  = 0o700
	fileMode = 0o600
)

const witness = `{"format":1}` + "\n"

// Variables for tests.
var (
	// afterStep runs after each step of a change (the constants in
	// authority.go), so that a test can stop there.
	afterStep = func(string) {}
	lstat     = lstatFile
	chmod     = os.Chmod
	write     = (*os.File).Write

	lockTimeout = 5 * time.Second
	lockPoll    = 10 * time.Millisecond
	rereadAfter = 20 * time.Millisecond
)

// fileClockTick is longer than the tick of any file system's clock.
const fileClockTick = 2 * time.Second

// rereads is how often files that do not fit together are read again.
const rereads = 3

var (
	errBusy  = errors.New("another weistack command is changing the approvals")
	errModes = errors.New("this file system does not keep owner-only files; use -tls-dir on one that does")
	errMoved = errors.New("it is being replaced all the time")
)

// identity changes whenever a file is written or replaced.
type identity struct {
	dev, ino     uint64
	size         int64
	mtime, ctime [2]int64
}

// meta is what lstat says about a path.
type meta struct {
	id           identity
	regular, dir bool
	perm         fs.FileMode
	uid          int
}

// path is a name in the TLS directory, inside one in the authority's.
func (o Options) path(name string) string   { return filepath.Join(o.TLSDir, name) }
func (o Options) inside(name string) string { return filepath.Join(o.TLSDir, DirName, name) }

// lstatIf is lstat, with ok false for a path that does not exist.
func lstatIf(path string) (m meta, ok bool, err error) {
	m, err = lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return meta{}, false, nil
	}
	return m, err == nil, err
}

// look finds an entry, without reading it.
func (e *entry) look() error {
	m, ok, err := lstatIf(e.path)
	if !ok {
		return err
	}
	e.exists, e.meta = true, m
	want := fs.FileMode(fileMode)
	if e.isDir {
		want = dirMode
		// What is put into a directory or taken out does not make it
		// another one.
		e.meta.id.size, e.meta.id.mtime, e.meta.id.ctime = 0, [2]int64{}, [2]int64{}
	}
	switch {
	case e.isDir && !m.dir, !e.isDir && !m.regular:
		e.fault = faultType
	case !ownerAndModes:
	case m.uid != currentUID():
		e.fault = faultOwner
	case m.perm != want:
		e.fault = faultMode
	}
	return nil
}

// read reads the file that look found, and no other.
func (e *entry) read() {
	if !e.exists || e.fault == faultType || e.fault == faultOwner {
		return
	}
	f, err := openFile(e.path, os.O_RDONLY)
	if err != nil {
		e.err = err
		return
	}
	defer func() { _ = f.Close() }()
	m, err := fstatFile(f)
	switch {
	case err != nil:
		e.err = err
	case !m.regular || !sameFile(m, e.meta):
		e.err = errMoved
	default:
		e.data, e.err = io.ReadAll(f)
	}
}

// stat looks at every path a start needs, and reads nothing.
func stat(o Options) found {
	f := found{
		dir:     entry{path: o.path(DirName), isDir: true},
		created: entry{path: o.path(WitnessName)},
		passkey: entry{path: o.path(PasskeyWitnessName)},
		record:  entry{path: o.inside(recordName)},
		rules:   entry{path: o.inside(rulesName)},
		next:    entry{path: o.inside(nextName)},
	}
	if o.RootWitness != "" {
		_, ok, err := lstatIf(o.RootWitness)
		f.rootWitness = ok || err != nil
	}
	if o.TLSDir == "" {
		return f
	}
	for _, e := range []*entry{&f.dir, &f.created, &f.passkey} {
		if err := e.look(); err != nil {
			f.lookErr, f.lookPath = err, blocking(e.path)
			return f
		}
	}
	if !f.dir.exists || f.dir.fault == faultType || f.dir.fault == faultOwner {
		return f
	}
	for _, e := range []*entry{&f.record, &f.rules, &f.next} {
		if err := e.look(); err != nil {
			f.insideErr = err
			return f
		}
	}
	return f
}

// blocking is the nearest directory above path that can be seen itself:
// the one that lets nobody in.
func blocking(path string) string {
	for p := filepath.Dir(path); ; p = filepath.Dir(p) {
		if _, err := lstat(p); err == nil || p == filepath.Dir(p) {
			return p
		}
	}
}

// observe looks, reads, and looks again.
func observe(o Options) found {
	f := stat(o)
	before := f.snapshot()
	f.record.read()
	f.rules.read()
	f.next.read()
	f.changed = stat(o).snapshot() != before
	return f
}

// snapshot is what lstat found, to be compared.
type snapshot struct {
	metas         [6]meta
	exist         [6]bool
	rootWitness   bool
	look, insides string
}

func (f found) snapshot() snapshot {
	s := snapshot{rootWitness: f.rootWitness}
	for i, e := range []entry{f.dir, f.record, f.rules, f.next, f.created, f.passkey} {
		s.metas[i], s.exist[i] = e.meta, e.exists
	}
	if f.lookErr != nil {
		s.look = f.lookErr.Error()
	}
	if f.insideErr != nil {
		s.insides = f.insideErr.Error()
	}
	return s
}

// settled reports whether the files are old enough for their times to
// tell a later write. File systems count time in ticks: two writes within
// one leave the same times.
func (s snapshot) settled(now time.Time) bool {
	for _, m := range s.metas {
		for _, t := range [][2]int64{m.id.mtime, m.id.ctime} {
			if t != ([2]int64{}) && now.Sub(time.Unix(t[0], t[1])) < fileClockTick {
				return false
			}
		}
	}
	return true
}

// look observes and decides. Files that do not fit together may be in the
// middle of a change, so it reads them again before it refuses.
func look(o Options, seen bool) (verdict, found) {
	for try := 0; ; try++ {
		f := observe(o)
		f.seen = seen
		v := decide(f)
		if try == rereads || !f.changed && !v.again {
			return v, f
		}
		time.Sleep(rereadAfter)
	}
}

// keepMode sets the mode, and reports errModes when the file system did
// not keep it, or the owner.
func keepMode(path string, mode fs.FileMode) error {
	if !ownerAndModes {
		return nil
	}
	if err := chmod(path, mode); err != nil {
		return err
	}
	m, err := lstat(path)
	if err != nil {
		return err
	}
	if m.perm != mode || m.uid != currentUID() {
		return errModes
	}
	return nil
}

// writeFile replaces path with data at once: after a crash there is the
// old file or the new one, never half of it.
func writeFile(path string, data []byte) (err error) {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+tmpMark)
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp) // gone already once renamed
		}
	}()
	if err := keepMode(tmp, fileMode); err != nil {
		return err
	}
	if _, err := write(f, data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := renameFile(tmp, path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// makeDirs makes dir and whatever is missing above it, and returns what
// it made, the innermost first.
func makeDirs(dir string) (made []string, err error) {
	var missing []string
	for d := dir; ; d = filepath.Dir(d) {
		_, err := os.Stat(d)
		if err == nil {
			break
		}
		if !errors.Is(err, fs.ErrNotExist) || d == filepath.Dir(d) {
			return nil, err
		}
		missing = append(missing, d)
	}
	for i := len(missing) - 1; i >= 0; i-- {
		err := os.Mkdir(missing[i], dirMode)
		if errors.Is(err, fs.ErrExist) {
			continue // another command made it
		}
		if err == nil {
			made = append([]string{missing[i]}, made...)
			err = syncDir(filepath.Dir(missing[i]))
		}
		if err != nil {
			removeDirs(made)
			return nil, err
		}
	}
	return made, nil
}

// removeDirs removes directories that makeDirs made, if nothing is in them.
func removeDirs(made []string) {
	for _, d := range made {
		if os.Remove(d) != nil {
			return
		}
	}
}

// create makes the directory with the record in it, all at once. won is
// false when another process was first.
func create(o Options, r *record) (won bool, err error) {
	data, err := r.marshal()
	if err != nil {
		return false, err
	}
	if err := allowMode(o, r.Mode); err != nil {
		return false, err
	}
	made, err := makeDirs(o.TLSDir)
	if err != nil {
		return false, err
	}
	tmp, err := os.MkdirTemp(o.TLSDir, newDirPrefix)
	if err != nil {
		removeDirs(made)
		return false, err
	}
	err = func() error {
		if err := keepMode(tmp, dirMode); err != nil {
			return err
		}
		if err := writeFile(filepath.Join(tmp, recordName), data); err != nil {
			return err
		}
		return syncDir(o.TLSDir)
	}()
	if err == nil {
		afterStep(stepCreateNew)
		err = renameFile(tmp, o.path(DirName))
	}
	if err != nil {
		_ = os.RemoveAll(tmp)
		// The winner also clears away what others were making.
		there := entry{path: o.path(DirName), isDir: true}
		if lerr := there.look(); lerr == nil && there.exists {
			if there.fault == faultType || there.fault == faultOwner {
				return false, there.refusal()
			}
			return false, nil
		}
		removeDirs(made)
		return false, err
	}
	if err := syncDir(o.TLSDir); err != nil {
		return false, err
	}
	afterStep(stepCreateDir)
	return true, nil
}

// lock takes the writers' lock, and waits a while for it.
func lock(o Options) (unlock func(), err error) {
	path := o.inside(lockName)
	for deadline := time.Now().Add(lockTimeout); ; time.Sleep(lockPoll) {
		f, err := openLock(path)
		if err != nil {
			return nil, err
		}
		err = tryLock(f)
		if err == nil {
			// Only the file that is there now keeps others out.
			held, herr := f.Stat()
			there, terr := os.Lstat(path)
			if herr == nil && terr == nil && os.SameFile(held, there) {
				return func() { _ = f.Close() }, nil
			}
			err = errBusy
		}
		_ = f.Close()
		if !errors.Is(err, errBusy) {
			return nil, fmt.Errorf("locking %s: %w", path, err)
		}
		if !time.Now().Before(deadline) {
			return nil, errBusy
		}
	}
}

func openLock(path string) (*os.File, error) {
	e := entry{path: path}
	if err := e.look(); err != nil {
		return nil, err
	}
	if e.exists && e.fault != faultNone {
		return nil, e.refusal()
	}
	f, err := openFile(path, os.O_RDWR|os.O_CREATE)
	if err != nil {
		return nil, err
	}
	if !e.exists && ownerAndModes {
		if err := f.Chmod(fileMode); err != nil { // whatever the umask
			_ = f.Close()
			return nil, err
		}
	}
	return f, nil
}

// sweep removes what a stopped command was writing. Only the holder of
// the lock may call it.
func sweep(o Options) {
	for _, at := range []struct {
		dir string
		old func(name string) bool
	}{
		{o.TLSDir, func(n string) bool {
			return strings.HasPrefix(n, newDirPrefix) || strings.HasPrefix(n, WitnessName+tmpMark) || strings.HasPrefix(n, PasskeyWitnessName+tmpMark)
		}},
		{o.path(DirName), func(n string) bool { return strings.Contains(n, tmpMark) }},
	} {
		names, _ := os.ReadDir(at.dir)
		for _, n := range names {
			if at.old(n.Name()) {
				_ = os.RemoveAll(filepath.Join(at.dir, n.Name()))
			}
		}
	}
}
