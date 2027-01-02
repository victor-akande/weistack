package doctor

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/victor-akande/weistack/internal/service"
)

// fakeExitError simulates a command exiting with a non-zero exit status.
type fakeExitError struct {
	code int
}

func (e fakeExitError) Error() string { return fmt.Sprintf("exit status %d", e.code) }
func (e fakeExitError) ExitCode() int { return e.code }

const fakeModeBits = fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky

// fakeEntry represents a file, directory, or symlink in fakeFS.
type fakeEntry struct {
	mode       fs.FileMode
	uid        uint32
	gid        uint32
	dev        uint64
	ino        uint64
	isDir      bool
	linkTarget string
	data       []byte
	entries    []string // optional explicit directory entries
	xattrs     map[string][]byte
	xattrErr   error
	openErr    error
	openDirErr error
	accessErr  error
	readErr    error
	statErr    error
	lstatErr   error
}

// fakeFS is an in-memory POSIX mode/owner filesystem table for doctor tests.
type fakeFS struct {
	files    map[string]*fakeEntry
	nextIno  uint64
	xattrErr error // global xattr error override (e.g. syscall.EOPNOTSUPP)
}

func newFakeFS() *fakeFS {
	return &fakeFS{
		files: map[string]*fakeEntry{
			"/": {mode: fs.ModeDir | 0o755, uid: 0, gid: 0, dev: 1, ino: 1, isDir: true},
		},
		nextIno: 2,
	}
}

func (f *fakeFS) allocIno() uint64 {
	if f.nextIno == 0 {
		f.nextIno = 2
	}
	ino := f.nextIno
	f.nextIno++
	return ino
}

func (f *fakeFS) addDir(p string, mode fs.FileMode, uid, gid uint32) {
	p = path.Clean(p)
	f.ensureParents(p)
	f.files[p] = &fakeEntry{
		mode:  fs.ModeDir | (mode & fakeModeBits),
		uid:   uid,
		gid:   gid,
		dev:   1,
		ino:   f.allocIno(),
		isDir: true,
	}
}

func (f *fakeFS) addFile(p string, mode fs.FileMode, uid, gid uint32, data []byte) {
	p = path.Clean(p)
	f.ensureParents(p)
	f.files[p] = &fakeEntry{
		mode:  mode & fakeModeBits,
		uid:   uid,
		gid:   gid,
		dev:   1,
		ino:   f.allocIno(),
		isDir: false,
		data:  append([]byte(nil), data...),
	}
}

func (f *fakeFS) addSetIDFile(p string, mode fs.FileMode, uid, gid uint32) {
	f.addFile(p, mode, uid, gid, []byte("ELF"))
}

func (f *fakeFS) setXattr(p, attr string, val []byte) {
	p = path.Clean(p)
	e, ok := f.files[p]
	if !ok {
		panic("setXattr on missing fakeFS path: " + p)
	}
	if e.xattrs == nil {
		e.xattrs = map[string][]byte{}
	}
	e.xattrs[attr] = append([]byte(nil), val...)
}

func (f *fakeFS) addSymlink(p, target string, uid, gid uint32) {
	p = path.Clean(p)
	f.ensureParents(p)
	f.files[p] = &fakeEntry{
		mode:       fs.ModeSymlink | 0o777,
		uid:        uid,
		gid:        gid,
		dev:        1,
		ino:        f.allocIno(),
		linkTarget: target,
	}
}

func (f *fakeFS) ensureParents(p string) {
	dir := path.Dir(p)
	if dir == "." || dir == "/" || dir == p {
		return
	}
	if _, ok := f.files[dir]; ok {
		return
	}
	f.ensureParents(dir)
	f.files[dir] = &fakeEntry{
		mode:  fs.ModeDir | 0o755,
		uid:   0,
		gid:   0,
		dev:   1,
		ino:   f.allocIno(),
		isDir: true,
	}
}

func hasPerm(entry *fakeEntry, uid uint32, gids []uint32, need fs.FileMode) bool {
	if uid == 0 {
		return true
	}
	perm := entry.mode.Perm()
	if entry.uid == uid {
		return perm&(need<<6) != 0
	}
	if slices.Contains(gids, entry.gid) {
		return perm&(need<<3) != 0
	}
	return perm&need != 0
}

func (f *fakeFS) resolvePath(p, op string, uid uint32, gids []uint32, followLast bool) (string, *fakeEntry, error) {
	p = path.Clean(p)
	if p == "/" {
		e, ok := f.files["/"]
		if !ok {
			return "", nil, &os.PathError{Op: op, Path: p, Err: syscall.ENOENT}
		}
		return "/", e, nil
	}
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
	cur := "/"
	links := 0
	for len(segs) > 0 {
		curEntry, ok := f.files[cur]
		if !ok {
			return "", nil, &os.PathError{Op: op, Path: p, Err: syscall.ENOENT}
		}
		if !curEntry.isDir {
			return "", nil, &os.PathError{Op: op, Path: p, Err: syscall.ENOTDIR}
		}
		if !hasPerm(curEntry, uid, gids, 0o1) {
			return "", nil, &os.PathError{Op: op, Path: p, Err: syscall.EACCES}
		}

		seg := segs[0]
		segs = segs[1:]
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			cur = path.Dir(cur)
			continue
		}

		next := path.Join(cur, seg)
		e, exists := f.files[next]
		if !exists {
			return "", nil, &os.PathError{Op: op, Path: p, Err: syscall.ENOENT}
		}
		if e.mode&fs.ModeSymlink != 0 {
			if len(segs) == 0 && !followLast {
				return next, e, nil
			}
			links++
			if links > 40 {
				return "", nil, &os.PathError{Op: op, Path: p, Err: syscall.ELOOP}
			}
			target := e.linkTarget
			if strings.HasPrefix(target, "/") {
				cur = "/"
				target = strings.TrimPrefix(target, "/")
			}
			var targetSegs []string
			if target != "" {
				targetSegs = strings.Split(target, "/")
			}
			segs = append(targetSegs, segs...)
			continue
		}
		cur = next
	}
	e, ok := f.files[cur]
	if !ok {
		return "", nil, &os.PathError{Op: op, Path: p, Err: syscall.ENOENT}
	}
	return cur, e, nil
}

// walkNoFollow models the Unix openat component walk: it starts at "/" and
// refuses any symlink or non-directory intermediate component with ENOTDIR,
// returning the final path and entry without following a final symlink.
func (f *fakeFS) walkNoFollow(p, op string, uid uint32, gids []uint32) (string, *fakeEntry, error) {
	if !strings.HasPrefix(p, "/") {
		return "", nil, &os.PathError{Op: op, Path: p, Err: syscall.EINVAL}
	}
	var segs []string
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return "", nil, &os.PathError{Op: op, Path: p, Err: syscall.EINVAL}
		}
		segs = append(segs, seg)
	}
	cur := "/"
	curEntry, ok := f.files["/"]
	if !ok {
		return "", nil, &os.PathError{Op: op, Path: "/", Err: syscall.ENOENT}
	}
	if !curEntry.isDir {
		return "", nil, &os.PathError{Op: op, Path: "/", Err: syscall.ENOTDIR}
	}
	if len(segs) == 0 {
		return "/", curEntry, nil
	}
	for _, seg := range segs[:len(segs)-1] {
		if !hasPerm(curEntry, uid, gids, 0o1) {
			return "", nil, &os.PathError{Op: op, Path: cur, Err: syscall.EACCES}
		}
		next := path.Join(cur, seg)
		e, exists := f.files[next]
		if !exists {
			return "", nil, &os.PathError{Op: op, Path: next, Err: syscall.ENOENT}
		}
		if e.mode&fs.ModeSymlink != 0 || !e.isDir {
			return "", nil, &os.PathError{Op: op, Path: next, Err: syscall.ENOTDIR}
		}
		cur = next
		curEntry = e
	}
	if !hasPerm(curEntry, uid, gids, 0o1) {
		return "", nil, &os.PathError{Op: op, Path: path.Join(cur, segs[len(segs)-1]), Err: syscall.EACCES}
	}
	finalPath := path.Join(cur, segs[len(segs)-1])
	e, exists := f.files[finalPath]
	if !exists {
		return "", nil, &os.PathError{Op: op, Path: finalPath, Err: syscall.ENOENT}
	}
	return finalPath, e, nil
}

// symlinkComponent returns the first path component in p that is modeled as a
// symlink in fakeFS, if any.
func (f *fakeFS) symlinkComponent(p string) (string, bool) {
	if f == nil || !strings.HasPrefix(p, "/") {
		return "", false
	}
	cur := ""
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." {
			continue
		}
		cur += "/" + seg
		if e, ok := f.files[cur]; ok && e.mode&fs.ModeSymlink != 0 {
			return cur, true
		}
	}
	return "", false
}

func (f *fakeFS) openReadOnly(p string, uid uint32, gids []uint32) error {
	resolved, e, err := f.walkNoFollow(p, "open", uid, gids)
	if err != nil {
		return err
	}
	if e.openErr != nil {
		return e.openErr
	}
	if e.mode&fs.ModeSymlink != 0 {
		return &os.PathError{Op: "open", Path: resolved, Err: syscall.ELOOP}
	}
	if !hasPerm(e, uid, gids, 0o4) {
		return &os.PathError{Op: "open", Path: resolved, Err: syscall.EACCES}
	}
	return nil
}

func (f *fakeFS) openDir(p string, uid uint32, gids []uint32) ([]string, error) {
	resolved, e, err := f.walkNoFollow(p, "open", uid, gids)
	if err != nil {
		return nil, err
	}
	if e.openDirErr != nil {
		return nil, e.openDirErr
	}
	if e.mode&fs.ModeSymlink != 0 {
		return nil, &os.PathError{Op: "open", Path: resolved, Err: syscall.ELOOP}
	}
	if !e.isDir {
		return nil, &os.PathError{Op: "open", Path: resolved, Err: syscall.ENOTDIR}
	}
	if !hasPerm(e, uid, gids, 0o4) || !hasPerm(e, uid, gids, 0o1) {
		return nil, &os.PathError{Op: "open", Path: resolved, Err: syscall.EACCES}
	}
	if e.entries != nil {
		out := append([]string(nil), e.entries...)
		sort.Strings(out)
		return out, nil
	}
	var names []string
	for k := range f.files {
		if k == resolved {
			continue
		}
		if path.Dir(k) == resolved {
			names = append(names, path.Base(k))
		}
	}
	sort.Strings(names)
	return names, nil
}

func (f *fakeFS) accessWrite(p string, uid uint32, gids []uint32) error {
	resolved, e, err := f.walkNoFollow(p, "access", uid, gids)
	if err != nil {
		return err
	}
	if e.accessErr != nil {
		return e.accessErr
	}
	if e.mode&fs.ModeSymlink != 0 {
		return &os.PathError{Op: "access", Path: resolved, Err: syscall.ELOOP}
	}
	if !hasPerm(e, uid, gids, 0o2) {
		return &os.PathError{Op: "access", Path: resolved, Err: syscall.EACCES}
	}
	return nil
}

func (f *fakeFS) readFile(p string, uid uint32, gids []uint32) ([]byte, error) {
	resolved, e, err := f.walkNoFollow(p, "open", uid, gids)
	if err != nil {
		return nil, err
	}
	if e.readErr != nil {
		return nil, e.readErr
	}
	if e.mode&fs.ModeSymlink != 0 {
		return nil, &os.PathError{Op: "open", Path: resolved, Err: syscall.ELOOP}
	}
	if e.isDir {
		return nil, &os.PathError{Op: "read", Path: resolved, Err: syscall.EISDIR}
	}
	if !hasPerm(e, uid, gids, 0o4) {
		return nil, &os.PathError{Op: "open", Path: resolved, Err: syscall.EACCES}
	}
	return append([]byte(nil), e.data...), nil
}

func (f *fakeFS) stat(p string, uid uint32, gids []uint32) (FileStat, error) {
	p = path.Clean(p)
	if e, ok := f.files[p]; ok && e.statErr != nil {
		return FileStat{}, e.statErr
	}
	_, e, err := f.resolvePath(p, "stat", uid, gids, true)
	if err != nil {
		return FileStat{}, err
	}
	return FileStat{
		Mode:  e.mode,
		UID:   e.uid,
		GID:   e.gid,
		Dev:   e.dev,
		Ino:   e.ino,
		IsDir: e.isDir,
	}, nil
}

func (f *fakeFS) lstat(p string, uid uint32, gids []uint32) (FileStat, error) {
	_, e, err := f.walkNoFollow(p, "lstat", uid, gids)
	if err != nil {
		return FileStat{}, err
	}
	if e.lstatErr != nil {
		return FileStat{}, e.lstatErr
	}
	return FileStat{
		Mode:  e.mode,
		UID:   e.uid,
		GID:   e.gid,
		Dev:   e.dev,
		Ino:   e.ino,
		IsDir: e.isDir,
	}, nil
}

func (f *fakeFS) entryStat(e *fakeEntry) FileStat {
	return FileStat{
		Mode:  e.mode,
		UID:   e.uid,
		GID:   e.gid,
		Dev:   e.dev,
		Ino:   e.ino,
		IsDir: e.isDir,
	}
}

func (f *fakeFS) walkDir(root string, uid uint32, gids []uint32, fn func(string, FileStat, error) error) error {
	cleanRoot := path.Clean(root)
	e, ok := f.files[cleanRoot]
	if !ok {
		return fn(cleanRoot, FileStat{}, &os.PathError{Op: "lstat", Path: cleanRoot, Err: syscall.ENOENT})
	}
	if e.lstatErr != nil {
		return fn(cleanRoot, FileStat{}, e.lstatErr)
	}
	return f.walkNode(cleanRoot, e, uid, gids, fn)
}

func (f *fakeFS) walkNode(p string, e *fakeEntry, uid uint32, gids []uint32, fn func(string, FileStat, error) error) error {
	st := f.entryStat(e)
	if !e.isDir || e.mode&fs.ModeSymlink != 0 {
		return fn(p, st, nil)
	}
	if err := fn(p, st, nil); err != nil {
		if errors.Is(err, fs.SkipDir) {
			return nil
		}
		return err
	}
	if e.openDirErr != nil {
		if err := fn(p, st, e.openDirErr); err != nil && !errors.Is(err, fs.SkipDir) {
			return err
		}
		return nil
	}
	if !hasPerm(e, uid, gids, 0o4) || !hasPerm(e, uid, gids, 0o1) {
		if err := fn(p, st, &os.PathError{Op: "open", Path: p, Err: syscall.EACCES}); err != nil && !errors.Is(err, fs.SkipDir) {
			return err
		}
		return nil
	}
	var children []string
	for k := range f.files {
		if k == p {
			continue
		}
		if path.Dir(k) == p {
			children = append(children, k)
		}
	}
	sort.Strings(children)
	for _, child := range children {
		ce := f.files[child]
		if err := f.walkNode(child, ce, uid, gids, fn); err != nil {
			return err
		}
	}
	return nil
}

func (f *fakeFS) getXattr(p, attr string, uid uint32, gids []uint32) ([]byte, error) {
	if f.xattrErr != nil {
		return nil, f.xattrErr
	}
	_, e, err := f.walkNoFollow(p, "lgetxattr", uid, gids)
	if err != nil {
		return nil, err
	}
	if e.xattrErr != nil {
		return nil, e.xattrErr
	}
	val, ok := e.xattrs[attr]
	if !ok {
		return nil, syscall.ENODATA
	}
	return append([]byte(nil), val...), nil
}

// fakeProcess holds per-PID state for fakeProc.
type fakeProcess struct {
	uid        uint32
	euid       uint32
	suid       uint32
	fsuid      uint32
	statusData []byte
	statusErr  error
	environErr error
	// environReadable forces /proc/<pid>/environ open to succeed when true.
	environReadable bool
}

// fakeProc simulates current-user identity, effective capabilities, and /proc.
type fakeProc struct {
	uid            int
	username       string
	gids           []uint32
	userErr        error
	capEff         uint64
	capErr         error
	ptraceScope    string
	ptraceScopeErr error
	procs          map[int]*fakeProcess
}

func newFakeProc(uid int, username string) *fakeProc {
	return &fakeProc{
		uid:         uid,
		username:    username,
		ptraceScope: "1\n",
		procs:       map[int]*fakeProcess{},
	}
}

func (p *fakeProc) addProcess(pid int, uid uint32) *fakeProcess {
	proc := &fakeProcess{
		uid:   uid,
		euid:  uid,
		suid:  uid,
		fsuid: uid,
	}
	p.procs[pid] = proc
	return proc
}

func (p *fakeProc) handleOpenReadOnly(filePath string) (handled bool, err error) {
	pid, leaf, ok := parseProcPIDPath(filePath)
	if !ok || leaf != "environ" {
		return false, nil
	}
	proc, exists := p.procs[pid]
	if !exists {
		return true, &os.PathError{Op: "open", Path: filePath, Err: syscall.ENOENT}
	}
	if proc.environErr != nil {
		return true, proc.environErr
	}
	if proc.environReadable || p.uid == 0 || (p.uid >= 0 && uint32(p.uid) == proc.euid) {
		return true, nil
	}
	return true, &os.PathError{Op: "open", Path: filePath, Err: syscall.EACCES}
}

func (p *fakeProc) handleReadFile(filePath string) (handled bool, data []byte, err error) {
	if filePath == "/proc/sys/kernel/yama/ptrace_scope" {
		if p.ptraceScopeErr != nil {
			return true, nil, p.ptraceScopeErr
		}
		return true, []byte(p.ptraceScope), nil
	}
	pid, leaf, ok := parseProcPIDPath(filePath)
	if !ok || leaf != "status" {
		return false, nil, nil
	}
	proc, exists := p.procs[pid]
	if !exists {
		return true, nil, &os.PathError{Op: "open", Path: filePath, Err: syscall.ENOENT}
	}
	if proc.statusErr != nil {
		return true, nil, proc.statusErr
	}
	if proc.statusData != nil {
		return true, append([]byte(nil), proc.statusData...), nil
	}
	body := fmt.Sprintf("Name:\tweistack\nUid:\t%d\t%d\t%d\t%d\n", proc.uid, proc.euid, proc.suid, proc.fsuid)
	return true, []byte(body), nil
}

func (p *fakeProc) handleLstat(filePath string) (handled bool, st FileStat, err error) {
	clean := path.Clean(filePath)
	switch clean {
	case "/proc", "/proc/sys", "/proc/sys/kernel", "/proc/sys/kernel/yama":
		return true, FileStat{Mode: fs.ModeDir | 0o555, IsDir: true}, nil
	case "/proc/sys/kernel/yama/ptrace_scope":
		if p.ptraceScopeErr != nil {
			return true, FileStat{}, p.ptraceScopeErr
		}
		return true, FileStat{Mode: 0o644}, nil
	}
	if rest, ok := strings.CutPrefix(clean, "/proc/"); ok && !strings.Contains(rest, "/") {
		if pid, convErr := strconv.Atoi(rest); convErr == nil && pid > 0 {
			proc, exists := p.procs[pid]
			if !exists {
				return true, FileStat{}, &os.PathError{Op: "lstat", Path: filePath, Err: syscall.ENOENT}
			}
			return true, FileStat{Mode: fs.ModeDir | 0o555, UID: proc.euid, IsDir: true}, nil
		}
	}
	pid, leaf, ok := parseProcPIDPath(clean)
	if !ok || (leaf != "status" && leaf != "environ") {
		return false, FileStat{}, nil
	}
	proc, exists := p.procs[pid]
	if !exists {
		return true, FileStat{}, &os.PathError{Op: "lstat", Path: filePath, Err: syscall.ENOENT}
	}
	mode := fs.FileMode(0o444)
	if leaf == "environ" {
		mode = 0o400
	}
	return true, FileStat{Mode: mode, UID: proc.euid}, nil
}

func parseProcPIDPath(p string) (pid int, leaf string, ok bool) {
	rest, found := strings.CutPrefix(path.Clean(p), "/proc/")
	if !found {
		return 0, "", false
	}
	pidStr, leaf, hasSlash := strings.Cut(rest, "/")
	if !hasSlash || strings.Contains(leaf, "/") {
		return 0, "", false
	}
	n, err := strconv.Atoi(pidStr)
	if err != nil || n <= 0 {
		return 0, "", false
	}
	return n, leaf, true
}

// fakeRunResult is a canned response for fakeRun.
type fakeRunResult struct {
	stdout []byte
	stderr []byte
	err    error
}

// fakeRun maps exact command lines (or a custom handler) to canned results,
// and simulates LookPath lookups.
type fakeRun struct {
	commands    map[string]fakeRunResult
	handler     func(ctx context.Context, name string, args ...string) ([]byte, []byte, error)
	paths       map[string]string
	lookPathErr map[string]error
}

func newFakeRun() *fakeRun {
	return &fakeRun{
		commands:    map[string]fakeRunResult{},
		paths:       map[string]string{},
		lookPathErr: map[string]error{},
	}
}

func (r *fakeRun) set(cmdLine string, stdout, stderr string, err error) {
	r.commands[cmdLine] = fakeRunResult{
		stdout: []byte(stdout),
		stderr: []byte(stderr),
		err:    err,
	}
}

func (r *fakeRun) setPath(name, resolved string) {
	if r.paths == nil {
		r.paths = map[string]string{}
	}
	r.paths[name] = resolved
}

func (r *fakeRun) setPathErr(name string, err error) {
	if r.lookPathErr == nil {
		r.lookPathErr = map[string]error{}
	}
	r.lookPathErr[name] = err
}

func (r *fakeRun) lookPath(file string) (string, error) {
	if r == nil {
		return "", &exec.Error{Name: file, Err: exec.ErrNotFound}
	}
	if err, ok := r.lookPathErr[file]; ok {
		return "", err
	}
	if p, ok := r.paths[file]; ok {
		return p, nil
	}
	return "", &exec.Error{Name: file, Err: exec.ErrNotFound}
}

func (r *fakeRun) run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	if r.handler != nil {
		return r.handler(ctx, name, args...)
	}
	key := name
	if len(args) > 0 {
		key += " " + strings.Join(args, " ")
	}
	res, ok := r.commands[key]
	if !ok {
		return nil, nil, &exec.Error{Name: name, Err: exec.ErrNotFound}
	}
	return append([]byte(nil), res.stdout...), append([]byte(nil), res.stderr...), res.err
}

// fakeNet simulates Unix domain socket connect probes.
type fakeNet struct {
	sockets map[string]error
}

func newFakeNet() *fakeNet {
	return &fakeNet{
		sockets: map[string]error{},
	}
}

func (n *fakeNet) setSocket(socketPath string, err error) {
	if n.sockets == nil {
		n.sockets = map[string]error{}
	}
	n.sockets[socketPath] = err
}

func (n *fakeNet) dialUnix(_ context.Context, socketPath string) error {
	if n == nil {
		return &os.PathError{Op: "dial", Path: socketPath, Err: syscall.ENOENT}
	}
	if err, ok := n.sockets[socketPath]; ok {
		return err
	}
	return &os.PathError{Op: "dial", Path: socketPath, Err: syscall.ENOENT}
}

// fakeIDs simulates effective group lists, group name lookups, home directory,
// and invoking PID.
type fakeIDs struct {
	groups         []int
	groupsErr      error
	groupNames     map[int]string
	groupLookupErr map[int]error
	homeDir        string
	homeErr        error
	pid            int
}

func newFakeIDs(primaryGID int, groupName, homeDir string) *fakeIDs {
	return &fakeIDs{
		groups:         []int{primaryGID},
		groupNames:     map[int]string{primaryGID: groupName},
		groupLookupErr: map[int]error{},
		homeDir:        homeDir,
		pid:            1234,
	}
}

func (i *fakeIDs) addGroup(gid int, name string) {
	if !slices.Contains(i.groups, gid) {
		i.groups = append(i.groups, gid)
	}
	if i.groupNames == nil {
		i.groupNames = map[int]string{}
	}
	if name != "" {
		i.groupNames[gid] = name
	}
}

// fakeSystem composes fakeFS, fakeProc, fakeRun, fakeNet, and fakeIDs to implement System.
type fakeSystem struct {
	goos      string
	fs        *fakeFS
	proc      *fakeProc
	runner    *fakeRun
	net       *fakeNet
	ids       *fakeIDs
	marker    service.Marker
	markerErr error
	now       time.Time
	mounts    []Mount
	reach     fakeReach
}

func (s *fakeSystem) GOOS() string {
	if s.goos == "" {
		return "linux"
	}
	return s.goos
}

func (s *fakeSystem) uid() uint32 {
	if s.proc == nil || s.proc.uid < 0 {
		return 65534
	}
	return uint32(s.proc.uid)
}

func (s *fakeSystem) gids() []uint32 {
	if s.ids != nil && len(s.ids.groups) > 0 {
		out := make([]uint32, 0, len(s.ids.groups))
		for _, g := range s.ids.groups {
			if g >= 0 {
				out = append(out, uint32(g))
			}
		}
		return out
	}
	if s.proc == nil {
		return nil
	}
	return s.proc.gids
}

func (s *fakeSystem) OpenReadOnly(p string) error {
	if sym, ok := s.fs.symlinkComponent(p); ok {
		errNo := syscall.ENOTDIR
		if sym == path.Clean(p) {
			errNo = syscall.ELOOP
		}
		return &os.PathError{Op: "open", Path: sym, Err: errNo}
	}
	if s.proc != nil {
		if handled, err := s.proc.handleOpenReadOnly(p); handled {
			return err
		}
	}
	return s.fs.openReadOnly(p, s.uid(), s.gids())
}

func (s *fakeSystem) OpenDir(p string) ([]string, error) {
	return s.fs.openDir(p, s.uid(), s.gids())
}

func (s *fakeSystem) AccessWrite(p string) error {
	return s.fs.accessWrite(p, s.uid(), s.gids())
}

func (s *fakeSystem) ReadFile(p string) ([]byte, error) {
	if sym, ok := s.fs.symlinkComponent(p); ok {
		errNo := syscall.ENOTDIR
		if sym == path.Clean(p) {
			errNo = syscall.ELOOP
		}
		return nil, &os.PathError{Op: "open", Path: sym, Err: errNo}
	}
	if s.proc != nil {
		if handled, data, err := s.proc.handleReadFile(p); handled {
			return data, err
		}
	}
	return s.fs.readFile(p, s.uid(), s.gids())
}

func (s *fakeSystem) Stat(p string) (FileStat, error) {
	return s.fs.stat(p, s.uid(), s.gids())
}

func (s *fakeSystem) Lstat(p string) (FileStat, error) {
	clean := path.Clean(p)
	if s.fs != nil {
		if _, ok := s.fs.files[clean]; ok {
			return s.fs.lstat(clean, s.uid(), s.gids())
		}
	}
	if s.proc != nil {
		if handled, st, err := s.proc.handleLstat(clean); handled {
			return st, err
		}
	}
	return s.fs.lstat(clean, s.uid(), s.gids())
}

func (s *fakeSystem) WalkDir(root string, fn func(string, FileStat, error) error) error {
	return s.fs.walkDir(root, s.uid(), s.gids(), fn)
}

func (s *fakeSystem) Mounts() ([]Mount, error) { return s.mounts, nil }

func (s *fakeSystem) GetXattr(p, attr string) ([]byte, error) {
	return s.fs.getXattr(p, attr, s.uid(), s.gids())
}

func (s *fakeSystem) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	return s.runner.run(ctx, name, args...)
}

func (s *fakeSystem) LookPath(file string) (string, error) {
	return s.runner.lookPath(file)
}

func (s *fakeSystem) DialUnix(ctx context.Context, socketPath string) error {
	return s.net.dialUnix(ctx, socketPath)
}

func (s *fakeSystem) CurrentUser() (int, string, error) {
	if s.proc == nil {
		return -1, "unknown", nil
	}
	return s.proc.uid, s.proc.username, s.proc.userErr
}

func (s *fakeSystem) UserHomeDir() (string, error) {
	if s.ids != nil {
		if s.ids.homeErr != nil {
			return "", s.ids.homeErr
		}
		return s.ids.homeDir, nil
	}
	if s.proc != nil && s.proc.username != "" {
		return "/home/" + s.proc.username, nil
	}
	return "", nil
}

func (s *fakeSystem) EffectiveGroups() ([]int, error) {
	if s.ids != nil {
		if s.ids.groupsErr != nil {
			return nil, s.ids.groupsErr
		}
		return append([]int(nil), s.ids.groups...), nil
	}
	if s.proc != nil && len(s.proc.gids) > 0 {
		out := make([]int, len(s.proc.gids))
		for i, g := range s.proc.gids {
			out[i] = int(g)
		}
		return out, nil
	}
	return []int{}, nil
}

func (s *fakeSystem) LookupGroupName(gid int) (string, error) {
	if s.ids != nil {
		if err, ok := s.ids.groupLookupErr[gid]; ok {
			return "", err
		}
		if name, ok := s.ids.groupNames[gid]; ok {
			return name, nil
		}
	}
	return "", user.UnknownGroupIdError(strconv.Itoa(gid))
}

func (s *fakeSystem) EffectiveCaps() (uint64, error) {
	if s.proc == nil {
		return 0, nil
	}
	return s.proc.capEff, s.proc.capErr
}

func (s *fakeSystem) PID() int {
	if s.ids != nil && s.ids.pid > 0 {
		return s.ids.pid
	}
	return 1234
}

func (s *fakeSystem) ReadMarker() (service.Marker, error) {
	if s.markerErr != nil {
		return service.Marker{}, s.markerErr
	}
	return s.marker, nil
}

func (s *fakeSystem) Now() time.Time {
	if s.now.IsZero() {
		return time.Date(2026, 12, 18, 14, 30, 0, 0, time.UTC)
	}
	return s.now
}
