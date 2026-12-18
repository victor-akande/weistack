package doctor

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/victor-akande/weistack/internal/service"
)

// fakeEntry represents a file or directory in fakeFS.
type fakeEntry struct {
	mode       fs.FileMode
	uid        uint32
	gid        uint32
	isDir      bool
	data       []byte
	entries    []string // optional explicit directory entries
	openErr    error
	openDirErr error
	accessErr  error
	readErr    error
	statErr    error
}

// fakeFS is an in-memory POSIX mode/owner filesystem table for doctor tests.
type fakeFS struct {
	files map[string]*fakeEntry
}

func newFakeFS() *fakeFS {
	return &fakeFS{
		files: map[string]*fakeEntry{
			"/": {mode: fs.ModeDir | 0o755, uid: 0, gid: 0, isDir: true},
		},
	}
}

func (f *fakeFS) addDir(p string, mode fs.FileMode, uid, gid uint32) {
	p = path.Clean(p)
	f.ensureParents(p)
	f.files[p] = &fakeEntry{
		mode:  fs.ModeDir | (mode & fs.ModePerm),
		uid:   uid,
		gid:   gid,
		isDir: true,
	}
}

func (f *fakeFS) addFile(p string, mode fs.FileMode, uid, gid uint32, data []byte) {
	p = path.Clean(p)
	f.ensureParents(p)
	f.files[p] = &fakeEntry{
		mode:  mode & fs.ModePerm,
		uid:   uid,
		gid:   gid,
		isDir: false,
		data:  append([]byte(nil), data...),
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

func (f *fakeFS) checkAncestors(p string, uid uint32, gids []uint32) error {
	p = path.Clean(p)
	if p == "/" {
		return nil
	}
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	cur := ""
	for i := range len(parts) - 1 {
		cur += "/" + parts[i]
		e, ok := f.files[cur]
		if !ok {
			return &os.PathError{Op: "stat", Path: p, Err: syscall.ENOENT}
		}
		if !e.isDir {
			return &os.PathError{Op: "stat", Path: p, Err: syscall.ENOTDIR}
		}
		if !hasPerm(e, uid, gids, 0o1) {
			return &os.PathError{Op: "stat", Path: p, Err: syscall.EACCES}
		}
	}
	return nil
}

func (f *fakeFS) openReadOnly(p string, uid uint32, gids []uint32) error {
	p = path.Clean(p)
	if e, ok := f.files[p]; ok && e.openErr != nil {
		return e.openErr
	}
	if err := f.checkAncestors(p, uid, gids); err != nil {
		return err
	}
	e, ok := f.files[p]
	if !ok {
		return &os.PathError{Op: "open", Path: p, Err: syscall.ENOENT}
	}
	if !hasPerm(e, uid, gids, 0o4) {
		return &os.PathError{Op: "open", Path: p, Err: syscall.EACCES}
	}
	return nil
}

func (f *fakeFS) openDir(p string, uid uint32, gids []uint32) ([]string, error) {
	p = path.Clean(p)
	if e, ok := f.files[p]; ok && e.openDirErr != nil {
		return nil, e.openDirErr
	}
	if err := f.checkAncestors(p, uid, gids); err != nil {
		return nil, err
	}
	e, ok := f.files[p]
	if !ok {
		return nil, &os.PathError{Op: "open", Path: p, Err: syscall.ENOENT}
	}
	if !e.isDir {
		return nil, &os.PathError{Op: "open", Path: p, Err: syscall.ENOTDIR}
	}
	if !hasPerm(e, uid, gids, 0o4) || !hasPerm(e, uid, gids, 0o1) {
		return nil, &os.PathError{Op: "open", Path: p, Err: syscall.EACCES}
	}
	if e.entries != nil {
		out := append([]string(nil), e.entries...)
		sort.Strings(out)
		return out, nil
	}
	var names []string
	for k := range f.files {
		if k == p {
			continue
		}
		if path.Dir(k) == p {
			names = append(names, path.Base(k))
		}
	}
	sort.Strings(names)
	return names, nil
}

func (f *fakeFS) accessWrite(p string, uid uint32, gids []uint32) error {
	p = path.Clean(p)
	if e, ok := f.files[p]; ok && e.accessErr != nil {
		return e.accessErr
	}
	if err := f.checkAncestors(p, uid, gids); err != nil {
		return err
	}
	e, ok := f.files[p]
	if !ok {
		return &os.PathError{Op: "access", Path: p, Err: syscall.ENOENT}
	}
	if !hasPerm(e, uid, gids, 0o2) {
		return &os.PathError{Op: "access", Path: p, Err: syscall.EACCES}
	}
	return nil
}

func (f *fakeFS) readFile(p string, uid uint32, gids []uint32) ([]byte, error) {
	p = path.Clean(p)
	if e, ok := f.files[p]; ok && e.readErr != nil {
		return nil, e.readErr
	}
	if err := f.checkAncestors(p, uid, gids); err != nil {
		return nil, err
	}
	e, ok := f.files[p]
	if !ok {
		return nil, &os.PathError{Op: "open", Path: p, Err: syscall.ENOENT}
	}
	if e.isDir {
		return nil, &os.PathError{Op: "read", Path: p, Err: syscall.EISDIR}
	}
	if !hasPerm(e, uid, gids, 0o4) {
		return nil, &os.PathError{Op: "open", Path: p, Err: syscall.EACCES}
	}
	return append([]byte(nil), e.data...), nil
}

func (f *fakeFS) stat(p string, uid uint32, gids []uint32) (FileStat, error) {
	p = path.Clean(p)
	if e, ok := f.files[p]; ok && e.statErr != nil {
		return FileStat{}, e.statErr
	}
	if err := f.checkAncestors(p, uid, gids); err != nil {
		return FileStat{}, err
	}
	e, ok := f.files[p]
	if !ok {
		return FileStat{}, &os.PathError{Op: "stat", Path: p, Err: syscall.ENOENT}
	}
	return FileStat{
		Mode:  e.mode,
		UID:   e.uid,
		GID:   e.gid,
		IsDir: e.isDir,
	}, nil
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

// fakeRun maps exact command lines (or a custom handler) to canned results.
type fakeRun struct {
	commands map[string]fakeRunResult
	handler  func(ctx context.Context, name string, args ...string) ([]byte, []byte, error)
}

func newFakeRun() *fakeRun {
	return &fakeRun{
		commands: map[string]fakeRunResult{},
	}
}

func (r *fakeRun) set(cmdLine string, stdout, stderr string, err error) {
	r.commands[cmdLine] = fakeRunResult{
		stdout: []byte(stdout),
		stderr: []byte(stderr),
		err:    err,
	}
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

// fakeSystem composes fakeFS, fakeProc, and fakeRun to implement System.
type fakeSystem struct {
	goos      string
	fs        *fakeFS
	proc      *fakeProc
	runner    *fakeRun
	marker    service.Marker
	markerErr error
	now       time.Time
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
	if s.proc == nil {
		return nil
	}
	return s.proc.gids
}

func (s *fakeSystem) OpenReadOnly(p string) error {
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

func (s *fakeSystem) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	return s.runner.run(ctx, name, args...)
}

func (s *fakeSystem) CurrentUser() (int, string, error) {
	if s.proc == nil {
		return -1, "unknown", nil
	}
	return s.proc.uid, s.proc.username, s.proc.userErr
}

func (s *fakeSystem) EffectiveCaps() (uint64, error) {
	if s.proc == nil {
		return 0, nil
	}
	return s.proc.capEff, s.proc.capErr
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
