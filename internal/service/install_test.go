package service

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/version"
)

type recordedCmd struct {
	Path string
	Args []string
	Env  []string
}

type fakeLinuxEnv struct {
	t             *testing.T
	root          string
	sys           *System
	cmds          []recordedCmd
	provedAddrs   []string
	now           time.Time
	failCmd       func(path string, args []string) (stdout, stderr []byte, err error, handled bool)
	serviceFile   map[string][]byte
	uidOverride   map[string]uint32
	devOverride   map[string]uint64
	inoOverride   map[string]uint64
	unreadDirs    map[string]error
	darwinUserDir string
}

func makeTestCertPEM(t *testing.T, cn string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func newFakeLinuxEnv(t *testing.T) *fakeLinuxEnv {
	t.Helper()
	root := t.TempDir()
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	e := &fakeLinuxEnv{
		t:           t,
		root:        root,
		now:         time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC),
		serviceFile: make(map[string][]byte),
		uidOverride: make(map[string]uint32),
		devOverride: make(map[string]uint64),
		inoOverride: make(map[string]uint64),
		unreadDirs:  make(map[string]error),
	}

	// Set up basic Linux hierarchy inside root.
	e.mkdir("/run/systemd/system", 0o755)
	e.mkdir("/usr/bin", 0o755)
	e.mkdir("/usr/sbin", 0o755)
	e.mkdir("/usr/local/bin", 0o755)
	e.mkdir("/etc/systemd/system", 0o755)
	e.mkdir("/etc/weistack", 0o755)
	e.mkdir("/var/lib", 0o755)
	e.mkdir("/tmp", 0o755)
	e.mkdir("/var/tmp", 0o755)

	e.writeFile("/usr/bin/systemctl", []byte("#!/bin/sh\n"), 0o755)
	e.writeFile("/usr/sbin/useradd", []byte("#!/bin/sh\n"), 0o755)
	e.writeFile("/usr/sbin/userdel", []byte("#!/bin/sh\n"), 0o755)
	e.writeFile("/usr/local/bin/weistack", []byte("fake-weistack-binary-bytes"), 0o755)
	e.writeFile("/etc/passwd", []byte("root:x:0:0:root:/root:/bin/bash\n"), 0o644)
	e.writeFile("/etc/group", []byte("root:x:0:\n"), 0o644)

	proxyCA := makeTestCertPEM(t, "WeiStack Proxy CA")
	lanCA := makeTestCertPEM(t, "WeiStack LAN CA")
	e.serviceFile["/var/lib/weistack/tls/ca.pem"] = proxyCA
	e.serviceFile["/var/lib/weistack/tls/lan-ca.pem"] = lanCA

	e.sys = &System{
		GOOS:    "linux",
		RootUID: 0,
		EUID:    func() int { return 0 },
		Getenv:  func(string) string { return "" },
		Executable: func() (string, error) {
			return "/usr/local/bin/weistack", nil
		},
		Lstat: func(p string) (FileMeta, error) {
			return e.statPath(p, true)
		},
		Stat: func(p string) (FileMeta, error) {
			return e.statPath(p, false)
		},
		EvalSymlinks: func(p string) (string, error) {
			hp := e.hostPath(p)
			resolved, err := filepath.EvalSymlinks(hp)
			if err != nil {
				return "", err
			}
			if resolved == resolvedRoot {
				return "/", nil
			}
			prefix := resolvedRoot + string(filepath.Separator)
			if rest, ok := strings.CutPrefix(resolved, prefix); ok {
				return "/" + filepath.ToSlash(rest), nil
			}
			return resolved, nil
		},
		ReadFile: func(p string) ([]byte, error) {
			return os.ReadFile(e.hostPath(p))
		},
		ReadServiceFileFn: func(p string, _ uint32) ([]byte, error) {
			data, ok := e.serviceFile[path.Clean(p)]
			if !ok {
				return nil, &Error{Kind: KindData, Err: &os.PathError{Op: "open", Path: p, Err: os.ErrNotExist}}
			}
			return data, nil
		},
		WriteFile: func(p string, data []byte, perm fs.FileMode) error {
			hp := e.hostPath(p)
			if err := os.MkdirAll(filepath.Dir(hp), 0o755); err != nil {
				return err
			}
			return os.WriteFile(hp, data, perm)
		},
		WriteExclusiveFile: func(p string, data []byte, perm fs.FileMode, _, _ int) error {
			return writeExclusiveFile(e.hostPath(p), data, perm, -1, -1)
		},
		MkdirAll: func(p string, perm fs.FileMode) error {
			return os.MkdirAll(e.hostPath(p), perm)
		},
		Chown: func(_ string, _, _ int) error {
			return nil
		},
		Chmod: func(p string, perm fs.FileMode) error {
			return os.Chmod(e.hostPath(p), perm)
		},
		Remove: func(p string) error {
			return os.Remove(e.hostPath(p))
		},
		RemoveAll: func(p string) error {
			return os.RemoveAll(e.hostPath(p))
		},
		Rename: func(oldp, newp string) error {
			return os.Rename(e.hostPath(oldp), e.hostPath(newp))
		},
		ReadDir: func(p string) ([]fs.DirEntry, error) {
			if err, ok := e.unreadDirs[path.Clean(p)]; ok {
				return nil, err
			}
			return os.ReadDir(e.hostPath(p))
		},
		RunCmd: func(_ context.Context, cmdPath string, args, env []string) ([]byte, []byte, error) {
			e.cmds = append(e.cmds, recordedCmd{
				Path: cmdPath,
				Args: append([]string(nil), args...),
				Env:  append([]string(nil), env...),
			})
			if e.failCmd != nil {
				if out, stderr, err, handled := e.failCmd(cmdPath, args); handled {
					return out, stderr, err
				}
			}
			if cmdPath == "/usr/bin/systemctl" && len(args) == 1 && args[0] == "--version" {
				return []byte("systemd 255 (255.4-1ubuntu8.4)\n"), nil, nil
			}
			if cmdPath == "/usr/sbin/useradd" {
				// Simulate useradd --system --user-group ... weistack
				passwd, _ := os.ReadFile(e.hostPath("/etc/passwd"))
				passwd = append(passwd, []byte("weistack:x:998:998::/var/lib/weistack:/usr/sbin/nologin\n")...)
				_ = os.WriteFile(e.hostPath("/etc/passwd"), passwd, 0o644)
				grp, _ := os.ReadFile(e.hostPath("/etc/group"))
				grp = append(grp, []byte("weistack:x:998:\n")...)
				_ = os.WriteFile(e.hostPath("/etc/group"), grp, 0o644)
				return nil, nil, nil
			}
			if cmdPath == "/usr/bin/sudo" && e.darwinUserDir != "" &&
				reflect.DeepEqual(args, []string{"-n", "-u", DarwinUser, "--", "/usr/bin/getconf", "DARWIN_USER_DIR"}) {
				return []byte(e.darwinUserDir + "\n"), nil, nil
			}
			return nil, nil, nil
		},
		HasIPv6Loopback: func() bool { return true },
		TryListen:       func(string) error { return nil },
		ListMounts: func() ([]Mount, error) {
			return []Mount{{MountPoint: "/", FSType: "ext4", Local: true}}, nil
		},
		Now:          func() time.Time { return e.now },
		VerifyBinary: func(_ string, _ FileMeta) error { return nil },
		ProveFn: func(_ context.Context, target Target, readCA func() ([]byte, error)) (string, error) {
			e.provedAddrs = append(e.provedAddrs, target.Addr)
			if _, err := readCA(); err != nil {
				return "", err
			}
			return "weistack.myhuaweicloud.com", nil
		},
	}

	return e
}

func (e *fakeLinuxEnv) hostPath(p string) string {
	clean := path.Clean(p)
	if clean == "/" {
		return e.root
	}
	return filepath.Join(e.root, filepath.FromSlash(strings.TrimPrefix(clean, "/")))
}

func (e *fakeLinuxEnv) mkdir(p string, perm fs.FileMode) {
	e.t.Helper()
	if err := os.MkdirAll(e.hostPath(p), perm); err != nil {
		e.t.Fatal(err)
	}
	if err := os.Chmod(e.hostPath(p), perm); err != nil {
		e.t.Fatal(err)
	}
}

func (e *fakeLinuxEnv) writeFile(p string, data []byte, perm fs.FileMode) {
	e.t.Helper()
	hp := e.hostPath(p)
	if err := os.MkdirAll(filepath.Dir(hp), 0o755); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(hp, data, perm); err != nil {
		e.t.Fatal(err)
	}
	if err := os.Chmod(hp, perm); err != nil {
		e.t.Fatal(err)
	}
}

func (e *fakeLinuxEnv) statPath(p string, lstat bool) (FileMeta, error) {
	clean := path.Clean(p)
	if clean == "/" {
		dev := uint64(1)
		if d, ok := e.devOverride[clean]; ok {
			dev = d
		}
		ino := uint64(1)
		if realMeta, metaErr := lstatMeta(e.root); metaErr == nil && realMeta.Ino != 0 {
			ino = realMeta.Ino
		}
		if i, ok := e.inoOverride[clean]; ok {
			ino = i
		}
		return FileMeta{Mode: fs.ModeDir | 0o755, UID: 0, GID: 0, Dev: dev, Ino: ino}, nil
	}
	hp := e.hostPath(clean)
	var (
		info fs.FileInfo
		err  error
	)
	if lstat {
		info, err = os.Lstat(hp)
	} else {
		info, err = os.Stat(hp)
	}
	if err != nil {
		return FileMeta{}, err
	}
	uid := uint32(0)
	if u, ok := e.uidOverride[clean]; ok {
		uid = u
	}
	dev := uint64(1)
	if d, ok := e.devOverride[clean]; ok {
		dev = d
	}
	ino := uint64(100)
	if lstat {
		if realMeta, metaErr := lstatMeta(hp); metaErr == nil && realMeta.Ino != 0 {
			ino = realMeta.Ino
		}
	} else {
		if realMeta, metaErr := statMeta(hp); metaErr == nil && realMeta.Ino != 0 {
			ino = realMeta.Ino
		}
	}
	if i, ok := e.inoOverride[clean]; ok {
		ino = i
	}
	return FileMeta{
		Mode: info.Mode(),
		UID:  uid,
		GID:  0,
		Dev:  dev,
		Ino:  ino,
	}, nil
}

func (e *fakeLinuxEnv) hasCmd(cmdPath string, args ...string) bool {
	for _, c := range e.cmds {
		if c.Path == cmdPath && reflect.DeepEqual(c.Args, args) {
			return true
		}
	}
	return false
}

func TestInstallFreshAndIdempotent(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux install test")
	}
	env := newFakeLinuxEnv(t)

	// Fresh install with -lan.
	res, plan, err := Install(context.Background(), env.sys, InstallOptions{
		ServerFlags: []string{"-lan"},
	})
	if err != nil {
		t.Fatalf("first Install() error: %v", err)
	}
	if plan != nil {
		t.Fatalf("expected nil plan on real install")
	}
	if res.Platform != PlatformSystemd || res.User != LinuxUser || res.UID != 998 || res.GID != 998 {
		t.Errorf("unexpected identity in result: %+v", res)
	}
	if !env.hasCmd("/usr/sbin/useradd", "--system", "--user-group", "--home-dir", "/var/lib/weistack", "--no-create-home", "--shell", "/usr/sbin/nologin", "weistack") {
		t.Errorf("expected useradd --user-group command, got cmds: %+v", env.cmds)
	}
	for _, f := range res.Files {
		if f.Change != "created" {
			t.Errorf("first install file %s change = %q, want created", f.Path, f.Change)
		}
	}
	if len(res.Files) != 5 {
		t.Errorf("expected 5 files (socket, lan-socket, approvals-socket, service, marker), got %d: %+v", len(res.Files), res.Files)
	}
	if !reflect.DeepEqual(env.provedAddrs, []string{"127.0.0.1:8780", "[::1]:8780"}) {
		t.Errorf("proved addrs = %v, want [127.0.0.1:8780 [::1]:8780]", env.provedAddrs)
	}
	if res.LANCAIsProxyCA == nil || *res.LANCAIsProxyCA {
		t.Errorf("expected LANCAIsProxyCA=false, got %v", res.LANCAIsProxyCA)
	}
	if res.ProxyCASHA256 == "" || res.LANCASHA256 == "" || res.ProxyCASHA256 == res.LANCASHA256 {
		t.Errorf("unexpected CA fingerprints: proxy=%q lan=%q", res.ProxyCASHA256, res.LANCASHA256)
	}

	// Second install at a later timestamp with identical flags: every file must be unchanged, marker included.
	env.now = env.now.Add(time.Hour)
	env.cmds = nil
	res2, _, err := Install(context.Background(), env.sys, InstallOptions{
		ServerFlags: []string{"-lan"},
	})
	if err != nil {
		t.Fatalf("second Install() error: %v", err)
	}
	for _, f := range res2.Files {
		if f.Change != "unchanged" {
			t.Errorf("second install file %s change = %q, want unchanged", f.Path, f.Change)
		}
	}
	if !env.hasCmd("/usr/bin/systemctl", "restart", "weistack.service") {
		t.Errorf("expected restart on second install, got cmds: %+v", env.cmds)
	}
	m, err := env.sys.ReadMarker(MarkerPath)
	if err != nil {
		t.Fatalf("ReadMarker() error: %v", err)
	}
	wantTime := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	if !m.Installed.Equal(wantTime) || !m.Updated.Equal(wantTime) {
		t.Errorf("marker timestamps changed on no-op install: installed=%s updated=%s", m.Installed, m.Updated)
	}
}

func TestInstallMarkerKeptWhenStartFails(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux install test")
	}
	env := newFakeLinuxEnv(t)
	env.failCmd = func(p string, args []string) ([]byte, []byte, error, bool) {
		if p == "/usr/bin/systemctl" && slices.Equal(args, []string{"start", "weistack.service"}) {
			return nil, []byte("Job for weistack.service failed"), errors.New("exit status 1"), true
		}
		return nil, nil, nil, false
	}

	_, _, err := Install(context.Background(), env.sys, InstallOptions{})
	if err == nil {
		t.Fatal("expected Install() to fail when systemctl start fails")
	}
	var se *Error
	if !errors.As(err, &se) || se.Kind != KindData {
		t.Errorf("err = %T (%v), want *Error KindData", err, err)
	}
	if _, err := env.sys.ReadMarker(MarkerPath); err != nil {
		t.Errorf("marker must be kept when start fails, but ReadMarker failed: %v", err)
	}
}

func TestInstallDropLANRemovesSocket(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux install test")
	}
	env := newFakeLinuxEnv(t)

	if _, _, err := Install(context.Background(), env.sys, InstallOptions{ServerFlags: []string{"-lan"}}); err != nil {
		t.Fatalf("initial -lan install failed: %v", err)
	}
	env.cmds = nil

	// Re-install without -lan.
	res, _, err := Install(context.Background(), env.sys, InstallOptions{})
	if err != nil {
		t.Fatalf("re-install without -lan failed: %v", err)
	}
	if !slices.Equal(res.Removed, []string{LinuxLANSocketPath}) {
		t.Errorf("Removed = %v, want [%s]", res.Removed, LinuxLANSocketPath)
	}
	if !env.hasCmd("/usr/bin/systemctl", "disable", "--now", "weistack-lan.socket") {
		t.Errorf("expected systemctl disable --now weistack-lan.socket, got: %+v", env.cmds)
	}
	if _, err := env.sys.ReadFile(LinuxLANSocketPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected %s to be removed, ReadFile err = %v", LinuxLANSocketPath, err)
	}
	m, err := env.sys.ReadMarker(MarkerPath)
	if err != nil {
		t.Fatalf("ReadMarker() error: %v", err)
	}
	if m.LAN || m.LANPort != 0 || slices.Contains(m.Files, LinuxLANSocketPath) {
		t.Errorf("marker still references LAN after drop: %+v", m)
	}
}

func TestInstallAdoptBothExampleHashes(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux install test")
	}

	for _, commit := range []string{"ced1479", "5bad5a2"} {
		t.Run(commit+"-keep-flags", func(t *testing.T) {
			env := newFakeLinuxEnv(t)
			exampleData := gitShowExampleUnit(t, commit)
			env.writeFile(LinuxUnitPath, exampleData, 0o644)

			res, _, err := Install(context.Background(), env.sys, InstallOptions{})
			if err != nil {
				t.Fatalf("Install() adoption failed: %v", err)
			}
			wantBak := LinuxUnitPath + ".bak.20261216T100000Z"
			if res.Adopted != wantBak {
				t.Errorf("Adopted = %q, want %q", res.Adopted, wantBak)
			}
			if !reflect.DeepEqual(res.KeptFlags, []string{"-lan"}) {
				t.Errorf("KeptFlags = %v, want [-lan]", res.KeptFlags)
			}
			if !env.hasCmd("/usr/bin/systemctl", "stop", "weistack.service") {
				t.Errorf("expected systemctl stop weistack.service during adoption")
			}
			bakBytes, err := env.sys.ReadFile(wantBak)
			if err != nil {
				t.Fatalf("backup file %s missing: %v", wantBak, err)
			}
			if !bytes.Equal(bakBytes, exampleData) {
				t.Errorf("backup contents do not match original example unit")
			}
			txt := FormatInstallText(res)
			if !strings.Contains(txt, "adopted example unit, backup at "+wantBak) {
				t.Errorf("text output missing adopted line:\n%s", txt)
			}
			if !strings.Contains(txt, "kept the example's flags: -lan") {
				t.Errorf("text output missing kept flags line:\n%s", txt)
			}
		})

		t.Run(commit+"-override-flags", func(t *testing.T) {
			env := newFakeLinuxEnv(t)
			env.writeFile(LinuxUnitPath, gitShowExampleUnit(t, commit), 0o644)

			res, _, err := Install(context.Background(), env.sys, InstallOptions{
				ServerFlags: []string{"-port=9000"},
			})
			if err != nil {
				t.Fatalf("Install() adoption with explicit flags failed: %v", err)
			}
			if len(res.KeptFlags) != 0 {
				t.Errorf("KeptFlags = %v, want empty when operator provided flags", res.KeptFlags)
			}
			if res.Listen.LAN != "" {
				t.Errorf("expected no LAN when operator overrode flags, got %q", res.Listen.LAN)
			}
		})
	}
}

func TestInstallUnmanagedUnitForceBackup(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux install test")
	}
	env := newFakeLinuxEnv(t)
	customUnit := []byte("[Unit]\nDescription=handwritten\n")
	env.writeFile(LinuxUnitPath, customUnit, 0o644)

	// Without -force: refused.
	_, _, err := Install(context.Background(), env.sys, InstallOptions{})
	if err == nil {
		t.Fatal("expected unmanaged unit to be refused without -force")
	}
	var se *Error
	if !errors.As(err, &se) || se.Kind != KindData {
		t.Errorf("err = %T (%v), want *Error KindData", err, err)
	}

	// With -force: backed up and replaced.
	if _, _, err := Install(context.Background(), env.sys, InstallOptions{Force: true}); err != nil {
		t.Fatalf("Install(-force) failed: %v", err)
	}
	wantBak := LinuxUnitPath + ".bak.20261216T100000Z"
	gotBak, err := env.sys.ReadFile(wantBak)
	if err != nil {
		t.Fatalf("expected backup at %s: %v", wantBak, err)
	}
	if !bytes.Equal(gotBak, customUnit) {
		t.Errorf("backup contents mismatch")
	}
}

func TestInstallPrintGoldens(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux install test")
	}
	env := newFakeLinuxEnv(t)

	res, plan, err := Install(context.Background(), env.sys, InstallOptions{
		Print:       true,
		ServerFlags: []string{"-lan"},
	})
	if err != nil {
		t.Fatalf("Install(-print) error: %v", err)
	}
	if res != nil {
		t.Fatalf("expected nil result on -print")
	}
	if plan == nil {
		t.Fatalf("expected non-nil plan on -print")
	}

	// Verify nothing was mutated.
	if _, err := env.sys.ReadFile(MarkerPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("-print must not write marker, got err=%v", err)
	}
	if _, err := env.sys.ReadFile(LinuxUnitPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("-print must not write unit, got err=%v", err)
	}

	txt := FormatPrintText(plan)
	assertGolden(t, "print/linux-lan.txt", []byte(txt))

	var jsonBuf bytes.Buffer
	enc := json.NewEncoder(&jsonBuf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(plan); err != nil {
		t.Fatalf("marshal plan: %v", err)
	}
	assertGolden(t, "print/linux-lan.json", jsonBuf.Bytes())
}

func TestInstallUsageErrors(t *testing.T) {
	env := newFakeLinuxEnv(t)
	cases := [][]string{
		{"-host=0.0.0.0"},
		{"-admin-secret-key=secret"},
		{"-iam=accept"},
		{"-port=0"},
		{"-lan-port=0"},
		{"-region=ap-southeast-1;id"},
	}
	for _, flags := range cases {
		for _, printMode := range []bool{false, true} {
			_, _, err := Install(context.Background(), env.sys, InstallOptions{
				Print:       printMode,
				ServerFlags: flags,
			})
			if err == nil {
				t.Errorf("Install(print=%v, flags=%v) succeeded, want KindUsage", printMode, flags)
				continue
			}
			var se *Error
			if !errors.As(err, &se) || se.Kind != KindUsage {
				t.Errorf("Install(print=%v, flags=%v) err = %T (%v), want *Error KindUsage", printMode, flags, err, err)
			}
		}
	}
}

func TestInstallNonRootHint(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux install test")
	}
	env := newFakeLinuxEnv(t)
	env.sys.EUID = func() int { return 1000 }

	_, _, err := Install(context.Background(), env.sys, InstallOptions{})
	if err == nil {
		t.Fatal("expected non-root install to fail")
	}
	var se *Error
	if !errors.As(err, &se) || se.Kind != KindData {
		t.Fatalf("err = %T (%v), want *Error KindData", err, err)
	}
	wantHint := "run it as root: sudo /usr/local/bin/weistack service install"
	if se.Hint != wantHint {
		t.Errorf("Hint = %q, want %q", se.Hint, wantHint)
	}

	// -print succeeds without root and records a failed root check.
	_, plan, err := Install(context.Background(), env.sys, InstallOptions{Print: true})
	if err != nil {
		t.Fatalf("Install(-print) as non-root failed: %v", err)
	}
	var foundRoot bool
	for _, c := range plan.Checks {
		if c.Name == "root" {
			foundRoot = true
			if c.OK {
				t.Error("expected root check OK=false for non-root -print")
			}
			if !strings.Contains(c.Detail, wantHint) {
				t.Errorf("root check detail = %q, want hint %q", c.Detail, wantHint)
			}
		}
	}
	if !foundRoot {
		t.Errorf("missing root check in plan.Checks: %+v", plan.Checks)
	}
}

func TestInstallPreV07LANFallback(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux install test")
	}
	env := newFakeLinuxEnv(t)
	delete(env.serviceFile, "/var/lib/weistack/tls/lan-ca.pem")

	res, _, err := Install(context.Background(), env.sys, InstallOptions{ServerFlags: []string{"-lan"}})
	if err != nil {
		t.Fatalf("Install() failed: %v", err)
	}
	if res.LANCAIsProxyCA == nil || !*res.LANCAIsProxyCA {
		t.Fatalf("expected LANCAIsProxyCA=true, got %v", res.LANCAIsProxyCA)
	}
	if res.LANCASHA256 != res.ProxyCASHA256 {
		t.Errorf("LANCASHA256 = %q, want ProxyCASHA256 %q", res.LANCASHA256, res.ProxyCASHA256)
	}
	txt := FormatInstallText(res)
	wantLine := fmt.Sprintf("LAN: the proxy CA (made before v0.7); run sudo %s ca rotate -service", res.Binary)
	if !strings.Contains(txt, wantLine) {
		t.Errorf("FormatInstallText missing pre-v0.7 LAN line:\n%s", txt)
	}
}

func TestManagedWritesRefuseSymlinks(t *testing.T) {
	t.Run("symlink at managed file path refused and target untouched", func(t *testing.T) {
		env := newFakeLinuxEnv(t)
		env.mkdir("/opt/victim", 0o755)
		targetContent := []byte(GeneratedHeader + "\noriginal-victim-content\n")
		env.writeFile("/opt/victim/target", targetContent, 0o600)

		if err := os.Symlink(env.hostPath("/opt/victim/target"), env.hostPath(LinuxUnitPath)); err != nil {
			t.Fatal(err)
		}

		_, err := writeManagedFile(env.sys, LinuxUnitPath, []byte("new-content"), 0, 0)
		if err == nil {
			t.Fatal("writeManagedFile() succeeded on symlink target")
		}
		var se *Error
		if !errors.As(err, &se) || se.Kind != KindData {
			t.Fatalf("err = %T (%v), want *Error KindData", err, err)
		}
		got, err := os.ReadFile(env.hostPath("/opt/victim/target"))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, targetContent) {
			t.Errorf("symlink target was modified: got %q, want %q", got, targetContent)
		}

		if runtime.GOOS == "linux" {
			_, _, err := Install(context.Background(), env.sys, InstallOptions{})
			if err == nil {
				t.Fatal("Install() succeeded with symlink at managed unit path")
			}
			if !errors.As(err, &se) || se.Kind != KindData {
				t.Fatalf("Install() err = %T (%v), want *Error KindData", err, err)
			}
			got, err = os.ReadFile(env.hostPath("/opt/victim/target"))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, targetContent) {
				t.Errorf("Install() modified symlink target: got %q, want %q", got, targetContent)
			}
		}
	})

	t.Run("non-regular file at managed path refused", func(t *testing.T) {
		env := newFakeLinuxEnv(t)
		env.mkdir(LinuxUnitPath, 0o755)

		_, err := writeManagedFile(env.sys, LinuxUnitPath, []byte("new-content"), 0, 0)
		if err == nil {
			t.Fatal("writeManagedFile() succeeded on directory at managed path")
		}
		var se *Error
		if !errors.As(err, &se) || se.Kind != KindData {
			t.Fatalf("err = %T (%v), want *Error KindData", err, err)
		}
	})

	t.Run("symlinked managed directory refused and target untouched", func(t *testing.T) {
		env := newFakeLinuxEnv(t)
		env.mkdir("/opt/victim-dir", 0o700)
		env.writeFile("/opt/victim-dir/sentinel", []byte("untouched"), 0o600)

		if err := os.RemoveAll(env.hostPath(MarkerDir)); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(env.hostPath("/opt/victim-dir"), env.hostPath(MarkerDir)); err != nil {
			t.Fatal(err)
		}

		if err := ensureRootDir(env.sys, MarkerDir, 0, 0); err == nil {
			t.Fatal("ensureRootDir() succeeded on symlinked directory")
		} else {
			var se *Error
			if !errors.As(err, &se) || se.Kind != KindData {
				t.Fatalf("ensureRootDir() err = %T (%v), want *Error KindData", err, err)
			}
		}

		if _, err := writeManagedFile(env.sys, MarkerPath, []byte(`{"format":1}`), 0, 0); err == nil {
			t.Fatal("writeManagedFile() succeeded inside symlinked directory")
		} else {
			var se *Error
			if !errors.As(err, &se) || se.Kind != KindData {
				t.Fatalf("writeManagedFile() err = %T (%v), want *Error KindData", err, err)
			}
		}

		if runtime.GOOS == "linux" {
			if _, _, err := Install(context.Background(), env.sys, InstallOptions{}); err == nil {
				t.Fatal("Install() succeeded with symlinked marker directory")
			} else {
				var se *Error
				if !errors.As(err, &se) || se.Kind != KindData {
					t.Fatalf("Install() err = %T (%v), want *Error KindData", err, err)
				}
			}
		}

		// Target directory mode and contents must remain untouched.
		info, err := os.Lstat(env.hostPath("/opt/victim-dir"))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o700 {
			t.Errorf("symlink target dir mode changed to %04o, want 0700", info.Mode().Perm())
		}
		entries, err := os.ReadDir(env.hostPath("/opt/victim-dir"))
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 || entries[0].Name() != "sentinel" {
			t.Errorf("symlink target dir contents changed: %v", entries)
		}
	})

	t.Run("symlinked parent to writable directory refused before MkdirAll", func(t *testing.T) {
		env := newFakeLinuxEnv(t)
		env.mkdir("/tmp/untrusted", 0o777)
		if err := os.RemoveAll(env.hostPath("/etc/systemd")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(env.hostPath("/tmp/untrusted"), env.hostPath("/etc/systemd")); err != nil {
			t.Fatal(err)
		}

		err := ensureRootDir(env.sys, "/etc/systemd/system", 0, 0)
		if err == nil {
			t.Fatal("ensureRootDir() succeeded through writable symlinked ancestor")
		}
		var se *Error
		if !errors.As(err, &se) || se.Kind != KindData {
			t.Fatalf("err = %T (%v), want *Error KindData", err, err)
		}
		if _, statErr := os.Lstat(env.hostPath("/tmp/untrusted/system")); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("ensureRootDir() created subdirectory inside untrusted target: statErr=%v", statErr)
		}
	})

	t.Run("creates missing directory when ancestors are root-owned", func(t *testing.T) {
		env := newFakeLinuxEnv(t)
		if err := os.RemoveAll(env.hostPath(MarkerDir)); err != nil {
			t.Fatal(err)
		}
		if err := ensureRootDir(env.sys, MarkerDir, 0, 0); err != nil {
			t.Fatalf("ensureRootDir() failed on missing dir with safe ancestors: %v", err)
		}
		info, err := os.Lstat(env.hostPath(MarkerDir))
		if err != nil || !info.IsDir() {
			t.Fatalf("expected created directory %s, info=%v err=%v", MarkerDir, info, err)
		}
	})
}

type fakeDarwinEnv struct {
	*fakeLinuxEnv
	loaded              bool
	bootingOut          bool
	bootoutPollsLeft    int
	bootoutStuck        bool
	bootstrapFailErr    error
	bootstrapFailStderr string
	userCreated         bool
}

func newFakeDarwinEnv(t *testing.T) *fakeDarwinEnv {
	t.Helper()
	base := newFakeLinuxEnv(t)
	base.sys.GOOS = "darwin"
	base.sys.Executable = func() (string, error) {
		return defaultDarwinBinary, nil
	}

	base.mkdir("/bin", 0o755)
	base.mkdir("/usr/bin", 0o755)
	base.mkdir("/usr/local/libexec/weistack", 0o755)
	base.mkdir("/Library/LaunchDaemons", 0o755)
	base.mkdir("/Library/Application Support/WeiStack", 0o700)
	base.mkdir("/Library/Logs/WeiStack", 0o700)
	base.writeFile("/bin/launchctl", []byte("#!/bin/sh\n"), 0o755)
	base.writeFile("/usr/bin/dscl", []byte("#!/bin/sh\n"), 0o755)
	base.writeFile(defaultDarwinBinary, []byte("fake-darwin-weistack-binary-v1"), 0o755)

	proxyCA := makeTestCertPEM(t, "WeiStack Proxy CA")
	lanCA := makeTestCertPEM(t, "WeiStack LAN CA")
	base.serviceFile[DarwinStateDir+"/tls/ca.pem"] = proxyCA
	base.serviceFile[DarwinStateDir+"/tls/lan-ca.pem"] = lanCA

	d := &fakeDarwinEnv{fakeLinuxEnv: base}
	base.failCmd = func(cmdPath string, args []string) ([]byte, []byte, error, bool) {
		switch cmdPath {
		case "/bin/launchctl":
			if len(args) == 0 {
				return nil, nil, nil, false
			}
			switch args[0] {
			case "print":
				if d.bootingOut && !d.bootoutStuck {
					if d.bootoutPollsLeft > 0 {
						d.bootoutPollsLeft--
						return []byte("system/com.weistack.weistack = {\n}\n"), nil, nil, true
					}
					d.loaded = false
					d.bootingOut = false
				}
				if d.loaded {
					return []byte("system/com.weistack.weistack = {\n}\n"), nil, nil, true
				}
				return nil, []byte("Could not find service \"com.weistack.weistack\" in domain for system\n"), errors.New("exit status 113"), true
			case "bootout":
				if !d.loaded {
					return nil, []byte("Boot-out failed: 3: No such process\n"), errors.New("exit status 3"), true
				}
				d.bootingOut = true
				if !d.bootoutStuck && d.bootoutPollsLeft == 0 {
					d.loaded = false
					d.bootingOut = false
				}
				return nil, nil, nil, true
			case "enable":
				return nil, nil, nil, true
			case "bootstrap":
				if d.bootstrapFailErr != nil {
					return nil, []byte(d.bootstrapFailStderr), d.bootstrapFailErr, true
				}
				if d.loaded {
					return nil, []byte("Bootstrap failed: 5: Input/output error\n"), errors.New("exit status 5"), true
				}
				d.loaded = true
				return nil, nil, nil, true
			}
		case "/usr/bin/dscl":
			if len(args) >= 3 && args[0] == "." {
				switch args[1] {
				case "-list":
					if args[2] == "/Users" {
						out := "root 0\n"
						if d.userCreated {
							out += "_weistack 850\n"
						}
						return []byte(out), nil, nil, true
					}
					if args[2] == "/Groups" {
						out := "wheel 0\n"
						if d.userCreated {
							out += "_weistack 850\n"
						}
						return []byte(out), nil, nil, true
					}
				case "-create":
					if args[2] == "/Users/"+DarwinUser {
						d.userCreated = true
					}
					return nil, nil, nil, true
				case "-read":
					if len(args) >= 4 && args[2] == "/Users/"+DarwinUser && args[3] == "UserShell" {
						return []byte("UserShell: /usr/bin/false\n"), nil, nil, true
					}
					if len(args) >= 4 && args[3] == "PrimaryGroupID" {
						return []byte("PrimaryGroupID: 850\n"), nil, nil, true
					}
				}
			}
		}
		return nil, nil, nil, false
	}
	return d
}

func (d *fakeDarwinEnv) applyInstall(ctx context.Context, serverFlags []string) (*InstallResult, error) {
	cfg, normFlags, err := ParseServerFlags(serverFlags)
	if err != nil {
		return nil, err
	}
	binaryPath, binarySHA, err := d.sys.CheckBinary()
	if err != nil {
		return nil, err
	}
	var (
		existingMarker    Marker
		hasExistingMarker bool
	)
	if m, mErr := d.sys.ReadMarker(MarkerPath); mErr == nil {
		existingMarker = m
		hasExistingMarker = true
	} else if !errors.Is(mErr, os.ErrNotExist) {
		return nil, mErr
	}

	now := d.sys.Now().UTC().Truncate(time.Second)
	finalMarker := Marker{
		Format:       MarkerFormat,
		Version:      version.Version,
		Platform:     PlatformLaunchd,
		User:         DarwinUser,
		UID:          850,
		GID:          850,
		StateDir:     DarwinStateDir,
		LogDir:       DarwinLogDir,
		Binary:       binaryPath,
		BinarySHA256: binarySHA,
		Files:        []string{DarwinPlistPath},
		Port:         cfg.Port,
		LAN:          cfg.LAN,
		LANPort:      cfg.LANPort,
		IPv6Loopback: d.sys.HasIPv6Loopback(),
		Region:       cfg.Region,
		ProxyDomains: cfg.ProxyDomains,
		ProxyBypass:  cfg.ProxyBypass,
		ServerFlags:  normFlags,
		Installed:    now,
		Updated:      now,
	}
	if hasExistingMarker {
		finalMarker.Installed = existingMarker.Installed
		if finalMarker.EqualContent(existingMarker) {
			finalMarker.Updated = existingMarker.Updated
		}
	}
	plistBytes, err := RenderLaunchdPlist(finalMarker)
	if err != nil {
		return nil, err
	}
	markerBytes, err := finalMarker.Marshal()
	if err != nil {
		return nil, err
	}
	return applyLaunchdInstall(
		ctx,
		d.sys,
		"/bin/launchctl",
		cfg,
		existingMarker,
		hasExistingMarker,
		finalMarker,
		plistBytes,
		markerBytes,
		0,
		0,
	)
}

func TestDarwinInstallIdempotentNoChange(t *testing.T) {
	env := newFakeDarwinEnv(t)

	// First install: job is not loaded yet, so enable + bootstrap run.
	res1, err := env.applyInstall(context.Background(), []string{"-lan"})
	if err != nil {
		t.Fatalf("first darwin install error: %v", err)
	}
	for _, f := range res1.Files {
		if f.Change != "created" {
			t.Errorf("first install file %s change = %q, want created", f.Path, f.Change)
		}
	}
	if !env.hasCmd("/bin/launchctl", "print", darwinJobTarget) {
		t.Errorf("expected launchctl print check, got cmds: %+v", env.cmds)
	}
	if !env.hasCmd("/bin/launchctl", "enable", darwinJobTarget) {
		t.Errorf("expected launchctl enable on fresh install, got cmds: %+v", env.cmds)
	}
	if !env.hasCmd("/bin/launchctl", "bootstrap", "system", DarwinPlistPath) {
		t.Errorf("expected launchctl bootstrap on fresh install, got cmds: %+v", env.cmds)
	}
	if env.hasCmd("/bin/launchctl", "bootout", darwinJobTarget) {
		t.Errorf("unexpected launchctl bootout on fresh install, got cmds: %+v", env.cmds)
	}

	// Second install at a later timestamp with no change: job is already loaded
	// and plist/binary are unchanged, so do not bootout or bootstrap; report
	// unchanged and run proof.
	env.now = env.now.Add(time.Hour)
	env.cmds = nil
	env.provedAddrs = nil

	res2, err := env.applyInstall(context.Background(), []string{"-lan"})
	if err != nil {
		t.Fatalf("second darwin install error: %v", err)
	}
	for _, f := range res2.Files {
		if f.Change != "unchanged" {
			t.Errorf("second install file %s change = %q, want unchanged", f.Path, f.Change)
		}
	}
	if !env.hasCmd("/bin/launchctl", "print", darwinJobTarget) {
		t.Errorf("expected launchctl print check on second install, got cmds: %+v", env.cmds)
	}
	if env.hasCmd("/bin/launchctl", "bootout", darwinJobTarget) {
		t.Errorf("unexpected launchctl bootout on unchanged install, got cmds: %+v", env.cmds)
	}
	if env.hasCmd("/bin/launchctl", "bootstrap", "system", DarwinPlistPath) {
		t.Errorf("unexpected launchctl bootstrap on unchanged install, got cmds: %+v", env.cmds)
	}
	if !reflect.DeepEqual(env.provedAddrs, []string{"127.0.0.1:8780", "[::1]:8780"}) {
		t.Errorf("proved addrs = %v, want [127.0.0.1:8780 [::1]:8780]", env.provedAddrs)
	}
	m, err := env.sys.ReadMarker(MarkerPath)
	if err != nil {
		t.Fatalf("ReadMarker() error: %v", err)
	}
	wantTime := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	if !m.Installed.Equal(wantTime) || !m.Updated.Equal(wantTime) {
		t.Errorf("marker timestamps changed on no-op install: installed=%s updated=%s", m.Installed, m.Updated)
	}
}

func TestDarwinInstallChangedPlist(t *testing.T) {
	t.Run("changed plist waits for bootout then bootstraps", func(t *testing.T) {
		env := newFakeDarwinEnv(t)

		if _, err := env.applyInstall(context.Background(), nil); err != nil {
			t.Fatalf("first darwin install error: %v", err)
		}

		// Simulate launchd taking two print polls to finish unloading after bootout.
		env.now = env.now.Add(time.Hour)
		env.cmds = nil
		env.provedAddrs = nil
		env.bootoutPollsLeft = 2

		res2, err := env.applyInstall(context.Background(), []string{"-lan"})
		if err != nil {
			t.Fatalf("second darwin install with changed plist error: %v", err)
		}
		for _, f := range res2.Files {
			if f.Change != "updated" {
				t.Errorf("file %s change = %q, want updated", f.Path, f.Change)
			}
		}

		wantSubcmds := []string{"print", "bootout", "print", "print", "print", "enable", "bootstrap"}
		var gotSubcmds []string
		for _, c := range env.cmds {
			if c.Path == "/bin/launchctl" && len(c.Args) > 0 {
				gotSubcmds = append(gotSubcmds, c.Args[0])
			}
		}
		if !slices.Equal(gotSubcmds, wantSubcmds) {
			t.Errorf("launchctl subcommand sequence = %v, want %v", gotSubcmds, wantSubcmds)
		}
		if !reflect.DeepEqual(env.provedAddrs, []string{"127.0.0.1:8780", "[::1]:8780"}) {
			t.Errorf("proved addrs = %v, want [127.0.0.1:8780 [::1]:8780]", env.provedAddrs)
		}
	})

	t.Run("changed binary with identical plist still reloads", func(t *testing.T) {
		env := newFakeDarwinEnv(t)

		if _, err := env.applyInstall(context.Background(), []string{"-lan"}); err != nil {
			t.Fatalf("first darwin install error: %v", err)
		}

		// Replace the binary bytes in place while keeping flags identical.
		env.writeFile(defaultDarwinBinary, []byte("fake-darwin-weistack-binary-v2"), 0o755)
		env.now = env.now.Add(time.Hour)
		env.cmds = nil
		env.provedAddrs = nil

		res2, err := env.applyInstall(context.Background(), []string{"-lan"})
		if err != nil {
			t.Fatalf("second darwin install with changed binary error: %v", err)
		}
		if len(res2.Files) != 2 || res2.Files[0].Change != "unchanged" || res2.Files[1].Change != "updated" {
			t.Errorf("unexpected file changes on binary upgrade: %+v", res2.Files)
		}
		if !env.hasCmd("/bin/launchctl", "bootout", darwinJobTarget) {
			t.Errorf("expected bootout when binary changed, got cmds: %+v", env.cmds)
		}
		if !env.hasCmd("/bin/launchctl", "bootstrap", "system", DarwinPlistPath) {
			t.Errorf("expected bootstrap when binary changed, got cmds: %+v", env.cmds)
		}
	})
}

func TestDarwinInstallBootoutTimeout(t *testing.T) {
	env := newFakeDarwinEnv(t)

	if _, err := env.applyInstall(context.Background(), nil); err != nil {
		t.Fatalf("first darwin install error: %v", err)
	}

	env.cmds = nil
	env.provedAddrs = nil
	env.bootoutStuck = true

	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()

	_, err := env.applyInstall(ctx, []string{"-lan"})
	if err == nil {
		t.Fatal("expected install to fail when bootout times out")
	}
	var se *Error
	if !errors.As(err, &se) {
		t.Fatalf("err = %T (%v), want *Error", err, err)
	}
	if se.Kind != KindInternal {
		t.Errorf("Kind = %v, want KindInternal", se.Kind)
	}
	if !strings.Contains(se.Hint, darwinLogPath) {
		t.Errorf("Hint = %q, want mention of %s", se.Hint, darwinLogPath)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want context.DeadlineExceeded", err)
	}
	if !env.hasCmd("/bin/launchctl", "bootout", darwinJobTarget) {
		t.Errorf("expected launchctl bootout before timeout, got cmds: %+v", env.cmds)
	}
	if env.hasCmd("/bin/launchctl", "bootstrap", "system", DarwinPlistPath) {
		t.Errorf("bootstrap must not run after bootout timeout, got cmds: %+v", env.cmds)
	}
	if len(env.provedAddrs) != 0 {
		t.Errorf("proof must not run after bootout timeout, got provedAddrs: %v", env.provedAddrs)
	}
}

func TestDarwinInstallBootstrapFailureKindInternal(t *testing.T) {
	env := newFakeDarwinEnv(t)
	env.bootstrapFailErr = errors.New("exit status 5")
	env.bootstrapFailStderr = "Bootstrap failed: 5: Input/output error\n"

	_, err := env.applyInstall(context.Background(), nil)
	if err == nil {
		t.Fatal("expected install to fail when launchctl bootstrap fails")
	}
	var se *Error
	if !errors.As(err, &se) {
		t.Fatalf("err = %T (%v), want *Error", err, err)
	}
	if se.Kind != KindInternal {
		t.Errorf("Kind = %v, want KindInternal (not KindData)", se.Kind)
	}
	if !strings.Contains(se.Hint, darwinLogPath) {
		t.Errorf("Hint = %q, want mention of %s", se.Hint, darwinLogPath)
	}
	if _, readErr := env.sys.ReadMarker(MarkerPath); readErr != nil {
		t.Errorf("marker must be kept when bootstrap fails, ReadMarker error: %v", readErr)
	}
}

func TestLinuxInstallApprovalsDropIn(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux install test")
	}

	t.Run("without witness writes no drop-in and keeps print plan unchanged", func(t *testing.T) {
		env := newFakeLinuxEnv(t)

		_, plan, err := Install(context.Background(), env.sys, InstallOptions{Print: true})
		if err != nil {
			t.Fatalf("Install(-print) error: %v", err)
		}
		for _, f := range plan.Files {
			if f.Path == LinuxApprovalsDropIn {
				t.Fatalf("-print included %s without root witness", LinuxApprovalsDropIn)
			}
		}

		res, _, err := Install(context.Background(), env.sys, InstallOptions{})
		if err != nil {
			t.Fatalf("Install() error: %v", err)
		}
		for _, f := range res.Files {
			if f.Path == LinuxApprovalsDropIn {
				t.Fatalf("Install() wrote %s without root witness", LinuxApprovalsDropIn)
			}
		}
		if _, err := env.sys.Lstat(LinuxApprovalsDropIn); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("expected no drop-in on disk, Lstat err = %v", err)
		}
		if _, err := env.sys.Lstat(path.Dir(LinuxApprovalsDropIn)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("expected no drop-in directory on disk, Lstat err = %v", err)
		}
	})

	t.Run("with witness writes drop-in before daemon-reload and updates on binary change", func(t *testing.T) {
		env := newFakeLinuxEnv(t)
		env.writeFile(ApprovalsPath, []byte("{\"format\":1}\n"), 0o644)

		// -print includes the drop-in when root's witness exists.
		_, plan, err := Install(context.Background(), env.sys, InstallOptions{Print: true})
		if err != nil {
			t.Fatalf("Install(-print) error: %v", err)
		}
		wantDropIn, err := RenderSystemdApprovalsDropIn("/usr/local/bin/weistack")
		if err != nil {
			t.Fatal(err)
		}
		var foundInPlan bool
		for _, f := range plan.Files {
			if f.Path == LinuxApprovalsDropIn {
				foundInPlan = true
				if f.Content != string(wantDropIn) {
					t.Errorf("planned drop-in content mismatch:\ngot:\n%s\nwant:\n%s", f.Content, wantDropIn)
				}
			}
		}
		if !foundInPlan {
			t.Fatalf("-print did not include %s when root witness exists", LinuxApprovalsDropIn)
		}

		// Real install writes drop-in BEFORE daemon-reload.
		var dropInPresentAtReload bool
		env.failCmd = func(cmdPath string, args []string) ([]byte, []byte, error, bool) {
			if cmdPath == "/usr/bin/systemctl" && slices.Equal(args, []string{"daemon-reload"}) {
				if data, rerr := env.sys.ReadFile(LinuxApprovalsDropIn); rerr == nil && bytes.Equal(data, wantDropIn) {
					dropInPresentAtReload = true
				}
			}
			return nil, nil, nil, false
		}

		res, _, err := Install(context.Background(), env.sys, InstallOptions{})
		if err != nil {
			t.Fatalf("Install() error: %v", err)
		}
		if !dropInPresentAtReload {
			t.Error("expected drop-in to be written before systemctl daemon-reload")
		}
		if !slices.Contains(res.Files, FileChange{Path: LinuxApprovalsDropIn, Change: "created"}) {
			t.Errorf("expected created drop-in in Files, got: %+v", res.Files)
		}
		m, err := env.sys.ReadMarker(MarkerPath)
		if err != nil {
			t.Fatalf("ReadMarker: %v", err)
		}
		if slices.Contains(m.Files, LinuxApprovalsDropIn) {
			t.Errorf("marker.Files must not include %s: %v", LinuxApprovalsDropIn, m.Files)
		}

		// Second install with same binary reports unchanged.
		res2, _, err := Install(context.Background(), env.sys, InstallOptions{})
		if err != nil {
			t.Fatalf("second Install() error: %v", err)
		}
		if !slices.Contains(res2.Files, FileChange{Path: LinuxApprovalsDropIn, Change: "unchanged"}) {
			t.Errorf("expected unchanged drop-in on second install, got: %+v", res2.Files)
		}

		// Upgrade to a different binary path updates the drop-in.
		env.mkdir("/opt/weistack", 0o755)
		env.writeFile("/opt/weistack/weistack", []byte("newer-binary"), 0o755)
		env.sys.Executable = func() (string, error) { return "/opt/weistack/weistack", nil }
		res3, _, err := Install(context.Background(), env.sys, InstallOptions{})
		if err != nil {
			t.Fatalf("upgrade Install() error: %v", err)
		}
		if !slices.Contains(res3.Files, FileChange{Path: LinuxApprovalsDropIn, Change: "updated"}) {
			t.Errorf("expected updated drop-in on binary path change, got: %+v", res3.Files)
		}
		got, err := env.sys.ReadFile(LinuxApprovalsDropIn)
		if err != nil {
			t.Fatalf("ReadFile drop-in: %v", err)
		}
		wantNew, err := RenderSystemdApprovalsDropIn("/opt/weistack/weistack")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, wantNew) {
			t.Errorf("updated drop-in:\ngot:\n%s\nwant:\n%s", got, wantNew)
		}
	})
}

const approvalsDropInDir = "/etc/systemd/system/weistack.service.d"

func (e *fakeLinuxEnv) wantFile(p, want string) {
	e.t.Helper()
	if got, err := e.sys.ReadFile(p); err != nil || string(got) != want {
		e.t.Errorf("%s holds %q (%v), want %q", p, got, err, want)
	}
}

func (e *fakeLinuxEnv) has(p string) bool {
	_, err := e.sys.Lstat(p)
	return err == nil
}

func dropInFor(t *testing.T, binary string) string {
	t.Helper()
	b, err := RenderSystemdApprovalsDropIn(binary)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Before the service starts, the marker, the unit and the drop-in all name
// the binary that was installed, whatever a stopped run or an older version
// left there.
func TestLinuxInstallFilesAgreeBeforeStart(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux install test")
	}
	const newBinary = "/opt/weistack/weistack"
	for name, seed := range map[string]func(e *fakeLinuxEnv){
		"only a drop-in of another binary": func(e *fakeLinuxEnv) {
			e.writeFile(LinuxApprovalsDropIn, []byte(dropInFor(e.t, "/usr/local/bin/weistack")), 0o644)
		},
		"only the witness": func(e *fakeLinuxEnv) { e.writeFile(ApprovalsPath, []byte(approvalsWitnessContent), 0o644) },
		"only a record":    func(e *fakeLinuxEnv) { e.mkdir(LinuxStateDir+"/tls/authority", 0o700) },
	} {
		t.Run(name, func(t *testing.T) {
			env := newFakeLinuxEnv(t)
			if _, _, err := Install(context.Background(), env.sys, InstallOptions{}); err != nil {
				t.Fatal(err)
			}
			seed(env)
			env.mkdir("/opt/weistack", 0o755)
			env.writeFile(newBinary, []byte("newer"), 0o755)
			env.sys.Executable = func() (string, error) { return newBinary, nil }
			checked := false
			env.failCmd = func(_ string, args []string) ([]byte, []byte, error, bool) {
				if slices.Equal(args, []string{"restart", "weistack.service"}) {
					checked = true
					env.wantFile(LinuxApprovalsDropIn, dropInFor(t, newBinary))
					if m, err := env.sys.ReadMarker(MarkerPath); err != nil || m.Binary != newBinary {
						t.Errorf("the marker names %q (%v)", m.Binary, err)
					}
					if unit, err := env.sys.ReadFile(LinuxUnitPath); err != nil || !strings.Contains(string(unit), "\nExecStart="+newBinary+" ") {
						t.Errorf("the unit is of another binary (%v):\n%s", err, unit)
					}
				}
				return nil, nil, nil, false
			}
			if _, _, err := Install(context.Background(), env.sys, InstallOptions{}); err != nil {
				t.Fatal(err)
			}
			if !checked {
				t.Error("the service was not restarted")
			}
		})
	}
}

func TestLinuxInstallFindsTheRecord(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux install test")
	}
	tls := LinuxStateDir + "/tls"
	for _, tc := range []struct {
		name string
		seed func(e *fakeLinuxEnv)
		want bool
	}{
		{"authority", func(e *fakeLinuxEnv) { e.mkdir(tls+"/authority", 0o700) }, true},
		{"authority.created", func(e *fakeLinuxEnv) { e.writeFile(tls+"/authority.created", nil, 0o600) }, true},
		{"nothing in tls", func(e *fakeLinuxEnv) { e.mkdir(tls, 0o700) }, false},
		{"tls is a symlink", func(e *fakeLinuxEnv) {
			e.mkdir(LinuxStateDir, 0o700)
			e.mkdir("/elsewhere/authority", 0o700)
			mustLink(e.t, e.hostPath("/elsewhere"), e.hostPath(tls))
		}, false},
		{"the state directory is a symlink", func(e *fakeLinuxEnv) {
			e.mkdir("/elsewhere/tls/authority", 0o700)
			mustLink(e.t, e.hostPath("/elsewhere"), e.hostPath(LinuxStateDir))
		}, false},
		{"tls cannot be read", func(e *fakeLinuxEnv) {
			e.mkdir(tls+"/authority", 0o700)
			lstat := e.sys.Lstat
			e.sys.Lstat = func(p string) (FileMeta, error) {
				if strings.HasPrefix(p, tls+"/") {
					return FileMeta{}, os.ErrPermission
				}
				return lstat(p)
			}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newFakeLinuxEnv(t)
			tc.seed(env)
			_, plan, err := Install(context.Background(), env.sys, InstallOptions{Print: true})
			if err != nil {
				t.Fatal(err)
			}
			res, _, err := Install(context.Background(), env.sys, InstallOptions{})
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range []string{ApprovalsPath, LinuxApprovalsDropIn} {
				planned := slices.ContainsFunc(plan.Files, func(f PlannedFile) bool { return f.Path == p })
				created := slices.Contains(res.Files, FileChange{Path: p, Change: "created"})
				if planned != tc.want || created != tc.want || env.has(p) != tc.want {
					t.Errorf("%s: planned %v, created %v, there %v; want %v", p, planned, created, env.has(p), tc.want)
				}
			}
			if tc.want {
				env.wantFile(ApprovalsPath, approvalsWitnessContent)
				env.wantFile(LinuxApprovalsDropIn, dropInFor(t, "/usr/local/bin/weistack"))
			}
		})
	}
}

func mustLink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func TestLinuxInstallRefusesUnreadableWitness(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux install test")
	}
	for _, broken := range []string{ApprovalsPath, LinuxApprovalsDropIn} {
		env := newFakeLinuxEnv(t)
		lstat := env.sys.Lstat
		env.sys.Lstat = func(p string) (FileMeta, error) {
			if p == broken {
				return FileMeta{}, errors.New("input/output error")
			}
			return lstat(p)
		}
		if _, _, err := Install(context.Background(), env.sys, InstallOptions{}); err == nil || !strings.Contains(err.Error(), broken) {
			t.Errorf("Install() = %v, want an error about %s", err, broken)
		}
		if env.has(LinuxUnitPath) {
			t.Error("it wrote the unit")
		}
	}
}

// The drop-in directory may be a person's own: its mode and owner stay.
func TestDropInDirKeepsItsMode(t *testing.T) {
	env := newFakeLinuxEnv(t)
	env.sys.Chown = func(p string, _, _ int) error { t.Errorf("chown %s", p); return nil }
	env.mkdir(approvalsDropInDir, 0o700)
	if change, _, existed, err := env.sys.WriteApprovalsDropIn("/usr/local/bin/weistack"); change != "created" || !existed || err != nil {
		t.Errorf("%s, existed %v, %v", change, existed, err)
	}
	if meta, err := env.sys.Lstat(approvalsDropInDir); err != nil || meta.Mode.Perm() != 0o700 {
		t.Errorf("mode %v, %v; want 0700", meta.Mode, err)
	}

	for name, spoil := range map[string]func(e *fakeLinuxEnv){
		"others can write": func(e *fakeLinuxEnv) { e.mkdir(approvalsDropInDir, 0o777) },
		"somebody else's":  func(e *fakeLinuxEnv) { e.mkdir(approvalsDropInDir, 0o755); e.uidOverride[approvalsDropInDir] = 998 },
	} {
		env := newFakeLinuxEnv(t)
		spoil(env)
		if _, _, _, err := env.sys.WriteApprovalsDropIn("/usr/local/bin/weistack"); err == nil || env.has(LinuxApprovalsDropIn) {
			t.Errorf("%s: %v, written %v; want a refusal", name, err, env.has(LinuxApprovalsDropIn))
		}
	}

	env = newFakeLinuxEnv(t)
	if _, _, existed, err := env.sys.WriteApprovalsDropIn("/usr/local/bin/weistack"); existed || err != nil {
		t.Errorf("existed %v, %v", existed, err)
	}
	if meta, err := env.sys.Lstat(approvalsDropInDir); err != nil || meta.Mode.Perm() != 0o755 {
		t.Errorf("a new directory: mode %v, %v; want 0755", meta.Mode, err)
	}
}

// Removal does not go through a symlinked directory.
func TestRemoveApprovalsDropInRefusesSymlink(t *testing.T) {
	env := newFakeLinuxEnv(t)
	env.writeFile("/elsewhere/approvals.conf", []byte("mine"), 0o644)
	mustLink(t, env.hostPath("/elsewhere"), env.hostPath(approvalsDropInDir))
	if removed, err := env.sys.RemoveApprovalsDropIn(true); removed || err == nil {
		t.Errorf("removed %v, %v; want a refusal", removed, err)
	}
	env.wantFile("/elsewhere/approvals.conf", "mine")
}

func TestLaunchdInstallFindsTheRecord(t *testing.T) {
	for _, record := range []bool{true, false} {
		d := newFakeDarwinEnv(t)
		if record {
			d.mkdir(DarwinStateDir+"/tls/authority", 0o700)
		}
		res, err := d.applyInstall(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if created := slices.Contains(res.Files, FileChange{Path: ApprovalsPath, Change: "created"}); created != record || d.has(ApprovalsPath) != record {
			t.Errorf("a record %v: created %v, there %v", record, created, d.has(ApprovalsPath))
		}
	}
}

// systemd refuses to start a socket while its service runs, and an active
// socket keeps its old port, so the install stops both first.
func TestInstallStopsFirstWhenASocketChanges(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux install test")
	}
	const systemctl = "/usr/bin/systemctl"
	for _, tc := range []struct {
		name  string
		flags []string
		down  bool // the socket's port is not held
		stop  []string
	}{
		{name: "nothing changed"},
		{name: "LAN added", flags: []string{"-lan"}, stop: []string{"stop", "weistack.service", "weistack-approvals.socket", "weistack.socket", "weistack-lan.socket"}},
		{name: "port changed", flags: []string{"-port=9780"}, stop: []string{"stop", "weistack.service", "weistack-approvals.socket", "weistack.socket"}},
		{name: "socket down", down: true, stop: []string{"stop", "weistack.service", "weistack-approvals.socket", "weistack.socket"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newFakeLinuxEnv(t)
			if _, _, err := Install(context.Background(), env.sys, InstallOptions{}); err != nil {
				t.Fatal(err)
			}
			env.cmds = nil
			running := true
			env.failCmd = func(p string, args []string) ([]byte, []byte, error, bool) {
				fail := func(msg string) ([]byte, []byte, error, bool) {
					return nil, []byte(msg), errors.New("exit status 1"), true
				}
				switch {
				case p != systemctl:
				case args[0] == "is-active" && tc.down:
					return fail("inactive")
				case args[0] == "stop":
					running = false
				case args[0] == "start" && strings.HasSuffix(args[len(args)-1], ".socket") && running && tc.stop != nil:
					return fail("Socket service weistack.service already active, refusing.")
				}
				return nil, nil, nil, false
			}
			_, plan, err := Install(context.Background(), env.sys, InstallOptions{ServerFlags: tc.flags, Print: true})
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := Install(context.Background(), env.sys, InstallOptions{ServerFlags: tc.flags}); err != nil {
				t.Fatal(err)
			}
			last := []string{"start", "weistack.service"}
			if tc.stop == nil {
				last[0] = "restart"
			} else if !env.hasCmd(systemctl, tc.stop...) {
				t.Errorf("want %v, got %+v", tc.stop, env.cmds)
			}
			if !env.hasCmd(systemctl, last...) {
				t.Errorf("want %v, got %+v", last, env.cmds)
			}
			planned := slices.ContainsFunc(plan.Commands, func(c []string) bool { return slices.Equal(c[1:], tc.stop) })
			if planned != (tc.stop != nil) {
				t.Errorf("-print shows the stop: %v, want %v: %v", planned, tc.stop != nil, plan.Commands)
			}
			if got := plan.Commands[len(plan.Commands)-1]; !slices.Equal(got[1:], last) {
				t.Errorf("-print ends with %v, want %v", got, last)
			}
		})
	}
}

func (e *fakeLinuxEnv) unit(t *testing.T) string {
	t.Helper()
	data, err := e.sys.ReadFile(LinuxUnitPath)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// A service of an older version has no socket for the approval page, as one
// with -approvals=deny: installing again adds it, and -approvals=deny takes
// it away.
func TestInstallAddsAndDropsApprovalsSocket(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux install test")
	}
	const socket = "weistack-approvals.socket"
	env := newFakeLinuxEnv(t)
	install := func(flags ...string) *InstallResult {
		t.Helper()
		env.cmds = nil
		res, _, err := Install(context.Background(), env.sys, InstallOptions{ServerFlags: flags})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	check := func(want bool) {
		t.Helper()
		m, err := env.sys.ReadMarker(MarkerPath)
		if err != nil {
			t.Fatal(err)
		}
		_, err = env.sys.ReadFile(LinuxApprovalsSocketPath)
		if m.HasApprovalsSocket() != want || (err == nil) != want || strings.Contains(env.unit(t), socket) != want {
			t.Errorf("in the marker %v, on disk %v, in the unit %v, want %v", m.HasApprovalsSocket(), err == nil, strings.Contains(env.unit(t), socket), want)
		}
	}

	res := install("-approvals=deny")
	check(false)
	if res.Listen.Approvals != "" {
		t.Errorf("says that the page is at %q", res.Listen.Approvals)
	}

	res = install("-approvals-port=9782")
	check(true)
	if data, _ := env.sys.ReadFile(LinuxApprovalsSocketPath); !strings.Contains(string(data), "ListenStream=127.0.0.1:9782\nListenStream=[::1]:9782\n") {
		t.Errorf("socket: %s", data)
	}
	if !env.hasCmd("/usr/bin/systemctl", "stop", "weistack.service", socket, "weistack.socket") || !env.hasCmd("/usr/bin/systemctl", "start", socket) {
		t.Errorf("commands: %+v", env.cmds)
	}
	if strings.Contains(env.unit(t), "Requires=weistack.socket "+socket) {
		t.Error("the service cannot run without the approval page")
	}
	if res.Listen.Approvals != "localhost:9782" || !strings.Contains(FormatInstallText(res), "approval page: localhost:9782\n") {
		t.Errorf("listen %+v, says %s", res.Listen, FormatInstallText(res))
	}

	res = install("-approvals=deny")
	check(false)
	if !slices.Equal(res.Removed, []string{LinuxApprovalsSocketPath}) || !env.hasCmd("/usr/bin/systemctl", "disable", "--now", socket) {
		t.Errorf("removed %v, commands %+v", res.Removed, env.cmds)
	}
}

// When something else has the port of the approval page, the service runs
// all the same, and the install says what is missing.
func TestInstallApprovalsPortTaken(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux install test")
	}
	env := newFakeLinuxEnv(t)
	env.failCmd = func(_ string, args []string) ([]byte, []byte, error, bool) {
		if len(args) == 2 && args[0] == "start" && args[1] == "weistack-approvals.socket" {
			return nil, []byte("Address already in use"), errors.New("exit status 1"), true
		}
		return nil, nil, nil, false
	}
	_, _, err := Install(context.Background(), env.sys, InstallOptions{})
	if err == nil || !strings.Contains(err.Error(), "is port 8782 in use?") || !strings.Contains(err.Error(), "-approvals-port") {
		t.Errorf("err = %v", err)
	}
	if !env.hasCmd("/usr/bin/systemctl", "start", "weistack.service") || len(env.provedAddrs) == 0 {
		t.Errorf("the service was not started and proved: %+v", env.cmds)
	}
}

// A new port that is taken changes nothing: the service runs on with its old
// one. If it is taken only later, the other sockets keep their ports.
func TestInstallNewPortTaken(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux install test")
	}
	const systemctl = "/usr/bin/systemctl"
	for _, tc := range []struct{ flag, taken, unit string }{
		{"-port=9780", "[::1]:9780", "weistack.socket"},
		{"-lan", ":8781", "weistack-lan.socket"},
	} {
		t.Run(tc.flag, func(t *testing.T) {
			env := newFakeLinuxEnv(t)
			if _, _, err := Install(context.Background(), env.sys, InstallOptions{}); err != nil {
				t.Fatal(err)
			}
			before, _ := env.sys.ReadFile(LinuxSocketPath)
			var tried []string
			env.sys.TryListen = func(addr string) error {
				if tried = append(tried, addr); addr == tc.taken {
					return errors.New("address already in use")
				}
				return nil
			}
			env.cmds = nil
			opts := InstallOptions{ServerFlags: []string{tc.flag}}
			_, _, err := Install(context.Background(), env.sys, opts)
			after, _ := env.sys.ReadFile(LinuxSocketPath)
			if err == nil || !strings.Contains(err.Error(), "nothing was changed") || !bytes.Equal(before, after) {
				t.Errorf("err = %v, tried %v", err, tried)
			}
			if slices.ContainsFunc(env.cmds, func(c recordedCmd) bool { return slices.Contains(c.Args, "stop") }) || slices.Contains(tried, "127.0.0.1:8782") || slices.Contains(tried, "127.0.0.1:8780") {
				t.Errorf("tried %v, ran %+v", tried, env.cmds)
			}

			// A unit file alone holds no port.
			env.failCmd = func(_ string, args []string) ([]byte, []byte, error, bool) {
				if args[0] == "is-active" {
					return nil, nil, errors.New("exit status 3"), true
				}
				return nil, nil, nil, false
			}
			env.sys.TryListen = func(addr string) error {
				if addr == "127.0.0.1:8780" {
					return errors.New("address already in use")
				}
				return nil
			}
			if _, _, err := Install(context.Background(), env.sys, InstallOptions{}); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
				t.Errorf("the port of a socket that is down: %v", err)
			}

			env.sys.TryListen = func(string) error { return nil }
			env.failCmd = func(_ string, args []string) ([]byte, []byte, error, bool) {
				if len(args) == 2 && args[0] == "start" && args[1] == tc.unit {
					return nil, []byte("Address already in use"), errors.New("exit status 1"), true
				}
				return nil, nil, nil, false
			}
			if _, _, err := Install(context.Background(), env.sys, opts); err == nil {
				t.Error("no error")
			}
			if !env.hasCmd(systemctl, "start", "weistack-approvals.socket") {
				t.Errorf("the port of the page is free for anybody: %+v", env.cmds)
			}
		})
	}
}

func TestInstallKeepsAForeignApprovalsSocket(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux install test")
	}
	env := newFakeLinuxEnv(t)
	env.writeFile(LinuxApprovalsSocketPath, []byte("[Socket]\nListenStream=1\n"), 0o644)
	if _, _, err := Install(context.Background(), env.sys, InstallOptions{}); err == nil || !strings.Contains(err.Error(), LinuxApprovalsSocketPath) {
		t.Errorf("err = %v, want a refusal that names %s", err, LinuxApprovalsSocketPath)
	}
	if _, _, err := Install(context.Background(), env.sys, InstallOptions{ServerFlags: []string{"-approvals=deny"}}); err != nil {
		t.Errorf("a service without the page: %v", err)
	}
}
