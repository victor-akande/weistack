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
)

type recordedCmd struct {
	Path string
	Args []string
	Env  []string
}

type fakeLinuxEnv struct {
	t           *testing.T
	root        string
	sys         *System
	cmds        []recordedCmd
	provedAddrs []string
	now         time.Time
	failCmd     func(path string, args []string) (stdout, stderr []byte, err error, handled bool)
	serviceFile map[string][]byte
	uidOverride map[string]uint32
	devOverride map[string]uint64
	unreadDirs  map[string]error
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
			rel, err := filepath.Rel(resolvedRoot, resolved)
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return resolved, nil
			}
			if rel == "." {
				return "/", nil
			}
			return "/" + filepath.ToSlash(rel), nil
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
			return nil, nil, nil
		},
		HasIPv6Loopback: func() bool { return true },
		Now:             func() time.Time { return e.now },
		VerifyBinary:    func(_ string, _ FileMeta) error { return nil },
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
		return FileMeta{Mode: fs.ModeDir | 0o755, UID: 0, GID: 0, Dev: 1}, nil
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
	return FileMeta{
		Mode: info.Mode(),
		UID:  uid,
		GID:  0,
		Dev:  dev,
		Ino:  100,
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
	if len(res.Files) != 4 {
		t.Errorf("expected 4 files (socket, lan-socket, service, marker), got %d: %+v", len(res.Files), res.Files)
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
		if p == "/usr/bin/systemctl" && len(args) == 2 && args[0] == "start" {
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

		_, err := writeManagedFile(env.sys, LinuxUnitPath, []byte("new-content"), 0o644, 0, 0)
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

		_, err := writeManagedFile(env.sys, LinuxUnitPath, []byte("new-content"), 0o644, 0, 0)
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

		if err := ensureRootDir(env.sys, MarkerDir, 0o755, 0, 0); err == nil {
			t.Fatal("ensureRootDir() succeeded on symlinked directory")
		} else {
			var se *Error
			if !errors.As(err, &se) || se.Kind != KindData {
				t.Fatalf("ensureRootDir() err = %T (%v), want *Error KindData", err, err)
			}
		}

		if _, err := writeManagedFile(env.sys, MarkerPath, []byte(`{"format":1}`), 0o644, 0, 0); err == nil {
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

		err := ensureRootDir(env.sys, "/etc/systemd/system", 0o755, 0, 0)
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
		if err := ensureRootDir(env.sys, MarkerDir, 0o755, 0, 0); err != nil {
			t.Fatalf("ensureRootDir() failed on missing dir with safe ancestors: %v", err)
		}
		info, err := os.Lstat(env.hostPath(MarkerDir))
		if err != nil || !info.IsDir() {
			t.Fatalf("expected created directory %s, info=%v err=%v", MarkerDir, info, err)
		}
	})
}
