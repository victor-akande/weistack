package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// newTempRootSystem creates a System rooted at tempRoot where paths outside
// tempRoot report safe root-owned directory metadata, while paths inside
// tempRoot use real OS metadata with RootUID set to the current UID.
func newTempRootSystem(t *testing.T, tempRoot string) *System {
	t.Helper()
	if err := os.Chmod(tempRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	resolvedRoot, err := filepath.EvalSymlinks(tempRoot)
	if err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Getuid())
	inRoot := func(p string) bool {
		return p == resolvedRoot || strings.HasPrefix(p, resolvedRoot+"/") ||
			p == tempRoot || strings.HasPrefix(p, tempRoot+"/")
	}
	s := RealSystem()
	s.RootUID = uid
	s.Lstat = func(p string) (FileMeta, error) {
		if !inRoot(p) {
			return FileMeta{Mode: fs.ModeDir | 0o755, UID: uid}, nil
		}
		return lstatMeta(p)
	}
	s.Stat = func(p string) (FileMeta, error) {
		if !inRoot(p) {
			return FileMeta{Mode: fs.ModeDir | 0o755, UID: uid}, nil
		}
		return statMeta(p)
	}
	return s
}

func TestReadServiceFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	uid := uint32(os.Getuid())

	file := filepath.Join(dir, "ca.pem")
	want := []byte("certificate-data")
	if err := os.WriteFile(file, want, 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := ReadServiceFile(file, uid)
	if err != nil {
		t.Fatalf("ReadServiceFile() failed: %v", err)
	}
	if string(got) != string(want) {
		t.Errorf("ReadServiceFile() = %q, want %q", got, want)
	}

	// Wrong owner is refused.
	if _, err := ReadServiceFile(file, uid+1); err == nil {
		t.Error("ReadServiceFile() accepted file with wrong owner")
	} else {
		var se *Error
		if !errors.As(err, &se) || se.Kind != KindData {
			t.Errorf("wrong owner err = %T (%v), want *Error KindData", err, err)
		}
	}

	// Symlink is refused.
	link := filepath.Join(dir, "ca-link.pem")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadServiceFile(link, uid); err == nil {
		t.Error("ReadServiceFile() followed a symlink")
	} else {
		var se *Error
		if !errors.As(err, &se) || se.Kind != KindData {
			t.Errorf("symlink err = %T (%v), want *Error KindData", err, err)
		}
	}

	// Directory is refused.
	if _, err := ReadServiceFile(dir, uid); err == nil {
		t.Error("ReadServiceFile() accepted a directory")
	}

	// Missing file preserves os.ErrNotExist.
	if _, err := ReadServiceFile(filepath.Join(dir, "missing"), uid); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file err = %v, want os.ErrNotExist", err)
	}
}

func TestSystemRunRefusesRelativePathAndUsesFixedEnv(t *testing.T) {
	t.Parallel()
	var gotPath string
	var gotArgs []string
	var gotEnv []string
	s := RealSystem()
	s.RunCmd = func(_ context.Context, path string, args, env []string) ([]byte, []byte, error) {
		gotPath = path
		gotArgs = args
		gotEnv = env
		return []byte("ok"), nil, nil
	}

	for _, bad := range []string{"", "systemctl", "./systemctl", "bin/systemctl", "../usr/bin/systemctl"} {
		_, _, err := s.Run(context.Background(), bad, "status")
		if err == nil {
			t.Errorf("Run(%q) succeeded, want error", bad)
			continue
		}
		var se *Error
		if !errors.As(err, &se) || se.Kind != KindInternal {
			t.Errorf("Run(%q) err = %T (%v), want *Error KindInternal", bad, err, err)
		}
	}

	out, _, err := s.Run(context.Background(), "/usr/bin/systemctl", "daemon-reload")
	if err != nil {
		t.Fatalf("Run(/usr/bin/systemctl) failed: %v", err)
	}
	if string(out) != "ok" || gotPath != "/usr/bin/systemctl" || !reflect.DeepEqual(gotArgs, []string{"daemon-reload"}) {
		t.Errorf("Run call = (%q, %v, %q)", gotPath, gotArgs, out)
	}
	if !reflect.DeepEqual(gotEnv, FixedToolEnv) {
		t.Errorf("Run env = %v, want %v", gotEnv, FixedToolEnv)
	}
}

func TestFindTool(t *testing.T) {
	t.Parallel()

	// Candidate in writable directory is refused, falling back or failing with tool name.
	t.Run("refuses writable directory", func(t *testing.T) {
		t.Parallel()
		meta := map[string]FileMeta{
			"/":                  {Mode: fs.ModeDir | 0o755, UID: 0},
			"/usr":               {Mode: fs.ModeDir | 0o755, UID: 0},
			"/usr/bin":           {Mode: fs.ModeDir | 0o775, UID: 0}, // group-writable!
			"/usr/bin/systemctl": {Mode: 0o755, UID: 0},
			"/bin":               {Mode: fs.ModeDir | 0o777, UID: 0}, // world-writable!
			"/bin/systemctl":     {Mode: 0o755, UID: 0},
		}
		s := &System{
			GOOS:    "linux",
			RootUID: 0,
			Lstat: func(p string) (FileMeta, error) {
				m, ok := meta[p]
				if !ok {
					return FileMeta{}, os.ErrNotExist
				}
				return m, nil
			},
			EvalSymlinks: func(p string) (string, error) { return p, nil },
		}
		_, err := s.FindTool("systemctl")
		if err == nil {
			t.Fatal("FindTool(systemctl) accepted tool in writable directory")
		}
		var se *Error
		if !errors.As(err, &se) || se.Kind != KindData {
			t.Fatalf("err = %T (%v), want *Error KindData", err, err)
		}
		if !strings.Contains(err.Error(), "systemctl") {
			t.Errorf("err = %q, want tool name", err.Error())
		}
	})

	t.Run("falls back to safe second candidate and checks executable bit", func(t *testing.T) {
		t.Parallel()
		meta := map[string]FileMeta{
			"/":                  {Mode: fs.ModeDir | 0o755, UID: 0},
			"/usr":               {Mode: fs.ModeDir | 0o755, UID: 0},
			"/usr/bin":           {Mode: fs.ModeDir | 0o755, UID: 0},
			"/usr/bin/systemctl": {Mode: 0o644, UID: 0}, // not executable
			"/bin":               {Mode: fs.ModeDir | 0o755, UID: 0},
			"/bin/systemctl":     {Mode: 0o755, UID: 0},
		}
		s := &System{
			GOOS:    "linux",
			RootUID: 0,
			Lstat: func(p string) (FileMeta, error) {
				m, ok := meta[p]
				if !ok {
					return FileMeta{}, os.ErrNotExist
				}
				return m, nil
			},
			EvalSymlinks: func(p string) (string, error) { return p, nil },
		}
		got, err := s.FindTool("systemctl")
		if err != nil {
			t.Fatalf("FindTool(systemctl) failed: %v", err)
		}
		if got != "/bin/systemctl" {
			t.Errorf("FindTool(systemctl) = %q, want /bin/systemctl", got)
		}
	})

	t.Run("darwin candidates", func(t *testing.T) {
		t.Parallel()
		meta := map[string]FileMeta{
			"/":                {Mode: fs.ModeDir | 0o755, UID: 0},
			"/bin":             {Mode: fs.ModeDir | 0o755, UID: 0},
			"/bin/launchctl":   {Mode: 0o755, UID: 0},
			"/usr":             {Mode: fs.ModeDir | 0o755, UID: 0},
			"/usr/bin":         {Mode: fs.ModeDir | 0o755, UID: 0},
			"/usr/bin/dscl":    {Mode: 0o755, UID: 0},
			"/usr/bin/sudo":    {Mode: 0o511, UID: 0},
			"/usr/bin/getconf": {Mode: 0o755, UID: 0},
		}
		s := &System{
			GOOS:    "darwin",
			RootUID: 0,
			Lstat: func(p string) (FileMeta, error) {
				m, ok := meta[p]
				if !ok {
					return FileMeta{}, os.ErrNotExist
				}
				return m, nil
			},
			EvalSymlinks: func(p string) (string, error) { return p, nil },
		}
		for name, want := range map[string]string{
			"launchctl": "/bin/launchctl",
			"dscl":      "/usr/bin/dscl",
			"sudo":      "/usr/bin/sudo",
			"getconf":   "/usr/bin/getconf",
		} {
			got, err := s.FindTool(name)
			if err != nil || got != want {
				t.Errorf("FindTool(%q) = (%q, %v), want (%q, nil)", name, got, err, want)
			}
		}
	})
}

func TestCheckBinary(t *testing.T) {
	t.Parallel()

	t.Run("passes through root-owned symlink chain", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		realDir := filepath.Join(root, "real")
		linkDir := filepath.Join(root, "link")
		if err := os.MkdirAll(realDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(linkDir, 0o755); err != nil {
			t.Fatal(err)
		}
		binPath := filepath.Join(realDir, "weistack")
		content := []byte("fake-weistack-binary")
		if err := os.WriteFile(binPath, content, 0o755); err != nil {
			t.Fatal(err)
		}
		linkPath := filepath.Join(linkDir, "weistack")
		if err := os.Symlink(binPath, linkPath); err != nil {
			t.Fatal(err)
		}

		s := newTempRootSystem(t, root)
		s.GOOS = "linux"
		s.Executable = func() (string, error) { return linkPath, nil }
		// Make /proc/self/exe match the fake binary's dev/ino.
		binMeta, err := statMeta(binPath)
		if err != nil {
			t.Fatal(err)
		}
		baseStat := s.Stat
		s.Stat = func(p string) (FileMeta, error) {
			if p == "/proc/self/exe" {
				return binMeta, nil
			}
			return baseStat(p)
		}
		if runtime.GOOS != "linux" {
			s.VerifyBinary = func(string, FileMeta) error { return nil }
		}

		resolved, gotHash, err := s.CheckBinary()
		if err != nil {
			t.Fatalf("CheckBinary() failed: %v", err)
		}
		wantResolved, _ := filepath.EvalSymlinks(binPath)
		if resolved != wantResolved {
			t.Errorf("resolved = %q, want %q", resolved, wantResolved)
		}
		wantSum := sha256.Sum256(content)
		if gotHash != hex.EncodeToString(wantSum[:]) {
			t.Errorf("sha256 = %q, want %q", gotHash, hex.EncodeToString(wantSum[:]))
		}
	})

	t.Run("refuses writable parent directory with hint", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writableDir := filepath.Join(root, "writable")
		if err := os.MkdirAll(writableDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(writableDir, 0o775); err != nil {
			t.Fatal(err)
		}
		binPath := filepath.Join(writableDir, "weistack")
		if err := os.WriteFile(binPath, []byte("bin"), 0o755); err != nil {
			t.Fatal(err)
		}

		s := newTempRootSystem(t, root)
		s.GOOS = "darwin"
		s.Executable = func() (string, error) { return binPath, nil }
		s.VerifyBinary = func(string, FileMeta) error { return nil }

		_, _, err := s.CheckBinary()
		if err == nil {
			t.Fatal("CheckBinary() accepted binary in writable directory")
		}
		var se *Error
		if !errors.As(err, &se) || se.Kind != KindData {
			t.Fatalf("err = %T (%v), want *Error KindData", err, err)
		}
		if !strings.Contains(se.Hint, "/usr/local/libexec/weistack/weistack") {
			t.Errorf("Hint = %q, want darwin libexec hint", se.Hint)
		}
	})

	t.Run("refuses symlink pointing to writable target parent", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		safeDir := filepath.Join(root, "safe")
		unsafeDir := filepath.Join(root, "unsafe")
		if err := os.MkdirAll(safeDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(unsafeDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(unsafeDir, 0o777); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(unsafeDir, "weistack")
		if err := os.WriteFile(target, []byte("bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(safeDir, "weistack")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}

		s := newTempRootSystem(t, root)
		s.GOOS = "linux"
		s.Executable = func() (string, error) { return link, nil }
		s.VerifyBinary = func(string, FileMeta) error { return nil }

		_, _, err := s.CheckBinary()
		if err == nil {
			t.Fatal("CheckBinary() accepted symlink to writable target directory")
		}
		var se *Error
		if !errors.As(err, &se) || se.Kind != KindData {
			t.Fatalf("err = %T (%v), want *Error KindData", err, err)
		}
		if !strings.Contains(se.Hint, "/usr/local/bin/weistack") {
			t.Errorf("Hint = %q, want linux install hint", se.Hint)
		}
	})

	t.Run("refuses /proc/self/exe mismatch on linux", func(t *testing.T) {
		t.Parallel()
		if runtime.GOOS != "linux" {
			t.Skip("linux-only /proc/self/exe check")
		}
		root := t.TempDir()
		binPath := filepath.Join(root, "weistack")
		if err := os.WriteFile(binPath, []byte("bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		s := newTempRootSystem(t, root)
		s.GOOS = "linux"
		s.Executable = func() (string, error) { return binPath, nil }
		baseStat := s.Stat
		s.Stat = func(p string) (FileMeta, error) {
			if p == "/proc/self/exe" {
				return FileMeta{Mode: 0o755, UID: s.RootUID, Dev: 999999, Ino: 999999}, nil
			}
			return baseStat(p)
		}

		_, _, err := s.CheckBinary()
		if err == nil {
			t.Fatal("CheckBinary() accepted /proc/self/exe mismatch")
		}
		var se *Error
		if !errors.As(err, &se) || se.Kind != KindData {
			t.Fatalf("err = %T (%v), want *Error KindData", err, err)
		}
		if !strings.Contains(err.Error(), "/proc/self/exe") {
			t.Errorf("err = %q, want /proc/self/exe mention", err.Error())
		}
	})

	t.Run("refuses forbidden characters in binary path", func(t *testing.T) {
		t.Parallel()
		s := RealSystem()
		s.GOOS = "linux"
		s.Executable = func() (string, error) { return "/usr/local/bin/wei$tack", nil }

		_, _, err := s.CheckBinary()
		if err == nil {
			t.Fatal("CheckBinary() accepted forbidden character in path")
		}
		var se *Error
		if !errors.As(err, &se) || se.Kind != KindUsage {
			t.Fatalf("err = %T (%v), want *Error KindUsage", err, err)
		}
	})
}

func TestCheckNotInContainer(t *testing.T) {
	t.Parallel()

	baseSystem := func() *System {
		meta := map[string]FileMeta{
			"/":                            {Mode: fs.ModeDir | 0o755, UID: 0},
			"/usr":                         {Mode: fs.ModeDir | 0o755, UID: 0},
			"/usr/bin":                     {Mode: fs.ModeDir | 0o755, UID: 0},
			"/usr/bin/systemd-detect-virt": {Mode: 0o755, UID: 0},
		}
		return &System{
			GOOS:    "linux",
			RootUID: 0,
			Getenv:  func(string) string { return "" },
			Lstat: func(p string) (FileMeta, error) {
				m, ok := meta[p]
				if !ok {
					return FileMeta{}, os.ErrNotExist
				}
				return m, nil
			},
			EvalSymlinks: func(p string) (string, error) { return p, nil },
			RunCmd: func(_ context.Context, _ string, _, _ []string) ([]byte, []byte, error) {
				return []byte("none\n"), nil, errors.New("exit status 1")
			},
		}
	}

	t.Run("passes outside container", func(t *testing.T) {
		t.Parallel()
		s := baseSystem()
		for _, v := range []string{"", "0", "false", "FALSE"} {
			s.Getenv = func(k string) string {
				if k == "WEISTACK_IN_CONTAINER" {
					return v
				}
				return ""
			}
			if err := s.CheckNotInContainer(context.Background()); err != nil {
				t.Errorf("WEISTACK_IN_CONTAINER=%q: unexpected error: %v", v, err)
			}
		}
	})

	t.Run("refuses WEISTACK_IN_CONTAINER", func(t *testing.T) {
		t.Parallel()
		s := baseSystem()
		s.Getenv = func(k string) string {
			if k == "WEISTACK_IN_CONTAINER" {
				return "1"
			}
			return ""
		}
		err := s.CheckNotInContainer(context.Background())
		var se *Error
		if !errors.As(err, &se) || se.Kind != KindData {
			t.Fatalf("err = %T (%v), want *Error KindData", err, err)
		}
	})

	for _, marker := range []string{"/.dockerenv", "/run/.containerenv"} {
		t.Run("refuses "+marker, func(t *testing.T) {
			t.Parallel()
			s := baseSystem()
			origLstat := s.Lstat
			s.Lstat = func(p string) (FileMeta, error) {
				if p == marker {
					return FileMeta{Mode: 0o644, UID: 0}, nil
				}
				return origLstat(p)
			}
			err := s.CheckNotInContainer(context.Background())
			var se *Error
			if !errors.As(err, &se) || se.Kind != KindData {
				t.Fatalf("err = %T (%v), want *Error KindData", err, err)
			}
		})
	}

	t.Run("refuses systemd-detect-virt exit 0", func(t *testing.T) {
		t.Parallel()
		s := baseSystem()
		s.RunCmd = func(_ context.Context, path string, args, _ []string) ([]byte, []byte, error) {
			if path == "/usr/bin/systemd-detect-virt" && reflect.DeepEqual(args, []string{"--container"}) {
				return []byte("docker\n"), nil, nil
			}
			return nil, nil, errors.New("unexpected command")
		}
		err := s.CheckNotInContainer(context.Background())
		var se *Error
		if !errors.As(err, &se) || se.Kind != KindData {
			t.Fatalf("err = %T (%v), want *Error KindData", err, err)
		}
		if !strings.Contains(err.Error(), "docker") {
			t.Errorf("err = %q, want docker mention", err.Error())
		}
	})
}
