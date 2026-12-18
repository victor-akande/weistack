package service

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func sampleLinuxLANMarker() Marker {
	ts := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	return Marker{
		Format:       MarkerFormat,
		Version:      "0.7.0",
		Platform:     PlatformSystemd,
		User:         LinuxUser,
		UID:          998,
		GID:          998,
		StateDir:     LinuxStateDir,
		Binary:       "/usr/local/bin/weistack",
		BinarySHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Files:        []string{LinuxUnitPath, LinuxSocketPath, LinuxLANSocketPath},
		Port:         8780,
		LAN:          true,
		LANPort:      8781,
		IPv6Loopback: true,
		Region:       "ap-southeast-1",
		ProxyDomains: []string{"myhuaweicloud.com"},
		ProxyBypass:  []string{"{region}-hwcloudcli.obs.{region}.myhuaweicloud.com", "apiexplorer.*.myhuaweicloud.com"},
		ServerFlags:  []string{"-lan", "-lan-names=build.example.lan"},
		Installed:    ts,
		Updated:      ts,
	}
}

func TestMarkerRoundTrip(t *testing.T) {
	t.Parallel()

	orig := sampleLinuxLANMarker()
	data, err := orig.Marshal()
	if err != nil {
		t.Fatalf("Marshal() failed: %v", err)
	}
	if !bytes.HasSuffix(data, []byte("\n")) {
		t.Errorf("Marshal() output does not end with newline")
	}
	if !bytes.Contains(data, []byte("\n  \"format\": 1,\n")) {
		t.Errorf("Marshal() output is not 2-space indented:\n%s", data)
	}

	got, err := ParseMarker(data, MarkerPath)
	if err != nil {
		t.Fatalf("ParseMarker() failed: %v", err)
	}
	if !orig.EqualContent(got) {
		t.Errorf("round-trip mismatch:\norig = %+v\ngot  = %+v", orig, got)
	}
	if !got.Installed.Equal(orig.Installed) || !got.Updated.Equal(orig.Updated) {
		t.Errorf("timestamps changed: got (%v, %v), want (%v, %v)", got.Installed, got.Updated, orig.Installed, orig.Updated)
	}
}

func TestMarkerMarshalEmptySlicesAndNoHTMLEscape(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		empty []string
	}{
		{"nil slices", nil},
		{"non-nil empty slices", []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := sampleLinuxLANMarker()
			m.Files = tc.empty
			m.ProxyDomains = tc.empty
			m.ProxyBypass = tc.empty
			m.ServerFlags = tc.empty
			m.Version = "0.7.0<test>&1"

			data, err := m.Marshal()
			if err != nil {
				t.Fatalf("Marshal() failed: %v", err)
			}
			s := string(data)
			if strings.Contains(s, ": null") {
				t.Errorf("Marshal() emitted null for empty slices:\n%s", s)
			}
			for _, field := range []string{`"files": []`, `"proxy_domains": []`, `"proxy_bypass": []`, `"server_flags": []`} {
				if !strings.Contains(s, field) {
					t.Errorf("Marshal() missing %s:\n%s", field, s)
				}
			}
			if !strings.Contains(s, `"version": "0.7.0<test>&1"`) {
				t.Errorf("Marshal() HTML-escaped version string:\n%s", s)
			}
		})
	}
}

func TestMarkerServerFlagsSorted(t *testing.T) {
	t.Parallel()

	m := sampleLinuxLANMarker()
	origFlags := []string{"-region=cn-north-4", "-lan-names=build.example.lan", "-lan"}
	m.ServerFlags = append([]string(nil), origFlags...)

	data, err := m.Marshal()
	if err != nil {
		t.Fatalf("Marshal() failed: %v", err)
	}
	// Caller's slice must not be mutated.
	if !reflect.DeepEqual(m.ServerFlags, origFlags) {
		t.Errorf("Marshal() mutated caller ServerFlags: got %v, want %v", m.ServerFlags, origFlags)
	}

	parsed, err := ParseMarker(data, MarkerPath)
	if err != nil {
		t.Fatalf("ParseMarker() failed: %v", err)
	}
	want := []string{"-lan", "-lan-names=build.example.lan", "-region=cn-north-4"}
	if !reflect.DeepEqual(parsed.ServerFlags, want) {
		t.Errorf("parsed ServerFlags = %v, want %v", parsed.ServerFlags, want)
	}
}

func TestMarkerLANPortOmittedWithoutLAN(t *testing.T) {
	t.Parallel()

	m := sampleLinuxLANMarker()
	m.LAN = false
	m.LANPort = 8781

	data, err := m.Marshal()
	if err != nil {
		t.Fatalf("Marshal() failed: %v", err)
	}
	if bytes.Contains(data, []byte("lan_port")) {
		t.Errorf("Marshal() included lan_port when LAN is false:\n%s", data)
	}

	m.LAN = true
	m.LANPort = 8781
	data, err = m.Marshal()
	if err != nil {
		t.Fatalf("Marshal() with LAN=true failed: %v", err)
	}
	if !bytes.Contains(data, []byte(`"lan_port": 8781`)) {
		t.Errorf("Marshal() omitted lan_port when LAN is true:\n%s", data)
	}
}

func TestMarkerEqualContent(t *testing.T) {
	t.Parallel()

	base := sampleLinuxLANMarker()

	// Timestamps are ignored.
	diffTimes := base
	diffTimes.Installed = base.Installed.Add(24 * time.Hour)
	diffTimes.Updated = base.Updated.Add(48 * time.Hour)
	if !base.EqualContent(diffTimes) {
		t.Error("EqualContent() = false when only Installed/Updated differ")
	}

	// Nil vs empty slice and unsorted ServerFlags are equal.
	emptyA := base
	emptyA.ServerFlags = nil
	emptyB := base
	emptyB.ServerFlags = []string{}
	if !emptyA.EqualContent(emptyB) {
		t.Error("EqualContent() = false for nil vs empty ServerFlags")
	}

	reordered := base
	reordered.ServerFlags = []string{"-lan-names=build.example.lan", "-lan"}
	if !base.EqualContent(reordered) {
		t.Error("EqualContent() = false for differently ordered ServerFlags")
	}

	// LANPort ignored when LAN is false.
	noLanA := base
	noLanA.LAN = false
	noLanA.LANPort = 0
	noLanB := base
	noLanB.LAN = false
	noLanB.LANPort = 8781
	if !noLanA.EqualContent(noLanB) {
		t.Error("EqualContent() = false when LAN is false and only LANPort differs")
	}

	// Each content field change must make EqualContent return false.
	mutations := []struct {
		name string
		edit func(*Marker)
	}{
		{"Format", func(m *Marker) { m.Format = 2 }},
		{"Version", func(m *Marker) { m.Version = "0.8.0" }},
		{"Platform", func(m *Marker) { m.Platform = PlatformLaunchd }},
		{"User", func(m *Marker) { m.User = DarwinUser }},
		{"UID", func(m *Marker) { m.UID = 850 }},
		{"GID", func(m *Marker) { m.GID = 850 }},
		{"StateDir", func(m *Marker) { m.StateDir = DarwinStateDir }},
		{"LogDir", func(m *Marker) { m.LogDir = DarwinLogDir }},
		{"Binary", func(m *Marker) { m.Binary = "/usr/bin/weistack" }},
		{"BinarySHA256", func(m *Marker) { m.BinarySHA256 = strings.Repeat("f", 64) }},
		{"Files", func(m *Marker) { m.Files = []string{LinuxUnitPath} }},
		{"Port", func(m *Marker) { m.Port = 9000 }},
		{"LAN", func(m *Marker) { m.LAN = false }},
		{"LANPort", func(m *Marker) { m.LANPort = 9443 }},
		{"IPv6Loopback", func(m *Marker) { m.IPv6Loopback = false }},
		{"Region", func(m *Marker) { m.Region = "cn-north-4" }},
		{"ProxyDomains", func(m *Marker) { m.ProxyDomains = []string{"example.com"} }},
		{"ProxyBypass", func(m *Marker) { m.ProxyBypass = []string{} }},
		{"ServerFlags", func(m *Marker) { m.ServerFlags = []string{"-lan"} }},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			other := base
			tc.edit(&other)
			if base.EqualContent(other) {
				t.Errorf("EqualContent() = true after changing %s", tc.name)
			}
		})
	}
}

func TestParseMarkerRefusals(t *testing.T) {
	t.Parallel()

	valid, err := sampleLinuxLANMarker().Marshal()
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		data []byte
	}{
		{
			name: "format zero",
			data: bytes.Replace(valid, []byte(`"format": 1`), []byte(`"format": 0`), 1),
		},
		{
			name: "format two",
			data: bytes.Replace(valid, []byte(`"format": 1`), []byte(`"format": 2`), 1),
		},
		{
			name: "unknown field",
			data: bytes.Replace(valid, []byte(`"format": 1,`), []byte(`"format": 1, "rogue": true,`), 1),
		},
		{
			name: "trailing json object",
			data: append(append([]byte(nil), valid...), []byte(`{"format":1}`)...),
		},
		{
			name: "trailing garbage",
			data: append(append([]byte(nil), valid...), []byte(`extra`)...),
		},
		{
			name: "invalid json",
			data: []byte(`{not valid`),
		},
		{
			name: "json null",
			data: []byte(`null`),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := ParseMarker(tc.data, MarkerPath)
			if err == nil {
				t.Fatalf("ParseMarker() accepted %s", tc.name)
			}
			var se *Error
			if !errors.As(err, &se) || se.Kind != KindData {
				t.Errorf("err = %T (%v), want *Error KindData", err, err)
			}
			if !strings.Contains(err.Error(), "cannot be trusted") {
				t.Errorf("err = %q, want 'cannot be trusted'", err.Error())
			}
		})
	}
}

func TestSystemReadMarker(t *testing.T) {
	t.Parallel()

	orig := sampleLinuxLANMarker()
	raw, err := orig.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	t.Run("valid marker", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		dir := filepath.Join(root, "etc", "weistack")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "service.json")
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}

		sys := newTempRootSystem(t, root)
		got, err := sys.ReadMarker(path)
		if err != nil {
			t.Fatalf("ReadMarker() failed: %v", err)
		}
		if !orig.EqualContent(got) {
			t.Errorf("ReadMarker() content mismatch: got %+v, want %+v", got, orig)
		}
	})

	t.Run("missing marker wraps ErrNotExist", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		path := filepath.Join(root, "etc", "weistack", "service.json")
		sys := newTempRootSystem(t, root)

		_, err := sys.ReadMarker(path)
		if err == nil {
			t.Fatal("ReadMarker() succeeded for missing marker")
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Errorf("err = %v, want os.ErrNotExist", err)
		}
		var se *Error
		if !errors.As(err, &se) || se.Kind != KindData {
			t.Errorf("err = %T (%v), want *Error KindData", err, err)
		}
	})

	t.Run("non-root file owner refused", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		dir := filepath.Join(root, "etc", "weistack")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "service.json")
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}

		sys := newTempRootSystem(t, root)
		baseLstat := sys.Lstat
		sys.Lstat = func(p string) (FileMeta, error) {
			meta, err := baseLstat(p)
			if err != nil {
				return FileMeta{}, err
			}
			if p == path {
				meta.UID = sys.RootUID + 1
			}
			return meta, nil
		}

		_, err := sys.ReadMarker(path)
		if err == nil {
			t.Fatal("ReadMarker() accepted non-root marker file")
		}
		var se *Error
		if !errors.As(err, &se) || se.Kind != KindData {
			t.Errorf("err = %T (%v), want *Error KindData", err, err)
		}
		if !strings.Contains(err.Error(), "cannot be trusted") {
			t.Errorf("err = %q, want 'cannot be trusted'", err.Error())
		}
	})

	t.Run("non-root parent dir refused", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		dir := filepath.Join(root, "etc", "weistack")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "service.json")
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}

		sys := newTempRootSystem(t, root)
		baseLstat := sys.Lstat
		sys.Lstat = func(p string) (FileMeta, error) {
			meta, err := baseLstat(p)
			if err != nil {
				return FileMeta{}, err
			}
			if p == dir {
				meta.UID = sys.RootUID + 1
			}
			return meta, nil
		}

		_, err := sys.ReadMarker(path)
		if err == nil {
			t.Fatal("ReadMarker() accepted marker in non-root parent dir")
		}
		var se *Error
		if !errors.As(err, &se) || se.Kind != KindData {
			t.Errorf("err = %T (%v), want *Error KindData", err, err)
		}
		if !strings.Contains(err.Error(), "cannot be trusted") {
			t.Errorf("err = %q, want 'cannot be trusted'", err.Error())
		}
	})

	t.Run("writable marker mode refused", func(t *testing.T) {
		t.Parallel()
		for _, mode := range []fs.FileMode{0o664, 0o646, 0o666} {
			root := t.TempDir()
			dir := filepath.Join(root, "etc", "weistack")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "service.json")
			if err := os.WriteFile(path, raw, 0o644); err != nil {
				t.Fatal(err)
			}

			sys := newTempRootSystem(t, root)
			baseLstat := sys.Lstat
			sys.Lstat = func(p string) (FileMeta, error) {
				meta, err := baseLstat(p)
				if err != nil {
					return FileMeta{}, err
				}
				if p == path {
					meta.Mode = mode
				}
				return meta, nil
			}

			_, err := sys.ReadMarker(path)
			if err == nil {
				t.Fatalf("ReadMarker() accepted marker with mode %04o", mode)
			}
			var se *Error
			if !errors.As(err, &se) || se.Kind != KindData {
				t.Errorf("mode %04o err = %T (%v), want *Error KindData", mode, err, err)
			}
			if !strings.Contains(err.Error(), "cannot be trusted") {
				t.Errorf("mode %04o err = %q, want 'cannot be trusted'", mode, err.Error())
			}
		}
	})

	t.Run("directory at marker path refused", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		dir := filepath.Join(root, "etc", "weistack", "service.json")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}

		sys := newTempRootSystem(t, root)
		_, err := sys.ReadMarker(dir)
		if err == nil {
			t.Fatal("ReadMarker() accepted a directory")
		}
		var se *Error
		if !errors.As(err, &se) || se.Kind != KindData {
			t.Errorf("err = %T (%v), want *Error KindData", err, err)
		}
		if !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("err = %q, want 'not a regular file'", err.Error())
		}
	})
}
