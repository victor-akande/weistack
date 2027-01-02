//go:build linux || darwin

package doctor

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestHostReach(t *testing.T) {
	t.Parallel()
	ctx, sys := context.Background(), RealSystem()
	uid, _, err := sys.CurrentUser()
	if err != nil {
		t.Fatal(err)
	}
	if home, err := sys.HomeOf(uid); err != nil || !filepath.IsAbs(home) {
		t.Errorf("home %q, %v", home, err)
	}
	if home, err := sys.HomeOf(1 << 30); err == nil {
		t.Errorf("a user that is not: %q", home)
	}

	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "localhost:8782" || r.URL.Path != "/nonce" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, "n1")
	}))
	t.Cleanup(page.Close)
	addr := page.Listener.Addr().String()
	if n, err := sys.PageNonce(ctx, addr, "localhost:8782"); err != nil || n != "n1" {
		t.Errorf("nonce %q, %v", n, err)
	}
	if n, err := sys.PageNonce(ctx, addr, "localhost:1"); err == nil {
		t.Errorf("refused, and still %q", n)
	}
	if err := sys.DialTCP(ctx, addr); err != nil {
		t.Error(err)
	}

	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := sys.Writable(dir); err != nil {
		t.Error(err)
	}
	link := filepath.Join(dir, "l")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if got, err := sys.Readlink(link); err != nil || got != dir {
		t.Errorf("the link says %q, %v", got, err)
	}
	if os.Geteuid() != 0 {
		if err := sys.Writable("/"); !isPermissionDenied(err) && !errors.Is(err, os.ErrPermission) && err == nil {
			t.Error("/ is writable")
		}
	}
}

func TestX11Opens(t *testing.T) {
	t.Parallel()
	dir, err := os.MkdirTemp("", "x") // a socket's path must be short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	for name, tc := range map[string]struct {
		answer []byte
		want   bool
	}{"yes": {[]byte{1, 0}, true}, "no": {[]byte{0, 5}, false}, "more": {[]byte{2}, false}, "gone": {nil, false}} {
		socket := filepath.Join(dir, name)
		l, err := net.Listen("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		go func() {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			var ask [12]byte
			if _, err := io.ReadFull(c, ask[:]); err == nil && ask[0] == 'l' && ask[2] == 11 {
				_, _ = c.Write(tc.answer)
			}
		}()
		owner := int64(-1)
		if runtime.GOOS == "linux" {
			owner = int64(os.Getuid())
		}
		if got, uid, err := RealSystem().X11Opens(context.Background(), socket); err != nil || got != tc.want || uid != owner {
			t.Errorf("%s: %v by %d, %v", name, got, uid, err)
		}
	}
	if _, _, err := RealSystem().X11Opens(context.Background(), filepath.Join(dir, "none")); err == nil {
		t.Error("no server, no error")
	}
}
