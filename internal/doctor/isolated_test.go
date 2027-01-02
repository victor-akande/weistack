package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"syscall"
	"testing"
)

// fakeReach is what the agent alice (1001) can do to bob (1002), who
// approves. By default: nothing.
type fakeReach struct {
	homes    map[int]string
	nonces   map[string]string // by address
	tcp      map[string]error  // by address; the rest refuses
	x11      map[string]error  // by socket: nil lets in; the rest does not
	x11Owner map[string]int64
}

func (s *fakeSystem) HomeOf(uid int) (string, error) {
	if h, ok := s.reach.homes[uid]; ok {
		return h, nil
	}
	return "", errors.New("unknown user")
}

func (s *fakeSystem) Resolve(p string) (string, error) {
	at, _, err := s.fs.resolvePath(p, "lstat", s.uid(), s.gids(), true)
	return at, err
}

func (s *fakeSystem) Readlink(p string) (string, error) {
	_, f, err := s.fs.resolvePath(p, "readlink", s.uid(), s.gids(), false)
	if err != nil {
		return "", err
	}
	return f.linkTarget, nil
}

func (s *fakeSystem) Writable(p string) error {
	at, err := s.Resolve(p)
	if err != nil {
		return err
	}
	return s.fs.accessWrite(at, s.uid(), s.gids())
}

func (s *fakeSystem) DialTCP(_ context.Context, addr string) error {
	if err, ok := s.reach.tcp[addr]; ok {
		return err
	}
	return syscall.ECONNREFUSED
}

func (s *fakeSystem) PageNonce(_ context.Context, addr, host string) (string, error) {
	if host != "localhost:"+addr[strings.LastIndex(addr, ":")+1:] {
		return "", fmt.Errorf("it answers 403 to %s", host)
	}
	if n, ok := s.reach.nonces[addr]; ok {
		return n, nil
	}
	return "", syscall.ECONNREFUSED
}

func (s *fakeSystem) X11Opens(_ context.Context, socket string) (bool, int64, error) {
	owner := int64(-1)
	if uid, ok := s.reach.x11Owner[socket]; ok {
		owner = uid
	}
	err, ok := s.reach.x11[socket]
	return ok && err == nil, owner, err
}

const tcpHeader = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

func tcpLine(addr, state string, uid int) string {
	return fmt.Sprintf("   0: %s 00000000:0000 %s 00000000:00000000 00:00000000 00000000 %5d        0 123 1\n", addr, state, uid)
}

func isolatedFake() (*fakeSystem, *ApprovalsHealth) {
	sys := withPassingRoutes(isolatedLinuxFake(false))
	sys.fs.addDir("/home/bob", 0o755, 1002, 1002)
	sys.fs.addFile("/home/bob/.bashrc", 0o644, 1002, 1002, nil)
	sys.fs.addFile("/home/bob/.Xauthority", 0o600, 1002, 1002, nil)
	sys.reach = fakeReach{
		homes:  map[int]string{1002: "/home/bob"},
		nonces: map[string]string{"127.0.0.1:8782": "n1", "[::1]:8782": "n1"},
		tcp:    map[string]error{}, x11: map[string]error{}, x11Owner: map[string]int64{},
	}
	// 224C is 8780, the service, and 224E is 8782, its page.
	sys.fs.addFile(fmt.Sprintf("/proc/%d/net/tcp", sys.PID()), 0o444, 0, 0, []byte(tcpHeader+
		tcpLine("0100007F:224E", "0A", 0)+tcpLine("0100007F:224E", "01", 1001)+tcpLine("0100007F:224C", "0A", 0)+tcpLine("0100007F:224B", "0A", 1001)))
	sys.fs.addFile(fmt.Sprintf("/proc/%d/net/tcp6", sys.PID()), 0o444, 0, 0, []byte(tcpHeader+
		tcpLine("00000000000000000000000001000000:224E", "0A", 999)))
	one := 1
	h := &ApprovalsHealth{Mode: "passkey", Ready: true, EffectiveRules: &one, ApproverUIDs: []int{1002}, PageNonce: "n1"}
	if err := json.Unmarshal([]byte(`{"coverage":{"changing":302,"covered":1,"starter":15,"starter_covered":1}}`), h); err != nil {
		panic(err)
	}
	return sys, h
}

// atService sends what is for the service's port to ts.
func atService(ts *httptest.Server) *http.Client {
	return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, ts.Listener.Addr().String())
	}}}
}

func isolatedServer(t *testing.T, h *ApprovalsHealth, view string) *httptest.Server {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"isolation": map[string]any{"server_view": view, "separated_user": true, "pid": 4321}, "approvals": h,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	t.Cleanup(ts.Close)
	return ts
}

func TestIsolated(t *testing.T) {
	t.Parallel()
	no := 0
	const authority = "/var/lib/weistack/tls/authority"
	openAuthority := func(s *fakeSystem) {
		for _, d := range []string{"/var/lib/weistack", "/var/lib/weistack/tls"} {
			s.fs.addDir(d, 0o711, 999, 999)
		}
		s.fs.addDir(authority, 0o711, 999, 999)
		s.fs.addFile(authority+"/authority.json", 0o600, 999, 999, nil)
		s.fs.addFile(authority+"/rules.json", 0o600, 999, 999, nil)
	}
	for _, tc := range []struct {
		name string
		do   func(*fakeSystem, *ApprovalsHealth)
		fail string // the check; "" is Isolated
		say  string
	}{
		{"all closed", func(*fakeSystem, *ApprovalsHealth) {}, "", ""},
		{"a directory to cross, and closed files", func(s *fakeSystem, _ *ApprovalsHealth) { openAuthority(s) }, "", ""},
		{"another has the service's port too", func(s *fakeSystem, _ *ApprovalsHealth) {
			s.fs.addFile(fmt.Sprintf("/proc/%d/net/tcp6", s.PID()), 0o444, 0, 0, []byte(tcpHeader+
				tcpLine("00000000000000000000000001000000:224E", "0A", 999)+tcpLine("00000000000000000000000001000000:224C", "0A", 1001)))
		}, "server-port", "user 1001 has port 8780"},
		{"the record opens", func(s *fakeSystem, _ *ApprovalsHealth) {
			openAuthority(s)
			s.fs.addFile(authority+"/authority.json", 0o644, 999, 999, nil)
		}, "authority-open", "opened"},
		{"the rules open", func(s *fakeSystem, _ *ApprovalsHealth) {
			openAuthority(s)
			s.fs.addFile(authority+"/rules.json", 0o644, 999, 999, nil)
		}, "authority-open", "opened"},
		{"the directory lists", func(s *fakeSystem, _ *ApprovalsHealth) { openAuthority(s); s.fs.addDir(authority, 0o755, 999, 999) }, "authority-open", "can list"},
		{"the directory takes files", func(s *fakeSystem, _ *ApprovalsHealth) { openAuthority(s); s.fs.addDir(authority, 0o733, 999, 999) }, "authority-open", "can write to"},
		{"no record", func(s *fakeSystem, _ *ApprovalsHealth) {
			openAuthority(s)
			delete(s.fs.files, authority+"/authority.json")
		}, "authority-open", "is missing"},

		{"no rules", func(_ *fakeSystem, h *ApprovalsHealth) { *h = ApprovalsHealth{} }, "approvals-mode", "no approval rules"},
		{"the administrator approves", func(_ *fakeSystem, h *ApprovalsHealth) { h.Mode = "administrator" }, "approvals-mode", "administrator"},
		{"not ready", func(_ *fakeSystem, h *ApprovalsHealth) { h.Ready = false }, "approvals-mode", "nothing can be approved"},

		{"no effective rule", func(_ *fakeSystem, h *ApprovalsHealth) { h.EffectiveRules = &no }, "approvals-rules", "no rule can hold"},
		{"an old server", func(_ *fakeSystem, h *ApprovalsHealth) { h.EffectiveRules = nil }, "approvals-rules", "cannot run"},

		{"the page is closed", func(_ *fakeSystem, h *ApprovalsHealth) { h.PageNonce = "" }, "approvals-port", "not open"},
		{"another page on IPv4", func(s *fakeSystem, _ *ApprovalsHealth) { s.reach.nonces["127.0.0.1:8782"] = "n2" }, "approvals-port", "127.0.0.1:8782 is not"},
		{"another page on IPv6", func(s *fakeSystem, _ *ApprovalsHealth) { s.reach.nonces["[::1]:8782"] = "n2" }, "approvals-port", "[::1]:8782 is not"},
		{"IPv6 is free to take", func(s *fakeSystem, _ *ApprovalsHealth) { delete(s.reach.nonces, "[::1]:8782") }, "approvals-port", "does not answer"},
		{"someone else listens too", func(s *fakeSystem, _ *ApprovalsHealth) {
			s.fs.addFile(fmt.Sprintf("/proc/%d/net/tcp6", s.PID()), 0o444, 0, 0, []byte(tcpHeader+tcpLine("00000000000000000000000000000000:224E", "0A", 1001)))
		}, "approvals-port", "user 1001 has port 8782"},
		{"no owner", func(s *fakeSystem, _ *ApprovalsHealth) {
			for _, n := range []string{"tcp", "tcp6"} {
				s.fs.addFile(fmt.Sprintf("/proc/%d/net/%s", s.PID(), n), 0o444, 0, 0, []byte(tcpHeader))
			}
		}, "approvals-port", "not known"},
		{"no IPv6 in the kernel", func(s *fakeSystem, _ *ApprovalsHealth) { delete(s.fs.files, fmt.Sprintf("/proc/%d/net/tcp6", s.PID())) }, "", ""},
		{"no table", func(s *fakeSystem, _ *ApprovalsHealth) { delete(s.fs.files, fmt.Sprintf("/proc/%d/net/tcp", s.PID())) }, "approvals-port", "cannot run"},
		{"another port", func(s *fakeSystem, _ *ApprovalsHealth) { s.marker.ServerFlags = []string{"-approvals-port=9782"} }, "approvals-port", "127.0.0.1:9782"},

		{"the agent approves", func(s *fakeSystem, h *ApprovalsHealth) {
			h.ApproverUIDs = []int{1002, 1001}
			s.reach.homes[1001] = "/root"
		}, "approver-user", "this user approves"},

		{"the home is open", func(s *fakeSystem, _ *ApprovalsHealth) { s.fs.addDir("/home/bob", 0o777, 1002, 1002) }, "approver-home", "/home/bob"},
		{"the home is sticky and open", func(s *fakeSystem, _ *ApprovalsHealth) { s.fs.addDir("/home/bob", 0o777|fs.ModeSticky, 1002, 1002) }, "approver-home", "/home/bob"},
		{"a start-up file is open", func(s *fakeSystem, _ *ApprovalsHealth) { s.fs.addFile("/home/bob/.bashrc", 0o666, 1002, 1002, nil) }, "approver-home", ".bashrc"},
		{"a start-up file is the agent's", func(s *fakeSystem, _ *ApprovalsHealth) { s.fs.addFile("/home/bob/.bashrc", 0o444, 1001, 1001, nil) }, "approver-home", ".bashrc"},
		{"a start-up directory is open", func(s *fakeSystem, _ *ApprovalsHealth) { s.fs.addDir("/home/bob/.config/autostart", 0o777, 1002, 1002) }, "approver-home", "autostart"},
		{"above the home is open", func(s *fakeSystem, _ *ApprovalsHealth) { s.fs.addDir("/home", 0o777, 0, 0) }, "approver-home", "can change /home:"},
		{"above the home is open and sticky", func(s *fakeSystem, _ *ApprovalsHealth) { s.fs.addDir("/home", 0o777|fs.ModeSticky, 0, 0) }, "", ""},
		{"a link to a closed file", func(s *fakeSystem, _ *ApprovalsHealth) {
			s.fs.addFile("/srv/dots/bashrc", 0o644, 1002, 1002, nil)
			s.fs.addSymlink("/home/bob/.bashrc", "/srv/dots/bashrc", 1002, 1002)
		}, "", ""},
		{"a link into an open directory", func(s *fakeSystem, _ *ApprovalsHealth) {
			s.fs.addDir("/srv/dots", 0o777, 1002, 1002)
			s.fs.addFile("/srv/dots/bashrc", 0o644, 1002, 1002, nil)
			s.fs.addSymlink("/home/bob/.bashrc", "/srv/dots/bashrc", 1002, 1002)
		}, "approver-home", "can change /srv/dots:"},
		{"a link to nothing", func(s *fakeSystem, _ *ApprovalsHealth) {
			s.fs.addSymlink("/home/bob/.bashrc", "/srv/none", 1002, 1002)
		}, "", ""},
		{"a link to nothing in a shared directory", func(s *fakeSystem, _ *ApprovalsHealth) {
			s.fs.addDir("/shared", 0o777|fs.ModeSticky, 0, 0)
			s.fs.addSymlink("/home/bob/.bashrc", "/shared/none", 1002, 1002)
		}, "approver-home", "can change /shared:"},
		{"a link through a link in an open directory", func(s *fakeSystem, _ *ApprovalsHealth) {
			s.fs.addDir("/shared", 0o777, 0, 0)
			s.fs.addFile("/opt/dot/bashrc", 0o644, 0, 0, nil)
			s.fs.addSymlink("/shared/current", "/opt/dot", 1002, 1002)
			s.fs.addSymlink("/home/bob/.bashrc", "/shared/current/bashrc", 1002, 1002)
		}, "approver-home", "can change /shared:"},
		{"the same in a sticky directory", func(s *fakeSystem, _ *ApprovalsHealth) {
			s.fs.addDir("/shared", 0o777|fs.ModeSticky, 0, 0)
			s.fs.addFile("/opt/dot/bashrc", 0o644, 0, 0, nil)
			s.fs.addSymlink("/shared/current", "../opt/dot", 1002, 1002)
			s.fs.addSymlink("/home/bob/.bashrc", "/shared/current/bashrc", 1002, 1002)
		}, "", ""},
		{"a closed directory in an open one", func(s *fakeSystem, _ *ApprovalsHealth) {
			s.fs.addDir("/shared", 0o777, 0, 0)
			s.fs.addDir("/shared/bob", 0o700, 1002, 1002)
			s.fs.addFile("/shared/bob/bashrc", 0o644, 1002, 1002, nil)
			s.fs.addSymlink("/home/bob/.bashrc", "/shared/bob/bashrc", 1002, 1002)
		}, "approver-home", "can change /shared:"},
		{"links in a circle", func(s *fakeSystem, _ *ApprovalsHealth) {
			s.fs.addSymlink("/home/bob/.bashrc", ".bashrc", 1002, 1002)
		}, "approver-home", "cannot run"},
		{"a program of the approver is open", func(s *fakeSystem, _ *ApprovalsHealth) {
			s.fs.addFile("/home/bob/.local/bin/tool", 0o777, 1002, 1002, nil)
		}, "approver-home", ".local/bin/tool"},
		{"what starts at sign-in is open", func(s *fakeSystem, _ *ApprovalsHealth) {
			s.fs.addFile("/home/bob/.config/autostart/x.desktop", 0o666, 1002, 1002, nil)
		}, "approver-home", "x.desktop"},
		{"a closed home", func(s *fakeSystem, _ *ApprovalsHealth) { s.fs.addDir("/home/bob", 0o700, 1002, 1002) }, "", ""},
		{"a start-up directory that hides its files", func(s *fakeSystem, _ *ApprovalsHealth) {
			s.fs.addDir("/home/bob/.config", 0o755, 1002, 1002)
			s.fs.addDir("/home/bob/.config/autostart", 0o711, 1002, 1002)
			s.fs.addFile("/home/bob/.config/autostart/x.desktop", 0o666, 1002, 1002, nil)
		}, "approver-home", "not list them"},
		{"a closed start-up directory", func(s *fakeSystem, _ *ApprovalsHealth) {
			s.fs.addDir("/home/bob/.config", 0o755, 1002, 1002)
			s.fs.addDir("/home/bob/.config/autostart", 0o700, 1002, 1002)
			s.fs.addFile("/home/bob/.config/autostart/x.desktop", 0o666, 1002, 1002, nil)
		}, "", ""},
		{"a drop-in of a unit", func(s *fakeSystem, _ *ApprovalsHealth) {
			for _, d := range []string{".config", ".config/systemd", ".config/systemd/user", ".config/systemd/user/a.service.d"} {
				s.fs.addDir("/home/bob/"+d, 0o755, 1002, 1002)
			}
			s.fs.addFile("/home/bob/.config/systemd/user/a.service", 0o644, 1002, 1002, nil)
			s.fs.addFile("/home/bob/.config/systemd/user/a.service.d/x.conf", 0o666, 1002, 1002, nil)
		}, "approver-home", "a.service.d/x.conf"},
		{"no home", func(s *fakeSystem, _ *ApprovalsHealth) { s.reach.homes[1002] = "/home/none" }, "approver-home", "cannot run"},

		{"a debugging port", func(s *fakeSystem, _ *ApprovalsHealth) { s.reach.tcp["127.0.0.1:9222"] = nil }, "approver-browser", "127.0.0.1:9222"},
		{"a debugging port on IPv6", func(s *fakeSystem, _ *ApprovalsHealth) { s.reach.tcp["[::1]:9222"] = nil }, "approver-browser", "[::1]:9222"},
		{"the agent's own browser", func(s *fakeSystem, _ *ApprovalsHealth) {
			s.reach.tcp["127.0.0.1:9222"] = nil
			p := fmt.Sprintf("/proc/%d/net/tcp", s.PID())
			s.fs.addFile(p, 0o444, 0, 0, []byte(tcpHeader+tcpLine("0100007F:224C", "0A", 0)+tcpLine("0100007F:224E", "0A", 0)+tcpLine("0100007F:2406", "0A", 1001)))
		}, "", ""},
		{"a port that does not say", func(s *fakeSystem, _ *ApprovalsHealth) { s.reach.tcp["127.0.0.1:9222"] = os.ErrDeadlineExceeded }, "approver-browser", "cannot run"},
		{"the key of the display", func(s *fakeSystem, _ *ApprovalsHealth) { s.fs.addFile("/home/bob/.Xauthority", 0o644, 1002, 1002, nil) }, "approver-browser", "opened /home/bob/.Xauthority"},
		{"an open display", func(s *fakeSystem, _ *ApprovalsHealth) {
			s.fs.addFile("/tmp/.X11-unix/X0", 0o777, 1002, 1002, nil)
			s.reach.x11["/tmp/.X11-unix/X0"] = nil
		}, "approver-browser", "X0 lets this user in"},
		{"a closed display", func(s *fakeSystem, _ *ApprovalsHealth) { s.fs.addFile("/tmp/.X11-unix/X0", 0o777, 1002, 1002, nil) }, "", ""},
		{"a display that does not say", func(s *fakeSystem, _ *ApprovalsHealth) {
			s.fs.addFile("/tmp/.X11-unix/X0", 0o777, 0, 0, nil)
			s.reach.x11["/tmp/.X11-unix/X0"] = os.ErrDeadlineExceeded
		}, "approver-browser", "cannot run"},
		{"an open display with a name only", func(s *fakeSystem, _ *ApprovalsHealth) {
			s.fs.addFile(fmt.Sprintf("/proc/%d/net/unix", s.PID()), 0o444, 0, 0, []byte("Num RefCount Protocol Flags Type St Inode Path\n0: 00000002 00000000 00010000 0001 01 1 @/tmp/.X11-unix/X0\n"))
			s.reach.x11["@/tmp/.X11-unix/X0"] = nil
		}, "approver-browser", "@/tmp/.X11-unix/X0 lets this user in"},
		{"an open display behind a file of the agent's", func(s *fakeSystem, _ *ApprovalsHealth) {
			s.fs.addFile(fmt.Sprintf("/proc/%d/net/unix", s.PID()), 0o444, 0, 0, []byte("Num RefCount Protocol Flags Type St Inode Path\n0: 00000002 00000000 00010000 0001 01 1 @/tmp/.X11-unix/X0\n"))
			s.fs.addFile("/tmp/.X11-unix/X0", 0o777, 1001, 1001, nil)
			s.reach.x11["@/tmp/.X11-unix/X0"] = nil
		}, "approver-browser", "@/tmp/.X11-unix/X0 lets this user in"},
		{"a display with a name only that does not say", func(s *fakeSystem, _ *ApprovalsHealth) {
			s.fs.addFile(fmt.Sprintf("/proc/%d/net/unix", s.PID()), 0o444, 0, 0, []byte("Num RefCount Protocol Flags Type St Inode Path\n0: 00000002 00000000 00010000 0001 01 1 @/tmp/.X11-unix/X0\n"))
			s.reach.x11["@/tmp/.X11-unix/X0"] = os.ErrDeadlineExceeded
		}, "approver-browser", "cannot run"},
		{"the agent's own display with a name only", func(s *fakeSystem, _ *ApprovalsHealth) {
			s.fs.addFile(fmt.Sprintf("/proc/%d/net/unix", s.PID()), 0o444, 0, 0, []byte("Num RefCount Protocol Flags Type St Inode Path\n0: 00000002 00000000 00010000 0001 01 1 @/tmp/.X11-unix/X0\n"))
			s.reach.x11["@/tmp/.X11-unix/X0"], s.reach.x11Owner["@/tmp/.X11-unix/X0"] = nil, 1001
		}, "", ""},
		{"another's display at a file of the agent's", func(s *fakeSystem, _ *ApprovalsHealth) {
			s.fs.addFile("/tmp/.X11-unix/X0", 0o777, 1001, 1001, nil)
			s.reach.x11["/tmp/.X11-unix/X0"], s.reach.x11Owner["/tmp/.X11-unix/X0"] = nil, 1002
		}, "approver-browser", "X0 lets this user in"},
		{"the agent's own display", func(s *fakeSystem, _ *ApprovalsHealth) {
			s.fs.addFile("/tmp/.X11-unix/X9", 0o777, 1001, 1001, nil)
			s.reach.x11["/tmp/.X11-unix/X9"] = nil
		}, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			sys, h := isolatedFake()
			tc.do(sys, h)
			var a *ApprovalsHealth
			if h.Mode != "" {
				a = h
			}
			rep := Run(context.Background(), Options{System: sys, HTTPClient: atService(isolatedServer(t, a, LevelChecked)), Isolated: true})
			if !rep.Separated {
				t.Fatalf("not even separated: %+v", rep.Checks)
			}
			got := ""
			for _, c := range rep.Checks {
				if c.ID == tc.fail && c.Status == StatusFail {
					got = c.Detail + ": " + c.Fix
				} else if tc.fail == "" && c.Status == StatusFail {
					t.Errorf("%s: %s", c.ID, c.Detail)
				}
			}
			if want := tc.fail == ""; rep.Isolated != want || rep.Meets(RequireIsolated) != want || !rep.Meets(RequireSeparated) || !strings.Contains(got, tc.say) {
				t.Errorf("isolated %v, %s says %q", rep.Isolated, tc.fail, got)
			}
		})
	}
}

// swapped is a system whose state directory is another one once the checks
// have looked in it.
type swapped struct {
	*fakeSystem
	looked bool
}

func (s *swapped) AccessWrite(p string) error {
	s.looked = true
	return s.fakeSystem.AccessWrite(p)
}

func (s *swapped) Lstat(p string) (FileStat, error) {
	st, err := s.fakeSystem.Lstat(p)
	if s.looked {
		st.Ino++
	}
	return st, err
}

func TestAuthorityOpenSeesASwap(t *testing.T) {
	t.Parallel()
	sys, _ := isolatedFake()
	if c := checkAuthorityOpen(&swapped{fakeSystem: sys}, sys.marker, nil); c.Status != StatusFail || !strings.Contains(c.Detail, errStateDirChanged.Error()) {
		t.Errorf("%+v", c)
	}
}

// Who approves must be known for every check about them.
func TestIsolatedUnknownApprover(t *testing.T) {
	t.Parallel()
	for _, do := range []func(*ApprovalsHealth){
		func(h *ApprovalsHealth) { h.UnknownApprovers = 1 },
		func(h *ApprovalsHealth) { h.ApproverUIDs = nil },
	} {
		sys, h := isolatedFake()
		do(h)
		for _, c := range []Check{checkApproverUser(sys, h), checkApproverHome(sys, h), checkApproverBrowser(context.Background(), sys, h)} {
			if c.Status != StatusFail || !strings.HasPrefix(c.Detail, "cannot run") || c.Fix == "" {
				t.Errorf("%+v", c)
			}
		}
	}
}

func TestIsolatedReport(t *testing.T) {
	t.Parallel()
	text := func(r Report) string {
		var b bytes.Buffer
		if err := r.FormatText(&b); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	sys, h := isolatedFake()
	rep := Run(context.Background(), Options{System: sys, HTTPClient: atService(isolatedServer(t, h, LevelChecked))})
	if !rep.Isolated {
		t.Fatalf("%+v", rep.Checks)
	}
	var js bytes.Buffer
	if err := rep.FormatJSON(&js); err != nil {
		t.Fatal(err)
	}
	assertGolden(t, "isolated.txt", []byte(text(rep)))
	assertGolden(t, "isolated.json", js.Bytes())

	// Another program that says the same is not the service.
	sys, h = isolatedFake()
	if rep := Run(context.Background(), Options{System: sys, URL: isolatedServer(t, h, LevelChecked).URL}); rep.Isolated || !strings.Contains(text(rep), "did not come from the service") {
		t.Errorf("isolated by another server: %s", text(rep))
	}

	// A check of separated that fails is enough.
	sys, h = isolatedFake()
	sys.runner.set("sudo -n true", "", "", nil)
	if rep := Run(context.Background(), Options{System: sys, HTTPClient: atService(isolatedServer(t, h, LevelChecked))}); rep.Separated || rep.Isolated || strings.Contains(text(rep), "level: Isolated") {
		t.Errorf("isolated with sudo: %+v", rep)
	}
	// So is a server that checks no permissions.
	sys, h = isolatedFake()
	if rep := Run(context.Background(), Options{System: sys, HTTPClient: atService(isolatedServer(t, h, LevelOpen))}); rep.Isolated || rep.Meets(RequireIsolated) {
		t.Errorf("isolated and open: %+v", rep)
	}
	// Nobody who did not ask, and has no passkey mode, sees these checks.
	sys, h = isolatedFake()
	h.Mode = "administrator"
	if rep := Run(context.Background(), Options{System: sys, HTTPClient: atService(isolatedServer(t, h, LevelChecked))}); rep.Rules != nil || len(rep.RoutesChecked) != len(Routes) || strings.Contains(text(rep), "approv") {
		t.Errorf("unasked: %s", text(rep))
	}
	// Windows never has the level.
	sys, h = isolatedFake()
	sys.goos = "windows"
	if rep := Run(context.Background(), Options{System: sys, HTTPClient: atService(isolatedServer(t, h, LevelChecked)), Isolated: true}); rep.Isolated || rep.Meets(RequireIsolated) || !strings.Contains(text(rep), "isolated need a separate Windows account") {
		t.Errorf("windows: %s", text(rep))
	}
}

// On macOS nobody can see others' sockets: the page answers for the port.
func TestIsolatedPortOnMac(t *testing.T) {
	t.Parallel()
	sys, h := isolatedFake()
	sys.goos = "darwin"
	for _, n := range []string{"tcp", "tcp6"} {
		delete(sys.fs.files, fmt.Sprintf("/proc/%d/net/%s", sys.PID(), n))
	}
	if c := checkApprovalsPort(context.Background(), sys, h, sys.marker, nil); c.Status != StatusPass {
		t.Errorf("%+v", c)
	}
	sys.reach.nonces["[::1]:8782"] = "n2"
	if c := checkApprovalsPort(context.Background(), sys, h, sys.marker, nil); c.Status != StatusFail {
		t.Errorf("%+v", c)
	}
	// Its own debugging port cannot be told from the approver's.
	sys.reach.tcp["127.0.0.1:9222"] = nil
	if c := checkApproverBrowser(context.Background(), sys, h); c.Status != StatusFail {
		t.Errorf("%+v", c)
	}
	delete(sys.reach.tcp, "127.0.0.1:9222")
	sys.fs.addFile("/private/tmp/.X11-unix/X0", 0o777, 1002, 1002, nil)
	sys.reach.x11["/private/tmp/.X11-unix/X0"] = nil
	if c := checkApproverBrowser(context.Background(), sys, h); c.Status != StatusFail {
		t.Errorf("%+v", c)
	}
}

func TestListenersRefuseWhatTheyCannotRead(t *testing.T) {
	t.Parallel()
	for _, line := range []string{"0: 1 2 3", tcpLine("nonsense", "0A", 0), tcpLine("0100007F:22", "0A", 0), strings.Replace(tcpLine("0100007F:224E", "0A", 0), "    0        0 123", "x 0 123", 1)} {
		if got, err := listeners(tcpHeader+line, 8782); err == nil {
			t.Errorf("%q: %v", line, got)
		}
	}
}
