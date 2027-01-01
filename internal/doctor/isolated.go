package doctor

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/service"
)

// Isolated: this user cannot approve the requests that it makes. All that
// separated checks must pass too.

const (
	passkeyMode = "passkey"

	enrollFix     = "run sudo weistack approvals enroll -service -approver=USER, with the user who approves"
	oldServerFix  = "upgrade: run sudo weistack service install with this version of weistack"
	devtoolsPort  = "9222"
	uncoveredTest = "sudo weistack approvals rules show -service | weistack approvals rules test -f - -uncovered"
)

// ApprovalsHealth is what health says about approvals. A field that is
// missing comes from a server that is too old.
type ApprovalsHealth struct {
	Mode           string `json:"mode"`
	Ready          bool   `json:"ready"`
	EffectiveRules *int   `json:"effective_rules"`
	Coverage       *struct {
		Changing       int `json:"changing"`
		Covered        int `json:"covered"`
		Starter        int `json:"starter"`
		StarterCovered int `json:"starter_covered"`
	} `json:"coverage"`
	ApproverUIDs     []int  `json:"approver_uids"`
	UnknownApprovers int    `json:"unknown_approvers"`
	PageNonce        string `json:"page_nonce"`
}

// RulesInfo says how far the rules reach.
type RulesInfo struct {
	Effective      int `json:"effective"`
	Changing       int `json:"changing"`
	Covered        int `json:"covered"`
	Starter        int `json:"starter"`
	StarterCovered int `json:"starter_covered"`
}

func rulesInfo(a *ApprovalsHealth) *RulesInfo {
	if a == nil || a.EffectiveRules == nil || a.Coverage == nil {
		return nil
	}
	c := a.Coverage
	return &RulesInfo{Effective: *a.EffectiveRules, Changing: c.Changing, Covered: c.Covered, Starter: c.Starter, StarterCovered: c.StarterCovered}
}

func (i RulesInfo) text(isolated bool) string {
	s := fmt.Sprintf("Always needs approval: %d of %d actions that change something, and %d of the %d in the starter rules.\n",
		i.Covered, i.Changing, i.StarterCovered, i.Starter)
	if isolated {
		s += "Isolated means that this user cannot approve its own requests. It does not mean that the rules are complete.\n"
	}
	return s + "To see what they leave out: " + uncoveredTest + "\n"
}

func runIsolatedChecks(ctx context.Context, sys System, baseURL string, a *ApprovalsHealth, marker service.Marker, markerErr error) []Check {
	if a == nil {
		a = &ApprovalsHealth{}
	}
	return []Check{
		checkServerPort(sys, baseURL, marker, markerErr),
		checkAuthorityOpen(sys, marker, markerErr),
		checkApprovalsMode(a),
		checkApprovalsRules(a),
		checkApprovalsPort(ctx, sys, a, marker, markerErr),
		checkApproverUser(sys, a),
		checkApproverHome(sys, a),
		checkApproverBrowser(ctx, sys, a),
	}
}

// checkServerPort: what health says about approvals comes from the service,
// and not from another program that answers at -url.
func checkServerPort(sys System, baseURL string, marker service.Marker, markerErr error) Check {
	const id = "server-port"
	if _, msg, ok := markerStateDir(marker, markerErr); !ok {
		return cannotRunCheck(id, msg, reinstallServiceFix)
	}
	port := strconv.Itoa(marker.Port)
	if u, err := url.Parse(baseURL); err != nil || u.Port() != port {
		return failCheck(id, "the answers did not come from the service, which has port "+port, "run doctor without -url")
	}
	if sys.GOOS() != "linux" {
		return passCheck(id, "asked the service's port "+port)
	}
	return checkPortOwner(sys, id, marker.Port, marker, "stop what uses the port, and run sudo weistack service install")
}

// checkPortOwner: only the service, or root for it, listens on port.
func checkPortOwner(sys System, id string, port int, marker service.Marker, fix string) Check {
	owners, err := portOwners(sys, port)
	switch {
	case err != nil:
		return cannotRunCheck(id, err.Error(), "")
	case len(owners) == 0:
		return cannotRunCheck(id, fmt.Sprintf("the owner of port %d is not known", port), "")
	}
	for _, uid := range owners {
		if uid != 0 && int64(uid) != int64(marker.UID) {
			return failCheck(id, fmt.Sprintf("user %d has port %d", uid, port), fix)
		}
	}
	return passCheck(id, fmt.Sprintf("only the service has port %d", port))
}

// checkAuthorityOpen: the approvals record and the rules are closed to this
// user, and so is the directory they are in.
func checkAuthorityOpen(sys System, marker service.Marker, markerErr error) Check {
	const id = "authority-open"
	stateDir, msg, ok := markerStateDir(marker, markerErr)
	if !ok {
		return cannotRunCheck(id, msg, reinstallServiceFix)
	}
	before, ok := stateDirIdentity(sys, marker, markerErr)
	if !ok {
		return cannotRunCheck(id, stateDir+" is not a directory", reinstallServiceFix)
	}
	dir := path.Join(stateDir, "tls", "authority")
	for _, p := range []string{dir + "/authority.json", dir + "/rules.json"} {
		if c := checkOpenRefused(sys, id, p, p+" is missing"); c.Status != StatusPass {
			return c
		}
	}
	_, listErr := sys.OpenDir(dir)
	for _, try := range []struct {
		what string
		err  error
	}{{"list", listErr}, {"write to", sys.AccessWrite(dir)}} {
		switch {
		case try.err == nil:
			return failCheck(id, fmt.Sprintf("can %s %s", try.what, dir), reinstallServiceFix)
		case !isPermissionDenied(try.err):
			return cannotRunCheck(id, fmt.Sprintf("%s %s: %v", try.what, dir, try.err), reinstallServiceFix)
		}
	}
	// As for the other checks in there (see runDirectChecks).
	after, ok := stateDirIdentity(sys, marker, markerErr)
	if !ok || after.Dev != before.Dev || after.Ino != before.Ino {
		return failCheck(id, fmt.Sprintf("%s: %s", stateDir, errStateDirChanged), reinstallServiceFix)
	}
	return passCheck(id, "cannot open, list or write to "+dir)
}

func checkApprovalsMode(a *ApprovalsHealth) Check {
	const id = "approvals-mode"
	switch {
	case a.Mode == "":
		return failCheck(id, "there are no approval rules, or the server is too old to say", "make rules: see docs/approvals.md")
	case a.Mode != passkeyMode:
		return failCheck(id, "the administrator approves, not a passkey", enrollFix)
	case !a.Ready:
		return failCheck(id, "nothing can be approved now", "see why: sudo weistack approvals status -service")
	}
	return passCheck(id, "only a passkey approves")
}

func checkApprovalsRules(a *ApprovalsHealth) Check {
	const id = "approvals-rules"
	switch {
	case a.EffectiveRules == nil:
		return cannotRunCheck(id, "the server does not say which rules can hold a call", oldServerFix)
	case *a.EffectiveRules < 1:
		return failCheck(id, "no rule can hold a call: none names an action that changes something, and a caller that exists", "see them: sudo weistack approvals rules show -service")
	}
	return passCheck(id, fmt.Sprintf("rules that can hold a call: %d", *a.EffectiveRules))
}

// checkApprovalsPort: only the service has the approval page's port, on both
// loopback addresses. Whoever else had it could show a person another
// request than the one they sign for.
func checkApprovalsPort(ctx context.Context, sys System, a *ApprovalsHealth, marker service.Marker, markerErr error) Check {
	const id = "approvals-port"
	fix := "stop what uses the port, and run sudo weistack service install"
	if _, msg, ok := markerStateDir(marker, markerErr); !ok {
		return cannotRunCheck(id, msg, reinstallServiceFix)
	}
	cfg, _, err := service.ParseServerFlags(marker.ServerFlags)
	if err != nil {
		return cannotRunCheck(id, fmt.Sprintf("the server flags in %s: %v", service.MarkerPath, err), reinstallServiceFix)
	}
	if a.PageNonce == "" {
		return failCheck(id, "the approval page is not open", fix)
	}
	port := cfg.ApprovalsPort
	if port == 0 {
		port = config.DefaultApprovalsPort
	}
	portText := strconv.Itoa(port)
	for _, ip := range []string{"127.0.0.1", "::1"} {
		addr := net.JoinHostPort(ip, portText)
		nonce, err := sys.PageNonce(ctx, addr, "localhost:"+portText)
		switch {
		case ip == "::1" && noSuchAddress(err): // this machine has no IPv6
		case err != nil:
			return failCheck(id, fmt.Sprintf("the approval page does not answer at %s: %v", addr, err), fix)
		case nonce != a.PageNonce:
			return failCheck(id, addr+" is not this server's approval page", fix)
		}
	}
	if sys.GOOS() != "linux" {
		return passCheck(id, "this server answers at port "+portText)
	}
	return checkPortOwner(sys, id, port, marker, fix)
}

func noSuchAddress(err error) bool {
	return errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.ENETUNREACH)
}

// portOwners returns the users whose sockets listen on port, on any address.
func portOwners(sys System, port int) ([]uint32, error) {
	var owners []uint32
	for _, name := range []string{"tcp", "tcp6"} {
		p := fmt.Sprintf("/proc/%d/net/%s", sys.PID(), name)
		data, err := sys.ReadFile(p)
		if name == "tcp6" && errors.Is(err, os.ErrNotExist) {
			continue // no IPv6
		}
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", p, err)
		}
		found, err := listeners(string(data), port)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		owners = append(owners, found...)
	}
	return owners, nil
}

// listeners finds the owners in a table of /proc/net/tcp: field 2 is the
// address and the port in hexadecimal, field 4 the state (0A listens), and
// field 8 the user.
func listeners(table string, port int) ([]uint32, error) {
	var owners []uint32
	for i, line := range nonEmptyLines(table) {
		if i == 0 {
			continue // the names of the fields
		}
		f := strings.Fields(line)
		if len(f) < 8 {
			return nil, fmt.Errorf("a line has %d fields", len(f))
		}
		_, hexPort, ok := strings.Cut(f[1], ":")
		b, err := hex.DecodeString(hexPort)
		if !ok || err != nil || len(b) != 2 {
			return nil, fmt.Errorf("%q is not an address", f[1])
		}
		if f[3] != "0A" || int(b[0])<<8|int(b[1]) != port {
			continue
		}
		uid, err := strconv.ParseUint(f[7], 10, 32)
		if err != nil {
			return nil, fmt.Errorf("%q is not a user", f[7])
		}
		owners = append(owners, uint32(uid))
	}
	return owners, nil
}

// approversOf returns who approves, or a failed check when not all of them
// are known.
func approversOf(id string, a *ApprovalsHealth) ([]int, *Check) {
	var c Check
	switch {
	case a.UnknownApprovers > 0:
		c = cannotRunCheck(id, "a passkey is for a name that WeiStack does not find among the users of this machine",
			"see sudo weistack approvals list -service. A user of LDAP or SSSD is never found, and cannot reach Isolated. If the name is wrong, revoke that passkey, and "+enrollFix)
	case len(a.ApproverUIDs) == 0:
		c = cannotRunCheck(id, "the server names nobody who approves", enrollFix)
	default:
		return a.ApproverUIDs, nil
	}
	return nil, &c
}

func checkApproverUser(sys System, a *ApprovalsHealth) Check {
	const id = "approver-user"
	uids, failed := approversOf(id, a)
	if failed != nil {
		return *failed
	}
	uid, _, err := sys.CurrentUser()
	if err != nil {
		return cannotRunCheck(id, err.Error(), "")
	}
	if slices.Contains(uids, uid) {
		return failCheck(id, "this user approves", "run the agent as a user of its own")
	}
	return passCheck(id, "this user does not approve")
}

// approverPaths are, below the approver's home, what runs when they open a
// terminal or sign in.
var approverPaths = []string{
	".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".bash_aliases", ".profile", ".inputrc",
	".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zlogout",
	".xprofile", ".xsession", ".xsessionrc", ".xinitrc",
	".config", ".config/fish", ".config/fish/config.fish", ".config/autostart", ".config/systemd", ".config/systemd/user",
	".local", ".local/bin", ".local/share", ".local/share/applications", "bin",
	".config/fish/functions", ".local/share/systemd", ".local/share/systemd/user",
	".ssh", ".ssh/authorized_keys", ".ssh/config", ".ssh/rc",
	"Library", "Library/LaunchAgents",
}

// approverDirs are directories there in which every file counts, and in the
// ones of systemd every file one level down, as in x.service.d.
var approverDirs = []string{
	".bashrc.d", ".config/environment.d", ".config/fish/conf.d", ".config/fish/functions", ".config/autostart",
	".config/systemd/user", ".local/share/systemd/user", ".local/bin", ".local/share/applications", "bin", "Library/LaunchAgents",
}

func checkApproverHome(sys System, a *ApprovalsHealth) Check {
	const id = "approver-home"
	uids, failed := approversOf(id, a)
	if failed != nil {
		return *failed
	}
	me, _, err := sys.CurrentUser()
	if err != nil {
		return cannotRunCheck(id, err.Error(), "")
	}
	for _, uid := range uids {
		home, err := sys.HomeOf(uid)
		if err != nil {
			return cannotRunCheck(id, fmt.Sprintf("the home of user %d: %v", uid, err), "")
		}
		if _, err := sys.Stat(home); err != nil && !isPermissionDenied(err) {
			return cannotRunCheck(id, err.Error(), "")
		}
		check := func(p string) (end string, failed *Check) {
			at, end, err := changeable(sys, p, me)
			var c Check
			switch {
			case err != nil:
				c = cannotRunCheck(id, err.Error(), "")
			case at != "":
				c = failCheck(id, "this user can change "+at, "take this user's right to write there away: see ls -ld "+at)
			default:
				return end, nil
			}
			return "", &c
		}
		for _, p := range append([]string{""}, approverPaths...) {
			if _, failed := check(path.Join(home, p)); failed != nil {
				return *failed
			}
		}
		var dirs []string
		for _, d := range approverDirs {
			dirs = append(dirs, path.Join(home, d))
		}
		deeper := len(dirs)
		for i := 0; i < len(dirs); i++ {
			end, failed := check(dirs[i])
			if failed != nil {
				return *failed
			}
			if end == "" {
				continue // not there, or closed
			}
			names, err := sys.OpenDir(end)
			switch {
			case errors.Is(err, os.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
				continue
			case isPermissionDenied(err):
				// Who may cross it, but not list it, can still change a
				// file there whose name they know.
				_, err := sys.Lstat(path.Join(end, "weistack-doctor"))
				if err == nil || errors.Is(err, os.ErrNotExist) {
					return cannotRunCheck(id, "this user can use files in "+end+", but not list them", "let nobody else into it: chmod go-x "+end)
				}
				continue
			case err != nil:
				return cannotRunCheck(id, fmt.Sprintf("list %s: %v", end, err), "")
			}
			for _, name := range names {
				p := path.Join(end, name)
				if _, failed := check(p); failed != nil {
					return *failed
				}
				if i < deeper && strings.HasSuffix(dirs[i], "/systemd/user") {
					dirs = append(dirs, p)
				}
			}
		}
	}
	return passCheck(id, "cannot change the approver's home directory or start-up files")
}

// maxLinks is how many symlinks one path may lead through.
const maxLinks = 40

// changeable returns where the user me can change what is at p, or "" for
// nowhere, and what p leads to. It goes there as the system does, one name
// at a time: whoever can write to a directory on the way, or to one that
// holds a symlink, can put something else in its place.
func changeable(sys System, p string, me int) (at, end string, err error) {
	left := strings.Split(p, "/")
	cur, links := "/", 0
	for len(left) > 0 {
		name := left[0]
		left = left[1:]
		switch name {
		case "", ".":
			continue
		case "..":
			cur = path.Dir(cur)
			continue
		}
		dir, err := sys.Stat(cur)
		switch {
		case isPermissionDenied(err):
			return "", "", nil
		case err != nil:
			return "", "", err
		case int64(dir.UID) == int64(me): // an owner can always give itself the right
			return cur, "", nil
		}
		next := path.Join(cur, name)
		st, err := sys.Lstat(next)
		missing := errors.Is(err, os.ErrNotExist)
		switch {
		case isPermissionDenied(err): // no way in, so none to change anything there
			return "", "", nil
		case err != nil && !missing:
			return "", "", err
		}
		// In a sticky directory, such as /tmp, only the owner of a file can
		// take its place, but anybody can add one.
		if dir.Mode&fs.ModeSticky == 0 || missing || int64(st.UID) == int64(me) {
			if ok, err := writable(sys, cur); err != nil || ok {
				return cur, "", err
			}
		}
		switch {
		case missing:
			return "", "", nil
		case st.Mode&fs.ModeSymlink == 0:
			cur = next
			continue
		}
		if links++; links > maxLinks {
			return "", "", fmt.Errorf("%s: %w", p, syscall.ELOOP)
		}
		target, err := sys.Readlink(next)
		if err != nil {
			return "", "", err
		}
		if path.IsAbs(target) {
			cur = "/"
		}
		left = append(strings.Split(target, "/"), left...)
	}
	st, err := sys.Stat(cur)
	switch {
	case isPermissionDenied(err):
		return "", "", nil
	case err != nil:
		return "", "", err
	case int64(st.UID) == int64(me):
		return cur, "", nil
	}
	if ok, err := writable(sys, cur); err != nil || ok {
		return cur, "", err
	}
	return "", cur, nil
}

func writable(sys System, p string) (bool, error) {
	err := sys.Writable(p)
	if isPermissionDenied(err) || errors.Is(err, syscall.EROFS) {
		return false, nil
	}
	return err == nil, err
}

// checkApproverBrowser: this user cannot steer the approver's browser, by
// its debugging port or by their X11 display. It is not complete: a browser
// can be given another port.
func checkApproverBrowser(ctx context.Context, sys System, a *ApprovalsHealth) Check {
	const id = "approver-browser"
	uids, failed := approversOf(id, a)
	if failed != nil {
		return *failed
	}
	me, _, err := sys.CurrentUser()
	if err != nil {
		return cannotRunCheck(id, err.Error(), "")
	}
	for _, ip := range []string{"127.0.0.1", "::1"} {
		addr := net.JoinHostPort(ip, devtoolsPort)
		err := sys.DialTCP(ctx, addr)
		if err != nil {
			if errors.Is(err, syscall.ECONNREFUSED) || noSuchAddress(err) {
				continue
			}
			return cannotRunCheck(id, fmt.Sprintf("dial %s: %v", addr, err), "")
		}
		if !allMine(sys, me) {
			return failCheck(id, "a browser's debugging port answers at "+addr, "close the browser that was started with -remote-debugging-port")
		}
	}
	for _, uid := range uids {
		home, err := sys.HomeOf(uid)
		if err != nil {
			return cannotRunCheck(id, fmt.Sprintf("the home of user %d: %v", uid, err), "")
		}
		key := path.Join(home, ".Xauthority")
		if err := sys.OpenReadOnly(key); err == nil {
			return failCheck(id, "opened "+key+" for reading", "run chmod 600 "+key)
		} else if !isPermissionDenied(err) && !errors.Is(err, os.ErrNotExist) {
			return cannotRunCheck(id, fmt.Sprintf("open %s: %v", key, err), "")
		}
	}
	return checkDisplays(ctx, sys, me)
}

// allMine reports whether only me listens on the debugging port: then the
// browser there is the agent's own.
func allMine(sys System, me int) bool {
	if sys.GOOS() != "linux" {
		return false
	}
	port, _ := strconv.Atoi(devtoolsPort)
	owners, err := portOwners(sys, port)
	return err == nil && len(owners) > 0 && !slices.ContainsFunc(owners, func(uid uint32) bool { return int64(uid) != int64(me) })
}

// abstractDisplays returns the sockets of the X servers: those in dir, and
// on Linux those that have only a name (written with @), which are there
// even for a user with a /tmp of its own.
func abstractDisplays(sys System, dir string, names []string) ([]string, error) {
	var sockets []string
	for _, name := range names {
		sockets = append(sockets, path.Join(dir, name))
	}
	if sys.GOOS() != "linux" {
		return sockets, nil
	}
	p := fmt.Sprintf("/proc/%d/net/unix", sys.PID())
	data, err := sys.ReadFile(p)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("reading %s: %w", p, err)
	}
	seen := map[string]bool{}
	for line := range strings.Lines(string(data)) {
		f := strings.Fields(line)
		if len(f) != 8 || !strings.HasPrefix(f[7], "@"+dir+"/") || seen[f[7]] {
			continue
		}
		seen[f[7]] = true
		sockets = append(sockets, f[7])
	}
	return sockets, nil
}

func checkDisplays(ctx context.Context, sys System, me int) Check {
	const id = "approver-browser"
	dir := "/tmp/.X11-unix"
	if sys.GOOS() == "darwin" {
		dir = "/private" + dir // where /tmp leads
	}
	names, err := sys.OpenDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return cannotRunCheck(id, fmt.Sprintf("list %s: %v", dir, err), "")
	}
	names, err = abstractDisplays(sys, dir, names)
	if err != nil {
		return cannotRunCheck(id, err.Error(), "")
	}
	for _, socket := range names {
		open, owner, err := sys.X11Opens(ctx, socket)
		if owner < 0 && !strings.HasPrefix(socket, "@") { // the system does not say who listens
			st, err := sys.Lstat(socket)
			if err != nil {
				return cannotRunCheck(id, err.Error(), "")
			}
			owner = int64(st.UID)
		}
		switch {
		case owner == int64(me): // this user's own display
		case open:
			return failCheck(id, "the display at "+socket+" lets this user in", "run xhost - there, and remove this user from it")
		case err != nil && !isPermissionDenied(err) && !errors.Is(err, syscall.ECONNREFUSED) && !errors.Is(err, os.ErrNotExist):
			return cannotRunCheck(id, fmt.Sprintf("%s: %v", socket, err), "")
		}
	}
	return passCheck(id, "no debugging port at "+devtoolsPort+", and no display that lets this user in")
}
