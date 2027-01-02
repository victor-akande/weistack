package approval

import (
	"net"
	"net/url"
	"regexp"
	"strings"
)

// Command is how the administrator approves a call on this WeiStack. A
// client may be on another machine, so only the server can say it. The
// zero value is a WeiStack started from a terminal with nothing special.
type Command struct {
	// Service is the program that the installed service runs, by its full
	// path: sudo often looks in fewer directories than a shell does. It is
	// empty when WeiStack does not run as the service.
	Service string
	// Image says that WeiStack runs in its own container image, where no
	// shell and no PATH finds the program.
	Image bool
	// Flags are the -host and -port that the command needs, if any.
	Flags []string
	// OwnKeys says that the administrator's keys are not in the default
	// place. Where they are is not said: a caller may not know it.
	OwnKeys bool
	// Page is the address of the approval page, such as
	// "http://q4m7t2xz5a.weistack-k3v7q2m5x4za6wbn.localhost:8782",
	// while only passkeys approve. No command does then.
	Page string
}

// PageFor returns the address where a person answers id.
func (c Command) PageFor(id string) string { return c.Page + "/a/" + id }

// ImageProgram is where the Dockerfile puts the program.
const ImageProgram = "/weistack"

// KeysNote goes with the command of a Command with OwnKeys.
const KeysNote = "add the -tls-dir or the administrator's keys that WeiStack was started with"

// For returns the command that approves id.
func (c Command) For(id string) string {
	if c.Service != "" {
		return "sudo " + c.Service + " approve " + id + " -service"
	}
	program := "weistack"
	if c.Image {
		program = ImageProgram
	}
	return strings.Join(append([]string{program, "approve", id}, c.Flags...), " ")
}

// said is what a refusal says of the command.
func (c Command) said(id string) string {
	if c.Page != "" {
		return "a person can approve it with their passkey at " + c.PageFor(id) + ", in a browser on the machine where WeiStack runs"
	}
	where := "where WeiStack runs"
	if c.Image {
		where = "in WeiStack's container"
	}
	s := where + `, the administrator can approve it with "` + c.For(id) + `"`
	if c.OwnKeys {
		s += " (" + KeysNote + ")"
	}
	return s
}

// commandRE matches the commands that For makes. A client passes them on to
// a person, and cannot be sure who answered it, so the only programs that it
// takes for sudo are the two in docs/service.md, though the service may run
// another one.
var commandRE = regexp.MustCompile(`"(sudo (?:/usr/local/bin|/usr/local/libexec/weistack)/weistack approve (ap-[a-z2-9]{16}) -service|/?weistack approve (ap-[a-z2-9]{16})(?: -host ([\w.:-]+))?(?: -port (\d{1,5}))?)"`)

// CommandIn returns the command that approves id in the message of a
// refusal, or "" if there is none, and whether KeysNote goes with it.
// endpoint is the URL that the client calls. A command with another -host or
// -port is none: whoever answers could send the administrator to a server
// that shows another call than the one that waits.
func CommandIn(message, id, endpoint string) (command string, ownKeys bool) {
	m := commandRE.FindStringSubmatch(message)
	if m == nil || m[2]+m[3] != id {
		return "", false
	}
	u, err := url.Parse(endpoint)
	if err != nil || (m[4] != "" && !sameHost(m[4], u.Hostname())) || (m[5] != "" && m[5] != u.Port()) {
		return "", false
	}
	return m[1], strings.Contains(message, KeysNote)
}

var pageRE = regexp.MustCompile(` at (http://[a-z2-7]{10}\.weistack-[a-z2-7]{16}\.localhost:\d{1,5}/a/(ap-[a-z2-9]{16})),`)

// PageIn returns the address of the approval page for id in the message of a
// refusal, or "" if there is none. It is always one of localhost.
func PageIn(message, id string) string {
	if m := pageRE.FindStringSubmatch(message); m != nil && m[2] == id {
		return m[1]
	}
	return ""
}

// sameHost compares addresses as addresses, and names as text. localhost,
// 127.0.0.1 and ::1 differ: another program can listen on one of them.
func sameHost(a, b string) bool {
	if ip := net.ParseIP(a); ip != nil {
		return ip.Equal(net.ParseIP(b))
	}
	return strings.EqualFold(a, b)
}
