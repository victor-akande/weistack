package doctor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"time"
)

// Reach is the part of System that Isolated needs: what this user can do to
// the person who approves.
type Reach interface {
	// HomeOf returns a user's home directory.
	HomeOf(uid int) (string, error)
	// Readlink returns what the symlink at path says.
	Readlink(path string) (string, error)
	// Writable is nil when this user can write to path. It follows symlinks.
	Writable(path string) error
	// DialTCP connects to a loopback address and hangs up.
	DialTCP(ctx context.Context, addr string) error
	// PageNonce asks the approval page at addr, a loopback address, for its
	// nonce. host is the name that the page answers to.
	PageNonce(ctx context.Context, addr, host string) (string, error)
	// X11Opens reports whether the X server at a socket lets this user in
	// without a key, and which user listens there, or -1.
	X11Opens(ctx context.Context, socket string) (open bool, owner int64, err error)
}

// hostReach is Reach on this machine.
type hostReach struct{}

func (hostReach) HomeOf(uid int) (string, error) {
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(u.HomeDir) {
		return "", fmt.Errorf("user %s has no home directory", u.Username)
	}
	return u.HomeDir, nil
}

func (hostReach) Readlink(path string) (string, error) { return os.Readlink(path) }

func (hostReach) DialTCP(ctx context.Context, addr string) error {
	conn, err := (&net.Dialer{Timeout: CommandTimeout}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return conn.Close()
}

func (hostReach) PageNonce(ctx context.Context, addr, host string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, CommandTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/nonce", nil)
	if err != nil {
		return "", err
	}
	req.Host = host
	client := defaultHTTPClient()
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("it answers %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	return string(b), err
}

func (hostReach) X11Opens(ctx context.Context, socket string) (open bool, owner int64, err error) {
	conn, err := (&net.Dialer{Timeout: CommandTimeout}).DialContext(ctx, "unix", socket)
	if err != nil {
		return false, -1, err
	}
	defer conn.Close()
	owner = listenerOf(conn)
	if err := conn.SetDeadline(time.Now().Add(CommandTimeout)); err != nil {
		return false, owner, err
	}
	// The setup request of X11: little-endian, version 11.0, no key.
	if _, err := conn.Write([]byte{'l', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0}); err != nil {
		return false, owner, err
	}
	var answer [1]byte
	if _, err := io.ReadFull(conn, answer[:]); err != nil {
		if errors.Is(err, io.EOF) { // it hung up
			return false, owner, nil
		}
		return false, owner, err
	}
	return answer[0] == 1, owner, nil // 0 is no, 2 asks for more
}
