//go:build !unix

package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/victor-akande/weistack/internal/core/config"
)

var serviceIsTerminal = isTerminal

func openExclusiveOutFile(path string) (*os.File, error) {
	if path == "" || path == "-" {
		return nil, usageError(errors.New("-out requires a file path"))
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, dataError(fmt.Errorf("open %s: refusing to follow symlink", path))
		}
		return nil, dataError(&os.PathError{Op: "open", Path: path, Err: os.ErrExist})
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // operator-chosen output file
	if err != nil {
		return nil, dataError(err)
	}
	return f, nil
}

type serviceRuntime struct{}

func runServiceMode(_ context.Context, _ Env, _ []string) error {
	return dataError(errors.New("-service runs only on Linux and macOS"))
}

func (e Env) inService() bool {
	return false
}

func (e Env) onSystemd() bool {
	return false
}

func (e Env) serviceStep() (step, stamp string, ok bool) {
	return "", "", false
}

func (e Env) serviceStateDir() string {
	return ""
}

func (e Env) serviceNow() time.Time {
	return time.Now()
}

func (e Env) httpTarget(cfg config.Config) (client *http.Client, baseURL, endpointURL string, err error) {
	u := "http://" + net.JoinHostPort(clientHost(cfg), strconv.Itoa(cfg.Port))
	return http.DefaultClient, u, u, nil
}
