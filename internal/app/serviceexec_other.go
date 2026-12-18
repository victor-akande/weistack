//go:build !unix

package app

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/victor-akande/weistack/internal/core/config"
)

type serviceRuntime struct{}

func runServiceMode(_ context.Context, _ Env, _ []string) error {
	return dataError(errors.New("-service runs only on Linux and macOS"))
}

func (e Env) inService() bool {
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
