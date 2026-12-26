package app

import (
	"net/http"
	"testing"
)

// obsCases are those of objects, which the inventory does not hold.
var obsCases = map[string]alongCase{
	"delete": {checked: "obs:object:deleteObject", prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
		return http.MethodDelete, "/obs/orders/may", "", e.object(t)
	}},
	"overwrite": {checked: "obs:object:putObject", prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
		return http.MethodPut, "/obs/orders/may", "changed", e.object(t)
	}},
}

// object makes one, and tells whether it is still what it was.
func (e approvalEnv) object(t *testing.T) func() bool {
	t.Helper()
	e.mustOBS(t, http.MethodPut, "/orders", "")
	e.mustOBS(t, http.MethodPut, "/orders/may", "the original")
	return func() bool {
		_, out := e.obs(e.admin, http.MethodGet, "/orders/may", "")
		return out == "the original"
	}
}
