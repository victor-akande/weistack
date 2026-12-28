package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/config"
)

// smnService stands in for SMN: its public routes and one that needs
// credentials, each answering 200.
type smnService struct{}

func (smnService) Name() string    { return "smn" }
func (smnService) Version() string { return "v2" }

func (smnService) Routes(r chi.Router) {
	r.Use(authz.Public())
	ok := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }
	r.Get(smnConfirmPath, ok)
	r.Get(smnUnsubscribePath, ok)
	r.Get("/smn/{certificate_id}", ok)
	r.Get("/v2/notifications/certifications/download/{certificate_id}", ok)
	r.Post(smnConfirmPath, ok)
	r.Get("/v2/{project_id}/notifications/topics", ok)
	r.Get("/v2/notifications/subscriptions/unsubscribe", ok)
}

func withSMN(o *Options) { o.Services = append(o.Services, smnService{}) }

// smnPublicTargets are SMN's public routes, by host and by path prefix.
var smnPublicTargets = []string{
	"http://smn.localhost" + smnConfirmPath + "?token=t&topic_urn=u",
	"http://smn.ap-southeast-1.myhuaweicloud.com" + smnUnsubscribePath + "?subscription_urn=u",
	"http://smn.localhost/smn/0123456789abcdef",
	"http://127.0.0.1:8780/smn/smn/0123456789abcdef",
	"http://127.0.0.1:8780/smn" + smnConfirmPath + "?token=t",
	"http://smn.localhost/v2/notifications/certifications/download/0123456789abcdef",
}

// smnPrivateTargets need credentials: other routes, and paths that only
// look like a public one.
var smnPrivateTargets = []string{
	"http://smn.localhost/v2/" + testProject + "/notifications/topics",
	"http://smn.localhost/v2/notifications/subscriptions/unsubscribe?subscription_urn=u",
	"http://smn.localhost" + smnConfirmPath + "/",
	"http://smn.localhost" + smnConfirmPath + "/x",
	"http://smn.localhost/REST/v2/notifications/subscription/confirm",
	"http://smn.localhost/smn/",
	"http://smn.localhost/smn/a/b",
	"http://smn.localhost/smn/.",
	"http://smn.localhost/smn/..",
	"http://smn.localhost/smn/../v2/" + testProject + "/notifications/topics",
	"http://smn.localhost/smn/x/../../v2/" + testProject + "/notifications/topics",
	"http://smn.localhost/smn//v2/" + testProject + "/notifications/topics",
	"http://smn.localhost/smn/a%2Fb",
	"http://smn.localhost/smn/..%2Fv2%2F" + testProject + "%2Fnotifications%2Ftopics",
	"http://smn.localhost/sm%6E/x",
	"http://127.0.0.1:8780/smn/smn/../v2/" + testProject + "/notifications/topics",
	"http://127.0.0.1:8780/smn/smn/a%2Fb",
	"http://smn.localhost/v2/notifications/certifications/download/",
	"http://smn.localhost/v2/notifications/certifications/download/a/b",
	"http://smn.localhost/v2/notifications/certifications/download/../../" + testProject + "/notifications/topics",
	"http://vpc.localhost" + smnConfirmPath,
	"http://vpc.localhost/smn/0123456789abcdef",
}

func TestEnforceSMNPublicRoutes(t *testing.T) {
	t.Parallel()
	e := newEnforceEnv(t, config.IAMEnforce, withSMN)
	for _, target := range smnPublicTargets {
		if code, out := e.send(t, http.MethodGet, target, "", "", "", ""); code != http.StatusOK {
			t.Errorf("unsigned GET %s = %d %v, want 200", target, code, out)
		}
	}
	for _, target := range smnPrivateTargets {
		if code, out := e.send(t, http.MethodGet, target, "", "", "", ""); code != http.StatusUnauthorized || out["error_code"] != "APIGW.0305" {
			t.Errorf("unsigned GET %s = %d %v, want 401 APIGW.0305", target, code, out)
		}
	}
	// Only GET.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodHead} {
		if code, _ := e.send(t, method, "http://smn.localhost"+smnConfirmPath, "", "", "", ""); code != http.StatusUnauthorized {
			t.Errorf("unsigned %s confirm = %d, want 401", method, code)
		}
	}
}

// TestNetworkSMNPublicRoutes: other machines (-lan) always need
// credentials, except for the same public routes.
func TestNetworkSMNPublicRoutes(t *testing.T) {
	t.Parallel()
	e := newEnforceEnv(t, config.IAMAccept, withSMN)
	serve := func(method, target string) int {
		w := httptest.NewRecorder()
		e.srv.NetworkHandler().ServeHTTP(w, request(method, target, ""))
		return w.Code
	}
	for _, target := range smnPublicTargets {
		if code := serve(http.MethodGet, target); code != http.StatusOK {
			t.Errorf("unsigned GET %s from the network = %d, want 200", target, code)
		}
	}
	for _, target := range smnPrivateTargets {
		if code := serve(http.MethodGet, target); code != http.StatusUnauthorized {
			t.Errorf("unsigned GET %s from the network = %d, want 401", target, code)
		}
	}
	if code := serve(http.MethodPost, "http://smn.localhost"+smnConfirmPath); code != http.StatusUnauthorized {
		t.Errorf("unsigned POST confirm from the network = %d, want 401", code)
	}
}
