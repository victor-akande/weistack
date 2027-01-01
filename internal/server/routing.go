package server

import (
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// adminPrefix is the root of the emulator's own API. The leading
// underscore cannot collide with a service name or a real API path.
const adminPrefix = "/_weistack"

// adminService labels admin requests in logs and metrics.
const adminService = "_weistack"

var regionLabelRE = regexp.MustCompile(`^[a-z]{2,}(-[a-z0-9]+)+$`)

// errNoSuchAPI is what Huawei's API gateway returns for a URL that maps
// to no API.
var errNoSuchAPI = apierr.ErrNoSuchAPI

// errEmptySegment answers a path that ends in "/" where an operation's
// path ends in an ID or a name: usually a script built the URL from an
// empty variable. Huawei's gateway answers APIGW.0101, as for any path no
// API matches; the hint names the likely cause instead of a missing
// operation (#289).
var errEmptySegment = apierr.ErrNoSuchAPI.WithHint("the path ends in \"/\": an ID or name in it is empty; check the variable the URL was built from")

// emptyTrailingSegment reports whether req's path ends in exactly one "/"
// where the same method has a route for one item of a collection: GET
// /v1/{project_id}/subnets/ when GET /v1/{project_id}/subnets/{subnet_id}
// is served. That is a final ID or name left empty, not a missing
// operation. Any other path, with several trailing slashes, another
// method or an encoded slash, stays a gap (C-038-1).
func emptyTrailingSegment(mux *chi.Mux, req *http.Request) bool {
	p := req.URL.RawPath
	if p == "" {
		p = req.URL.Path
	}
	if len(p) < 2 || !strings.HasSuffix(p, "/") || strings.HasSuffix(p, "//") {
		return false
	}
	return mux.Match(chi.NewRouteContext(), req.Method, p+"x")
}

func (s *Server) route(w http.ResponseWriter, r *http.Request) {
	info := reqctx.From(r.Context())

	if r.URL.Path == adminPrefix || strings.HasPrefix(r.URL.Path, adminPrefix+"/") {
		info.Service = adminService
		s.admin.ServeHTTP(w, r)
		return
	}

	if m, region, ok := s.byHost(r.Host); ok {
		info.Service = m.svc.Name()
		if region != "" {
			info.Region, info.EndpointRegion = region, region
		}
		s.dispatch(m, w, r, r.URL)
		return
	}

	if m, rest, ok := s.byPath(r.URL); ok {
		info.Service = m.svc.Name()
		s.dispatch(m, w, rest(r), r.URL)
		return
	}

	// No emulated service, but the host may still name a region
	// (apiexplorer.ap-southeast-3...): log that, not the default.
	if region := hostRegion(r.Host); region != "" {
		info.Region = region
	}
	apierr.Write(w, r, apierr.StyleFlat, s.noSuchAPI(r))
}

// noSuchAPI is the gateway's answer for a path no service serves. When
// the path is a route of a service once that service's prefix is put in
// front (/v3/{project_id}/vpc/security-groups, meant for /vpc/v3/...), the
// hint names the prefix; the error itself stays Huawei's (#290).
func (s *Server) noSuchAPI(r *http.Request) error {
	p := r.URL.RawPath
	if p == "" {
		p = r.URL.Path
	}
	var prefixed []string
	for _, name := range s.names {
		mux, ok := s.services[name].handler.(*chi.Mux)
		if ok && mux.Match(chi.NewRouteContext(), r.Method, p) {
			prefixed = append(prefixed, "/"+name+p)
		}
	}
	switch len(prefixed) {
	case 0:
		return errNoSuchAPI
	case 1:
		return errNoSuchAPI.WithHint("the path has no service prefix: did you mean " + prefixed[0] + "?")
	default:
		return errNoSuchAPI.WithHint("the path has no service prefix: did you mean one of " + strings.Join(prefixed, ", ") + "?")
	}
}

// hostRegion returns the region an endpoint host names in its second
// label ("iam.ap-southeast-3.myhuaweicloud.com"), or "".
func hostRegion(hostport string) string {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	labels := strings.Split(strings.ToLower(host), ".")
	if len(labels) > 2 && regionLabelRE.MatchString(labels[1]) {
		return labels[1]
	}
	return ""
}

// received is the URL as the client sent it, before any /{service}
// prefix was stripped, for enforcement: signatures may cover either.
func (s *Server) dispatch(m *mounted, w http.ResponseWriter, r *http.Request, received *url.URL) {
	if hasInvalidProjectID(m, r) {
		apierr.Write(w, r, apierr.StyleFlat, errNoSuchAPI)
		return
	}
	if s.injectFault(m, w, r) {
		s.nameRoute(m, r)
		return
	}
	if m.maxBody > 0 {
		r.Body = http.MaxBytesReader(w, r.Body, m.maxBody)
	}
	if s.enforcing(r) {
		authed := s.authenticate(m, w, r, received)
		if authed == nil {
			s.nameRoute(m, r)
			return
		}
		r = authed
		if s.throttleAgent(m, w, r) {
			s.nameRoute(m, r)
			return
		}
		r, ask := s.beginApproval(r)
		s.gate(r, ask).Serve(m.handler, w, r)
		return
	}
	m.handler.ServeHTTP(w, r)
}

// projectParamKeys are the route parameter names that carry a project ID.
var projectParamKeys = []string{"project_id", "project", "projectID"}

// hasInvalidProjectID reports whether r matches a project-scoped route of m
// whose project ID path segment is not a valid project ID (C-025b-1): empty
// (POST /v1//vpcs), or holding anything outside [0-9A-Za-z_-] once decoded,
// such as a space, "/", "." or a control byte, which would otherwise reach
// the store's scope key. Such requests answer 404 APIGW.0101 for every
// service before any service handler runs.
func hasInvalidProjectID(m *mounted, r *http.Request) bool {
	mux, ok := m.handler.(*chi.Mux)
	if !ok {
		return false
	}
	routePath := r.URL.RawPath
	if routePath == "" {
		routePath = r.URL.Path
	}
	rctx := chi.NewRouteContext()
	if mux.Find(rctx, r.Method, routePath) == "" {
		return false
	}
	for i, key := range rctx.URLParams.Keys {
		if !slices.Contains(projectParamKeys, key) {
			continue
		}
		v, err := url.PathUnescape(rctx.URLParams.Values[i])
		if err != nil || !validProjectID(v) {
			return true
		}
	}
	return false
}

// validProjectID accepts 1 to 64 characters from [0-9A-Za-z_-]. Huawei
// Cloud project IDs are 32 lowercase hex characters; the wider set keeps
// working any ID a client already uses.
func validProjectID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

// byHost resolves a service from a Huawei-style endpoint host name:
//
//	vpc.ap-southeast-1.myhuaweicloud.com
//	my-bucket.obs.ap-southeast-1.myhuaweicloud.com   (OBS virtual-hosted)
//	ecs.localhost:8780                               (local convenience)
//	iam.myhuaweicloud.com                            (global services)
//
// A label names a service only when the label after it is a region or
// "localhost", or when only the two labels of a domain follow it, as for
// the region-less hosts of global services such as IAM; those take the
// default region. So a bucket that happens to be called "vpc" is not
// mistaken for the VPC service. The last such label is the service's: what
// is before it is a bucket name, which can look like a host name itself.
func (s *Server) byHost(hostport string) (m *mounted, region string, ok bool) {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	labels := strings.Split(strings.ToLower(host), ".")
	for i := len(labels) - 2; i >= 0; i-- {
		m, found := s.services[labels[i]]
		if !found {
			continue
		}
		next := labels[i+1]
		switch {
		case regionLabelRE.MatchString(next):
			return m, next, true
		case next == "localhost" && i+2 == len(labels):
			return m, "", true
		case i+3 == len(labels):
			return m, "", true
		}
	}
	return nil, "", false
}

// byPath resolves a service from a /{service}/... path prefix. The
// returned function rewrites a request so the service sees the real API
// path, as it would behind its own host name.
func (s *Server) byPath(u *url.URL) (m *mounted, rewrite func(*http.Request) *http.Request, ok bool) {
	trimmed := strings.TrimPrefix(u.Path, "/")
	name, rest, _ := strings.Cut(trimmed, "/")
	m, found := s.services[name]
	if !found || trimmed == u.Path {
		return nil, nil, false
	}
	prefix := "/" + name

	return m, func(r *http.Request) *http.Request {
		r2 := new(http.Request)
		*r2 = *r
		r2.URL = new(url.URL)
		*r2.URL = *r.URL
		r2.URL.Path = "/" + rest
		if r.URL.RawPath != "" {
			r2.URL.RawPath = strings.TrimPrefix(r.URL.RawPath, prefix)
			if r2.URL.RawPath == "" {
				r2.URL.RawPath = "/"
			}
		}
		return r2
	}, true
}
