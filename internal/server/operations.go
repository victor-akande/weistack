package server

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/reqbody"
)

// The operation catalogue (#159) lists every operation a client can call
// by the /{service} path prefix: its method and path, the IAM actions
// that authorize it, its trace and whether it only reads. `weistack mcp`
// searches it for an agent, which never opens the data directory, so it
// is served here. It holds nothing secret (docs/coverage.md says the
// same), so it is open, like /health: an agent's session needs no right
// to read it, and it also tells the agent's client which IAM mode the
// emulator runs in, which `weistack mcp` refuses to work under accept.
//
// It is built from the routes themselves: the operation and actions
// each route's middleware records (routeops.go) and the trace catalogue.
// A route that names its operation in its handler (OBS, the batch
// actions) is not in it; docs/agents.md says so.

// CatalogOperation is one operation in the catalogue.
type CatalogOperation struct {
	Service   string `json:"service"`
	Operation string `json:"operation"`
	Method    string `json:"method"`
	// Path is the path to call, with the /{service} prefix, and its
	// parameters in braces: /vpc/v1/{project_id}/vpcs.
	Path       string   `json:"path"`
	PathParams []string `json:"path_params"`
	Actions    []string `json:"actions,omitempty"`
	ReadOnly   bool     `json:"read_only"`
	Trace      string   `json:"trace,omitempty"`
	// Body is the fields of the request body the operation's handler
	// reads. An operation without it takes no body.
	Body []reqbody.Field `json:"body,omitempty"`
	// Docs is the service's page.
	Docs string `json:"docs"`
}

// OperationsResponse is GET /_weistack/operations.
type OperationsResponse struct {
	IAM        string             `json:"iam"`
	Region     string             `json:"region"`
	Operations []CatalogOperation `json:"operations"`
}

// docsBase is where each service's page is published.
const docsBase = "https://github.com/victor-akande/weistack/blob/main/docs/services/"

// paramRE matches a chi route parameter, with an optional regexp.
var paramRE = regexp.MustCompile(`\{([a-zA-Z0-9_]+)(:[^}]*)?\}`)

type catalogue struct {
	once sync.Once
	ops  []CatalogOperation
}

// operations returns the catalogue, built once: routes do not change
// after the server is built.
func (s *Server) operations() []CatalogOperation {
	s.catalogue.once.Do(func() {
		for _, name := range s.names {
			m := s.services[name]
			for route, op := range m.ops {
				method, pattern, _ := strings.Cut(route, " ")
				s.catalogue.ops = append(s.catalogue.ops, s.catalogOperation(name, method, pattern, op))
			}
		}
		slices.SortFunc(s.catalogue.ops, func(a, b CatalogOperation) int {
			if c := strings.Compare(a.Service, b.Service); c != 0 {
				return c
			}
			if c := strings.Compare(a.Operation, b.Operation); c != 0 {
				return c
			}
			return strings.Compare(a.Path+a.Method, b.Path+b.Method)
		})
	})
	return s.catalogue.ops
}

func (s *Server) catalogOperation(name, method, pattern string, op routeOp) CatalogOperation {
	out := CatalogOperation{
		Service: name, Operation: op.operation, Method: method,
		Path:       "/" + name + paramRE.ReplaceAllString(pattern, "{$1}"),
		PathParams: []string{},
		Actions:    op.actions,
		ReadOnly:   method == http.MethodGet || method == http.MethodHead,
		Docs:       docsBase + name + ".md",
	}
	if op.body != nil {
		out.Body = reqbody.Fields(name, op.operation, op.body)
	}
	for _, m := range paramRE.FindAllStringSubmatch(pattern, -1) {
		out.PathParams = append(out.PathParams, m[1])
	}
	if trace, ok := s.lookupTrace(op.service, op.operation); ok {
		out.Trace, out.ReadOnly = trace.Name, trace.ReadOnly
	}
	return out
}

func (s *Server) handleOperations(w http.ResponseWriter, _ *http.Request) error {
	return httpx.WriteJSON(w, http.StatusOK, OperationsResponse{
		IAM: s.cfg.IAM, Region: s.cfg.Region, Operations: s.operations(),
	})
}
