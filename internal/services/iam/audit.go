package iam

import (
	"bytes"
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// The resource an operation's audit event names. Creates report what
// they created once it exists (reqctx.Info.SetResource), and a token
// request the user it is for. Every other operation acts on a resource
// its path names, which recordPathResource reports, whether or not the
// request is allowed.

// resourceParams are the path parameters that name the resource acted
// on, most specific first: a key before its user, a group or agency
// before the role granted to it, a role before the scope of a grant.
var resourceParams = []string{
	"access_key_id", "access_key", "deletion_task_id", "policy_id", "agency_id", "group_id", "user_id",
	"role_id", "enterprise_project_id", "project_id", "domain_id",
}

// resourceParamOf names the parameter of the operations whose resource
// is not the first of resourceParams their path holds. "" means the
// path names none: the body names it, and the handler reports it.
var resourceParamOf = map[string]string{
	// Huawei's enterprise-project grants act on the enterprise project.
	"AssociateRoleToGroupOnEnterpriseProject": "enterprise_project_id",
	"RevokeRoleFromGroupOnEnterpriseProject":  "enterprise_project_id",
	"AssociateRoleToUserOnEnterpriseProject":  "enterprise_project_id",
	"RevokeRoleFromUserOnEnterpriseProject":   "enterprise_project_id",
	// Attaching a policy acts on the user, group or agency in the body.
	"AttachUserPolicyV5":   "",
	"DetachUserPolicyV5":   "",
	"AttachGroupPolicyV5":  "",
	"DetachGroupPolicyV5":  "",
	"AttachAgencyPolicyV5": "",
	"DetachAgencyPolicyV5": "",
}

// recordPathResource reports the resource a request's path names, once
// the route has named its operation, unless the handler reported one.
func recordPathResource(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
		info := reqctx.From(r.Context())
		if info.Draft().ResourceID != "" {
			return
		}
		params := resourceParams
		if p, ok := resourceParamOf[info.Operation()]; ok {
			params = []string{p}
		}
		for _, p := range params {
			if p == "" {
				continue
			}
			if id := chi.URLParam(r, p); id != "" {
				info.SetResource(id, "")
				return
			}
		}
	})
}

// createdRole is fn, the create of a custom policy, reporting the policy
// its response names.
func createdRole(fn handler) handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		cw := &bodyCopy{ResponseWriter: w}
		if err := fn(cw, r); err != nil {
			return err
		}
		var out roleResponse
		if json.Unmarshal(cw.body.Bytes(), &out) == nil {
			reqctx.From(r.Context()).SetResource(out.Role.ID, out.Role.DisplayName)
		}
		return nil
	}
}

// bodyCopy keeps a copy of the response body it writes.
type bodyCopy struct {
	http.ResponseWriter
	body bytes.Buffer
}

func (c *bodyCopy) Write(b []byte) (int, error) {
	c.body.Write(b)
	return c.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (c *bodyCopy) Unwrap() http.ResponseWriter { return c.ResponseWriter }
