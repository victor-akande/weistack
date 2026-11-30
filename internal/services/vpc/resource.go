package vpc

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// PathResource is middleware that records, for the request's audit
// event, the resource its path names: the route's last URL parameter
// other than the project and a tag key ({subnet_id} in
// /vpcs/{vpc_id}/subnets/{subnet_id}, {publicip_id} in
// /publicips/{publicip_id}/tags/{key}). It records it once the request
// is done, when routing has found every parameter, so a refused request
// names its resource too; a resource the handler reported is kept.
// Creates report the ID they make in their handler. EIP and NAT use it
// as well.
func PathResource(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer recordPathResource(r)
		next.ServeHTTP(w, r)
	})
}

func recordPathResource(r *http.Request) {
	rc := chi.RouteContext(r.Context())
	info := reqctx.From(r.Context())
	if rc == nil || info.Draft().ResourceID != "" {
		return
	}
	keys, values := rc.URLParams.Keys, rc.URLParams.Values
	for i := len(keys) - 1; i >= 0 && i < len(values); i-- {
		switch keys[i] {
		case "project_id", "key", "*":
			continue
		}
		info.SetResource(values[i], "")
		return
	}
}
