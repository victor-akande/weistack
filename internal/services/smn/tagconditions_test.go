package smn

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/policy"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// smnTagDo sends a request under a 5.0 doc through a gate with SMN's
// tag lookups (or lookups, when given).
func smnTagDo(t *testing.T, e *env, lookups map[authz.TagSource]authz.TagLookup, doc, method, path, body string) (int, string) {
	t.Helper()
	p, err := policy.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if lookups == nil {
		lookups = e.svc.TagLookups()
	}
	r := chi.NewRouter()
	e.svc.Routes(r)
	req := httptest.NewRequest(method, strings.ReplaceAll(path, "{project}", testProject), strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	gate := authz.NewGate(authz.GateOptions{Principal: identity.Principal{AccountID: "acct", UserID: "u"}, Account: "acct",
		Provider: managedSMNGrants{p}, ResourceTags: lookups, Sealer: e.vault})
	ctx := authz.WithGate(reqctx.With(req.Context(), &reqctx.Info{RequestID: "smn-tags", Service: "smn", Region: testRegion}), gate)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req.WithContext(ctx))
	return w.Code, w.Body.String()
}

func smnCond(cond, key, value, action string) string {
	return fmt.Sprintf(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":[%q],"Resource":["*"],"Condition":{"StringEquals":{"%s%s":[%q]}}}]}`, action, cond, key, value)
}

// taggedTopic seeds topic name tagged team=x and returns it and its URN.
func taggedTopic(t *testing.T, e *env, name string) (Topic, string) {
	t.Helper()
	tp := seedTagTopic(t, e, name)
	if _, err := e.svc.topics(testTenant).Update(t.Context(), name, func(cur *Topic) error {
		cur.Tags = []Tag{{Key: "team", Value: "x"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return tp, "urn:smn:" + testRegion + ":" + testProject + ":" + name
}

func (e *env) topicTags(t *testing.T, name string) map[string]string {
	t.Helper()
	tp, err := e.svc.topics(testTenant).Get(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, tg := range tp.Tags {
		got[tg.Key] = tg.Value
	}
	return got
}

// Every smn action in TagKeysCovered that names a topic meets a
// g:ResourceTag condition on it through its own route (#178).
func TestSMNResourceTagConditionsOnEveryTopicAction(t *testing.T) {
	t.Parallel()
	const name = "tagged"
	topics := "/v2/{project}/notifications/topics/"
	addSub := func(e *env, t *testing.T, urn string) string {
		status, raw := e.call(t, http.MethodPost, topics+urn+"/subscriptions", `{"protocol":"http","endpoint":"http://127.0.0.1:9/hook"}`)
		if status != http.StatusCreated {
			t.Fatalf("subscribe = %d %s", status, raw)
		}
		return decodeInto[subscriptionURNResponse](t, raw).SubscriptionURN
	}
	type row struct {
		action, method, body string
		path                 func(e *env, t *testing.T, tp Topic, urn string) string
	}
	at := func(suffix string) func(*env, *testing.T, Topic, string) string {
		return func(_ *env, _ *testing.T, _ Topic, urn string) string { return topics + urn + suffix }
	}
	tag := func(suffix string) func(*env, *testing.T, Topic, string) string {
		return func(_ *env, _ *testing.T, tp Topic, _ string) string {
			return "/v2/{project}/smn_topic/" + tp.ID + suffix
		}
	}
	rows := []row{
		{"smn:topic:get", http.MethodGet, "", at("")},
		{"smn:topic:updateTopic", http.MethodPut, `{"display_name":"d"}`, at("")},
		{"smn:topic:delete", http.MethodDelete, "", at("")},
		{"smn:topic:publish", http.MethodPost, `{"message":"hi"}`, at("/publish")},
		{"smn:topic:listAttributes", http.MethodGet, "", at("/attributes")},
		{"smn:topic:updateAttribute", http.MethodPut, `{"value":"intro"}`, at("/attributes/introduction")},
		{"smn:topic:deleteAttribute", http.MethodDelete, "", at("/attributes/introduction")},
		{"smn:topic:subscribe", http.MethodPost, `{"protocol":"http","endpoint":"http://127.0.0.1:9/hook"}`, at("/subscriptions")},
		{"smn:topic:listSubscriptionsByTopic", http.MethodGet, "", at("/subscriptions")},
		{"smn:topic:updateSubscription", http.MethodPut, `{"remark":"r"}`, func(e *env, t *testing.T, _ Topic, urn string) string {
			return topics + urn + "/subscriptions/" + addSub(e, t, urn)
		}},
		{"smn:topic:deleteSubscription", http.MethodDelete, "", func(e *env, t *testing.T, _ Topic, urn string) string {
			return "/v2/{project}/notifications/subscriptions/" + addSub(e, t, urn)
		}},
		{"smn:tag:list", http.MethodGet, "", tag("/tags")},
		{"smn:tag:create", http.MethodPost, `{"tag":{"key":"env","value":"prod"}}`, tag("/tags")},
		{"smn:tag:delete", http.MethodDelete, "", tag("/tags/team")},
		{"smn:tag:batchModify", http.MethodPost, `{"action":"create","tags":[{"key":"env","value":"prod"}]}`, tag("/tags/action")},
	}
	seen := map[string]bool{}
	for _, r := range rows {
		seen[r.action] = true
		t.Run(r.action, func(t *testing.T) {
			t.Parallel()
			for _, c := range []struct {
				value string
				ok    bool
			}{{"x", true}, {"y", false}} {
				e := newEnv(t)
				tp, urn := taggedTopic(t, e, name)
				code, out := smnTagDo(t, e, nil, smnCond("g:ResourceTag/", "team", c.value, r.action), r.method, r.path(e, t, tp, urn), r.body)
				if c.ok && (code == http.StatusForbidden || code >= 500) || !c.ok && code != http.StatusForbidden {
					t.Errorf("team=%s: %s = %d %s", c.value, r.method, code, out)
				}
			}
		})
	}
	for _, a := range TagKeysCovered {
		if a != "smn:topic:create" && !seen[a] {
			t.Errorf("%s is in TagKeysCovered but has no row here", a)
		}
	}
}

// CreateTopic carries no tags, so a g:RequestTag Allow on
// smn:topic:create refuses it and creates nothing.
func TestSMNCreateTopicHasNoRequestTags(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if code, out := smnTagDo(t, e, nil, smnCond("g:RequestTag/", "team", "x", "smn:topic:create"), http.MethodPost,
		"/v2/{project}/notifications/topics", `{"name":"made"}`); code != http.StatusForbidden {
		t.Fatalf("create = %d %s", code, out)
	}
	if _, err := e.svc.topics(testTenant).Get(t.Context(), "made"); err == nil {
		t.Error("refused create made the topic")
	}
}

// R3-2: tag writes that overwrite a value present the stored one too; a
// delete presents the stored value, not the body's decoy.
func TestSMNTagWritesPresentStoredValues(t *testing.T) {
	t.Parallel()
	deny := func(action string) string {
		return `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["` + action + `"],"Resource":["*"]},` +
			`{"Effect":"Deny","Action":["` + action + `"],"Resource":["*"],"Condition":{"StringEquals":{"g:RequestTag/team":["x"]}}}]}`
	}
	for _, c := range []struct{ name, action, method, suffix, body string }{
		{"overwrite", "smn:tag:create", http.MethodPost, "/tags", `{"tag":{"key":"team","value":"other"}}`},
		{"batch overwrite", "smn:tag:batchModify", http.MethodPost, "/tags/action", `{"action":"create","tags":[{"key":"team","value":"other"}]}`},
		{"batch delete with decoy", "smn:tag:batchModify", http.MethodPost, "/tags/action", `{"action":"delete","tags":[{"key":"team","value":"decoy"}]}`},
		{"delete", "smn:tag:delete", http.MethodDelete, "/tags/team", ""},
	} {
		e := newEnv(t)
		tp, _ := taggedTopic(t, e, "s")
		code, out := smnTagDo(t, e, nil, deny(c.action), c.method, "/v2/{project}/smn_topic/"+tp.ID+c.suffix, c.body)
		if code != http.StatusForbidden {
			t.Errorf("%s = %d %s, want 403", c.name, code, out)
		}
		if got := e.topicTags(t, "s"); len(got) != 1 || got["team"] != "x" {
			t.Errorf("%s: tags after refusal = %v", c.name, got)
		}
	}
}

// A lookup error refuses with 500; it never reads as untagged.
func TestSMNLookupErrorRefuses(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, urn := taggedTopic(t, e, "s")
	lookups := map[authz.TagSource]authz.TagLookup{{Service: "smn", Type: "topic"}: func(context.Context, authz.URN) ([]authz.Tag, bool, error) {
		return nil, false, errors.New("store down")
	}}
	if code, out := smnTagDo(t, e, lookups, smnCond("g:ResourceTag/", "team", "x", "smn:topic:get"), http.MethodGet,
		"/v2/{project}/notifications/topics/"+urn, ""); code != http.StatusInternalServerError {
		t.Errorf("lookup error = %d %s, want 500", code, out)
	}
}

// smn:tag:create and smn:tag:batchModify supply g:RequestTag: an Allow on
// the new value grants the write and an Allow on another value refuses it.
func TestSMNTagWritesMeetRequestTags(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ action, suffix, body string }{
		{"smn:tag:create", "/tags", `{"tag":{"key":"env","value":"prod"}}`},
		{"smn:tag:batchModify", "/tags/action", `{"action":"create","tags":[{"key":"env","value":"prod"}]}`},
	} {
		for _, v := range []struct {
			value string
			want  int
		}{{"dev", http.StatusForbidden}, {"prod", http.StatusNoContent}} {
			e := newEnv(t)
			tp, _ := taggedTopic(t, e, "s")
			code, out := smnTagDo(t, e, nil, smnCond("g:RequestTag/", "env", v.value, c.action), http.MethodPost, "/v2/{project}/smn_topic/"+tp.ID+c.suffix, c.body)
			if code != v.want && (v.want != http.StatusNoContent || code != http.StatusOK) {
				t.Errorf("%s env=prod under env=%s = %d %s", c.action, v.value, code, out)
			}
		}
	}
}
