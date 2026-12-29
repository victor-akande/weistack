// Package authz authorizes requests under -iam=enforce: it decides, with
// the policies IAM says a principal holds, whether the principal may
// perform an operation, and renders a denial in the service's own error
// envelope.
//
// Three pieces meet in a request's context:
//
//   - The server attaches a [Gate] after authenticating the caller. Without
//     one (the default -iam=accept mode) every check passes at no cost.
//   - Each service declares, with [Service], how its denials look.
//   - Each route declares its action with [Action] (or [Public] for the
//     documented operations that need no permission), and handlers that
//     learn their action from the body call [Check].
//
// A request whose permission nothing has decided fails: it can neither
// write nor be answered with success (pending.go).
package authz

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/policy"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// Scope is where a request acts: its service, region and, for services
// whose resources live in projects, the project in its path (empty when
// the path has none, as for IMS: IAM then uses the region's project).
type Scope struct {
	Service   string
	Region    string
	ProjectID string
	// Global marks a global service (OBS, IAM, EPS, STS), which classic
	// grants for global services cover.
	Global bool
}

// Grants are the permissions a principal holds in a scope.
type Grants struct {
	// All marks a principal that holds every permission: the account's
	// root user and the members of the admin group.
	All bool
	// Sources are the policies and roles that apply in the scope.
	Sources []policy.Source
	// Keys are the principal's condition keys (g:UserId, g:UserName,
	// g:DomainId, g:DomainName, g:ProjectId, g:ProjectName), lower case.
	Keys map[string][]string
	// Session are the policies temporary credentials were issued with,
	// in the scope: a request must be allowed by them as well, even for
	// a principal that holds All.
	Session []policy.Source
}

// Provider answers what a principal holds. IAM implements it.
type Provider interface {
	Grants(ctx context.Context, p identity.Principal, s Scope) (Grants, error)
}

// Sealer encrypts denial explanations. The vault implements it.
type Sealer interface {
	Seal(secret, label string) ([]byte, error)
	Open(sealed []byte, label string) (string, error)
}

// sealLabel binds sealed explanations to their purpose.
const sealLabel = "weistack:authorization-message"

// Gate authorizes one request's caller. The server makes one per
// request in enforce mode.
type Gate struct {
	principal identity.Principal
	account   string
	provider  Provider
	sealer    Sealer
	log       *slog.Logger
	now       time.Time
	sourceIP  string

	projectOwner func(projectID, region string) (string, bool)
	tagLookups   map[TagSource]TagLookup
	projectOf    func(accountID, region string) string
	approver     Approver

	mu     sync.Mutex
	grants map[Scope]Grants
	// consulted says the request's permission is decided; until then the
	// gate is pending (pending.go).
	consulted bool
	// deferred says the route leaves the check to its handler.
	deferred bool
	// reported says the request acted before its check, and is logged.
	reported bool
	checked  []string
	service  *ServiceOptions
}

// GateOptions configure a Gate.
type GateOptions struct {
	Principal identity.Principal
	// Account is the account (domain) ID, for resource URNs.
	Account  string
	Provider Provider
	Sealer   Sealer
	Log      *slog.Logger
	Now      time.Time
	// SourceIP is the caller's address, for g:SourceIp.
	SourceIP string
	// ProjectOwner returns the ID of the account a project in a region
	// belongs to, if it is a known account's. A request on another
	// account's project is refused, whatever the caller may do in its
	// own. Nil skips the check.
	ProjectOwner func(projectID, region string) (string, bool)
	// ResourceTags look up resources' tags, for g:ResourceTag, by their
	// URN's service and type. Nil: no resource has tags.
	ResourceTags map[TagSource]TagLookup
	// ProjectOf returns the project an account uses in a region, for
	// tag lookups.
	ProjectOf func(accountID, region string) string
	// Approver holds back an allowed check until a person approved it.
	// Nil when no approval rules are in force.
	Approver Approver
}

// Approver decides checks that policy has allowed: approval.Call.
type Approver interface {
	// Allow returns the ID of the approval the checks used, "" when they
	// need none, or the error to answer.
	Allow(ctx context.Context, checks ...approval.Check) (string, error)
}

// NewGate returns a gate for one request.
func NewGate(o GateOptions) *Gate {
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	return &Gate{
		principal: o.Principal, account: o.Account, provider: o.Provider, sealer: o.Sealer,
		log: o.Log, now: o.Now, sourceIP: o.SourceIP, projectOwner: o.ProjectOwner,
		tagLookups: o.ResourceTags, projectOf: o.ProjectOf, approver: o.Approver,
	}
}

// Consulted reports whether the request's permission is decided: it was
// checked, or needs none. A deferred route's handler decides it.
func (g *Gate) Consulted() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.consulted
}

func (g *Gate) markConsulted() {
	g.mu.Lock()
	g.consulted = true
	g.mu.Unlock()
}

// Deferred reports whether the route leaves the check to its handler.
func (g *Gate) Deferred() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.deferred
}

// serviceOptions are those of the route that served the request, or nil.
func (g *Gate) serviceOptions() *ServiceOptions {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.service
}

// Checked returns the actions the request was checked for, in order.
func (g *Gate) Checked() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.checked)
}

func (g *Gate) markChecked(name string) {
	g.mu.Lock()
	g.checked = append(g.checked, name)
	g.mu.Unlock()
}

type gateKey struct{}

// WithGate returns a copy of ctx carrying g.
func WithGate(ctx context.Context, g *Gate) context.Context {
	return context.WithValue(ctx, gateKey{}, g)
}

// GateFrom returns the gate in ctx, or nil when nothing is enforced.
func GateFrom(ctx context.Context) *Gate {
	g, _ := ctx.Value(gateKey{}).(*Gate)
	return g
}

// Denial explains a refused operation.
type Denial struct {
	Action    string
	Resources []string
	Decision  policy.Decision
	// Reason is why, when not the decision's failure.
	Reason string
	// Encoded is the sealed explanation, for the response's
	// encoded_authorization_message.
	Encoded string
	// RequestTags is what the decision saw of the request's tags, when
	// a policy it evaluated reads them (#219); nil otherwise.
	RequestTags *SeenRequestTags
}

// SeenRequestTags is what a policy saw of the request's tags: their
// keys only. Values are left out: a delete or an overwrite presents the
// resource's stored value, which the caller may not be allowed to read
// (C-045-1); every key is one the caller's own request named.
type SeenRequestTags struct {
	// Keys are the tags with a value (g:RequestTag/<key>), in lower
	// case as the condition key matches them.
	Keys []string `json:"keys,omitempty"`
	// TagKeys is g:TagKeys: every key the request passes.
	TagKeys []string `json:"tag_keys,omitempty"`
	// None says there were none.
	None string `json:"none,omitempty"`
	// Truncated is set when more were passed than an explanation shows.
	Truncated bool `json:"truncated,omitempty"`
}

// Bounds of what an explanation shows of the request's tags: they come
// from the request, so like other request text they are capped.
const (
	maxSeenTags     = 50
	maxSeenTagBytes = 256
)

// noRequestTags is the explanation of a check given no tags (C-045-4).
const noRequestTags = "the request passed no tags"

// clipText cuts s to at most n bytes without splitting a UTF-8 rune
// (C-045-3).
func clipText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// seenRequestTags summarises the request tag keys a policy evaluated,
// in sorted order, at most maxSeenTags of each.
func seenRequestTags(keys map[string][]string) *SeenRequestTags {
	s := &SeenRequestTags{}
	var withValue []string
	for k := range keys {
		if key, ok := strings.CutPrefix(k, policy.RequestTagPrefix); ok {
			withValue = append(withValue, key)
		}
	}
	slices.Sort(withValue)
	all := slices.Clone(keys[policy.TagKeysKey])
	slices.Sort(all)
	clip := func(in []string) []string {
		if len(in) > maxSeenTags {
			in, s.Truncated = in[:maxSeenTags], true
		}
		out := make([]string, len(in))
		for i, k := range in {
			out[i] = clipText(k, maxSeenTagBytes)
		}
		return out
	}
	if len(withValue) > 0 {
		s.Keys = clip(withValue)
	}
	if len(all) > 0 {
		s.TagKeys = clip(all)
	}
	if s.Keys == nil && s.TagKeys == nil {
		s.None = noRequestTags
	}
	return s
}

// Message is the explanation classic IAM documents for a denial
// (IAM.0003): "Policy doesn't allow <action> to be performed."
func (d *Denial) Message() string {
	return fmt.Sprintf("Policy doesn't allow %s to be performed.", d.Action)
}

// Denier renders a denial as the service's error.
type Denier func(*Denial) *apierr.Error

// Forbidden is the denial of services that document no permission
// error: WeiStack.0403, WeiStack's own code (as WeiStack.0501 is), with
// classic IAM's documented message and the encoded explanation.
func Forbidden(d *Denial) *apierr.Error {
	return apierr.New(http.StatusForbidden, "WeiStack.0403", "%s", d.Message()).WithAuthorizationMessage(d.Encoded)
}

// ServiceOptions describe a service's resources and denials.
type ServiceOptions struct {
	// Name is the service's name in actions and resource URNs.
	Name string
	// Global marks a global service: its URNs have no region, and
	// classic grants for global services apply to it.
	Global bool
	// NoAccount leaves the account out of URNs, as OBS's documented
	// URNs (obs:::bucket:<name>) do.
	NoAccount bool
	// Style is the service's error envelope.
	Style apierr.Style
	// Deny renders its denials; nil means Forbidden.
	Deny Denier
}

type serviceKey struct{}

// Service returns middleware declaring the service of the routes under
// it. Routes of a service with several error envelopes (VPC's v1 and
// v3) declare each in their own group.
func Service(o ServiceOptions) func(http.Handler) http.Handler {
	if o.Deny == nil {
		o.Deny = Forbidden
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqctx.From(r.Context()).SetAuthzService(o.Name)
			if g := GateFrom(r.Context()); g != nil {
				g.mu.Lock()
				g.service = &o
				g.mu.Unlock()
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), serviceKey{}, &o)))
		})
	}
}

func serviceFrom(ctx context.Context) *ServiceOptions {
	o, _ := ctx.Value(serviceKey{}).(*ServiceOptions)
	return o
}

// Resource names a resource an operation acts on.
type Resource struct {
	// Type is the resource type in the action table, such as "vpc".
	Type string
	// Path is the resource's name in its URN: usually its ID; for OBS
	// objects, bucket/key.
	Path string
	// URN, when set, is the resource's whole URN, for a resource of
	// another service or account (STS assumes IAM's agencies).
	URN string
	// URIs, when set, name the resource as classic policies' {"uri":
	// [...]} Resources do (/iam/agencies/<id>), instead of by URN.
	URIs []string
	// Tags are the resource's stored tags, which a handler passes when
	// it read them under its lock (Rule H); HasTags says they are
	// authoritative, so no lookup runs.
	Tags    []Tag
	HasTags bool
	// Missing marks a stored parent that does not exist: its tag keys
	// are absent, so a tag-conditioned Allow fails as it would for
	// another team's parent.
	Missing bool
}

// ResourceFunc finds a resource of a request.
type ResourceFunc func(*http.Request) (Resource, bool)

// Param is the resource of the given type whose ID is the route's URL
// parameter.
func Param(typ, param string) ResourceFunc {
	return func(r *http.Request) (Resource, bool) {
		id := chi.URLParam(r, param)
		return Resource{Type: typ, Path: id}, id != ""
	}
}

// Fixed is a resource of the given type and path whatever the request,
// such as every user ("user", "*") for an operation that lists them.
func Fixed(typ, path string) ResourceFunc {
	return func(*http.Request) (Resource, bool) { return Resource{Type: typ, Path: path}, true }
}

// IsCaller reports whether userID is the user the request's caller
// authenticated as. Without a gate (nothing enforced) it is false.
func IsCaller(r *http.Request, userID string) bool {
	g := GateFrom(r.Context())
	return g != nil && userID != "" && g.principal.UserID == userID
}

// Own records that r's caller acts on what is its own, which needs no
// permission, so that no action is checked.
func Own(r *http.Request) {
	if g := GateFrom(r.Context()); g != nil {
		g.markConsulted()
		decide(r, audit.Decision{Outcome: audit.OutcomeAllowed, By: audit.BySelf})
	}
}

// SelfOr is Action for operations a user may perform on itself without
// permission, as Huawei documents for reading one's own details: when
// the user the route's URL parameter names is the caller, policy is
// skipped and approvals still run; otherwise the action is checked.
func SelfOr(param, name string, resources ...ResourceFunc) func(http.Handler) http.Handler {
	a := actions.MustLookup(name)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if GateFrom(r.Context()) == nil {
				notChecked(r, a.Name)
			} else {
				var res []Resource
				for _, f := range resources {
					if x, ok := f(r); ok {
						res = append(res, x)
					}
				}
				if err := CheckSelfOr(r, chi.URLParam(r, param), name, res...); err != nil {
					write(w, r, err)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// CheckSelfOr is Check for operations a user may perform on itself
// without permission, such as managing its own access keys: when userID
// is the caller, policy is skipped and approvals still run; otherwise
// name is checked as usual.
func CheckSelfOr(r *http.Request, userID, name string, resources ...Resource) error {
	a := actions.MustLookup(name)
	g := GateFrom(r.Context())
	if g == nil {
		notChecked(r, a.Name)
		return nil
	}
	if IsCaller(r, userID) {
		return allowWithoutPolicy(r, g, a, resources, audit.Decision{Outcome: audit.OutcomeAllowed, By: audit.BySelf}, true)
	}
	return checkIn(r, a, resources, nil, nil, nil)
}

// Action returns middleware that lets a request through only if the
// caller may perform the named action on the resources found. The name
// must be in the action catalogue: a typo panics when routes are built.
func Action(name string, resources ...ResourceFunc) func(http.Handler) http.Handler {
	a := actions.MustLookup(name)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if GateFrom(r.Context()) == nil {
				notChecked(r, a.Name)
			} else {
				var res []Resource
				for _, f := range resources {
					if x, ok := f(r); ok {
						res = append(res, x)
					}
				}
				if err := checkIn(r, a, res, nil, nil, nil); err != nil {
					write(w, r, err)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// Public returns middleware for routes that need no permission, as
// Huawei documents for signing in or changing one's own password. The
// project in the path must still be one of the caller's account's.
func Public() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if g := GateFrom(r.Context()); g != nil {
				if err := g.ownProject(r); err != nil {
					g.markConsulted()
					write(w, r, err)
					return
				}
				g.markConsulted()
			}
			decide(r, audit.Decision{Outcome: audit.OutcomeNotChecked, By: audit.ByPublic})
			next.ServeHTTP(w, r)
		})
	}
}

// Check reports whether the caller may perform the named action on the
// resources, for handlers that learn their action from the request
// body. It returns nil when allowed or nothing is enforced, and
// otherwise the service's denial, for the handler to return.
func Check(r *http.Request, name string, resources ...Resource) error {
	a := actions.MustLookup(name)
	if GateFrom(r.Context()) == nil {
		notChecked(r, a.Name)
		return nil
	}
	return checkIn(r, a, resources, nil, nil, nil)
}

// CheckDependency reports whether the caller may perform an action of
// another, regional service that the request's own service performs on
// its behalf, as OBS uses KMS for SSE-KMS (Huawei lists such actions as
// a permission's dependencies). The action is evaluated where that
// service's own grants apply, in the region's project, so a KMS
// permission granted in the region allows it, as it would a direct call
// to KMS; a denial is the calling service's own error.
func CheckDependency(r *http.Request, service, name string, resources ...Resource) error {
	a := actions.MustLookup(name)
	if GateFrom(r.Context()) == nil {
		notChecked(r, a.Name)
		return nil
	}
	scope := Scope{Service: service, Region: reqctx.From(r.Context()).Region}
	return checkIn(r, a, resources, &scope, nil, nil)
}

// Item is one check of CheckEach or CheckAll.
type Item struct {
	Action string
	// Service, when non-empty, evaluates Action as a dependency of that
	// regional service, as CheckDependency does.
	Service   string
	Resources []Resource
	Tags      []RequestTag
	Keys      map[string][]string
	// RulesOnly skips IAM policy evaluation and includes the item only
	// when checking approval rules alongside the other items.
	RulesOnly bool
}

// CheckEach evaluates every item and asks once for all that policy
// allowed, passing the policy-refused ones with Refused set so a person
// sees everything the request named. The first result holds each item's
// policy denial (or nil); the second holds a whole-request answer such
// as an approval refusal or an internal error.
func CheckEach(r *http.Request, items ...Item) ([]error, error) {
	errs := make([]error, len(items))
	if GateFrom(r.Context()) == nil {
		for _, it := range items {
			notChecked(r, actions.MustLookup(it.Action).Name)
		}
		return errs, nil
	}
	var checks []approval.Check
	anyAllowed := false
	for i, it := range items {
		a := actions.MustLookup(it.Action)
		var in *Scope
		if it.Service != "" {
			in = &Scope{Service: it.Service, Region: reqctx.From(r.Context()).Region}
		}
		c, err := evaluate(r, a, it.Resources, in, it.Tags, it.Keys)
		if err != nil {
			if c == nil {
				return errs, err
			}
			errs[i] = err
			checks = append(checks, *c)
			continue
		}
		if c != nil {
			anyAllowed = true
			checks = append(checks, *c)
		}
	}
	var err error
	if anyAllowed {
		err = approve(r, checks...)
	}
	if ownItem(items) {
		decided(r, err)
	}
	return errs, err
}

// ownItem reports whether one of items is a permission of the request's own
// service: what it needs of another service does not decide it.
func ownItem(items []Item) bool {
	return slices.ContainsFunc(items, func(it Item) bool { return it.Service == "" && !it.RulesOnly })
}

// CheckAll evaluates every item and asks once for all of them. A policy
// refusal on any item refuses the whole request and creates no approval.
func CheckAll(r *http.Request, items ...Item) error {
	if GateFrom(r.Context()) == nil {
		for _, it := range items {
			if !it.RulesOnly {
				notChecked(r, actions.MustLookup(it.Action).Name)
			}
		}
		return nil
	}
	var checks []approval.Check
	for _, it := range items {
		a := actions.MustLookup(it.Action)
		var in *Scope
		if it.Service != "" {
			in = &Scope{Service: it.Service, Region: reqctx.From(r.Context()).Region}
		}
		var (
			c   *approval.Check
			err error
		)
		if it.RulesOnly {
			c, err = ruleOnlyCheck(r, a, it.Resources, in)
		} else {
			c, err = evaluate(r, a, it.Resources, in, it.Tags, it.Keys)
		}
		if err != nil {
			if ownItem(items) {
				decided(r, err)
			}
			return err
		}
		if c != nil {
			checks = append(checks, *c)
		}
	}
	var err error
	if len(checks) > 0 {
		err = approve(r, checks...)
	}
	if ownItem(items) {
		decided(r, err)
	}
	return err
}

// ruleOnlyCheck builds an approval check for an action that counts toward
// approval rules without requiring an IAM permission.
func ruleOnlyCheck(r *http.Request, a actions.Action, res []Resource, in *Scope) (*approval.Check, error) {
	ctx := r.Context()
	g := GateFrom(ctx)
	o := serviceFrom(ctx)
	if o == nil {
		return nil, apierr.Internal(fmt.Errorf("authz: action %s checked outside a service", a.Name))
	}
	if g.principal.Admin && g.principal.Session == nil {
		return nil, nil
	}
	scope := Scope{Service: o.Name, Region: reqctx.From(ctx).Region, Global: o.Global}
	if !o.Global {
		scope.ProjectID = chi.URLParam(r, "project_id")
	}
	if in != nil {
		scope = *in
	}
	if len(res) == 0 {
		res = everyResource(a, scope, g.account)
	}
	urns := make([]string, 0, len(res))
	var uris []string
	for _, x := range res {
		if len(x.URIs) > 0 {
			uris = append(uris, x.URIs...)
			continue
		}
		urns = append(urns, g.urn(o, scope, x))
	}
	return &approval.Check{Action: a, URNs: slices.Concat(urns, uris)}, nil
}

// Defer returns middleware for a route that leaves the check to its
// handler (with Check), once the body says which action it is. The gate
// stays pending until then: a handler that forgets its check can neither
// write nor answer.
func Defer() func(http.Handler) http.Handler { return DeferActions() }

// DeferActions is Defer for a route whose handler checks one of several
// actions, chosen by the body (ECS's BatchAction is start, stop or
// reboot). Without a gate it records them all, so the operations
// catalogue, built by running each route's middleware with no gate, names
// each and an agent searching for "reboot" finds the route (#221); with a
// gate it records nothing, and the handler's own check records the action
// it took.
func DeferActions(names ...string) func(http.Handler) http.Handler {
	return deferred(true, names...)
}

// DeferAction is Defer for a route with one action, which its handler
// checks with CheckRequest (#178, Rule H).
func DeferAction(name string) func(http.Handler) http.Handler { return deferred(false, name) }

// deferred marks the gate, or without one records the actions. byPublic
// keeps the decision that audit events of -iam=accept have always had for
// a route with several actions.
func deferred(byPublic bool, names ...string) func(http.Handler) http.Handler {
	as := make([]string, len(names))
	for i, n := range names {
		as[i] = actions.MustLookup(n).Name
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if g := GateFrom(r.Context()); g != nil {
				g.mu.Lock()
				g.deferred = true
				g.mu.Unlock()
			} else {
				info := reqctx.From(r.Context())
				for _, a := range as {
					info.AddAction(a)
				}
				if byPublic {
					decide(r, audit.Decision{Outcome: audit.OutcomeNotChecked, By: audit.ByPublic})
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func write(w http.ResponseWriter, r *http.Request, err error) {
	style := apierr.StyleFlat
	if o := serviceFrom(r.Context()); o != nil {
		style = o.Style
	}
	apierr.Write(w, r, style, err)
}

// checkIn authorizes a, and then asks for a person's approval if a rule
// says so: always in this order, so that a call the policy refuses never
// waits for a person.
func checkIn(r *http.Request, a actions.Action, res []Resource, in *Scope, tags []RequestTag, keys map[string][]string) error {
	c, err := evaluate(r, a, res, in, tags, keys)
	if err == nil && c != nil {
		err = approve(r, *c)
	}
	if in == nil {
		decided(r, err)
	}
	return err
}

// decided ends the gate's pending state after a check of the request's own
// service: policy has answered, and so has the approver if it was asked. A
// check that failed decides nothing.
func decided(r *http.Request, err error) {
	if err == nil || apierr.From(err).Status < http.StatusInternalServerError {
		GateFrom(r.Context()).markConsulted()
	}
}

// approve asks for approval of checks that evaluate allowed.
func approve(r *http.Request, checks ...approval.Check) error {
	g := GateFrom(r.Context())
	if g.approver == nil {
		return nil
	}
	id, err := g.approver.Allow(r.Context(), checks...)
	if err == nil {
		if id != "" {
			reqctx.From(r.Context()).SetApproval(id)
		}
		return nil
	}
	d := audit.Decision{Outcome: audit.OutcomeRefused, By: audit.ByApproval, Approval: id}
	var e *apierr.Error
	if errors.As(err, &e) {
		d.Detail = e.Code
	}
	decide(r, d)
	if id != "" {
		reqctx.From(r.Context()).SetApproval(id)
	}
	return err
}

// allowWithoutPolicy records a check that needs no policy to allow it
// (self-service or a KMS grant), as d, and asks the approver if a rule names it.
func allowWithoutPolicy(r *http.Request, g *Gate, a actions.Action, res []Resource, d audit.Decision, checkProject bool) error {
	ctx := r.Context()
	g.markChecked(a.Name)
	reqctx.From(ctx).AddAction(a.Name)
	o := serviceFrom(ctx)
	if o == nil {
		return apierr.Internal(fmt.Errorf("authz: action %s checked outside a service", a.Name))
	}
	scope := Scope{Service: o.Name, Region: reqctx.From(ctx).Region, Global: o.Global}
	if !o.Global {
		scope.ProjectID = chi.URLParam(r, "project_id")
	}
	if checkProject && g.foreignProject(scope) {
		g.markConsulted()
		return g.deny(ctx, o, a, nil, audit.ByForeignProject, "the project belongs to another account")
	}
	decide(r, d)
	if g.principal.Admin && g.principal.Session == nil {
		g.markConsulted()
		return nil
	}
	if len(res) == 0 {
		res = everyResource(a, scope, g.account)
	}
	urns := make([]string, 0, len(res))
	var uris []string
	for _, x := range res {
		if len(x.URIs) > 0 {
			uris = append(uris, x.URIs...)
			continue
		}
		urns = append(urns, g.urn(o, scope, x))
	}
	err := approve(r, approval.Check{Action: a, URNs: slices.Concat(urns, uris)})
	decided(r, err)
	return err
}

// evaluate authorizes a in scope, or, when scope is nil, in the scope of
// the request's own service, with the request's tags. It returns the
// check for approve, or nil for the administrator, whom no rule names.
func evaluate(r *http.Request, a actions.Action, res []Resource, in *Scope, tags []RequestTag, keys map[string][]string) (*approval.Check, error) {
	ctx := r.Context()
	g := GateFrom(ctx)
	g.markChecked(a.Name)
	reqctx.From(ctx).AddAction(a.Name)
	o := serviceFrom(ctx)
	if o == nil {
		// A route outside any declared service: refuse rather than guess.
		return nil, apierr.Internal(fmt.Errorf("authz: action %s checked outside a service", a.Name))
	}
	scope := Scope{Service: o.Name, Region: reqctx.From(ctx).Region, Global: o.Global}
	if !o.Global {
		scope.ProjectID = chi.URLParam(r, "project_id")
	}
	if in != nil {
		scope = *in
	}
	if g.foreignProject(scope) {
		return nil, g.deny(ctx, o, a, nil, audit.ByForeignProject, "the project belongs to another account")
	}
	if g.principal.Admin && g.principal.Session == nil {
		decide(r, audit.Decision{Outcome: audit.OutcomeAllowed, By: audit.ByAdministrator})
		return nil, nil
	}
	grants, err := g.grantsFor(ctx, scope)
	if err != nil {
		return nil, err
	}

	if len(res) == 0 {
		res = everyResource(a, scope, g.account)
	}
	urns := make([]string, 0, len(res))
	var uris []string
	for _, x := range res {
		if len(x.URIs) > 0 {
			uris = append(uris, x.URIs...)
			continue
		}
		urns = append(urns, g.urn(o, scope, x))
	}
	check := &approval.Check{Action: a, URNs: slices.Concat(urns, uris)}
	if grants.All && len(grants.Session) == 0 {
		decide(r, audit.Decision{Outcome: audit.OutcomeAllowed, By: audit.ByAllPermissions})
		return check, nil
	}
	req := policy.Request{Action: a.Name, Aliases: a.Aliases, Resources: urns, URIs: uris, Keys: g.keys(grants.Keys)}
	var seen *SeenRequestTags
	for name, v := range keys {
		req.Keys[strings.ToLower(name)] = v
	}
	var held [][]policy.Source
	if !grants.All {
		held = append(held, grants.Sources)
	}
	held = append(held, grants.Session)
	if needRes, needReq := needsTagKeys(held...); needRes || needReq {
		tk := actions.TagKeysOf(a.Name)
		if needReq {
			requestTagKeys(tk, tags, req.Keys)
			if tk.RequestTag || tk.Keys {
				seen = seenRequestTags(req.Keys)
			}
		}
		if needRes {
			named := make([]Resource, 0, len(urns))
			for _, x := range res {
				if len(x.URIs) == 0 {
					named = append(named, x)
				}
			}
			if err := g.resourceTags(ctx, o, a, tk, named, urns, scope, &req); err != nil {
				return nil, err
			}
		}
	}
	// allowed is the decision the audit event names: the identity
	// policy that allowed the request, or, for a principal holding every
	// permission, the session policy.
	allowed := audit.Decision{Outcome: audit.OutcomeAllowed, By: audit.ByAllPermissions}
	if !grants.All {
		d := policy.Evaluate(req, grants.Sources)
		if !d.Allowed {
			check.Refused = true
			return check, g.denyTags(ctx, o, a, urns, d, audit.ByPolicy, d.Failure(), seen)
		}
		allowed = audit.Decision{Outcome: audit.OutcomeAllowed, By: audit.ByPolicy, Policy: d.Policy, Statement: d.Sid}
	}
	if len(grants.Session) > 0 {
		// Temporary credentials do what both their principal and the
		// policies they were issued with allow.
		d := policy.Evaluate(req, grants.Session)
		if !d.Allowed {
			check.Refused = true
			return check, g.denyTags(ctx, o, a, urns, d, audit.BySessionPolicy, "the session policy does not allow it: "+d.Failure(), seen)
		}
		if grants.All {
			allowed = audit.Decision{Outcome: audit.OutcomeAllowed, By: audit.BySessionPolicy, Policy: d.Policy, Statement: d.Sid}
		}
	}
	decide(r, allowed)
	return check, nil
}

// everyResource is what an action is checked on when its request names no
// resource, such as listing or creating: every resource of the type the
// action table gives it (service:region:account:type:*), so that a
// statement limited to that type applies to it. An action without a type
// has none.
func everyResource(a actions.Action, s Scope, account string) []Resource {
	if a.Resource == "" {
		return nil
	}
	service, _, _ := strings.Cut(a.Name, ":")
	switch service {
	case "eip":
		service = "vpc" // Huawei names elastic IPs and bandwidths as VPC's
	case "obs":
		account = "" // bucket names are global
	}
	region := s.Region
	if s.Global {
		region = ""
	}
	return []Resource{{URN: strings.Join([]string{service, region, account, a.Resource, "*"}, ":")}}
}

// Refuse returns the service's denial of the named action on the
// resources, for a reason the gate cannot see, such as an agency's
// trust policy not trusting the caller. Without a gate (nothing
// enforced) it returns nil.
func Refuse(r *http.Request, name, reason string, resources ...Resource) error {
	ctx := r.Context()
	g := GateFrom(ctx)
	a := actions.MustLookup(name)
	if g == nil {
		notChecked(r, a.Name)
		return nil
	}
	g.markChecked(name)
	reqctx.From(ctx).AddAction(a.Name)
	o := serviceFrom(ctx)
	if o == nil {
		return apierr.Internal(fmt.Errorf("authz: action %s refused outside a service", a.Name))
	}
	scope := Scope{Service: o.Name, Region: reqctx.From(ctx).Region, Global: o.Global}
	urns := make([]string, 0, len(resources))
	for _, x := range resources {
		urns = append(urns, g.urn(o, scope, x))
	}
	g.markConsulted()
	return g.deny(ctx, o, a, urns, audit.ByRefusal, reason)
}

// Granted records that a resource-based permission (a KMS grant) on res
// allowed r, and still asks for a person's approval if a rule names the
// action. The caller's own policies need not allow it, but a Deny in them
// wins, and temporary credentials' session policies must allow it too.
//
// given is what r gives somebody of the grant. It is held to the grant and
// to what the caller may do itself, unless the caller's policies allow the
// action and res is its own account's.
func Granted(r *http.Request, name string, res Resource, given Given) error {
	a := actions.MustLookup(name)
	g := GateFrom(r.Context())
	if g == nil {
		notChecked(r, a.Name)
		return nil
	}
	d, err := g.checkGranted(r, a, res, given)
	if err != nil {
		g.markChecked(a.Name)
		reqctx.From(r.Context()).AddAction(a.Name)
		decided(r, err)
		return err
	}
	return allowWithoutPolicy(r, g, a, []Resource{res}, d, false)
}

// Given is what a request gives somebody of a grant.
type Given struct {
	// Actions are the actions it allows them.
	Actions []string
	// Beyond, unless empty, says which of them the grant does not hold.
	Beyond string
}

// checkGranted refuses what a grant on res allows when the caller's
// policies deny it or its session policies do not allow it, and giving
// what the caller does not hold or may not do when no policy allows it.
// It returns the decision that allowed r: the grant's, or the policy's
// when more was given than the grant alone allows.
func (g *Gate) checkGranted(r *http.Request, a actions.Action, res Resource, given Given) (audit.Decision, error) {
	byGrant := audit.Decision{Outcome: audit.OutcomeAllowed, By: audit.ByGrant}
	ctx := r.Context()
	o := serviceFrom(ctx)
	if o == nil {
		return byGrant, apierr.Internal(fmt.Errorf("authz: action %s checked outside a service", a.Name))
	}
	d, pd, err := g.besideGrant(ctx, o, a, res)
	if err != nil {
		return d, err
	}
	urn := g.urn(o, Scope{Region: reqctx.From(ctx).Region}, res)
	refuse := func(by, reason string, pd policy.Decision) (audit.Decision, error) {
		return byGrant, g.denyTags(ctx, o, a, []string{urn}, pd, by, reason, nil)
	}
	if d.Outcome == audit.OutcomeDenied {
		return refuse(d.By, d.Detail, pd)
	}
	allowed := d // by a policy, if by anything but the grant
	if u, ok := ParseURN(urn); !ok || u.Account != g.account {
		allowed = byGrant
	}
	if given.Beyond != "" {
		if allowed.By == audit.ByGrant {
			return refuse(audit.ByGrant, given.Beyond, policy.Decision{})
		}
		return allowed, nil
	}
	for _, name := range given.Actions {
		d, pd, err := g.besideGrant(ctx, o, actions.MustLookup(name), res)
		switch {
		case err != nil:
			return d, err
		case d.Outcome != audit.OutcomeDenied:
		case allowed.By == audit.ByGrant:
			return refuse(d.By, "the caller may not grant "+name+": "+d.Detail, pd)
		default:
			return allowed, nil
		}
	}
	return byGrant, nil
}

// besideGrant is what the caller's own policies say of a on a granted
// resource: denied, allowed by a policy, or left to the grant when none
// mentions it. They are the policies of the project the caller's account
// uses in the region: a grant works whatever project the path names.
func (g *Gate) besideGrant(ctx context.Context, o *ServiceOptions, a actions.Action, res Resource) (audit.Decision, policy.Decision, error) {
	out := audit.Decision{Outcome: audit.OutcomeAllowed, By: audit.ByAllPermissions}
	if g.principal.Admin && g.principal.Session == nil {
		out.By = audit.ByAdministrator
		return out, policy.Decision{}, nil
	}
	scope := Scope{Service: o.Name, Region: reqctx.From(ctx).Region, Global: o.Global}
	grants, err := g.grantsFor(ctx, scope)
	if err != nil {
		return out, policy.Decision{}, err
	}
	urns := []string{g.urn(o, scope, res)}
	req := policy.Request{Action: a.Name, Aliases: a.Aliases, Resources: urns, Keys: g.keys(grants.Keys)}
	if needRes, _ := needsTagKeys(grants.Sources, grants.Session); needRes {
		if err := g.resourceTags(ctx, o, a, actions.TagKeysOf(a.Name), []Resource{res}, urns, scope, &req); err != nil {
			return out, policy.Decision{}, err
		}
	}
	if !grants.All {
		d := policy.Evaluate(req, grants.Sources)
		switch {
		case d.Explicit:
			return audit.Decision{Outcome: audit.OutcomeDenied, By: audit.ByPolicy, Detail: d.Failure()}, d, nil
		case d.Allowed:
			out.By, out.Policy, out.Statement = audit.ByPolicy, d.Policy, d.Sid
		default:
			out.By = audit.ByGrant
		}
	}
	if len(grants.Session) > 0 {
		d := policy.Evaluate(req, grants.Session)
		if !d.Allowed {
			return audit.Decision{Outcome: audit.OutcomeDenied, By: audit.BySessionPolicy, Detail: "the session policy does not allow it: " + d.Failure()}, d, nil
		}
		if grants.All {
			out.By, out.Policy, out.Statement = audit.BySessionPolicy, d.Policy, d.Sid
		}
	}
	return out, policy.Decision{}, nil
}

// The audit event records every action a request was checked for and
// the decision, whether or not a gate exists: without one (-iam=accept)
// the action is recorded as not checked.

// decide records d as r's authorization decision. A denial already
// recorded stays (reqctx.Info.SetDecision).
func decide(r *http.Request, d audit.Decision) {
	reqctx.From(r.Context()).SetDecision(d)
}

// notChecked records that r would be checked for action, with no gate
// to check it.
func notChecked(r *http.Request, action string) {
	info := reqctx.From(r.Context())
	info.AddAction(action)
	info.SetDecision(audit.Decision{Outcome: audit.OutcomeNotChecked})
}

// Enforced reports whether r's caller is authorized at all, which is
// so under -iam=enforce.
func Enforced(r *http.Request) bool { return GateFrom(r.Context()) != nil }

// foreignProject reports whether scope is a project of an account other
// than the caller's. A project that resolves to no account is foreign
// too: a caller may act only within its own account's projects, so a
// project ID that is nobody's (an unowned or guessed ID) is refused, not
// silently treated as the caller's own.
func (g *Gate) foreignProject(scope Scope) bool {
	if scope.Global || scope.ProjectID == "" || g.projectOwner == nil {
		return false
	}
	owner, ok := g.projectOwner(scope.ProjectID, scope.Region)
	return !ok || owner != g.principal.AccountID
}

// ownProject refuses a request that needs no permission when its path
// names a project of another account. Such a request has no action, so the
// denial names its operation.
func (g *Gate) ownProject(r *http.Request) error {
	ctx := r.Context()
	project := chi.URLParam(r, "project_id")
	if project == "" {
		return nil
	}
	info := reqctx.From(ctx)
	o := serviceFrom(ctx)
	if o == nil {
		return apierr.Internal(fmt.Errorf("authz: project of %s checked outside a service", info.Operation()))
	}
	if !g.foreignProject(Scope{Service: o.Name, Region: info.Region, ProjectID: project, Global: o.Global}) {
		return nil
	}
	return g.deny(ctx, o, actions.Action{Name: info.Operation()}, nil, audit.ByForeignProject, "the project belongs to another account")
}

// deny logs a denial for a reason no policy decided (another account's
// project or resource, too many resources) and returns the service's
// error for it.
func (g *Gate) deny(ctx context.Context, o *ServiceOptions, a actions.Action, urns []string, by, reason string) error {
	return g.denyTags(ctx, o, a, urns, policy.Decision{}, by, reason, nil)
}

// denyTags is deny with what the decision saw of the request's tags.
func (g *Gate) denyTags(ctx context.Context, o *ServiceOptions, a actions.Action, urns []string, d policy.Decision, by, reason string, seen *SeenRequestTags) error {
	reqctx.From(ctx).SetDecision(audit.Decision{
		Outcome: audit.OutcomeDenied, By: by, Policy: d.Policy, Statement: d.Sid, Detail: reason,
	})
	denial := &Denial{Action: a.Name, Resources: urns, Decision: d, RequestTags: seen}
	if reason != d.Failure() {
		denial.Reason = reason
	}
	denial.Encoded = g.encode(denial)
	g.log.InfoContext(ctx, "permission denied",
		"action", a.Name, "resources", urns, "user", g.principal.UserName, "agency", g.principal.AgencyName, "reason", reason,
		"policy", d.Policy)
	err := o.Deny(denial)
	var e *apierr.Error
	if errors.As(err, &e) {
		return e.WithHint(denialHint)
	}
	return err
}

// denialHint points a denied caller at the explanation without giving it
// away: like Huawei, WeiStack tells only those allowed to decode it.
const denialHint = "permission denied: decode encoded_authorization_message with STS DecodeAuthorizationMessage, or find the denial in WeiStack's log (\"permission denied\")"

func (g *Gate) grantsFor(ctx context.Context, s Scope) (Grants, error) {
	g.mu.Lock()
	gr, ok := g.grants[s]
	g.mu.Unlock()
	if ok {
		return gr, nil
	}
	if g.provider == nil {
		return Grants{}, nil
	}
	gr, err := g.provider.Grants(ctx, g.principal, s)
	if err != nil {
		return Grants{}, err
	}
	g.mu.Lock()
	if g.grants == nil {
		g.grants = make(map[Scope]Grants, 1)
	}
	g.grants[s] = gr
	g.mu.Unlock()
	return gr, nil
}

// urn is a resource's name.
func (g *Gate) urn(o *ServiceOptions, s Scope, x Resource) string {
	if x.URN != "" {
		return x.URN
	}
	return BuildURN(*o, s.Region, g.account, x.Type, x.Path)
}

// BuildURN names a resource: service:region:account:type:path. The region
// is empty for a global service, and the account for one with NoAccount.
// The gate names what it checks with it. Whatever else names a resource
// for a rule must do so too, or a rule limited to that resource misses it.
func BuildURN(o ServiceOptions, region, account, typ, path string) string {
	if o.Global {
		region = ""
	}
	if o.NoAccount {
		account = ""
	}
	return strings.Join([]string{o.Name, region, account, typ, path}, ":")
}

// keys adds the request's own condition keys to the principal's.
func (g *Gate) keys(principal map[string][]string) map[string][]string {
	k := make(map[string][]string, len(principal)+3)
	for name, v := range principal {
		k[name] = v
	}
	k["g:currenttime"] = []string{g.now.UTC().Format(time.RFC3339)}
	k["g:mfapresent"] = []string{"false"}
	if g.sourceIP != "" {
		k["g:sourceip"] = []string{g.sourceIP}
	}
	return k
}

// RequestKeys returns the condition keys r itself supplies for the named
// action, with the tags it passes, for a policy that IAM evaluates apart
// from the caller's own, such as an agency's trust policy. It is nil when
// nothing is enforced.
func RequestKeys(r *http.Request, name string, tags []RequestTag) map[string][]string {
	g := GateFrom(r.Context())
	if g == nil {
		return nil
	}
	keys := g.keys(nil)
	requestTagKeys(actions.TagKeysOf(name), tags, keys)
	return keys
}

// explanation is a decoded authorization message. Its outer fields are
// those of Huawei's documented example (sts decode-authorization-message):
// context, user_profile and failure.
type explanation struct {
	Context struct {
		UserProfile struct {
			UserID    string `json:"user_id,omitempty"`
			UserName  string `json:"user_name,omitempty"`
			AccountID string `json:"domain_id,omitempty"`
			// AssumedAgency is an assumed agency's session URN.
			AssumedAgency string `json:"assumed_agency,omitempty"`
		} `json:"user_profile"`
		Action    string   `json:"action"`
		Resources []string `json:"resources,omitempty"`
		// RequestTags is the request's tags as the policy saw them, when
		// it reads them (#219).
		RequestTags *SeenRequestTags `json:"request_tags,omitempty"`
	} `json:"context"`
	Failure   string `json:"failure"`
	Policy    string `json:"policy,omitempty"`
	Statement string `json:"statement,omitempty"`
}

// encode seals the denial's explanation. Without a sealer, or on a
// sealing failure, the denial carries no message.
func (g *Gate) encode(d *Denial) string {
	if g.sealer == nil {
		return ""
	}
	var e explanation
	e.Context.UserProfile.UserID = g.principal.UserID
	e.Context.UserProfile.UserName = g.principal.UserName
	e.Context.UserProfile.AccountID = g.principal.AccountID
	if g.principal.Agency() {
		e.Context.UserProfile.AssumedAgency = g.principal.URN(identity.Account{ID: g.principal.AccountID})
	}
	e.Context.Action, e.Context.Resources, e.Context.RequestTags = d.Action, d.Resources, d.RequestTags
	e.Failure, e.Policy, e.Statement = d.Decision.Failure(), d.Decision.Policy, d.Decision.Sid
	if d.Reason != "" {
		e.Failure = d.Reason
	}
	plain, err := json.Marshal(e)
	if err != nil {
		return ""
	}
	sealed, err := g.sealer.Seal(string(plain), sealLabel)
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(sealed)
}

// Decode opens an encoded authorization message, as STS
// decode-authorization-message does. ok is false for a message this
// emulator did not issue.
func Decode(s Sealer, encoded string) (plain string, ok bool) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", false
	}
	plain, err = s.Open(raw, sealLabel)
	return plain, err == nil
}
