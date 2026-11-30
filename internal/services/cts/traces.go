package cts

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/httpx"
)

// ListTraces: the audit log's api and system events as CTS traces.

// Query rules (API reference, "Querying a Trace List").
const (
	defaultTraceLimit = 10
	maxTraceLimit     = 200
	// defaultSpan is the time range when from is not given: the hour
	// before to.
	defaultSpan = time.Hour
	// traceWindow is how far back CTS reaches; an older from is moved up
	// to it, not refused.
	traceWindow = 7 * 24 * time.Hour
)

// Trace types: CTS's trace_type of a trace, and the query's.
const (
	traceTypeAPI    = "ApiCall"
	traceTypeSystem = "SystemAction"
	traceTypeData   = "ObsAPI"

	queryTypeSystem = "system"
	queryTypeData   = "data"
)

// globalServices are the service types of WeiStack's global services
// (STS's traces are IAM's), shown in CentralRegion (D3).
var globalServices = map[string]bool{"IAM": true, "EPS": true}

// isDataEvent reports whether an event is an OBS data event (an object
// read or write), which only data trackers show. The OBS trace catalogue
// gives every data operation, and no management one, the resource type
// OBJECT.
func isDataEvent(e *audit.Event) bool {
	return e.Op.Service == "OBS" && e.Op.ResourceType == "OBJECT"
}

// traceView mirrors the SDK model Traces. Every field is optional, as
// Huawei's examples leave empty ones out; read_only is always given.
type traceView struct {
	ResourceID   string    `json:"resource_id,omitempty"`
	TraceName    string    `json:"trace_name,omitempty"`
	TraceRating  string    `json:"trace_rating,omitempty"`
	TraceType    string    `json:"trace_type,omitempty"`
	Request      string    `json:"request,omitempty"`
	Response     string    `json:"response,omitempty"`
	Code         string    `json:"code,omitempty"`
	APIVersion   string    `json:"api_version,omitempty"`
	RecordTime   int64     `json:"record_time"`
	TraceID      string    `json:"trace_id"`
	Time         int64     `json:"time"`
	User         *userView `json:"user,omitempty"`
	ServiceType  string    `json:"service_type,omitempty"`
	ResourceType string    `json:"resource_type,omitempty"`
	SourceIP     string    `json:"source_ip,omitempty"`
	ResourceName string    `json:"resource_name,omitempty"`
	RequestID    string    `json:"request_id,omitempty"`
	LocationInfo string    `json:"location_info,omitempty"`
	ReadOnly     bool      `json:"read_only"`
	OperationID  string    `json:"operation_id,omitempty"`
}

// userView mirrors the SDK model UserInfo.
type userView struct {
	ID                  string          `json:"id,omitempty"`
	Name                string          `json:"name,omitempty"`
	UserName            string          `json:"user_name,omitempty"`
	Domain              *domainView     `json:"domain,omitempty"`
	AccountID           string          `json:"account_id,omitempty"`
	AccessKeyID         string          `json:"access_key_id,omitempty"`
	PrincipalURN        string          `json:"principal_urn,omitempty"`
	PrincipalID         string          `json:"principal_id,omitempty"`
	PrincipalIsRootUser string          `json:"principal_is_root_user,omitempty"`
	Type                string          `json:"type,omitempty"`
	SessionContext      *sessionContext `json:"session_context,omitempty"`
}

type domainView struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

type sessionContext struct {
	Attributes sessionAttributes `json:"attributes"`
}

type sessionAttributes struct {
	CreatedAt        string `json:"created_at,omitempty"`
	MFAAuthenticated string `json:"mfa_authenticated"`
}

type tracesResponse struct {
	Traces   []traceView `json:"traces"`
	MetaData metaData    `json:"meta_data"`
}

// metaData mirrors the SDK model MetaData: count is this page's, and
// marker is left out on the last page.
type metaData struct {
	Count  int    `json:"count"`
	Marker string `json:"marker,omitempty"`
}

// apiVersionRE matches an API path's version segment: "v3", "v2.0".
var apiVersionRE = regexp.MustCompile(`^v\d+(\.\d+)?$`)

// toTrace is an event as a CTS trace.
func (s *Service) toTrace(e *audit.Event) traceView {
	v := traceView{
		TraceID:      s.ids.id(e.Seq),
		TraceName:    e.Op.TraceName,
		TraceRating:  e.Result.Rating,
		Request:      e.Request,
		Response:     e.Response,
		RecordTime:   e.Recorded.UnixMilli(),
		Time:         e.Time.UnixMilli(),
		ServiceType:  e.Op.Service,
		ResourceType: e.Op.ResourceType,
		ResourceID:   e.Op.ResourceID,
		ResourceName: e.Op.ResourceName,
		ReadOnly:     e.Op.ReadOnly,
	}
	if e.Kind == audit.KindSystem {
		// No user and no source address: the system acted. The request
		// the change follows from is its request ID.
		v.TraceType, v.RequestID = traceTypeSystem, e.Links.Origin
		return v
	}
	v.TraceType = traceTypeAPI
	if isDataEvent(e) {
		v.TraceType = traceTypeData
	}
	v.OperationID = e.Op.Operation
	v.RequestID = e.Links.RequestID
	v.SourceIP = e.Actor.SourceIP
	v.User = userOf(e)
	if e.Result.Status != 0 {
		v.Code = strconv.Itoa(e.Result.Status)
	}
	if e.Result.Status >= http.StatusBadRequest {
		v.LocationInfo = e.Result.Code
	}
	if seg, _, _ := strings.Cut(strings.TrimPrefix(e.Op.Route, "/"), "/"); apiVersionRE.MatchString(seg) {
		v.APIVersion = seg
	}
	return v
}

// userOf is an API event's actor as CTS's user object, or nil when the
// request named nobody.
func userOf(e *audit.Event) *userView {
	a := e.Actor
	if a.Type == "" || (a.Type == audit.ActorAnonymous && a.AccessKeyID == "") {
		return nil
	}
	u := &userView{AccessKeyID: a.AccessKeyID, PrincipalURN: a.PrincipalURN, PrincipalID: a.PrincipalID, Type: "User"}
	if e.AccountID != "" {
		u.AccountID = e.AccountID
		u.Domain = &domainView{ID: e.AccountID, Name: a.AccountName}
	}
	switch a.Type {
	case audit.ActorAssumedAgency:
		u.Type = audit.ActorAssumedAgency
		u.Name = a.AccountName + "/" + a.AgencyName
		u.PrincipalIsRootUser = "false"
	case audit.ActorRoot, audit.ActorAdministrator:
		// The administrator's key stands for the account's root user.
		u.ID, u.Name, u.UserName = a.UserID, a.UserName, a.UserName
		u.PrincipalIsRootUser = "true"
	default:
		u.ID, u.Name, u.UserName = a.UserID, a.UserName, a.UserName
		if a.PrincipalURN != "" {
			u.PrincipalIsRootUser = "false"
		}
	}
	if a.Temporary {
		attrs := sessionAttributes{MFAAuthenticated: strconv.FormatBool(a.MFA)}
		if !a.SessionCreated.IsZero() {
			attrs.CreatedAt = strconv.FormatInt(a.SessionCreated.UnixMilli(), 10)
		}
		u.SessionContext = &sessionContext{Attributes: attrs}
	}
	return u
}

// userName is the name the user filter and ListUserResources match: the
// user object's name.
func userName(e *audit.Event) string {
	if e.Kind != audit.KindAPI {
		return ""
	}
	if u := userOf(e); u != nil {
		return u.Name
	}
	return ""
}

// scope decides which events a tenant's CTS shows.
type scope struct {
	tenant  tenant
	account string // the account the request acts for
	primary string // the account of events that name none
	cfg     configuration
}

func (s *Service) scopeOf(ctx context.Context, t tenant) (scope, error) {
	cfg, err := s.configuration(ctx, t)
	if err != nil {
		return scope{}, err
	}
	return scope{tenant: t, account: s.accountID(ctx), primary: s.accounts.Account().ID, cfg: cfg}, nil
}

// shows reports whether the tenant's management trace list shows e: an
// api or system event with a trace name, of this region and project (a
// global service's in the central region, or with is_sync_global_trace),
// not a data event, and a read only when the configuration asks for it.
func (sc *scope) shows(e *audit.Event) bool {
	if (e.Kind != audit.KindAPI && e.Kind != audit.KindSystem) || e.Op.TraceName == "" || isDataEvent(e) {
		return false
	}
	if !sc.owns(e) {
		return false
	}
	if e.Op.ReadOnly && !sc.cfg.showsRead(e.Op.Service) {
		return false
	}
	return sc.trackerShows(e)
}

// owns reports whether e belongs to the tenant: same region and project,
// or with no project (OBS, which has none in its paths) the same account;
// a global service's event belongs to its account in the central region.
func (sc *scope) owns(e *audit.Event) bool {
	account := e.AccountID
	if account == "" {
		account = sc.primary
	}
	if globalServices[e.Op.Service] {
		return account == sc.account && (sc.tenant.Region == CentralRegion || sc.cfg.IsSyncGlobalTrace)
	}
	if e.Region != sc.tenant.Region {
		return false
	}
	return e.ProjectID == sc.tenant.ProjectID || (e.ProjectID == "" && account == sc.account)
}

// trackerShows reports whether the system tracker showed e when it was
// recorded. The system tracker exists from the start, enabled (D4); the
// tracker APIs, which can disable or delete it, are not served yet, so
// it shows every event.
func (*scope) trackerShows(*audit.Event) bool { return true }

// traceQuery is ListTraces's query.
type traceQuery struct {
	traceType   string
	trackerName string
	since       time.Time // inclusive
	until       time.Time // exclusive
	floor       time.Time // the oldest time CTS reaches
	limit       int
	before      uint64 // from next: only events before this sequence
	traceID     string

	serviceType, user, resourceID, resourceName, resourceType string
	traceName, traceRating, accessKeyID, enterpriseProjectID  string
}

// parseTraceQuery reads ListTraces's query string.
func (s *Service) parseTraceQuery(r *http.Request) (traceQuery, error) {
	q := r.URL.Query()
	now := s.now()
	tq := traceQuery{
		traceType: q.Get("trace_type"), trackerName: q.Get("tracker_name"), limit: defaultTraceLimit,
		traceID: q.Get("trace_id"), serviceType: q.Get("service_type"), user: q.Get("user"),
		resourceID: q.Get("resource_id"), resourceName: q.Get("resource_name"), resourceType: q.Get("resource_type"),
		traceName: q.Get("trace_name"), traceRating: q.Get("trace_rating"), accessKeyID: q.Get("access_key_id"),
		enterpriseProjectID: q.Get("enterprise_project_id"),
	}
	switch tq.traceType {
	case "":
		tq.traceType = queryTypeSystem
	case queryTypeSystem, queryTypeData:
	default:
		return tq, invalid("trace_type is system or data")
	}
	switch tq.traceRating {
	case "", audit.RatingNormal, audit.RatingWarning, audit.RatingIncident:
	default:
		return tq, invalid("trace_rating is normal, warning or incident")
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxTraceLimit {
			return tq, invalid("limit is a number from 1 to " + strconv.Itoa(maxTraceLimit))
		}
		tq.limit = n
	}
	// Without to, the range runs to now, inclusive; without from, it
	// starts an hour before to.
	to, err := millisParam(q.Get("to"), time.Time{})
	if err != nil {
		return tq, invalid("to is a UTC time in milliseconds, such as 1479095278000")
	}
	end := to
	if end.IsZero() {
		end = now
	}
	from, err := millisParam(q.Get("from"), end.Add(-defaultSpan))
	if err != nil {
		return tq, invalid("from is a UTC time in milliseconds, such as 1478490478000")
	}
	tq.floor = now.Add(-traceWindow)
	if from.Before(tq.floor) {
		from = tq.floor
	}
	// from and to are both exclusive, in milliseconds.
	tq.since, tq.until = from.Add(time.Millisecond), to
	if v := q.Get("next"); v != "" {
		seq, ok := s.ids.seq(v)
		if !ok {
			return tq, invalid("next is the marker of the previous page")
		}
		tq.before = seq
	}
	return tq, nil
}

// millisParam parses a time in milliseconds since the epoch, or returns
// def when v is empty.
func millisParam(v string, def time.Time) (time.Time, error) {
	if v == "" {
		return def, nil
	}
	ms, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return time.Time{}, err
	}
	return time.UnixMilli(ms), nil
}

// matches applies the query's filters, which are exact and
// case-sensitive, to a management trace.
func (tq *traceQuery) matches(e *audit.Event) bool {
	switch {
	case tq.serviceType != "" && e.Op.Service != tq.serviceType,
		tq.resourceType != "" && e.Op.ResourceType != tq.resourceType,
		tq.resourceID != "" && e.Op.ResourceID != tq.resourceID,
		tq.resourceName != "" && e.Op.ResourceName != tq.resourceName,
		tq.traceName != "" && e.Op.TraceName != tq.traceName,
		tq.traceRating != "" && e.Result.Rating != tq.traceRating,
		tq.accessKeyID != "" && (e.Kind != audit.KindAPI || e.Actor.AccessKeyID != tq.accessKeyID),
		tq.user != "" && userName(e) != tq.user:
		return false
	}
	// Every WeiStack resource is in the default enterprise project, "0".
	return tq.enterpriseProjectID == "" || tq.enterpriseProjectID == "0"
}

// handleListTraces is GET /v3/{project_id}/traces.
func (s *Service) handleListTraces(w http.ResponseWriter, r *http.Request, t tenant) error {
	ctx := r.Context()
	tq, err := s.parseTraceQuery(r)
	if err != nil {
		return err
	}
	sc, err := s.scopeOf(ctx, t)
	if err != nil {
		return readFailed(err)
	}
	var (
		events []audit.Event
		more   bool
	)
	switch {
	case tq.traceType == queryTypeData:
		events, more, err = s.dataTraces(ctx, &sc, &tq)
	case tq.traceID != "":
		// A trace ID ignores every other filter; one that names no trace
		// finds nothing, as the Terraform data source expects.
		if seq, ok := s.ids.seq(tq.traceID); ok {
			f := audit.Filter{Kinds: []string{audit.KindAPI, audit.KindSystem}, Since: tq.floor, Before: seq + 1, Limit: 1}
			events, _, err = s.trail.Select(ctx, f, func(e *audit.Event) bool { return e.Seq == seq && sc.shows(e) })
		}
	default:
		f := audit.Filter{
			Kinds: []string{audit.KindAPI, audit.KindSystem},
			Since: tq.since, Until: tq.until, Before: tq.before, Limit: tq.limit,
		}
		events, more, err = s.trail.Select(ctx, f, func(e *audit.Event) bool { return sc.shows(e) && tq.matches(e) })
	}
	if err != nil {
		return readFailed(err)
	}
	out := tracesResponse{Traces: make([]traceView, 0, len(events)), MetaData: metaData{Count: len(events)}}
	for i := range events {
		out.Traces = append(out.Traces, s.toTrace(&events[i]))
	}
	if more && len(out.Traces) > 0 {
		out.MetaData.Marker = out.Traces[len(out.Traces)-1].TraceID
	}
	return httpx.WriteJSON(w, http.StatusOK, out)
}

// dataTraces answers trace_type=data: the OBS data events of the named
// data tracker's bucket, recorded while the tracker existed. Data
// trackers are not served yet, so no tracker exists and the list is
// empty.
func (s *Service) dataTraces(context.Context, *scope, *traceQuery) ([]audit.Event, bool, error) {
	return nil, false, nil
}

// traceIDs makes CTS trace IDs from event sequence numbers: UUIDs (RFC
// 9562 version 8) whose first half is a namespace derived from the data
// directory's vault key, and whose second half is the sequence number.
// An event's ID is the same on every read, differs between data
// directories, and leads back to the event without a lookup table.
type traceIDs struct {
	ns [8]byte
}

func newTraceIDs(v Deriver) traceIDs {
	var t traceIDs
	copy(t.ns[:], v.Derive("weistack:cts:trace-id"))
	t.ns[6] = t.ns[6]&0x0f | 0x80 // version 8
	return t
}

// variant marks the RFC 9562 variant in the top two bits of byte 8,
// which sequence numbers (below 2^62) never use.
const (
	variantBits = 0x80
	seqMask     = 1<<62 - 1
)

func (t traceIDs) id(seq uint64) string {
	var b [16]byte
	copy(b[:8], t.ns[:])
	binary.BigEndian.PutUint64(b[8:], seq&seqMask)
	b[8] |= variantBits
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// seq returns the sequence number a trace ID of this data directory
// names.
func (t traceIDs) seq(id string) (uint64, bool) {
	if len(id) != 36 || id[8] != '-' || id[13] != '-' || id[18] != '-' || id[23] != '-' {
		return 0, false
	}
	b, err := hex.DecodeString(strings.ReplaceAll(strings.ToLower(id), "-", ""))
	if err != nil || len(b) != 16 || [8]byte(b[:8]) != t.ns || b[8]&0xc0 != variantBits {
		return 0, false
	}
	seq := binary.BigEndian.Uint64(b[8:]) & seqMask
	return seq, seq != 0
}
