package cts

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/audit"
)

func TestListTracesShape(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.record(t, e.vpcEvent("web"))
	e.expect(t, "list_traces", http.MethodGet, "/v3/{project}/traces?trace_type=system", "")

	// A denied request: the error code locates the fault.
	denied := e.vpcEvent("denied")
	denied.Result = audit.Result{Status: http.StatusForbidden, Code: "VPC.0003"}
	e.record(t, denied)
	p := e.traces(t, url.Values{"limit": {"1"}})
	tr := p.Traces[0]
	if tr["code"] != "403" || tr["trace_rating"] != audit.RatingWarning || tr["location_info"] != "VPC.0003" {
		t.Errorf("denied trace = %v", tr)
	}
}

// A request CTS serves is traced and shown with its catalogue name; the
// reads it serves are hidden until the configuration asks for them (D2).
func TestListTracesShowsRequestsAndReadsByConfiguration(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.expect(t, "update_configuration", http.MethodPut, "/v3/{project}/configuration",
		`{"is_sync_global_trace":false,"is_support_read_only":false,"support_read_only_services":["ECS"]}`)
	e.expect(t, "show_configuration", http.MethodGet, "/v3/{project}/configuration", "")

	p := e.traces(t, nil)
	if got := p.names(); !slices.Equal(got, []string{"updateConfiguration"}) {
		t.Fatalf("traces = %v, want only updateConfiguration (reads hidden)", got)
	}
	tr := p.Traces[0]
	if tr["service_type"] != "CTS" || tr["resource_type"] != "configuration" || tr["operation_id"] != "UpdateConfiguration" ||
		tr["trace_type"] != "ApiCall" || tr["code"] != "204" || tr["api_version"] != "v3" || tr["read_only"] != false {
		t.Errorf("updateConfiguration trace = %v", tr)
	}
	if req, _ := tr["request"].(string); req == "" {
		t.Error("the trace keeps no request body")
	}

	// Reads of the services listed are shown; CTS's own once listed.
	e.call(t, http.MethodPut, "/v3/{project}/configuration",
		`{"is_sync_global_trace":false,"is_support_read_only":false,"support_read_only_services":["CTS"]}`)
	names := e.traces(t, url.Values{"limit": {"200"}}).names()
	for _, want := range []string{"showConfiguration", "listTraces"} {
		if !slices.Contains(names, want) {
			t.Errorf("with CTS's reads on, traces = %v, want %s", names, want)
		}
	}
	// And every service's with is_support_read_only.
	e.call(t, http.MethodPut, "/v3/{project}/configuration", `{"is_sync_global_trace":false,"is_support_read_only":true}`)
	read := e.vpcEvent("read")
	read.Op.Operation, read.Op.TraceName, read.Op.ReadOnly = "ListVpcs", "listVpcs", true
	e.record(t, read)
	if p := e.traces(t, url.Values{"service_type": {"VPC"}}); !slices.Equal(p.names(), []string{"listVpcs"}) || p.Traces[0]["read_only"] != true {
		t.Errorf("VPC reads = %v", p.Traces)
	}
}

func TestListTracesSystemActions(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.engine.Schedule(lifecycleTask(e, "srv-1", "req-origin"))
	e.clock.Advance(testDelay + time.Second)
	deadline := time.Now().Add(5 * time.Second)
	var p tracesPage
	for time.Now().Before(deadline) {
		if err := e.log.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		if p = e.traces(t, nil); len(p.Traces) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(p.Traces) != 1 {
		t.Fatalf("traces = %v, want the server's build", p.Traces)
	}
	tr := p.Traces[0]
	if tr["trace_type"] != "SystemAction" || tr["trace_name"] != "buildServer" || tr["service_type"] != "ECS" ||
		tr["resource_id"] != "srv-1" || tr["request_id"] != "req-origin" || tr["user"] != nil || tr["source_ip"] != nil {
		t.Errorf("system trace = %v", tr)
	}
}

// Global services' traces show in the central region, and elsewhere
// only with is_sync_global_trace (D3).
func TestListTracesGlobalServicesInCentralRegion(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	iam := e.vpcEvent("")
	iam.Region, iam.ProjectID = "", ""
	iam.Op = audit.Op{Service: "IAM", Operation: "CreateUser", TraceName: "createUser", ResourceType: "user", ResourceName: "bob"}
	e.record(t, iam)
	regional := e.vpcEvent("elsewhere")
	regional.Region = otherRegion
	e.record(t, regional)

	if got := e.traces(t, nil).names(); !slices.Equal(got, []string{"createUser"}) {
		t.Errorf("central region = %v, want createUser only", got)
	}
	if got := e.tracesIn(t, otherRegion, nil).names(); !slices.Equal(got, []string{"createVpc"}) {
		t.Errorf("other region = %v, want its own createVpc only", got)
	}
	e.callIn(t, otherRegion, http.MethodPut, "/v3/{project}/configuration", `{"is_sync_global_trace":true,"is_support_read_only":false}`)
	if got := e.tracesIn(t, otherRegion, url.Values{"service_type": {"IAM"}}).names(); !slices.Equal(got, []string{"createUser"}) {
		t.Errorf("other region with sync = %v, want createUser", got)
	}
	// Another account's never.
	foreign := iam
	foreign.AccountID = "f0000000000000000000000000000000"
	foreign.Op.ResourceName = "mallory"
	e.record(t, foreign)
	if got := e.traces(t, url.Values{"resource_name": {"mallory"}}).names(); len(got) != 0 {
		t.Errorf("another account's IAM trace shown: %v", got)
	}
	// Nor another project's.
	other := e.vpcEvent("theirs")
	other.ProjectID = "fedcba9876543210fedcba9876543210"
	e.record(t, other)
	if got := e.traces(t, url.Values{"resource_name": {"theirs"}}).names(); len(got) != 0 {
		t.Errorf("another project's trace shown: %v", got)
	}
}

func TestListTracesFiltersAndPaging(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	const n = 7
	for i := range n {
		ev := e.vpcEvent("vpc" + strconv.Itoa(i))
		if i%2 == 1 {
			ev.Actor.UserName, ev.Actor.AccessKeyID = "bob", "AKBOB"
			ev.Result.Status = http.StatusInternalServerError
		}
		e.record(t, ev)
		e.clock.Advance(time.Second)
	}

	// Newest first, limit per page, no marker on the last page.
	const limit = 3
	var all []string
	next := ""
	for pages := 0; ; pages++ {
		if pages > n {
			t.Fatal("the pager does not end")
		}
		q := url.Values{"limit": {strconv.Itoa(limit)}}
		if next != "" {
			q.Set("next", next)
		}
		p := e.traces(t, q)
		if len(p.Traces) > limit {
			t.Fatalf("%d traces for limit %d", len(p.Traces), limit)
		}
		for _, tr := range p.Traces {
			all = append(all, tr["resource_name"].(string))
		}
		if next = p.MetaData.Marker; next == "" {
			break
		}
		if next != p.Traces[len(p.Traces)-1]["trace_id"] {
			t.Errorf("marker %q is not the last trace's ID", next)
		}
	}
	want := make([]string, 0, n)
	for i := n - 1; i >= 0; i-- {
		want = append(want, "vpc"+strconv.Itoa(i))
	}
	if !slices.Equal(all, want) {
		t.Errorf("paged = %v, want %v", all, want)
	}

	for name, c := range map[string]struct {
		q    url.Values
		want int
	}{
		"user":          {url.Values{"user": {"bob"}}, n / 2},
		"user is exact": {url.Values{"user": {"Bob"}}, 0},
		"access key":    {url.Values{"access_key_id": {"AKALICE"}}, n - n/2},
		"rating":        {url.Values{"trace_rating": {"incident"}}, n / 2},
		"resource id":   {url.Values{"resource_id": {"vpc-vpc3"}}, 1},
		"resource type": {url.Values{"resource_type": {"vpc"}}, n},
		"trace name":    {url.Values{"trace_name": {"createVpc"}, "service_type": {"VPC"}}, n},
		"other service": {url.Values{"service_type": {"ECS"}}, 0},
		"default EP":    {url.Values{"enterprise_project_id": {"0"}}, n},
		"other EP":      {url.Values{"enterprise_project_id": {"ep-1"}}, 0},
	} {
		q := c.q
		q.Set("limit", "200")
		if got := len(e.traces(t, q).Traces); got != c.want {
			t.Errorf("%s: %d traces, want %d", name, got, c.want)
		}
	}

	// A trace ID finds its trace whatever the other filters; an unknown
	// one finds nothing.
	first := e.traces(t, nil).Traces[0]
	id := first["trace_id"].(string)
	p := e.traces(t, url.Values{"trace_id": {id}, "service_type": {"ECS"}, "from": {"0"}, "to": {"1"}})
	if len(p.Traces) != 1 || p.Traces[0]["trace_id"] != id {
		t.Errorf("by trace_id = %v", p.Traces)
	}
	if again := e.traces(t, url.Values{"trace_id": {id}}); again.Traces[0]["trace_id"] != id {
		t.Error("the trace ID is not stable")
	}
	for _, unknown := range []string{"9650eb5a-f57c-11ef-8503-ef3069828c92", "nope"} {
		if p := e.traces(t, url.Values{"trace_id": {unknown}}); len(p.Traces) != 0 {
			t.Errorf("trace_id %s = %v", unknown, p.Traces)
		}
	}
}

func TestListTracesTimeRange(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	old := e.vpcEvent("old")
	old.Time = e.clock.Now()
	e.record(t, old)
	e.clock.Advance(2 * time.Hour)
	e.record(t, e.vpcEvent("new"))

	ms := func(t time.Time) string { return strconv.FormatInt(t.UnixMilli(), 10) }
	if got := e.traces(t, nil); len(got.Traces) != 1 || got.Traces[0]["resource_name"] != "new" {
		t.Errorf("default (last hour) = %v", got.names())
	}
	if got := e.traces(t, url.Values{"from": {ms(old.Time.Add(-time.Millisecond))}}); len(got.Traces) != 2 {
		t.Errorf("from before both = %d traces", len(got.Traces))
	}
	// from and to are exclusive.
	if got := e.traces(t, url.Values{"from": {ms(old.Time)}, "to": {ms(e.clock.Now().Add(time.Hour))}}); len(got.Traces) != 1 {
		t.Errorf("from at the old event = %d traces, want 1", len(got.Traces))
	}
	if got := e.traces(t, url.Values{"from": {"0"}, "to": {ms(e.clock.Now())}}); len(got.Traces) != 1 {
		t.Errorf("to at the new event = %d traces, want 1", len(got.Traces))
	}
	// CTS reaches back 7 days: an older from is moved up, not refused.
	e.clock.Advance(traceWindow - time.Minute)
	if got := e.traces(t, url.Values{"from": {"0"}}); len(got.Traces) != 1 || got.Traces[0]["resource_name"] != "new" {
		t.Errorf("after 7 days = %v", got.names())
	}
}

func TestListTracesErrors(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for name, q := range map[string]string{
		"limit_zero":     "limit=0",
		"limit_over":     "limit=" + strconv.Itoa(maxTraceLimit+1),
		"limit_text":     "limit=ten",
		"from_text":      "from=yesterday",
		"to_text":        "to=now",
		"bad_trace_type": "trace_type=api",
		"bad_rating":     "trace_rating=fine",
		"bad_next":       "next=nope",
	} {
		t.Run(name, func(t *testing.T) {
			e.expect(t, "list_traces_invalid", http.MethodGet, "/v3/{project}/traces?"+q, "")
		})
	}
	// The largest limit is accepted.
	e.traces(t, url.Values{"limit": {strconv.Itoa(maxTraceLimit)}})
}

// trace_type=data shows only a data tracker's events; there are no data
// trackers yet, so the list is empty, and management lists never show
// OBS data events.
func TestListTracesDataEvents(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	put := e.vpcEvent("")
	put.Op = audit.Op{Service: "OBS", Operation: "PutObject", TraceName: "PUT.OBJECT", ResourceType: "OBJECT",
		ResourceID: "bucket:key", ResourceName: "bucket:key"}
	e.record(t, put)
	if p := e.traces(t, url.Values{"from": {"0"}}); len(p.Traces) != 0 {
		t.Errorf("system traces show a data event: %v", p.Traces)
	}
	if p := e.traces(t, url.Values{"trace_type": {"data"}, "tracker_name": {"tracker"}, "from": {"0"}}); len(p.Traces) != 0 {
		t.Errorf("data traces with no data tracker = %v", p.Traces)
	}
}

func TestUserObject(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	agency := e.vpcEvent("agent")
	agency.Actor = audit.Actor{Type: audit.ActorAssumedAgency, AccountName: e.acct.Name, AgencyName: "ops", SessionName: "bot",
		PrincipalID: "agency-1:bot", PrincipalURN: "sts::" + e.acct.ID + ":assumed-agency:ops/bot",
		AccessKeyID: "HSTAKEY", Temporary: true, SessionCreated: testEpoch.Add(-time.Minute)}
	e.record(t, agency)
	u := e.traces(t, nil).Traces[0]["user"].(map[string]any)
	attrs := u["session_context"].(map[string]any)["attributes"].(map[string]any)
	if u["type"] != "AssumedAgency" || u["name"] != e.acct.Name+"/ops" || u["principal_id"] != "agency-1:bot" ||
		u["principal_is_root_user"] != "false" || u["access_key_id"] != "HSTAKEY" ||
		attrs["created_at"] != strconv.FormatInt(testEpoch.Add(-time.Minute).UnixMilli(), 10) || attrs["mfa_authenticated"] != "false" {
		t.Errorf("agency user = %v", u)
	}
	if got := e.traces(t, url.Values{"user": {e.acct.Name + "/ops"}}); len(got.Traces) != 1 {
		t.Error("the user filter does not match the agency's name")
	}

	root := e.vpcEvent("root")
	root.Actor = audit.Actor{Type: audit.ActorRoot, UserID: e.acct.RootUserID(), UserName: e.acct.Name, AccountName: e.acct.Name,
		PrincipalURN: e.acct.UserURN(e.acct.Name), PrincipalID: e.acct.RootUserID()}
	e.record(t, root)
	if u := e.traces(t, nil).Traces[0]["user"].(map[string]any); u["type"] != "User" || u["principal_is_root_user"] != "true" {
		t.Errorf("root user = %v", u)
	}
	anon := e.vpcEvent("anon")
	anon.Actor = audit.Actor{Type: audit.ActorAnonymous, SourceIP: "192.0.2.9"}
	e.record(t, anon)
	if tr := e.traces(t, nil).Traces[0]; tr["user"] != nil {
		t.Errorf("anonymous user = %v", tr["user"])
	}
}

func TestTraceIDs(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	other := newEnv(t)
	for _, seq := range []uint64{1, 2, 1 << 40, seqMask} {
		id := e.svc.ids.id(seq)
		if got, ok := e.svc.ids.seq(id); !ok || got != seq {
			t.Errorf("seq(id(%d)) = %d, %v", seq, got, ok)
		}
		if id[14] != '8' || !slices.Contains([]byte("89ab"), id[19]) {
			t.Errorf("id %s is not a version 8 UUID", id)
		}
		if _, ok := other.svc.ids.seq(id); ok {
			t.Errorf("another data directory reads %s", id)
		}
	}
	if _, ok := e.svc.ids.seq(e.svc.ids.id(0)); ok {
		t.Error("sequence 0 is no event")
	}
}

// Under -iam=enforce a principal without cts:trace:list is refused with
// CTS's documented 403 CTS.0013.
func TestEnforceDenial(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	r := chi.NewRouter()
	e.svc.Routes(r)
	for _, path := range []string{"/v3/{project}/traces", "/v3/{project}/operations", "/v3/{project}/user-resources", "/v3/" + "acct/resources"} {
		status, out := denyCall(t, e, r, http.MethodGet, path)
		if status != http.StatusForbidden {
			t.Fatalf("GET %s = %d %s", path, status, out)
		}
		assertDenied(t, out)
	}
	// The configuration needs no permission, as documented.
	if status, out := denyCall(t, e, r, http.MethodGet, "/v3/{project}/configuration"); status != http.StatusOK {
		t.Errorf("configuration = %d %s", status, out)
	}
}
