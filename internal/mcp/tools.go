package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Bounds on wait_for, in seconds.
const (
	defaultWait     = 120
	maxWait         = 600
	defaultInterval = 3
	maxInterval     = 60
)

// Bounds on my_activity.
const (
	defaultActivity = 20
	// maxActivity is CTS's own bound on a ListTraces page.
	maxActivity = 200
	// defaultSince and maxSince are in minutes: an hour, and the seven
	// days CTS keeps traces for.
	defaultSince = 60
	maxSince     = 7 * 24 * 60
)

// addMoreTools adds wait_for, my_activity and quota_status, which read.
func (s *Server) addMoreTools(srv *mcp.Server, reads *mcp.ToolAnnotations) {
	mcp.AddTool(srv, &mcp.Tool{
		Name: ToolWaitFor,
		Description: "Wait for a resource to reach a state, by calling one operation that reads it until a field of its response has one of the given values, or until it is gone (404). " +
			"field is a dot path into the response body, such as server.status or servers.0.status. Returns whether it got there, the value, and the last response.",
		Annotations: reads,
		InputSchema: waitSchema,
	}, s.waitFor)
	mcp.AddTool(srv, &mcp.Tool{
		Name: ToolActivity,
		Description: "What this agent did: its calls as WeiStack's Cloud Trace Service (CTS) recorded them, newest first, with each one's service, trace name, resource, result code and rating. " +
			"When next is given in the result, ask again with it for older calls.",
		Annotations: reads,
		InputSchema: activitySchema,
	}, s.myActivity)
	mcp.AddTool(srv, &mcp.Tool{
		Name:        ToolExplain,
		Description: "Why a call was refused: decodes the encoded_authorization_message of a 403 response with STS, into the action, resources and principal, and the reason (no policy allowed it, or one denied it).",
		Annotations: reads,
		InputSchema: explainSchema,
	}, s.explainDenial)
	mcp.AddTool(srv, &mcp.Tool{
		Name:        ToolQuotas,
		Description: "The project's quotas and how much of each is used, from each service's quota operation. A service whose quota this agent may not read shows its status and error.",
		Annotations: reads,
	}, s.quotaStatus)
}

// WaitIn is wait_for's arguments.
type WaitIn struct {
	Service         string            `json:"service" jsonschema:"the operation's service, such as ecs"`
	Operation       string            `json:"operation" jsonschema:"an operation that reads the resource, such as ShowServer"`
	Path            string            `json:"path,omitempty" jsonschema:"the operation's path, only when the describe tool lists several for it"`
	PathParams      map[string]string `json:"path_params,omitempty" jsonschema:"the values of the path's {parameters}"`
	Query           map[string]any    `json:"query,omitempty" jsonschema:"query string parameters"`
	Field           string            `json:"field,omitempty" jsonschema:"a dot path into the response body, such as server.status; needed unless gone is true"`
	Values          []string          `json:"values,omitempty" jsonschema:"stop when field has one of these values, such as ACTIVE; without values, stop when field has any value"`
	FailValues      []string          `json:"fail_values,omitempty" jsonschema:"stop, as failed, when field has one of these values, such as ERROR"`
	Gone            bool              `json:"gone,omitempty" jsonschema:"wait until the operation answers 404, for a resource being deleted"`
	TimeoutSeconds  int               `json:"timeout_seconds,omitempty" jsonschema:"give up after this many seconds, 1 to 600 (default 120)"`
	IntervalSeconds int               `json:"interval_seconds,omitempty" jsonschema:"seconds between calls, 1 to 60 (default 3)"`
}

var waitSchema = func() *jsonschema.Schema {
	sc, err := jsonschema.For[WaitIn](nil)
	if err != nil {
		panic(err)
	}
	one, wait, every := float64(1), float64(maxWait), float64(maxInterval)
	sc.Properties["timeout_seconds"].Minimum, sc.Properties["timeout_seconds"].Maximum = &one, &wait
	sc.Properties["interval_seconds"].Minimum, sc.Properties["interval_seconds"].Maximum = &one, &every
	return sc
}()

// WaitOut is wait_for's result.
type WaitOut struct {
	// Done is true when the resource got there: field has one of the
	// values, or it is gone.
	Done bool `json:"done"`
	// Failed is true when field has one of fail_values.
	Failed   bool `json:"failed,omitempty"`
	TimedOut bool `json:"timed_out,omitempty"`
	// Value is field's last value.
	Value   any     `json:"value,omitempty"`
	Calls   int     `json:"calls"`
	Seconds float64 `json:"seconds"`
	// Last is the last call's result.
	Last CallOut `json:"last"`
}

func (s *Server) waitFor(ctx context.Context, req *mcp.CallToolRequest, in WaitIn) (*mcp.CallToolResult, WaitOut, error) {
	op, err := s.pick(in.Service, in.Operation, in.Path)
	if err != nil {
		return nil, WaitOut{}, err
	}
	if !op.ReadOnly {
		return nil, WaitOut{}, fmt.Errorf("%s writes: %s calls only operations that read", op.Operation, ToolWaitFor)
	}
	if in.Field == "" && !in.Gone {
		return nil, WaitOut{}, fmt.Errorf("give field (with values), or gone")
	}
	timeout := bounded(in.TimeoutSeconds, defaultWait, maxWait)
	every := time.Duration(bounded(in.IntervalSeconds, defaultInterval, maxInterval)) * time.Second
	start := time.Now()
	deadline := start.Add(time.Duration(timeout) * time.Second)
	var out WaitOut
	for {
		last, err := s.send(ctx, req, op, in.PathParams, in.Query, nil, "")
		if err != nil {
			return nil, WaitOut{}, err
		}
		out.Calls++
		out.Last = last
		out.Seconds = time.Since(start).Round(time.Millisecond).Seconds()
		switch {
		case in.Gone && last.Status == http.StatusNotFound:
			out.Done = true
			return nil, out, nil
		case last.Status >= http.StatusBadRequest:
			// The call itself failed: waiting longer will not help.
			return errorResult(out)
		case in.Field != "":
			v, ok := lookup(last.Body, in.Field)
			if !ok {
				break
			}
			out.Value = v
			text, _ := scalar(v)
			if slices.Contains(in.FailValues, text) {
				out.Failed = true
				return nil, out, nil
			}
			// Waiting for gone, field only watches for a failure.
			if !in.Gone && (len(in.Values) == 0 && !empty(v) || slices.Contains(in.Values, text)) {
				out.Done = true
				return nil, out, nil
			}
		}
		if !time.Now().Add(every).Before(deadline) {
			out.TimedOut = true
			return nil, out, nil
		}
		t := time.NewTimer(every)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, WaitOut{}, ctx.Err()
		case <-t.C:
		}
	}
}

// bounded is v, or def when v is not set, at most most.
func bounded(v, def, most int) int {
	if v <= 0 {
		return def
	}
	return min(v, most)
}

// lookup follows a dot path through decoded JSON: a name for an object,
// an index for a list.
func lookup(body any, path string) (any, bool) {
	v := body
	for part := range strings.SplitSeq(path, ".") {
		switch node := v.(type) {
		case map[string]any:
			next, ok := node[part]
			if !ok {
				return nil, false
			}
			v = next
		case []any:
			i, err := strconv.Atoi(part)
			if err != nil || i < 0 || i >= len(node) {
				return nil, false
			}
			v = node[i]
		default:
			return nil, false
		}
	}
	return v, true
}

// empty reports whether v is null, "" or an empty list or object.
func empty(v any) bool {
	switch v := v.(type) {
	case nil:
		return true
	case string:
		return v == ""
	case []any:
		return len(v) == 0
	case map[string]any:
		return len(v) == 0
	}
	return false
}

// ActivityIn is my_activity's arguments.
type ActivityIn struct {
	Limit        int    `json:"limit,omitempty" jsonschema:"at most this many calls, 1 to 200 (default 20)"`
	SinceMinutes int    `json:"since_minutes,omitempty" jsonschema:"only calls in the last this many minutes, up to 10080, seven days (default 60)"`
	Service      string `json:"service,omitempty" jsonschema:"only this service, as CTS names it, such as VPC or ECS"`
	TraceName    string `json:"trace_name,omitempty" jsonschema:"only calls with this trace name, such as createVpc"`
	Next         string `json:"next,omitempty" jsonschema:"the next of the previous result, for older calls"`
}

var activitySchema = func() *jsonschema.Schema {
	sc, err := jsonschema.For[ActivityIn](nil)
	if err != nil {
		panic(err)
	}
	one, most, week := float64(1), float64(maxActivity), float64(maxSince)
	sc.Properties["limit"].Minimum, sc.Properties["limit"].Maximum = &one, &most
	sc.Properties["since_minutes"].Minimum, sc.Properties["since_minutes"].Maximum = &one, &week
	return sc
}()

// Activity is one call the agent made, as CTS recorded it.
type Activity struct {
	Time         string `json:"time"`
	Service      string `json:"service"`
	TraceName    string `json:"trace_name"`
	ResourceType string `json:"resource_type,omitempty"`
	ResourceName string `json:"resource_name,omitempty"`
	ResourceID   string `json:"resource_id,omitempty"`
	Code         string `json:"code,omitempty"`
	Rating       string `json:"rating,omitempty"`
	ReadOnly     bool   `json:"read_only"`
	RequestID    string `json:"request_id,omitempty"`
}

// ActivityOut is my_activity's result.
type ActivityOut struct {
	Calls []Activity `json:"calls"`
	Next  string     `json:"next,omitempty"`
}

func (s *Server) myActivity(ctx context.Context, _ *mcp.CallToolRequest, in ActivityIn) (*mcp.CallToolResult, ActivityOut, error) {
	user, err := s.traceUser(ctx)
	if err != nil {
		return nil, ActivityOut{}, err
	}
	now := time.Now()
	since := time.Duration(bounded(in.SinceMinutes, defaultSince, maxSince)) * time.Minute
	q := url.Values{
		"trace_type": {"system"},
		"user":       {user},
		"limit":      {strconv.Itoa(bounded(in.Limit, defaultActivity, maxActivity))},
		"from":       {strconv.FormatInt(now.Add(-since).UnixMilli(), 10)},
		"to":         {strconv.FormatInt(now.UnixMilli(), 10)},
	}
	for k, v := range map[string]string{"service_type": in.Service, "trace_name": in.TraceName, "next": in.Next} {
		if v != "" {
			q.Set(k, v)
		}
	}
	op, err := s.pick("cts", "ListTraces", "")
	if err != nil {
		return nil, ActivityOut{}, err
	}
	path, err := s.fill(op, nil)
	if err != nil {
		return nil, ActivityOut{}, err
	}
	status, _, got, err := s.caller.Do(ctx, op.Method, path, q.Encode(), nil, nil)
	if err != nil {
		return nil, ActivityOut{}, err
	}
	if status != http.StatusOK {
		res, _, err := errorResult(CallOut{Status: status, Body: decoded(got)})
		return res, ActivityOut{}, err
	}
	var page struct {
		Traces []struct {
			Time         int64  `json:"time"`
			ServiceType  string `json:"service_type"`
			TraceName    string `json:"trace_name"`
			ResourceType string `json:"resource_type"`
			ResourceName string `json:"resource_name"`
			ResourceID   string `json:"resource_id"`
			Code         string `json:"code"`
			TraceRating  string `json:"trace_rating"`
			ReadOnly     bool   `json:"read_only"`
			RequestID    string `json:"request_id"`
		} `json:"traces"`
		MetaData struct {
			Marker string `json:"marker"`
		} `json:"meta_data"`
	}
	if err := json.Unmarshal(got, &page); err != nil {
		return nil, ActivityOut{}, fmt.Errorf("reading CTS's traces: %w", err)
	}
	out := ActivityOut{Calls: make([]Activity, 0, len(page.Traces)), Next: page.MetaData.Marker}
	for _, t := range page.Traces {
		out.Calls = append(out.Calls, Activity{
			Time: time.UnixMilli(t.Time).UTC().Format(time.RFC3339), Service: t.ServiceType, TraceName: t.TraceName,
			ResourceType: t.ResourceType, ResourceName: t.ResourceName, ResourceID: t.ResourceID,
			Code: t.Code, Rating: t.TraceRating, ReadOnly: t.ReadOnly, RequestID: t.RequestID,
		})
	}
	return nil, out, nil
}

// traceUser is the name CTS gives the agent's sessions, account/agency,
// found once with IAM's KeystoneListAuthDomains (GET /v3/auth/domains), which needs no permission.
func (s *Server) traceUser(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.account != "" {
		return s.account + "/" + s.file.AgencyName, nil
	}
	op, err := s.pick("iam", "KeystoneListAuthDomains", "")
	if err != nil {
		return "", err
	}
	status, _, got, err := s.caller.Do(ctx, op.Method, op.Path, "", nil, nil)
	if err != nil {
		return "", err
	}
	var res struct {
		Domains []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"domains"`
	}
	if status != http.StatusOK || json.Unmarshal(got, &res) != nil {
		return "", fmt.Errorf("finding the agent's account: IAM answered %d", status)
	}
	for _, d := range res.Domains {
		if d.ID == s.file.AccountID || len(res.Domains) == 1 {
			s.account = d.Name
			return s.account + "/" + s.file.AgencyName, nil
		}
	}
	return "", fmt.Errorf("finding the agent's account: IAM does not list account %s", s.file.AccountID)
}

// decoded is a body as JSON, or as text when it is not JSON.
func decoded(b []byte) any {
	var v any
	if json.Unmarshal(b, &v) == nil {
		return v
	}
	return string(b)
}

// QuotaOut is one service's quotas.
type QuotaOut struct {
	Service   string `json:"service"`
	Operation string `json:"operation"`
	CallOut
}

// QuotasOut is quota_status's result.
type QuotasOut struct {
	Quotas []QuotaOut `json:"quotas"`
}

func (s *Server) quotaStatus(ctx context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, QuotasOut, error) {
	out := QuotasOut{Quotas: []QuotaOut{}}
	for _, op := range s.quotaOperations() {
		params := map[string]string{"target_project_id": s.file.ProjectID, "domain_id": s.file.AccountID}
		got, err := s.send(ctx, req, op, params, nil, nil, "")
		if err != nil {
			return nil, QuotasOut{}, err
		}
		out.Quotas = append(out.Quotas, QuotaOut{Service: op.Service, Operation: op.Operation, CallOut: got})
	}
	return nil, out, nil
}

// quotaOperations are the catalogue's operations that read a project's
// quotas or limits and need no parameter but the project, the account
// or the project as the target: one per service and path.
func (s *Server) quotaOperations() []Operation {
	known := map[string]bool{"project_id": true, "target_project_id": true, "domain_id": true}
	seen := map[string]bool{}
	var out []Operation
	for _, op := range s.cat.Operations {
		name := strings.ToLower(op.Operation)
		if !op.ReadOnly || op.Method != http.MethodGet || !strings.Contains(name, "quota") && !strings.HasSuffix(name, "limits") {
			continue
		}
		if !slices.ContainsFunc(op.PathParams, func(p string) bool { return !known[p] }) && !seen[op.Service+" "+op.Path] {
			seen[op.Service+" "+op.Path] = true
			out = append(out, op)
		}
	}
	return out
}
