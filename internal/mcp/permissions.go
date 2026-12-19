package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// permissionTTL is how long the server trusts an answer about an action:
// an administrator can change the agent's policies meanwhile.
const permissionTTL = time.Minute

// maxEncoded bounds an encoded authorization message, as STS does.
const maxEncoded = 10240

type permission struct {
	value   string
	fetched time.Time
}

// annotate sets each operation's Allowed from the agent's policies. When
// WeiStack cannot say, Allowed stays empty: the operations are still
// worth returning.
func (s *Server) annotate(ctx context.Context, ops []Operation) {
	now := time.Now()
	s.mu.Lock()
	var missing []string
	for _, op := range ops {
		for _, a := range op.Actions {
			if p, ok := s.perms[a]; (!ok || now.Sub(p.fetched) > permissionTTL) && !slices.Contains(missing, a) {
				missing = append(missing, a)
			}
		}
	}
	s.mu.Unlock()
	if len(missing) > 0 {
		got, err := s.caller.Permissions(ctx, missing)
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.perms == nil {
			s.perms = map[string]permission{}
		}
		for a, p := range got {
			s.perms[a] = permission{value: p, fetched: now}
		}
		s.mu.Unlock()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range ops {
		var vals []string
		for _, a := range ops[i].Actions {
			// An action WeiStack could not answer for stays in, as
			// "unknown", so it can never let the operation read as
			// allowed or denied (C-044-2).
			v := "unknown"
			if p, ok := s.perms[a]; ok {
				v = p.value
			}
			vals = append(vals, v)
		}
		ops[i].Allowed = combine(vals)
	}
}

// combine is an operation's permission from its actions': allowed when
// all are, denied when all are, otherwise depends. An operation with
// several actions needs one of them or all, by its request (a batch tag
// operation creates or deletes), so neither all nor none is certain.
//
// An unknown action makes a mix depends, and an operation whose actions
// are all unknown says nothing.
func combine(vals []string) string {
	if len(vals) == 0 {
		return ""
	}
	first := vals[0]
	if first == "unknown" && !slices.ContainsFunc(vals, func(v string) bool { return v != "unknown" }) {
		return ""
	}
	for _, v := range vals[1:] {
		if v != first {
			return "depends"
		}
	}
	return first
}

// ExplainIn is explain_denial's arguments.
type ExplainIn struct {
	EncodedMessage string `json:"encoded_message" jsonschema:"the encoded_authorization_message of a 403 response's body"`
}

var explainSchema = func() *jsonschema.Schema {
	sc, err := jsonschema.For[ExplainIn](nil)
	if err != nil {
		panic(err)
	}
	one, most := 1, maxEncoded
	sc.Properties["encoded_message"].MinLength, sc.Properties["encoded_message"].MaxLength = &one, &most
	return sc
}()

// ExplainOut is explain_denial's result.
type ExplainOut struct {
	// Explanation is STS's decoded message: the request's action,
	// resources and principal, and why it was denied.
	Explanation any `json:"explanation"`
}

func (s *Server) explainDenial(ctx context.Context, req *mcp.CallToolRequest, in ExplainIn) (*mcp.CallToolResult, ExplainOut, error) {
	op, err := s.pick("sts", "DecodeAuthorizationMessage", "")
	if err != nil {
		return nil, ExplainOut{}, err
	}
	out, err := s.send(ctx, req, op, nil, nil, map[string]string{"encoded_message": in.EncodedMessage}, "")
	if err != nil {
		return nil, ExplainOut{}, err
	}
	if out.Status != http.StatusOK {
		res, _, err := errorResult(out)
		return res, ExplainOut{}, err
	}
	body, _ := out.Body.(map[string]any)
	text, _ := body["decoded_message"].(string)
	var v any
	if json.Unmarshal([]byte(text), &v) != nil {
		v = text
	}
	return nil, ExplainOut{Explanation: v}, nil
}
