package mcp

import (
	"slices"
	"strings"
	"unicode"
)

// Catalogue is GET /_weistack/operations.
type Catalogue struct {
	IAM        string      `json:"iam"`
	Region     string      `json:"region"`
	Operations []Operation `json:"operations"`
}

// Operation is one operation of the catalogue.
type Operation struct {
	Service    string   `json:"service"`
	Operation  string   `json:"operation"`
	Method     string   `json:"method"`
	Path       string   `json:"path"`
	PathParams []string `json:"path_params"`
	Actions    []string `json:"actions,omitempty"`
	ReadOnly   bool     `json:"read_only"`
	Trace      string   `json:"trace,omitempty"`
	Docs       string   `json:"docs"`
}

// words splits an operation's name, path and actions into lower-case
// words: "ListVpcs" is "list" and "vpcs".
func (o Operation) words() []string {
	var out []string
	add := func(s string) {
		for f := range strings.FieldsFuncSeq(s, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
			out = append(out, strings.ToLower(f))
		}
	}
	var b strings.Builder
	for i, r := range o.Operation {
		if i > 0 && unicode.IsUpper(r) {
			b.WriteRune(' ')
		}
		b.WriteRune(r)
	}
	add(b.String())
	add(o.Service)
	add(o.Path)
	for _, a := range o.Actions {
		add(a)
	}
	return out
}

// search returns the operations that match every word of query, best
// first: a word that names the operation counts more than one in its
// path or actions.
func (c Catalogue) search(query, service string, readOnly *bool, limit int) []Operation {
	terms := strings.Fields(strings.ToLower(query))
	type hit struct {
		op    Operation
		score int
	}
	var hits []hit
	for _, op := range c.Operations {
		if service != "" && !strings.EqualFold(op.Service, service) {
			continue
		}
		if readOnly != nil && op.ReadOnly != *readOnly {
			continue
		}
		name := strings.ToLower(op.Operation)
		words := op.words()
		score, all := 0, true
		for _, t := range terms {
			switch {
			case name == t:
				score += 10
			case strings.Contains(name, t):
				score += 4
			case slices.ContainsFunc(words, func(w string) bool { return strings.HasPrefix(w, t) || strings.HasPrefix(t, w) && len(w) > 2 }):
				score++
			default:
				all = false
			}
		}
		if all {
			hits = append(hits, hit{op, score})
		}
	}
	slices.SortStableFunc(hits, func(a, b hit) int { return b.score - a.score })
	out := make([]Operation, 0, min(limit, len(hits)))
	for _, h := range hits[:min(limit, len(hits))] {
		out = append(out, h.op)
	}
	return out
}

// find returns the operations named name, in service when it is given.
func (c Catalogue) find(service, name string) []Operation {
	var out []Operation
	for _, op := range c.Operations {
		if strings.EqualFold(op.Operation, name) && (service == "" || strings.EqualFold(op.Service, service)) {
			out = append(out, op)
		}
	}
	return out
}
