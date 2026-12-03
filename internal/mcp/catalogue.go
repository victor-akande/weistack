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
	// Allowed is what the agent's policies say of the operation's
	// actions: allowed, denied, or depends (on the resource or the
	// request's conditions). Empty when WeiStack could not say.
	Allowed string `json:"allowed,omitempty"`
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
// first: the operation whose name is the query's words run together
// ("list vpcs" is ListVpcs) comes first, and a word that names the
// operation counts more than one in its path or actions. When no
// operation matches every word, it returns those that match any, and
// partial is true.
func (c Catalogue) search(query, service string, readOnly *bool) (ops []Operation, partial bool) {
	terms := strings.Fields(strings.ToLower(query))
	ops = c.rank(terms, service, readOnly, true)
	if len(ops) == 0 && len(terms) > 1 {
		return c.rank(terms, service, readOnly, false), true
	}
	return ops, false
}

// rank scores the operations against terms. With every, an operation
// must match each term; without, one is enough.
func (c Catalogue) rank(terms []string, service string, readOnly *bool, every bool) []Operation {
	joined := strings.Join(terms, "")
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
		score, matched := 0, 0
		if len(terms) > 1 && name == joined {
			score += 20
		}
		for _, t := range terms {
			switch {
			case name == t:
				score += 10
			case strings.Contains(name, t):
				score += 4
			case slices.ContainsFunc(words, func(w string) bool { return strings.HasPrefix(w, t) || strings.HasPrefix(t, w) && len(w) > 2 }):
				score++
			default:
				continue
			}
			matched++
		}
		// No terms: every operation (of the service) matches.
		if len(terms) == 0 || matched > 0 && (!every || matched == len(terms)) {
			hits = append(hits, hit{op, score})
		}
	}
	slices.SortStableFunc(hits, func(a, b hit) int { return b.score - a.score })
	out := make([]Operation, 0, len(hits))
	for _, h := range hits {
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
