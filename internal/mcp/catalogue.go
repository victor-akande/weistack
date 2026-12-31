package mcp

import (
	"slices"
	"strings"
	"unicode"

	"github.com/victor-akande/weistack/internal/core/reqbody"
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
	// Body is the fields of the request body, from the types WeiStack
	// decodes it into. Only describe_operation returns it.
	Body []reqbody.Field `json:"body,omitempty"`
	// Allowed is what the agent's policies say of the operation's
	// actions: allowed, denied, or depends (on the resource or the
	// request's conditions). Empty when WeiStack could not say.
	Allowed string `json:"allowed,omitempty"`
}

// words splits an operation's name, path and actions into lower-case
// words, camelCase included: "ListVpcs" is "list" and "vpcs", and
// "ecs:cloudServers:reboot" is "ecs", "cloud", "servers" and "reboot",
// so "reboot server" finds BatchAction (#221).
func (o Operation) words() []string {
	var out []string
	add := func(s string) {
		for f := range strings.FieldsFuncSeq(s, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
			out = append(out, strings.ToLower(f))
			if parts := camelWords(f); len(parts) > 1 {
				for _, p := range parts {
					out = append(out, strings.ToLower(p))
				}
			}
		}
	}
	add(strings.Join(camelWords(o.Operation), " "))
	add(o.Service)
	add(o.Path)
	for _, a := range o.Actions {
		add(a)
	}
	return out
}

// camelWords splits s before each upper-case letter.
func camelWords(s string) []string {
	var out []string
	start := 0
	for i, r := range s {
		if i > 0 && unicode.IsUpper(r) {
			out = append(out, s[start:i])
			start = i
		}
	}
	return append(out, s[start:])
}

// renamed is what the catalogue calls some everyday words, singular: the
// words of a search are replaced with it.
var renamed = map[string]string{
	"disk":            "volume",
	"vm":              "server",
	"virtual machine": "server",
	"firewall":        "securitygroup",
	"elastic ip":      "publicip",
}

// subject is a word that means a whole service: each of its operations
// matches the word, and no other service's does.
type subject struct {
	service string
	// names are what the service's operations call it. The first stands
	// in for the word when a search is compared with a whole name.
	names []string
}

// subjects are the everyday words for what a service manages, singular:
// RDS deletes a database with DeleteInstance.
var subjects = map[string]subject{
	"database":   {"rds", []string{"instance"}},
	"db":         {"rds", []string{"instance"}},
	"mysql":      {"rds", []string{"instance"}},
	"postgres":   {"rds", []string{"instance"}},
	"postgresql": {"rds", []string{"instance"}},
	"network":    {"vpc", []string{"vpc", "subnet"}},
}

// everyday looks t up in m, plural or not.
func everyday[T any](m map[string]T, t string) (T, bool) {
	if v, ok := m[t]; ok {
		return v, true
	}
	v, ok := m[singular(t)]
	return v, ok
}

// queryTerms splits a search into lower-case words, the renamed ones
// replaced.
func queryTerms(query string) []string {
	in := strings.Fields(strings.ToLower(query))
	out := make([]string, 0, len(in))
	for i := 0; i < len(in); i++ {
		if i+1 < len(in) {
			if name, ok := everyday(renamed, in[i]+" "+in[i+1]); ok {
				out = append(out, name)
				i++
				continue
			}
		}
		if name, ok := everyday(renamed, in[i]); ok {
			out = append(out, name)
			continue
		}
		out = append(out, in[i])
	}
	return out
}

// score is how well op, whose name in lower case is name, matches the
// subject: 0 when it is another service's.
func (s subject) score(op Operation, name string) int {
	switch {
	case !strings.EqualFold(op.Service, s.service):
		return 0
	case slices.ContainsFunc(s.names, func(n string) bool { return strings.Contains(name, n) }):
		return 4
	}
	return 1
}

// search returns the operations that match every word of query, best
// first: the operation whose name is the query's words run together
// ("list vpcs" is ListVpcs) comes first, and a word that names the
// operation counts more than one in its path or actions. When no
// operation matches every word, it returns those that match any, and
// partial is true.
func (c Catalogue) search(query, service string, readOnly *bool) (ops []Operation, partial bool) {
	terms := queryTerms(query)
	ops = c.rank(terms, service, readOnly, true)
	if len(ops) == 0 && len(terms) > 1 {
		return c.rank(terms, service, readOnly, false), true
	}
	return ops, false
}

// Search is search over every service, read-only or not.
func (c Catalogue) Search(query string) []Operation {
	ops, _ := c.search(query, "", nil)
	return ops
}

// rank scores the operations against terms. With every, an operation
// must match each term; without, one is enough.
func (c Catalogue) rank(terms []string, service string, readOnly *bool, every bool) []Operation {
	joined := ""
	for _, t := range terms {
		if sub, ok := everyday(subjects, t); ok {
			t = sub.names[0]
		}
		joined += t
	}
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
		if len(terms) > 1 && singular(name) == singular(joined) {
			// The words run together are the operation's name, plural or
			// not: "create server" is CreateServers (C-044-3).
			score += 20
		}
		for _, t := range terms {
			if sub, ok := everyday(subjects, t); ok {
				if n := sub.score(op, name); n > 0 {
					score += n
					matched++
				}
				continue
			}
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

// singular drops a final "s", so a name and its words compare whether
// either is plural.
func singular(s string) string { return strings.TrimSuffix(s, "s") }
