package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

// MaxBodyBytes is the largest request or response body an event keeps.
// A larger body is not kept at all: its JSON would have to be cut, and a
// cut document cannot be stripped safely.
const MaxBodyBytes = 16 << 10

// secretNames are the JSON field names whose values are never kept, at
// any depth, in requests and responses of every operation. They are
// matched without regard to case, as Go's JSON decoding matches struct
// fields, so "AdminPass" is hidden as "adminPass" is. The trace
// catalogue adds per-operation paths for anything else (KMS sign's
// "message", for one, which is not secret elsewhere).
//
// Keep this list as the audit guide's §2.4 gives it; a name added here
// hides that field in every operation's trace.
var secretNames = []string{
	"password",
	"original_password",
	"adminPass",
	"admin_pass",
	"secret",
	"secret_string",
	"secret_binary",
	"secret_blob",
	"plain_text",
	"plain_text_base64",
	"private_key",
	"user_data",
	"token_code",
	"secret_access_key",
	"security_token",
	"securitytoken",
	"id_token",
	"access_token",
	"refresh_token",
	"materials",
	"random_data",
}

var secretSet = func() map[string]bool {
	m := make(map[string]bool, len(secretNames))
	for _, n := range secretNames {
		m[FoldKey(n)] = true
	}
	return m
}()

// SecretNames returns the field names hidden in every operation.
func SecretNames() []string { return append([]string(nil), secretNames...) }

// FoldKey maps the names encoding/json treats as one to one string: each
// letter becomes the smallest of those that differ from it only in case.
// strings.ToLower is not enough: "ſ" also stands for "s".
func FoldKey(s string) string {
	return strings.Map(func(r rune) rune {
		for {
			next := unicode.SimpleFold(r)
			if next <= r {
				return next
			}
			r = next
		}
	}, s)
}

// IsSecretName reports whether a field of this name is hidden in every
// operation.
func IsSecretName(name string) bool { return secretSet[FoldKey(name)] }

// Body sides, the first element of a secret path.
const (
	SideRequest  = "request"
	SideResponse = "response"
)

// Strip returns body, a JSON document, re-encoded compactly with object
// keys sorted and every secret's value replaced by HiddenValue: the
// fields named in SecretNames, at any depth, and those paths names for
// this side. An object or array under a secret name is replaced whole.
// Numbers are kept exactly as sent.
//
// A path is the trace catalogue's: "request" or "response", then object
// keys separated by dots, each key optionally followed by "[]" for every
// element of an array ("response.keypairs[].keypair.private_key").
// Arrays are always descended into, whether or not the path says "[]",
// so a path also reaches into a document whose top level is an array.
// Keys match without regard to case, as the global names do.
//
// A repeated key, in any mix of cases, is kept each time, since what a
// handler makes of one depends on how it decodes: the second "name" is
// written as "name (repeated 2)", the third as "name (repeated 3)".
//
// ok is false, and nothing must be kept, when body is not exactly one
// JSON value (it is cut, or carries trailing data) or is larger than
// MaxBodyBytes.
func Strip(body []byte, side string, paths []string) (string, bool) {
	if len(body) > MaxBodyBytes || !json.Valid(body) {
		return "", false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	v, err := readStripped(dec, compilePaths(side, paths))
	if err != nil {
		return "", false
	}

	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", false
	}
	return strings.TrimSuffix(out.String(), "\n"), true
}

// pathNode is one key of the secret paths of a side; secret marks the
// end of a path.
type pathNode struct {
	next   map[string]*pathNode
	secret bool
}

func compilePaths(side string, paths []string) *pathNode {
	var root *pathNode
	for _, p := range paths {
		parts := strings.Split(p, ".")
		if len(parts) < 2 || parts[0] != side {
			continue
		}
		if root == nil {
			root = &pathNode{}
		}
		n := root
		for _, part := range parts[1:] {
			for strings.HasSuffix(part, "[]") {
				part = strings.TrimSuffix(part, "[]")
			}
			key := FoldKey(part)
			if n.next == nil {
				n.next = map[string]*pathNode{}
			}
			child := n.next[key]
			if child == nil {
				child = &pathNode{}
				n.next[key] = child
			}
			n = child
		}
		n.secret = true
	}
	return root
}

// readStripped reads the next value of dec, with its secrets replaced; n
// is the place in the paths that value is at (nil off every path).
func readStripped(dec *json.Decoder, n *pathNode) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch tok {
	case json.Delim('{'):
		obj := map[string]any{}
		seen := map[string]int{}
		for dec.More() {
			tok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			k, _ := tok.(string)
			var at *pathNode
			if n != nil {
				at = n.next[FoldKey(k)]
			}
			var v any = HiddenValue
			if IsSecretName(k) || (at != nil && at.secret) {
				var skipped json.RawMessage
				err = dec.Decode(&skipped)
			} else {
				v, err = readStripped(dec, at)
			}
			if err != nil {
				return nil, err
			}
			obj[keptName(seen, k)] = v
		}
		_, err = dec.Token() // the closing brace
		return obj, err
	case json.Delim('['):
		arr := []any{}
		for dec.More() {
			v, err := readStripped(dec, n)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		_, err = dec.Token() // the closing bracket
		return arr, err
	}
	return tok, nil
}

// marked matches a key that ends as Strip's own marks do, or nearly so.
var marked = regexp.MustCompile(`(?i)\((repeated|as sent)[^()]*\)[\s\p{Z}]*$`)

// keptName returns the name that the key k is kept under. seen counts the
// keys of the object that encoding/json treats as one. A key that was sent
// with a mark of ours gets one more, so that no two requests are kept alike.
func keptName(seen map[string]int, k string) string {
	f := FoldKey(k)
	seen[f]++
	name := k
	if marked.MatchString(k) {
		name += " (as sent)"
	}
	if n := seen[f]; n > 1 {
		name += fmt.Sprintf(" (repeated %d)", n)
	}
	return name
}
