package audit

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The headers `weistack mcp` sends with each call (#159). They are
// WeiStack's own, so Huawei's gateways never see them, and claims, like
// User-Agent: the event's identity is the verified Actor.
const (
	HeaderMCPCall   = "X-WeiStack-MCP-Call"
	HeaderReason    = "X-WeiStack-Reason" // URL-encoded
	HeaderMCPClient = "X-WeiStack-MCP-Client"
)

// Bounds on what the headers may put in an event, in bytes.
const (
	MaxReason  = 500
	maxMCPCall = 64
	maxClient  = 128
)

// AgentFrom reads the agent context of r's headers, or nil when r has
// none. Each value is cut to its bound, with control characters as spaces; the
// reason also has anything that looks like a secret hidden.
func AgentFrom(r *http.Request) *AgentContext {
	call, reason, client := r.Header.Get(HeaderMCPCall), r.Header.Get(HeaderReason), r.Header.Get(HeaderMCPClient)
	if call == "" && reason == "" && client == "" {
		return nil
	}
	if decoded, err := url.QueryUnescape(reason); err == nil {
		reason = decoded
	}
	a := &AgentContext{
		MCPCall: clean(call, maxMCPCall),
		Reason:  HideSecrets(clean(reason, MaxReason)),
		Client:  clean(client, maxClient),
	}
	if *a == (AgentContext{}) {
		return nil
	}
	return a
}

// clean turns control characters in s into spaces, drops invalid UTF-8,
// and cuts it to at most n bytes, on a character boundary.
func clean(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == utf8.RuneError:
			return -1
		case unicode.IsControl(r):
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

var (
	// namedSecretRE is a secret given by name: "password=…", "token: …".
	namedSecretRE = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|secret[_-]?key|sk|token|security[_-]?token|private[_-]?key|api[_-]?key)(\s*[:=]\s*)\S+`)
	// longRunRE is a run of 32 or more characters of the base64, hex and
	// URL-safe alphabets, with base64's padding: a secret key (40), a
	// security token, a private key's lines. Access key IDs (20) are
	// shorter; IDs are kept (uuidRE).
	longRunRE = regexp.MustCompile(`[A-Za-z0-9+/_-]{32,}={0,2}`)
	// uuidRE is an ID, which is not secret and which an agent's reason
	// names often.
	uuidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$|^[0-9a-f]{32}$`)
)

// HideSecrets replaces what looks like a secret in free text, such as
// an agent's reason, with HiddenValue: a value given by a secret's name,
// and any long run of key-like characters except IDs. It errs towards
// hiding: a reason loses a long word sooner than the log keeps a key.
func HideSecrets(s string) string {
	s = namedSecretRE.ReplaceAllString(s, "${1}${2}"+HiddenValue)
	return longRunRE.ReplaceAllStringFunc(s, func(run string) string {
		if run == HiddenValue || uuidRE.MatchString(run) {
			return run
		}
		return HiddenValue
	})
}
