package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"mime"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/approvaltext"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/authority"
	"github.com/victor-akande/weistack/internal/core/printable"
	"github.com/victor-akande/weistack/internal/passkey"
)

// The approval page: where a person approves or denies one request with a
// passkey. It has a port of its own, so that nothing an agent can put on
// the main one, such as an object with HTML in it, shares its origin. There
// are no cookies and no sessions: each answer has its own signature.

// The fonts are Geist and Geist Mono, under the license beside them.
//
//go:embed page
var pageFiles embed.FS

var pageTemplate = template.Must(template.New("page.html").Funcs(template.FuncMap{
	"shown": approvaltext.Shown,
	"short": func(h string) string { return approvaltext.ShortHash(h, 16) },
}).ParseFS(pageFiles, "page/page.html"))

// approvalPage serves the page.
type approvalPage struct {
	s          *Server
	name       string // the first part of its host, new at each start
	port       string
	nonce      string // the same in GET /_weistack/health
	prove      func(claim string) (string, error)
	challenges *passkey.Challenges[pageAnswer]
	enrolments *passkey.Challenges[enrolling]
}

// pageAnswer is what one challenge can answer, and nothing else.
type pageAnswer struct {
	id       string
	digest   approval.Digest
	shown    [sha256.Size]byte // of detailsJSON
	epoch    string
	counters counters // when it was asked for
	approve  bool
}

// OpenApprovalPage returns the handler of the approval page, which listens
// on port. It must be called before the server serves. prove makes what only
// this WeiStack, and the commands that use its files, can make of a claim.
func (s *Server) OpenApprovalPage(port int, prove func(claim string) (string, error)) http.Handler {
	s.page = &approvalPage{
		s: s, name: newPageName(), port: strconv.Itoa(port), nonce: newPageNonce(), prove: prove,
		challenges: passkey.NewChallenges[pageAnswer](s.now, passkey.ChallengeLife),
		enrolments: passkey.NewChallenges[enrolling](s.now, authority.InvitationLife),
	}
	return s.page.handler()
}

// newPageName makes the first part of the page's host. A browser keeps what an
// address once served, in its cache or as a service worker, and may show it
// again. So a program that had the port before, or while WeiStack was down,
// could show its own page later in place of this one. It cannot have used a
// name that did not exist yet.
func newPageName() string { return strings.ToLower(rand.Text()[:10]) }

// at returns the address of the page. Recover changes it.
func (p *approvalPage) at() string {
	state, _ := p.s.approvalState()
	return p.origin(state)
}

func (p *approvalPage) origin(state authority.State) string {
	host := state.Site()
	if len(state.UserHandle) > 0 { // before that nobody was invited to a page
		host = p.name + "." + host
	}
	return "http://" + net.JoinHostPort(host, p.port)
}

func (p *approvalPage) command() approval.Command {
	return approval.Command{Page: p.at()}
}

const pagePolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; font-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'"

func (p *approvalPage) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /a/{id}", p.show)
	mux.HandleFunc("POST /a/{id}/challenge", p.post(p.challenge, nothingDecided))
	mux.HandleFunc("POST /a/{id}/answer", p.post(p.answer, nothingDecided))
	mux.HandleFunc("GET /enroll", p.showEnroll)
	mux.HandleFunc("POST /enroll/{id}", p.post(p.enroll, nothingAdded))
	mux.HandleFunc("GET /page.css", p.file("page/page.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /page.js", p.file("page/page.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /common.js", p.file("page/common.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /enroll.js", p.file("page/enroll.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /geist.woff2", p.file("page/geist.woff2", "font/woff2"))
	mux.HandleFunc("GET /geist-mono.woff2", p.file("page/geist-mono.woff2", "font/woff2"))
	mux.HandleFunc("GET /geist-LICENSE.txt", p.file("page/geist-LICENSE.txt", "text/plain; charset=utf-8"))
	mux.HandleFunc("GET /nonce", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, p.nonce)
	})
	mux.HandleFunc("GET /proof", p.proof)
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		p.say(w, http.StatusNotFound, "There is no such page", "Open the address that came with the request that waits.")
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", pagePolicy)
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		// A passkey signs for the exact address, and no other name or
		// forwarded port is one that this server may answer for.
		// Programs may ask localhost what this is.
		origin := p.at()
		known := "http://"+r.Host == origin || r.Host == "localhost:"+p.port && (r.URL.Path == "/nonce" || r.URL.Path == "/proof")
		if !known || !isLoopbackRemote(r.RemoteAddr) {
			p.say(w, http.StatusForbidden, "This is not the address of the approval page",
				"It is a new one each time WeiStack starts. Send the request again, or run the command for a code again: the answer names the address of now. Over ssh, forward the same port number: ssh -L "+p.port+":localhost:"+p.port+" SERVER.")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// PageClaim is what the page at addr proves to who sent question. It names
// the address, so that another program at the page's address cannot pass the
// question on to the page at its own, and the first part of the page's host,
// which comes before the proof in the answer.
func PageClaim(addr, question, name string) string {
	return "page\x00" + addr + "\x00" + question + "\x00" + name
}

const maxPageQuestion = 128

func (p *approvalPage) proof(w http.ResponseWriter, r *http.Request) {
	addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	question := r.URL.Query().Get("question")
	if !ok || question == "" || len(question) > maxPageQuestion {
		http.Error(w, "no question", http.StatusBadRequest)
		return
	}
	answer, err := p.prove(PageClaim(addr.String(), question, p.name))
	if err != nil {
		p.s.log.Error("the approval page cannot prove what it is", "error", err)
		http.Error(w, "no proof", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, p.name+" "+answer)
}

func (p *approvalPage) file(name, kind string) http.HandlerFunc {
	b, err := pageFiles.ReadFile(name)
	if err != nil {
		panic(err) // it is embedded
	}
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", kind)
		_, _ = w.Write(b)
	}
}

// pageError is an answer in words for the person.
type pageError struct {
	status int
	text   string
}

func (e *pageError) Error() string { return e.text }

const nothingDecided = " Nothing was decided."

var (
	errPageRequest  = &pageError{http.StatusBadRequest, "This page sent something that WeiStack cannot read." + nothingDecided + " Reload the page."}
	errPageOrigin   = &pageError{http.StatusForbidden, "This did not come from the approval page." + nothingDecided}
	errPagePasskey  = &pageError{http.StatusForbidden, "The passkey was not accepted." + nothingDecided + " Try again, with a passkey that is registered here."}
	errPageUnknown  = &pageError{http.StatusNotFound, "There is no such request here. It may have been answered or have expired some time ago."}
	errPageEnded    = &pageError{http.StatusConflict, "This request is not waiting any more." + nothingDecided}
	errPageChanged  = &pageError{http.StatusConflict, "What is shown here is not current." + nothingDecided + " Reload the page and read it again."}
	errPageUsed     = &pageError{http.StatusConflict, "This passkey was used elsewhere at the same time." + nothingDecided + " Try again."}
	errPageName     = &pageError{http.StatusBadRequest, "What you typed is not what the page asks for." + nothingDecided}
	errPageOff      = &pageError{http.StatusConflict, "Approvals are not available on this server now." + nothingDecided + " Its log says why."}
	errPageExpired  = &pageError{http.StatusGone, "This request has expired." + nothingDecided + " If it is still wanted, it has to be sent again."}
	errPageLate     = &pageError{http.StatusGone, "That took longer than 2 minutes, or was answered already." + nothingDecided + " Try again."}
	errPageInternal = &pageError{http.StatusInternalServerError, "WeiStack could not store this." + nothingDecided + " Its log says why."}
)

// post serves a call of the page's own script, and of nobody else's.
// nothing replaces nothingDecided in what the person reads.
func (p *approvalPage) post(h func(ctx context.Context, id string, body []byte) (any, error), nothing string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		out, err := func() (any, error) {
			kind, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
			site := r.Header.Values("Sec-Fetch-Site")
			if o := r.Header.Values("Origin"); len(o) != 1 || o[0] != p.at() || len(site) > 0 && !slices.Equal(site, []string{"same-origin"}) || kind != "application/json" {
				return nil, errPageOrigin
			}
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, passkey.MaxBody))
			if err != nil {
				return nil, errPageRequest
			}
			return h(r.Context(), r.PathValue("id"), body)
		}()
		status := http.StatusOK
		if err != nil {
			e := errPageInternal
			if !errors.As(err, &e) {
				p.s.log.ErrorContext(r.Context(), "the approval page", "error", err)
			}
			status, out = e.status, map[string]string{"message": strings.Replace(e.text, nothingDecided, nothing, 1)}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(out)
	}
}

// ready returns the state, if passkeys approve here and can now.
func (p *approvalPage) ready(ctx context.Context) (authority.State, error) {
	state, rules, _, blocked := p.s.approvalsNow(ctx)
	if blocked != "" || rules == nil || !state.PasskeyMode {
		return state, errPageOff
	}
	return state, nil
}

// waiting returns the approval id, if it waits and is what was shown.
func (p *approvalPage) waiting(id string, shown []byte) (approval.Approval, error) {
	a, ok := p.s.approvals.Get(id)
	switch {
	case !ok:
		return a, errPageUnknown
	case a.State == approval.Expired:
		return a, errPageExpired
	case a.State != approval.Pending:
		return a, errPageEnded
	}
	details, err := detailsJSON(a)
	if err != nil {
		return a, err
	}
	if sum := sha256.Sum256(details); !bytes.Equal(sum[:], shown) {
		return a, errPageChanged
	}
	return a, nil
}

// challenge gives the script what a passkey has to sign for one answer.
func (p *approvalPage) challenge(ctx context.Context, id string, body []byte) (any, error) {
	var b struct {
		Approve *bool  `json:"approve"`
		Shown   string `json:"shown"`
		Typed   string `json:"typed"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil || b.Approve == nil {
		return nil, errPageRequest
	}
	shown, err := hex.DecodeString(b.Shown)
	if err != nil || len(shown) != sha256.Size {
		return nil, errPageRequest
	}
	state, err := p.ready(ctx)
	if err != nil {
		return nil, err
	}
	a, err := p.waiting(id, shown)
	if err != nil {
		return nil, err
	}
	if *b.Approve && a.High && b.Typed != toType(a.Targets).Text {
		return nil, errPageName
	}
	keys := []string{}
	for _, k := range state.Passkeys {
		if k.Active() {
			keys = append(keys, base64.RawURLEncoding.EncodeToString(k.ID))
		}
	}
	c := p.challenges.New(id, pageAnswer{id: id, digest: a.Digest, shown: [sha256.Size]byte(shown), epoch: state.Epoch, counters: countersOf(state), approve: *b.Approve})
	return map[string]any{
		"challenge": base64.RawURLEncoding.EncodeToString(c), "rp_id": state.Site(), "keys": keys,
		"timeout_ms": passkey.ChallengeLife.Milliseconds(),
	}, nil
}

// answer takes the signature, and with it the person's answer.
func (p *approvalPage) answer(ctx context.Context, id string, body []byte) (any, error) {
	signed, err := passkey.ParseAssertion(body)
	if err != nil {
		return nil, p.refused(ctx, id, err)
	}
	what, ok := p.challenges.Take(signed.Challenge())
	if !ok || what.id != id {
		return nil, errPageLate
	}
	state, err := p.ready(ctx)
	if err != nil {
		return nil, err
	}
	if state.Epoch != what.epoch {
		return nil, errPageChanged
	}
	k, used, err := p.signedBy(ctx, id, state, what.counters, signed)
	if err != nil {
		return nil, err
	}
	a, err := p.waiting(id, what.shown[:])
	if err != nil {
		return nil, err
	}
	if a.Digest != what.digest {
		return nil, errPageChanged
	}
	// What was changed with commands comes into the audit log before any
	// approval that depends on it.
	if d, ok := p.s.approvalSource.(drainer); ok && what.approve {
		if err := d.Drain(func(e authority.Entry) error { return p.s.recordAuthorityChange(ctx, e) }); err != nil {
			return nil, fmt.Errorf("recording the changes of the rules: %w", err)
		}
	}
	if err := p.use(ctx, id, used); err != nil {
		return nil, err
	}
	from := approval.Approver{How: approval.HowPasskey, Passkey: k.Name(), PasskeyLabel: k.Label, PasskeyUser: k.Approver, PasskeyAttachment: used.Attachment}
	a, err = p.s.approvals.Decide(ctx, id, a.Set, what.approve, from, approval.Asker{})
	switch {
	case errors.Is(err, approval.ErrNotFound):
		return nil, errPageUnknown
	case errors.Is(err, approval.ErrEnded), errors.Is(err, approval.ErrChanged):
		return nil, errPageEnded
	case err != nil:
		return nil, err
	}
	return struct {
		approvalState
		With string `json:"with"`
	}{stateOf(a), withPasskey(k, used.Attachment)}, nil
}

// withPasskey tells a person which passkey was used, as far as the device and
// the browser said.
func withPasskey(k authority.Passkey, attachment string) string {
	out := approvaltext.Shown(k.Label)
	if name := passkey.Provider(k.Model); name != "" {
		out += ", kept in " + name
	}
	if from := passkey.From(attachment); from != "" {
		out += ", on " + from
	}
	return out
}

// counters are the signature counters of the passkeys, by their ID.
type counters map[string]uint32

func countersOf(state authority.State) counters {
	c := counters{}
	for _, k := range state.Passkeys {
		c[string(k.ID)] = k.Counter
	}
	return c
}

// signedBy returns the active passkey that made the signature, and what use
// has to store before it counts. what is for the log, and before has the
// counters from when the signature was asked for.
func (p *approvalPage) signedBy(ctx context.Context, what string, state authority.State, before counters, signed *passkey.Assertion) (authority.Passkey, passkey.Key, error) {
	i := slices.IndexFunc(state.Passkeys, func(k authority.Passkey) bool { return k.Active() && bytes.Equal(k.ID, signed.KeyID()) })
	if i < 0 {
		return authority.Passkey{}, passkey.Key{}, p.refused(ctx, what, authority.ErrUnknownPasskey)
	}
	k := state.Passkeys[i]
	used, err := signed.Verify(state.Site(), p.origin(state), signed.Challenge(), state.UserHandle, k.Key())
	if err != nil {
		if passkey.Suspend(err) {
			// Two answers from two tabs can arrive in the other order. That
			// is no copy, as long as this one is newer than its question.
			if was, ok := before[string(k.ID)]; ok && passkey.OldCounter(err) && signed.Counter() > was {
				return k, used, errPageUsed
			}
			if serr := p.source().Suspend(k.ID, err.Error()); serr != nil {
				p.s.log.ErrorContext(ctx, "suspending a passkey that may have been copied", "error", serr, "passkey", k.Name())
			}
		}
		return k, used, p.refused(ctx, what, err)
	}
	return k, used, nil
}

// use stores that a passkey signed.
func (p *approvalPage) use(ctx context.Context, what string, used passkey.Key) error {
	switch err := p.source().Used(used); {
	case errors.Is(err, authority.ErrPasskeyUsed):
		return errPageUsed
	case errors.Is(err, authority.ErrUnknownPasskey):
		return p.refused(ctx, what, err)
	case err != nil:
		return fmt.Errorf("storing the use of a passkey: %w", err)
	}
	return nil
}

// source is where the passkeys of a state came from.
func (p *approvalPage) source() passkeySource { return p.s.approvalSource.(passkeySource) }

// refused logs why a passkey was not accepted, which the page never says.
func (p *approvalPage) refused(ctx context.Context, id string, why error) error {
	p.s.log.WarnContext(ctx, "the approval page refused a passkey", "approval", approvaltext.Shown(id), "error", why)
	return errPagePasskey
}

// typedText is what a person types to approve a call of the high tier.
type typedText struct{ Text, Ask string }

// toType returns what to type for these targets. The agent may have chosen
// the name, so the page shows the ID and the time beside it.
func toType(ts []approval.Target) typedText {
	var mains []approval.Target
	for _, t := range ts {
		if t.For == "" && !t.Refused {
			mains = append(mains, t)
		}
	}
	if len(mains) == 0 {
		return typedText{"approve", "the word"}
	}
	t, out := mains[0], typedText{}
	switch {
	case strings.TrimSpace(t.Name) != "":
		out = typedText{edges(approvaltext.Shown(t.Name)), "the name of the resource"}
	case t.ID != "":
		id := []rune(approvaltext.Shown(t.ID))
		out = typedText{string(id[max(0, len(id)-8):]), "the last 8 characters of the resource's ID"}
	default:
		out = typedText{approvaltext.Shown(t.Action), "the name of the action"}
	}
	if len(mains) > 1 {
		out.Text = strconv.Itoa(len(mains)) + " " + out.Text
		out.Ask = "the number of resources, a space, and " + strings.Replace(out.Ask, "the resource", "the first resource", 1)
	}
	return out
}

// edges shows the spaces at the ends of s, which nobody would see.
func edges(s string) string {
	if t, ok := strings.CutPrefix(s, " "); ok {
		s = `\u0020` + t
	}
	if t, ok := strings.CutSuffix(s, " "); ok {
		s = t + `\u0020`
	}
	return s
}

// pageView is what page.html shows.
type pageView struct {
	Title, Text string // instead of a request
	A           approvalDetails
	Shown       string // the SHA-256 of what A was made from
	Waiting     bool
	Who, Wants  string
	Targets     []pageTarget
	Rest        []string // lines of no target in Targets
	Note        string
	Alone       bool // nothing goes with what it names
	AlsoDeleted bool
	Dated       bool // a time in Targets, which is in UTC
	Lineage     string
	Limited     bool // by session policies
	Body        string
	Unshown     bool // the body cannot be shown
	Secrets     bool // the body has values that are not shown
	High        bool
	Final       bool // it only deletes
	Open        bool // the technical details say what will happen
	Type        typedText
}

// pageTarget is one thing that the call names.
type pageTarget struct {
	Name, Effect string
	Parts        []string // what else says which one it is
	With         []string // what goes with it
}

func targetsOf(a approval.Approval, v *pageView) {
	groups, rest, note := approvaltext.Groups(a.Targets)
	trim := func(lines []string) []string {
		out := make([]string, len(lines))
		for i, l := range lines {
			out[i] = strings.TrimSpace(l)
		}
		return out
	}
	for _, g := range groups {
		// Parts are the action, at least one that says which, and the rules.
		t := pageTarget{Name: g.Parts[1], Effect: "Changed", With: trim(g.With)}
		if len(g.Parts) == 2 {
			t.Name = "WeiStack has no name for it"
		}
		switch noun := approvaltext.Deletes(g.Target.Action); {
		case g.Target.Refused:
			t.Effect = "Refused"
		case noun != "":
			t.Effect, t.Parts = "Deleted", []string{strings.ToUpper(noun[:1]) + noun[1:]}
		}
		t.Parts = append(append(t.Parts, g.Parts[min(2, len(g.Parts)-1):]...), g.Parts[0])
		v.Targets = append(v.Targets, t)
	}
	v.Rest, v.Note = trim(rest), note
	v.Alone = !slices.ContainsFunc(a.Targets, func(t approval.Target) bool { return t.For != "" })
	v.AlsoDeleted = approvaltext.AlsoDeleted(a.Targets)
	v.Dated = slices.ContainsFunc(a.Targets, func(t approval.Target) bool { return !t.Created.IsZero() })
}

func (p *approvalPage) show(w http.ResponseWriter, r *http.Request) {
	if _, err := p.ready(r.Context()); err != nil {
		state, _ := p.s.approvalState()
		if !state.PasskeyMode {
			p.say(w, http.StatusConflict, "Passkeys do not approve here", "The administrator approves with the command that came with the request: weistack approve.")
			return
		}
		p.say(w, http.StatusConflict, "Nothing can be approved now", errPageOff.text)
		return
	}
	a, ok := p.s.approvals.Get(r.PathValue("id"))
	if !ok {
		p.say(w, http.StatusNotFound, "There is no such request", errPageUnknown.text)
		return
	}
	details, err := detailsJSON(a)
	if err != nil {
		p.s.log.ErrorContext(r.Context(), "the approval page", "error", err)
		p.say(w, http.StatusInternalServerError, "This request cannot be shown", errPageInternal.text)
		return
	}
	sum := sha256.Sum256(details)
	d := detailsOf(a)
	v := pageView{
		A: d, Shown: hex.EncodeToString(sum[:]), Waiting: a.State == approval.Pending, High: a.High, Type: toType(a.Targets),
		Who: approvaltext.Shown(d.Asker.Name), Wants: approvaltext.Wants(a.Targets), Final: approvaltext.OnlyDeletes(a.Targets),
		Limited: a.Request.Identity.Session != sha256.Sum256(nil),
	}
	if v.Who == "" {
		v.Who = "A program"
	}
	targetsOf(a, &v)
	links := make([]string, len(d.Asker.Lineage))
	for i, l := range d.Asker.Lineage {
		links[i] = approvaltext.Shown(l)
	}
	v.Lineage = strings.Join(links, " → ")
	var body strings.Builder
	for line := range strings.Lines(d.Body.Text) {
		line, end := strings.CutSuffix(line, "\n")
		body.WriteString(printable.Escape(strings.ReplaceAll(line, "\t", "    ")))
		if end {
			body.WriteByte('\n')
		}
	}
	v.Body = body.String()
	v.Unshown = d.Body.Kind == "other"
	v.Secrets = strings.Contains(d.Body.Text, audit.HiddenValue)
	v.Open = !v.Final || d.Body.Kind != "none" || d.Query != ""
	p.render(w, http.StatusOK, pageTemplate, v)
}

func (p *approvalPage) say(w http.ResponseWriter, status int, title, text string) {
	p.render(w, status, pageTemplate, pageView{Title: title, Text: text})
}

func (p *approvalPage) render(w http.ResponseWriter, status int, t *template.Template, v any) {
	var b bytes.Buffer
	if err := t.Execute(&b, v); err != nil {
		p.s.log.Error("the approval page", "error", err)
		http.Error(w, "WeiStack could not make this page. Its log says why.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(b.Bytes())
}

// PasskeysApprove reports whether only passkeys approve here.
func (s *Server) PasskeysApprove() bool {
	if s.approvals == nil {
		return false
	}
	state, _ := s.approvalState()
	return state.PasskeyMode
}
