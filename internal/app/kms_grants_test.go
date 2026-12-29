package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/identity"
)

// grantEnv is a WeiStack with a key to grant.
type grantEnv struct {
	agentEnv
	data    string
	account string
	key     string
	cipher  string
}

func newGrantEnv(t *testing.T) grantEnv {
	t.Helper()
	return newGrantEnvWith(t, "enforce")
}

func newGrantEnvWith(t *testing.T, iam string) grantEnv {
	t.Helper()
	data := t.TempDir()
	vars := persistVars(data)
	vars["WEISTACK_IAM"] = iam
	e := grantEnv{agentEnv: newAgentEnvWith(t, vars), data: data}
	e.account = e.accountID(t)
	e.key = jsonField(t, e.kms(t, http.StatusOK, e.root(), "create-key", `"key_alias":"shared"`), "key_info", "key_id")
	e.cipher = jsonField(t, e.kms(t, http.StatusOK, e.root(), "encrypt-data", `"plain_text":"aGk="`), "cipher_text")
	return e
}

func (e grantEnv) root() session { return session{creds: e.admin} }

// kmsIn sends a KMS request about the key in a project, which must answer
// want.
func (e grantEnv) kmsIn(t *testing.T, want int, s session, project, op, members string) string {
	t.Helper()
	if e.key != "" {
		members = `"key_id":"` + e.key + `",` + members
	}
	code, out := e.do(t, s.creds, s.token, http.MethodPost, "/kms/v1.0/"+project+"/kms/"+op, "{"+strings.TrimSuffix(members, ",")+"}")
	if code != want {
		t.Errorf("%s = %d %s, want %d", op, code, out, want)
	}
	if want == http.StatusForbidden && !strings.Contains(out, "KMS.0306") {
		t.Errorf("%s: %s, want KMS.0306", op, out)
	}
	return out
}

func (e grantEnv) kms(t *testing.T, want int, s session, op, members string) string {
	t.Helper()
	return e.kmsIn(t, want, s, backupProject, op, members)
}

// grant lets a user, or with domain an account, perform ops on the key.
func (e grantEnv) grant(t *testing.T, want int, by session, project, grantee, kind string, ops ...string) string {
	t.Helper()
	list, _ := json.Marshal(ops)
	return e.kmsIn(t, want, by, project, "create-grant", `"grantee_principal":"`+grantee+`","grantee_principal_type":"`+kind+`","operations":`+string(list))
}

// policy makes an IAM 5.0 policy and attaches it to a user or a group.
func (e grantEnv) policy(t *testing.T, kind, id, name, doc string) {
	t.Helper()
	quoted, _ := json.Marshal(doc)
	p := jsonField(t, e.call(t, http.StatusCreated, e.admin, http.MethodPost, "/iam/v5/policies",
		`{"policy_name":"`+name+`","policy_document":`+string(quoted)+`}`), "policy", "policy_id")
	e.call(t, http.StatusOK, e.admin, http.MethodPost, "/iam/v5/policies/"+p+"/attach-"+kind, `{"`+kind+`_id":"`+id+`"}`)
}

// groupWith makes a group with a user in it.
func (e grantEnv) groupWith(t *testing.T, name, user string) string {
	t.Helper()
	g := jsonField(t, e.call(t, http.StatusCreated, e.admin, http.MethodPost, "/iam/v3/groups", `{"group":{"name":"`+name+`"}}`), "group", "id")
	e.call(t, http.StatusNoContent, e.admin, http.MethodPut, "/iam/v3/groups/"+g+"/users/"+user, "")
	return g
}

// agencySession assumes a new agency that holds doc, with an optional
// session policy.
func (e grantEnv) agencySession(t *testing.T, name, doc, sessionPolicy string) session {
	t.Helper()
	_, boss := e.newUser(t, name+"-boss", true)
	urn, extra := e.openAgency(t, name, doc), ""
	if sessionPolicy != "" {
		quoted, _ := json.Marshal(sessionPolicy)
		extra = `,"policy":` + string(quoted)
	}
	s, _ := stsSession(t, e.call(t, http.StatusOK, boss, http.MethodPost, "/sts/v5/agencies/assume",
		`{"agency_urn":"`+urn+`","agency_session_name":"s1"`+extra+`}`))
	return s
}

// partner makes a second account, and returns its ID, project and root.
func (e grantEnv) partner(t *testing.T) (id, project string, root session) {
	t.Helper()
	out := e.call(t, http.StatusCreated, e.admin, http.MethodPost, "/_weistack/accounts", `{"name":"partner"}`)
	root = session{creds: identity.Credentials{AccessKey: jsonField(t, out, "credentials", "access_key"), SecretKey: jsonField(t, out, "credentials", "secret_key")}}
	var v struct{ Projects []struct{ ID string } }
	if err := json.Unmarshal([]byte(e.call(t, http.StatusOK, root.creds, http.MethodGet, "/iam/v3/projects", "")), &v); err != nil || len(v.Projects) == 0 {
		t.Fatalf("the partner's projects: %v %v", v, err)
	}
	return jsonField(t, out, "account", "id"), v.Projects[0].ID, root
}

// lastDecision stops WeiStack and returns the decision on op's last event.
func (e grantEnv) lastDecision(t *testing.T, op string) audit.Decision {
	t.Helper()
	if err := e.inst.stop(t); err != nil {
		t.Fatal(err)
	}
	evs := auditEvents(t, e.data, audit.Filter{Operation: op})
	if len(evs) == 0 {
		t.Fatalf("no %s event", op)
	}
	last := evs[0]
	for _, ev := range evs {
		if ev.Seq > last.Seq {
			last = ev
		}
	}
	return last.Decision
}

const (
	encryptHi   = `"plain_text":"aGk="`
	denyKMS     = `{"Version":"5.0","Statement":[{"Sid":"noKMS","Effect":"Deny","Action":["kms:*:*"]}]}`
	denyDecrypt = `{"Version":"5.0","Statement":[{"Effect":"Deny","Action":["kms:cmk:decryptData"]}]}`
	allowKMS    = `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["kms:*:*"]}]}`
	allowOBS    = `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["obs:*:*"]}]}`
)

// A grant needs no policy, and a Deny on its grantee wins over it, for
// every operation it can allow.
func TestDenyWinsOverGrant(t *testing.T) {
	t.Parallel()
	e := newGrantEnv(t)
	id, creds := e.newUser(t, "worker", false)
	u := session{creds: creds}
	all := []string{
		"create-datakey", "create-datakey-without-plaintext", "encrypt-datakey", "decrypt-datakey", "describe-key",
		"create-grant", "retire-grant", "encrypt-data", "decrypt-data",
	}
	g := jsonField(t, e.grant(t, http.StatusOK, e.root(), backupProject, id, "user", all...), "grant_id")
	dk := jsonField(t, e.kms(t, http.StatusOK, u, "create-datakey", ""), "cipher_text")
	plain := make([]byte, 32)
	sum := sha256.Sum256(plain)
	members := map[string]string{
		"encrypt-datakey": `"plain_text":"` + hex.EncodeToString(append(plain, sum[:]...)) + `","datakey_plain_length":"32"`,
		"decrypt-datakey": `"cipher_text":"` + dk + `","datakey_cipher_length":"32"`,
		"create-grant":    `"grantee_principal":"x","operations":["encrypt-data"]`,
		"retire-grant":    `"grant_id":"` + g + `"`,
		"encrypt-data":    encryptHi,
		"decrypt-data":    `"cipher_text":"` + e.cipher + `"`,
	}
	for _, op := range all {
		if op != "retire-grant" {
			e.kms(t, http.StatusOK, u, op, members[op])
		}
	}
	e.policy(t, "user", id, "no-kms", denyKMS)
	for _, op := range all {
		e.kms(t, http.StatusForbidden, u, op, members[op])
	}
	want := audit.Decision{Outcome: audit.OutcomeDenied, By: audit.ByPolicy, Policy: "no-kms", Statement: "noKMS", Detail: "explicit deny by identity-based policy"}
	if d := e.lastDecision(t, "EncryptData"); d != want {
		t.Errorf("decision %+v, want %+v", d, want)
	}
}

func TestDenyOnGroupWinsOverGrant(t *testing.T) {
	t.Parallel()
	e := newGrantEnv(t)
	id, creds := e.newUser(t, "worker", false)
	u := session{creds: creds}
	e.grant(t, http.StatusOK, e.root(), backupProject, id, "user", "encrypt-data")
	e.kms(t, http.StatusOK, u, "encrypt-data", encryptHi)
	e.policy(t, "group", e.groupWith(t, "no-kms", id), "no-kms", denyKMS)
	e.kms(t, http.StatusForbidden, u, "encrypt-data", encryptHi)
}

// A classic Deny granted in the account's project holds whatever project
// the request's path names.
func TestClassicDenyWinsOverGrant(t *testing.T) {
	t.Parallel()
	e := newGrantEnv(t)
	id, creds := e.newUser(t, "worker", false)
	u := session{creds: creds}
	e.grant(t, http.StatusOK, e.root(), backupProject, id, "user", "encrypt-data")
	role := jsonField(t, e.call(t, http.StatusCreated, e.admin, http.MethodPost, "/iam/v3.0/OS-ROLE/roles",
		`{"role":{"display_name":"no-kms","type":"XA","description":"d","policy":{"Version":"1.1","Statement":[{"Effect":"Deny","Action":["kms:*:*"]}]}}}`), "role", "id")
	e.call(t, http.StatusNoContent, e.admin, http.MethodPut, "/iam/v3/projects/"+backupProject+"/groups/"+e.groupWith(t, "no-kms", id)+"/roles/"+role, "")
	for _, project := range []string{backupProject, strings.Repeat("f", 32)} {
		e.kmsIn(t, http.StatusForbidden, u, project, "encrypt-data", encryptHi)
	}
}

// Whoever retires a grant as its retiring principal is held to the same.
func TestDenyWinsOverRetiringPrincipal(t *testing.T) {
	t.Parallel()
	e := newGrantEnv(t)
	id, creds := e.newUser(t, "retirer", false)
	g := jsonField(t, e.kms(t, http.StatusOK, e.root(), "create-grant",
		`"grantee_principal":"x","operations":["encrypt-data"],"retiring_principal":"`+id+`"`), "grant_id")
	e.policy(t, "user", id, "no-kms", denyKMS)
	e.kms(t, http.StatusForbidden, session{creds: creds}, "retire-grant", `"grant_id":"`+g+`"`)
}

// An assumed agency holds a grant to its account. Its own policies need
// not allow the key, but a Deny in them counts, and its session policy
// must allow it.
func TestAgencySessionAndGrant(t *testing.T) {
	t.Parallel()
	e := newGrantEnv(t)
	e.grant(t, http.StatusOK, e.root(), backupProject, e.account, "domain", "encrypt-data")
	onKey := func(id string) string {
		return `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["kms:cmk:encryptData"],"Resource":["kms:*:*:KeyId:` + id + `"]}]}`
	}
	for _, c := range []struct {
		name, policy, session string
		want                  int
	}{
		{"silent", allowOBS, "", http.StatusOK},
		{"denied", denyKMS, "", http.StatusForbidden},
		{"session-allows", allowOBS, onKey(e.key), http.StatusOK},
		{"session-other-key", allowEverything, onKey("0d0466b0-e727-4d9c-b35d-f84bb474a37f"), http.StatusForbidden},
		{"session-silent", allowEverything, allowOBS, http.StatusForbidden},
	} {
		t.Run(c.name, func(t *testing.T) {
			e.kms(t, c.want, e.agencySession(t, c.name, c.policy, c.session), "encrypt-data", encryptHi)
		})
	}
	want := audit.Decision{Outcome: audit.OutcomeDenied, By: audit.BySessionPolicy, Detail: "the session policy does not allow it: implicit deny by identity-based policy"}
	if d := e.lastDecision(t, "EncryptData"); d != want {
		t.Errorf("decision %+v, want %+v", d, want)
	}
}

// Another account's root user uses a granted key; its users too, unless
// their own account's policies deny it. A Deny may name the key's tags.
func TestAnotherAccountsDenyAndGrant(t *testing.T) {
	t.Parallel()
	e := newGrantEnv(t)
	id, project, root := e.partner(t)
	e.grant(t, http.StatusOK, e.root(), backupProject, id, "domain", "encrypt-data")
	e.call(t, http.StatusNoContent, e.admin, http.MethodPost, "/kms/v1.0/"+backupProject+"/kms/"+e.key+"/tags", `{"tag":{"key":"team","value":"x"}}`)

	theirs := e
	theirs.admin = root.creds
	user, creds := theirs.newUser(t, "theirs", false)
	u := session{creds: creds}
	tagged := func(value string) string {
		return `{"Version":"5.0","Statement":[{"Effect":"Deny","Action":["kms:*:*"],"Condition":{"StringEquals":{"g:ResourceTag/team":["` + value + `"]}}}]}`
	}
	e.kmsIn(t, http.StatusOK, root, project, "encrypt-data", encryptHi)
	e.kmsIn(t, http.StatusOK, u, project, "encrypt-data", encryptHi)
	theirs.policy(t, "user", user, "not-y", tagged("y"))
	e.kmsIn(t, http.StatusOK, u, project, "encrypt-data", encryptHi)
	theirs.policy(t, "user", user, "not-x", tagged("x"))
	e.kmsIn(t, http.StatusForbidden, u, project, "encrypt-data", encryptHi)
}

// A caller that only a grant allows to create grants passes on what its
// grants of the key hold, to itself or to anybody.
func TestGranteeGrantsWhatItHolds(t *testing.T) {
	t.Parallel()
	e := newGrantEnv(t)
	id, creds := e.newUser(t, "worker", false)
	friend, friendCreds := e.newUser(t, "friend", false)
	u, f := session{creds: creds}, session{creds: friendCreds}
	decrypt := `"cipher_text":"` + e.cipher + `"`
	e.grant(t, http.StatusOK, e.root(), backupProject, id, "user", "describe-key", "create-grant")
	for _, to := range []string{id, friend} {
		e.grant(t, http.StatusForbidden, u, backupProject, to, "user", "decrypt-data")
		e.grant(t, http.StatusForbidden, u, backupProject, to, "user", "describe-key", "decrypt-data")
	}
	e.kms(t, http.StatusForbidden, u, "decrypt-data", decrypt)
	e.grant(t, http.StatusOK, u, backupProject, friend, "user", "describe-key", "create-grant")
	e.kms(t, http.StatusOK, f, "describe-key", "")
	e.kms(t, http.StatusForbidden, f, "decrypt-data", decrypt)

	// What another grant holds counts for as long as that grant lasts.
	g := jsonField(t, e.kms(t, http.StatusOK, e.root(), "create-grant",
		`"grantee_principal":"`+id+`","operations":["decrypt-data"],"retiring_principal":"`+id+`"`), "grant_id")
	e.grant(t, http.StatusOK, u, backupProject, friend, "user", "decrypt-data")
	e.kms(t, http.StatusOK, f, "decrypt-data", decrypt)
	e.kms(t, http.StatusOK, u, "retire-grant", `"grant_id":"`+g+`"`)
	e.grant(t, http.StatusForbidden, u, backupProject, friend, "user", "decrypt-data")

	want := audit.Decision{Outcome: audit.OutcomeDenied, By: audit.ByGrant, Detail: "the caller's grants of the key do not hold decrypt-data"}
	if d := e.lastDecision(t, "CreateGrant"); d != want {
		t.Errorf("decision %+v, want %+v", d, want)
	}
}

// A policy that allows create-grant, or holding every permission, is not
// limited by a grant held beside it.
func TestPolicyHolderGrantsAnything(t *testing.T) {
	t.Parallel()
	e := newGrantEnv(t)
	id, creds := e.newUser(t, "worker", false)
	boss, bossCreds := e.newUser(t, "boss", true)
	for _, to := range []string{id, boss} {
		e.grant(t, http.StatusOK, e.root(), backupProject, to, "user", "describe-key", "create-grant")
	}
	e.policy(t, "user", id, "all-kms", allowKMS)
	for _, c := range []identity.Credentials{creds, bossCreds} {
		e.grant(t, http.StatusOK, session{creds: c}, backupProject, "x", "user", "decrypt-data")
	}
	e.policy(t, "user", id, "no-decrypt", denyDecrypt)
	e.grant(t, http.StatusOK, session{creds: creds}, backupProject, "x", "user", "decrypt-data")
	want := audit.Decision{Outcome: audit.OutcomeAllowed, By: audit.ByPolicy, Policy: "all-kms"}
	if d := e.lastDecision(t, "CreateGrant"); d != want {
		t.Errorf("decision %+v, want %+v", d, want)
	}
}

// What a Deny or a session policy keeps from a grantee, it cannot grant to
// somebody else.
func TestGranteeGrantsWhatItMayDo(t *testing.T) {
	t.Parallel()
	e := newGrantEnv(t)
	id, creds := e.newUser(t, "worker", false)
	e.grant(t, http.StatusOK, e.root(), backupProject, id, "user", "decrypt-data", "encrypt-data", "create-grant")
	e.grant(t, http.StatusOK, e.root(), backupProject, e.account, "domain", "decrypt-data", "encrypt-data", "create-grant")
	e.grant(t, http.StatusOK, session{creds: creds}, backupProject, "x", "user", "decrypt-data")
	e.policy(t, "user", id, "no-decrypt", denyDecrypt)
	narrowed := e.agencySession(t, "narrowed", allowOBS,
		`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["kms:cmk:createGrant","kms:cmk:encryptData"]}]}`)
	for _, s := range []session{narrowed, {creds: creds}} {
		e.grant(t, http.StatusOK, s, backupProject, "x", "user", "encrypt-data")
		e.grant(t, http.StatusForbidden, s, backupProject, "x", "user", "encrypt-data", "decrypt-data")
	}
	want := audit.Decision{Outcome: audit.OutcomeDenied, By: audit.ByPolicy, Policy: "no-decrypt",
		Detail: "the caller may not grant kms:cmk:decryptData: explicit deny by identity-based policy"}
	if d := e.lastDecision(t, "CreateGrant"); d != want {
		t.Errorf("decision %+v, want %+v", d, want)
	}
}

// Another account holds a key by its grants alone, whatever its own
// policies allow and whether or not permissions are enforced.
func TestAnotherAccountGrantsWhatItHolds(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"enforce", "accept"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			e := newGrantEnvWith(t, mode)
			id, project, root := e.partner(t)
			e.grant(t, http.StatusOK, e.root(), backupProject, id, "domain", "describe-key", "create-grant")
			e.grant(t, http.StatusOK, root, project, "x", "user", "describe-key")
			e.grant(t, http.StatusForbidden, root, project, id, "domain", "decrypt-data")
			e.grant(t, http.StatusOK, e.root(), backupProject, id, "domain", "decrypt-data")
			e.grant(t, http.StatusOK, root, project, "x", "user", "decrypt-data")
			e.grant(t, http.StatusForbidden, root, project, "x", "user", "encrypt-data")
			want := audit.Decision{Outcome: audit.OutcomeDenied, By: audit.ByGrant, Detail: "the caller's grants of the key do not hold encrypt-data"}
			if d := e.lastDecision(t, "CreateGrant"); d != want {
				t.Errorf("decision %+v, want %+v", d, want)
			}
		})
	}
}

// A grant is retired by the user that made it, its retiring principal, or
// its grantee when it holds retire-grant. Holding retire-grant in one grant
// says nothing of the key's other grants, which a policy may still retire.
func TestWhoRetiresAGrant(t *testing.T) {
	t.Parallel()
	e := newGrantEnv(t)
	id, creds := e.newUser(t, "worker", false)
	maker, makerCreds := e.newUser(t, "maker", false)
	keeper, keeperCreds := e.newUser(t, "keeper", false)
	u, m, k := session{creds: creds}, session{creds: makerCreds}, session{creds: keeperCreds}
	partner, project, root := e.partner(t)
	retire := func(want int, s session, project, grant string) {
		t.Helper()
		e.kmsIn(t, want, s, project, "retire-grant", `"grant_id":"`+jsonField(t, grant, "grant_id")+`"`)
	}
	own := e.grant(t, http.StatusOK, e.root(), backupProject, id, "user", "describe-key", "retire-grant")
	theirs := e.grant(t, http.StatusOK, e.root(), backupProject, partner, "domain", "describe-key", "retire-grant")
	victim := e.grant(t, http.StatusOK, e.root(), backupProject, "x", "user", "encrypt-data", "retire-grant")
	plain := e.grant(t, http.StatusOK, e.root(), backupProject, id, "user", "encrypt-data")

	retire(http.StatusForbidden, u, backupProject, victim)
	retire(http.StatusForbidden, u, backupProject, plain)
	retire(http.StatusNotFound, root, project, victim)
	retire(http.StatusOK, u, backupProject, own)
	retire(http.StatusOK, root, project, theirs)

	e.grant(t, http.StatusOK, e.root(), backupProject, maker, "user", "describe-key", "create-grant")
	made := e.grant(t, http.StatusOK, m, backupProject, "x", "user", "describe-key")
	retire(http.StatusForbidden, u, backupProject, made)
	retire(http.StatusOK, m, backupProject, made)

	retire(http.StatusForbidden, k, backupProject, victim)
	e.policy(t, "user", keeper, "all-kms", allowKMS)
	retire(http.StatusOK, k, backupProject, victim)
	if left := e.kms(t, http.StatusOK, e.root(), "list-grants", ""); !strings.Contains(left, jsonField(t, plain, "grant_id")) || strings.Contains(left, jsonField(t, victim, "grant_id")) {
		t.Errorf("left: %s", left)
	}
}
