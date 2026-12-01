package auth

import (
	"net/http/httptest"
	"testing"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/identity"
)

type fakeAccounts map[string]identity.Account

func (f fakeAccounts) AccountByID(id string) (identity.Account, bool) {
	a, ok := f[id]
	return a, ok
}

func TestActor(t *testing.T) {
	t.Parallel()
	acct := identity.Account{ID: "fedcba9876543210fedcba9876543210", Name: "acme"}
	accounts := fakeAccounts{acct.ID: acct}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "[2001:db8::1]:4321"
	r.Header.Set("User-Agent", "ua")

	tests := []struct {
		name string
		id   Identity
		want audit.Actor
	}{
		{"anonymous", Identity{}, audit.Actor{Type: audit.ActorAnonymous}},
		{"unknown key", Identity{AccessKey: "AK"}, audit.Actor{Type: audit.ActorUser, AccessKeyID: "AK"}},
		{"user", Identity{AccessKey: "AK", Known: true, Verified: true, Principal: identity.Principal{AccountID: acct.ID, UserID: "u1", UserName: "alice"}},
			audit.Actor{Type: audit.ActorUser, UserID: "u1", UserName: "alice", AccountName: "acme", PrincipalID: "u1",
				PrincipalURN: "iam::" + acct.ID + ":user:alice", AccessKeyID: "AK", Verified: true}},
		{"root", Identity{AccessKey: "AK", Known: true, Principal: identity.Principal{AccountID: acct.ID, UserID: acct.RootUserID(), UserName: "acme"}},
			audit.Actor{Type: audit.ActorRoot, UserID: acct.RootUserID(), UserName: "acme", AccountName: "acme", PrincipalID: acct.RootUserID(),
				PrincipalURN: "iam::" + acct.ID + ":user:acme", AccessKeyID: "AK"}},
		{"administrator", Identity{AccessKey: "AK", Known: true, Principal: identity.Principal{AccountID: acct.ID, UserName: "admin", Admin: true}},
			audit.Actor{Type: audit.ActorAdministrator, UserID: acct.RootUserID(), UserName: "admin", AccountName: "acme",
				PrincipalID: acct.RootUserID(), PrincipalURN: "weistack::" + acct.ID + ":administrator", AccessKeyID: "AK"}},
		{"assumed agency", Identity{AccessKey: "TMP", Known: true, Temporary: true, Principal: identity.Principal{
			AccountID: acct.ID, Temporary: true, AgencyID: "ag1", AgencyName: "ops", SessionName: "s1"}},
			audit.Actor{Type: audit.ActorAssumedAgency, AccountName: "acme", AgencyName: "ops", SessionName: "s1", PrincipalID: "ag1:s1",
				PrincipalURN: "sts::" + acct.ID + ":assumed-agency:ops/s1", AccessKeyID: "TMP", Temporary: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.want.SourceIP, tt.want.UserAgent = "2001:db8::1", "ua"
			account, got := Actor(r, tt.id, accounts)
			if got != tt.want {
				t.Errorf("actor = %+v\nwant    %+v", got, tt.want)
			}
			if want := tt.id.Principal.AccountID; account != want {
				t.Errorf("account = %q, want %q", account, want)
			}
		})
	}
}
