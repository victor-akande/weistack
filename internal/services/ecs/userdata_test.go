package ecs

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/victor-akande/weistack/internal/core/store"
)

// rawServer returns the stored bytes of a server record.
func (e *env) rawServer(t *testing.T, id string) []byte {
	t.Helper()
	rec, err := e.store.Get(t.Context(), store.Scope{Region: testRegion, ProjectID: testProject, Kind: kindServer}, id)
	if err != nil {
		t.Fatalf("get server record: %v", err)
	}
	return rec.Data
}

// assertSealed fails if the stored record of server id holds plain in
// clear text, in the legacy field or anywhere else.
func (e *env) assertSealed(t *testing.T, id, plain string) {
	t.Helper()
	data := e.rawServer(t, id)
	if bytes.Contains(data, []byte(plain)) {
		t.Fatalf("the stored server record holds the user data in clear text: %s", data)
	}
	var srv Server
	if err := json.Unmarshal(data, &srv); err != nil {
		t.Fatal(err)
	}
	if srv.UserData != "" || len(srv.SealedUserData) == 0 {
		t.Fatalf("stored user_data = %q, sealed_user_data has %d bytes", srv.UserData, len(srv.SealedUserData))
	}
}

func (e *env) showUserData(t *testing.T, id string) *string {
	t.Helper()
	status, out := e.call(t, http.MethodGet, serversPath+"/"+id, "")
	if status != http.StatusOK {
		t.Fatalf("show: %d %s", status, out)
	}
	return decodeInto[serverResponse](t, out).Server.UserData
}

func TestUserDataIsSealedAtRest(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	n := e.mustNetwork(t, testTenant, "192.168.1.0/24")

	created := base64.StdEncoding.EncodeToString([]byte("#!/bin/sh\necho created-canary-3f9a\n"))
	_, ids := e.mustCreate(t, n.serverBody("user_data", `"`+created+`"`))
	e.settle(t)
	id := ids[0]

	e.assertSealed(t, id, created)
	if got := e.showUserData(t, id); got == nil || *got != created {
		t.Fatalf("show user_data = %v, want %q", got, created)
	}

	// ListServersDetails serves it opened too.
	status, out := e.call(t, http.MethodGet, serversPath+"/detail", "")
	if status != http.StatusOK {
		t.Fatalf("list: %d %s", status, out)
	}
	list := decodeInto[struct {
		Servers []ServerDetail `json:"servers"`
	}](t, out)
	if len(list.Servers) != 1 || list.Servers[0].UserData == nil || *list.Servers[0].UserData != created {
		t.Fatalf("list user_data: %s", out)
	}

	// UpdateServer seals the new value and serves it back.
	updated := base64.StdEncoding.EncodeToString([]byte("#!/bin/sh\necho updated-canary-7c21\n"))
	status, out = e.call(t, http.MethodPut, serversPath+"/"+id, `{"server": {"user_data": "`+updated+`"}}`)
	res := decodeInto[updateServerResponse](t, out).Server
	if status != http.StatusOK || res.UserData == nil || *res.UserData != updated {
		t.Fatalf("update: %d %s", status, out)
	}
	e.assertSealed(t, id, updated)
	if got := e.showUserData(t, id); got == nil || *got != updated {
		t.Fatalf("show after update = %v, want %q", got, updated)
	}

	// A server created without user data has none, sealed or not.
	_, plainIDs := e.mustCreate(t, n.serverBody("name", `"no-user-data"`))
	e.settle(t)
	if got := e.showUserData(t, plainIDs[0]); got != nil {
		t.Fatalf("user_data = %q, want none", *got)
	}
	if srv := e.server(t, plainIDs[0]); srv.UserData != "" || srv.SealedUserData != nil {
		t.Fatalf("stored user data on a server without any: %+v", srv)
	}
}

// Releases before v0.5.0 stored user_data in clear text. Such records are
// served as they are, and Resume seals them.
func TestLegacyUserDataIsServedThenSealed(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	n := e.mustNetwork(t, testTenant, "192.168.1.0/24")
	_, ids := e.mustCreate(t, n.serverBody())
	e.settle(t)
	id := ids[0]

	legacy := base64.StdEncoding.EncodeToString([]byte("#cloud-config\npassword: legacy-canary-91be\n"))
	scope := store.Scope{Region: testRegion, ProjectID: testProject, Kind: kindServer}
	rec, err := e.store.Get(t.Context(), scope, id)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(rec.Data, &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "sealed_user_data")
	fields["user_data"] = legacy
	data, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.Put(t.Context(), scope, id, data); err != nil {
		t.Fatal(err)
	}

	if got := e.showUserData(t, id); got == nil || *got != legacy {
		t.Fatalf("legacy user_data before Resume = %v, want %q", got, legacy)
	}
	if err := e.svc.Resume(t.Context()); err != nil {
		t.Fatalf("Resume: %v", err)
	}
	e.assertSealed(t, id, legacy)
	if got := e.showUserData(t, id); got == nil || *got != legacy {
		t.Fatalf("legacy user_data after Resume = %v, want %q", got, legacy)
	}
}

// A sealed user_data is bound to its server: copied to another server's
// record, it does not open there.
func TestSealedUserDataIsBoundToItsServer(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	n := e.mustNetwork(t, testTenant, "192.168.1.0/24")
	ud := base64.StdEncoding.EncodeToString([]byte("bound-canary"))
	_, ids := e.mustCreate(t, n.serverBody("user_data", `"`+ud+`"`, "count", "2"))
	e.settle(t)

	a, b := e.server(t, ids[0]), e.server(t, ids[1])
	b.SealedUserData = a.SealedUserData
	if got := e.svc.userData(t.Context(), b); got != nil {
		t.Fatalf("a sealed user_data opened on another server: %q", *got)
	}
	if got := e.svc.userData(t.Context(), a); got == nil || *got != ud {
		t.Fatalf("user_data = %v, want %q", got, ud)
	}
}
