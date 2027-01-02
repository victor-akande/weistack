package iam

import (
	"net/http"
	"slices"
	"testing"
	"time"
)

func TestNames(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.newAgent(t, "bot", time.Hour)
	if _, _, err := e.svc.NewAccount(t.Context(), "partner", nil); err != nil {
		t.Fatal(err)
	}
	if w, out := e.do(t, http.MethodPost, "/v5/users", `{"name":"ann"}`, as(adminKey)...); w.Code != http.StatusCreated {
		t.Fatalf("%d %v", w.Code, out)
	}
	users, agencies, err := e.svc.Names(t.Context())
	if err != nil || !slices.Contains(users, "ann") || !slices.Contains(users, "weistack-agent-bot") || !slices.Contains(users, "partner") ||
		!slices.Contains(agencies, "weistack-agent-bot") || slices.Contains(agencies, "ann") {
		t.Errorf("users %v, agencies %v, %v", users, agencies, err)
	}
}
