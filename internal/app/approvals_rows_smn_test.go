package app

import (
	"net/http"
	"strings"
	"testing"
)

// smnCases are those of topics.
var smnCases = map[string]alongCase{
	"delete a topic": {
		checked: "smn:topic:delete", on: []string{"smn:topic:deleteSubscription"}, takes: []string{"gone smn.topics"}, unseen: "smn:topic:deleteSubscription",
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			const base = "/smn/v2/" + approvalProject + "/notifications/"
			topic := e.topic(t)
			sub := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, base+"topics/"+topic+"/subscriptions",
				`{"protocol":"email","endpoint":"user@example.com"}`), "subscription_urn")
			return http.MethodDelete, base + "topics/" + topic, "", func() bool {
				return strings.Contains(e.must(t, http.StatusOK, http.MethodGet, base+"subscriptions?offset=0&limit=100", ""), sub)
			}
		},
	},
}
