package app

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/services/smn"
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
	"publish a message": {
		checked: "smn:topic:publish",
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			const base = "/smn/v2/" + approvalProject + "/notifications/"
			topic := e.topic(t)
			return http.MethodPost, base + "topics/" + topic + "/publish", `{"message":"hello"}`, nil
		},
	},
}

// Deleting a topic deletes its subscriptions, so a rule on
// smn:topic:deleteSubscription holds back the topic delete and lists each
// subscription; adding one more subscription after approval requires a new
// approval.
func TestDeletingATopicNeedsTheSubscriptionRule(t *testing.T) {
	t.Parallel()
	const base = "/smn/v2/" + approvalProject + "/notifications/"
	e := newApprovalEnv(t, `{"id":"subs","actions":["smn:topic:deleteSubscription"]}`)

	// A topic with no subscriptions is deleted without waiting.
	emptyURN := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, base+"topics",
		`{"name":"empty-topic","display_name":"d"}`), "topic_urn")
	if code, out := e.do(e.user, http.MethodDelete, base+"topics/"+emptyURN, ""); code != http.StatusOK {
		t.Fatalf("delete empty topic: %d %s", code, out)
	}

	// A topic with a subscription waits and shows the masked subscription.
	urn := e.topic(t)
	sub1 := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, base+"topics/"+urn+"/subscriptions",
		`{"protocol":"email","endpoint":"secret.user@example.com"}`), "subscription_urn")
	delPath := base + "topics/" + urn

	asked := e.refused(t, approval.CodeNeeded, http.MethodDelete, delPath, "")
	firstID := waitsAs(asked)
	detailsRaw := e.must(t, http.StatusOK, http.MethodGet, "/_weistack/approvals/"+firstID+"/details", "")
	if strings.Contains(detailsRaw, "secret.user@example.com") {
		t.Fatalf("delete details leaked full email address:\n%s", detailsRaw)
	}
	var details approvalDetailResp
	if err := json.Unmarshal([]byte(detailsRaw), &details); err != nil {
		t.Fatal(err)
	}
	prompt := approvalPrompt(details)
	for _, want := range []string{
		"this one      alerts, ",
		", sha256 ",
		"also deleted  subscription: email to ***@example.com",
		"[rule subs]",
	} {
		if !strings.Contains(prompt, want) {
			t.Errorf("approve prompt missing %q:\n%s", want, prompt)
		}
	}

	// Approve the first set, then add one more subscription: a new approval is required.
	e.approve(t, asked)
	sub2 := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, base+"topics/"+urn+"/subscriptions",
		`{"protocol":"sms","endpoint":"+19851100199"}`), "subscription_urn")

	again := e.refused(t, approval.CodeNeeded, http.MethodDelete, delPath, "")
	if waitsAs(again) == firstID {
		t.Fatalf("adding a subscription reused approval %s", firstID)
	}
	if subs := e.must(t, http.StatusOK, http.MethodGet, base+"subscriptions?offset=0&limit=100", ""); !strings.Contains(subs, sub1) || !strings.Contains(subs, sub2) {
		t.Fatalf("subscriptions changed while held back: %s", subs)
	}

	// Approving the updated set deletes the topic and both subscriptions.
	e.approve(t, again)
	if code, out := e.do(e.user, http.MethodDelete, delPath, ""); code != http.StatusOK {
		t.Fatalf("approved delete: %d %s", code, out)
	}
	if subs := e.must(t, http.StatusOK, http.MethodGet, base+"subscriptions?offset=0&limit=100", ""); strings.Contains(subs, sub1) || strings.Contains(subs, sub2) {
		t.Fatalf("subscriptions left behind after approved delete: %s", subs)
	}

	// A rule limited to one topic's URN holds back only that topic's delete.
	urnA := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, base+"topics", `{"name":"topic-a"}`), "topic_urn")
	idA := e.only(t, inventory.SMNTopics)
	urnB := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, base+"topics", `{"name":"topic-b"}`), "topic_urn")
	e.must(t, http.StatusCreated, http.MethodPost, base+"topics/"+urnA+"/subscriptions", `{"protocol":"email","endpoint":"a@example.com"}`)
	e.must(t, http.StatusCreated, http.MethodPost, base+"topics/"+urnB+"/subscriptions", `{"protocol":"email","endpoint":"b@example.com"}`)

	topicAURN := smn.TopicResourceURN("ap-southeast-1", e.account.ID, idA)
	e.rules.use(t, `{"id":"only-a","actions":["smn:topic:deleteSubscription"],"resources":["`+topicAURN+`"]}`)
	e.refused(t, approval.CodeNeeded, http.MethodDelete, base+"topics/"+urnA, "")
	if code, out := e.do(e.user, http.MethodDelete, base+"topics/"+urnB, ""); code != http.StatusOK {
		t.Fatalf("unmatched topic-b delete: %d %s", code, out)
	}
}

func TestSMNRulesTestAndPublishPrompt(t *testing.T) {
	t.Parallel()

	// rules test reports AlsoHolds for smn:topic:deleteSubscription and does not
	// mark smn:topic:publish or smn:topic:delete as unapprovable.
	rs, err := approval.ParseRules([]byte(`{"version":1,"rules":[
		{"id":"subs","actions":["smn:topic:deleteSubscription"]},
		{"id":"pub","actions":["smn:topic:publish"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	got := formatRulesAnalysis(approval.Analyze(rs, rulesOptions(approval.Starter(), "the starter")), false)
	for _, want := range []string{
		"  also holds back: smn:topic:delete, when it takes subscriptions along (smn:topic:deleteSubscription)\n",
		"  does not cover: messages from Config. rms:trackerConfig:put sets where they go, and they are sent without asking; name it too to stop that\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("rules test output missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "cannot be approved: smn:topic:publish") || strings.Contains(got, "cannot be approved: smn:topic:delete") {
		t.Errorf("SMN publish or delete still marked cannot be approved:\n%s", got)
	}

	// Publish with an invalid body under a rule answers 0904, not 400; without a
	// rule it answers the normal SMN error.
	const base = "/smn/v2/" + approvalProject + "/notifications/"
	e := newApprovalEnv(t, `{"id":"pub","actions":["smn:topic:publish"]}`)
	urn := e.topic(t)
	pubPath := base + "topics/" + urn + "/publish"
	e.refused(t, approval.CodeUnavailable, http.MethodPost, pubPath, `{}`)

	e.rules.use(t, "")
	if code, out := e.do(e.user, http.MethodPost, pubPath, `{}`); code != http.StatusForbidden || !strings.Contains(out, "SMN.0009") {
		t.Fatalf("invalid publish without rule: %d %s, want 403 SMN.0009", code, out)
	}
}
