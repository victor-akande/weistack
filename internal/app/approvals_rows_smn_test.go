package app

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/store"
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

// messageDeliver is a published message on its way to the subscribers.
var messageDeliver = laterEffect{
	action: "smn:topic:publish",
	prepare: func(t *testing.T, e approvalEnv) laterCall {
		const base = "/smn/v2/" + approvalProject + "/notifications/"
		in, topic := newInbox(t), e.topic(t)
		subscribe := func(t *testing.T, e approvalEnv, name string) string {
			t.Helper()
			return jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, base+"topics/"+topic+"/subscriptions",
				`{"protocol":"http","endpoint":"`+in.url(name)+`"}`), "subscription_urn")
		}
		confirm := func(t *testing.T, e approvalEnv, name string) {
			t.Helper()
			_, query, _ := strings.Cut(in.last(name).SubscribeURL, "?")
			e.must(t, http.StatusOK, http.MethodGet, "/smn/rest/v2/notifications/subscription/confirm?"+query, "")
		}
		first := subscribe(t, e, "first")
		subscribe(t, e, "other")
		e.finish(t)
		confirm(t, e, "first")
		confirm(t, e, "other")
		template := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, base+"message_template",
			`{"message_template_name":"tpl","protocol":"default","content":"for {who}"}`), "message_template_id")
		got := func(want map[string][]string) func(*testing.T, approvalEnv) {
			return func(t *testing.T, _ approvalEnv) {
				t.Helper()
				for _, name := range []string{"first", "other", "late"} {
					if texts := in.published(name); !slices.Equal(texts, want[name]) {
						t.Errorf("%s got %q, want %q", name, texts, want[name])
					}
				}
			}
		}
		text := []string{"for you"}
		return laterCall{method: http.MethodPost, path: base + "topics/" + topic + "/publish", body: `{"message_template_name":"tpl","tags":{"who":"you"}}`, changes: map[string]laterChange{
			"somebody joins": {
				begin: func(t *testing.T, e approvalEnv) {
					subscribe(t, e, "late")
					e.finish(t)
				},
				do:     func(t *testing.T, e approvalEnv) { confirm(t, e, "late") },
				spared: got(map[string][]string{"first": text, "other": text}),
			},
			"a subscriber is deleted and joins again": {
				do: func(t *testing.T, e approvalEnv) {
					e.must(t, http.StatusOK, http.MethodDelete, base+"subscriptions/"+first, "")
					// Its link waits like the message, so the record is what confirms it.
					urn := subscribe(t, e, "first")
					subs := store.Of[smn.Subscription](e.store, store.Scope{Region: "ap-southeast-1", ProjectID: approvalProject, Kind: "smn.subscription"})
					if _, err := subs.Update(t.Context(), urn[strings.LastIndex(urn, ":")+1:], func(s *smn.Subscription) error {
						s.Status = 1
						return nil
					}); err != nil {
						t.Fatal(err)
					}
				},
				spared: got(map[string][]string{"other": text}),
			},
			"the template is edited": {
				do: func(t *testing.T, e approvalEnv) {
					e.must(t, http.StatusOK, http.MethodPut, base+"message_template/"+template, `{"content":"something else"}`)
				},
				spared: got(map[string][]string{"first": text, "other": text}),
			},
		}}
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

// Once the call is sent for other targets than were shown, the answer to the
// old ones is refused.
func TestAnswerAfterTheTargetsChanged(t *testing.T) {
	t.Parallel()
	const base = "/smn/v2/" + approvalProject + "/notifications/"
	e := newApprovalEnv(t, `{"id":"subs","actions":["smn:topic:deleteSubscription"]}`)
	topic := base + "topics/" + e.topic(t)
	subscribe := func(address string) {
		e.must(t, http.StatusCreated, http.MethodPost, topic+"/subscriptions", `{"protocol":"email","endpoint":"`+address+`"}`)
	}
	subscribe("one@example.com")
	path := "/_weistack/approvals/" + waitsAs(e.refused(t, approval.CodeNeeded, http.MethodDelete, topic, ""))
	details := e.must(t, http.StatusOK, http.MethodGet, path+"/details", "")
	subscribe("two@example.com")
	second := e.refused(t, approval.CodeNeeded, http.MethodDelete, topic, "")
	if out := e.must(t, http.StatusConflict, http.MethodPost, path+"/approve", `{"shown":"`+shownHash(details)+`"}`); !strings.Contains(out, "approvals status shows what waits") {
		t.Errorf("the answer to the old targets: %s", out)
	}
	e.refused(t, approval.CodeWaiting, http.MethodDelete, topic, "")
	e.approve(t, second)
	if code, out := e.do(e.user, http.MethodDelete, topic, ""); code != http.StatusOK {
		t.Fatalf("approved delete: %d %s", code, out)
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
