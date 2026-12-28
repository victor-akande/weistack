package server

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/victor-akande/weistack/internal/core/approval"
)

// approvalRows are what approvals know of the actions of some services
// beyond their check. Each group of services has a file of its own.
//
// An action whose lister arrives moves in the same commit: its row goes
// from along to holds, and out of listed and refused if the lister pins
// what was missing. Then it is never in neither.
type approvalRows struct {
	// along are the calls that take other resources along that nothing
	// lists, so that they cannot be approved: see takesAlong.
	along map[string]taken
	// listed are the actions that name a resource, and that still need a
	// lister's hash of what they act on, and why.
	listed map[string]string
	// refused are the actions, besides reads, whose check names no
	// resource and whose route has no ID either, and why.
	refused map[string]string
	// holds are the calls whose lister gives other actions, for a rule to
	// match. A lister that gives one that is not here is an error.
	holds map[string]taken
	// partly are the actions of which some calls can be approved and some
	// cannot: what follows the action's name to say which, and why.
	partly map[string]string
}

// approvalGroups are all rows. An action is in one group's.
var approvalGroups = map[string]approvalRows{
	"core": coreRows, "obs": obsRows, "smn": smnRows, "cts": ctsRows, "kps": kpsRows, "elb": elbRows, "net": netRows,
	"others": {refused: map[string]string{
		"iam:agencies:grantRoleOnEnterpriseProject":  "its body names the agencies",
		"iam:agencies:revokeRoleOnEnterpriseProject": "its body names the agencies",

		"kms::generateRandom": "it acts on no resource",

		"rms:trackerConfig:delete": "there is one recorder, and it can be set again",
		"rms:trackerConfig:put":    "it names a bucket, a topic and an agency by name",

		"sts::decodeAuthorizationMessage": "it acts on no resource",
	}},
}

var allRows = func() approvalRows {
	rows, err := joinRows(approvalGroups)
	if err != nil {
		panic(err)
	}
	return rows
}()

var (
	// takesAlong is the closed table of actions that take other resources
	// along. Without it a rule on deleting volumes would not stop a
	// server's delete from destroying one, and a disk attached after a
	// person approved the server's delete would go too, unseen.
	//
	// Nothing here says which resources they are. So a rule on any of the
	// actions refuses the call, and so does a rule on the call itself: it
	// cannot be approved before something lists them.
	takesAlong = allRows.along

	// listed are actions that name a resource, and that still need a
	// lister's hash of what they act on: without one they cannot be
	// approved. Every check on an object is one too, as another object can
	// take its key.
	listed = allRows.listed

	// notApprovable are the actions, besides reads, whose check names no
	// resource and whose route has no ID either, and why. Such a call is
	// refused without this table; it is for telling a rule's author, and
	// TestEveryRouteIsPinnedOrRefused keeps it complete.
	notApprovable = allRows.refused

	// alsoHolds are the actions that listers give, by the action checked.
	alsoHolds = allRows.holds

	// partlyApprovable are the actions of which only some calls can be
	// approved. It is for telling a rule's author.
	partlyApprovable = allRows.partly
)

// joinRows puts the groups together. Two groups with one action are an
// error, and so is an action that is both listed and not.
func joinRows(groups map[string]approvalRows) (approvalRows, error) {
	all := approvalRows{along: map[string]taken{}, listed: map[string]string{}, refused: map[string]string{}, holds: map[string]taken{}, partly: map[string]string{}}
	group := map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(groups)) {
		g := groups[name]
		for _, action := range slices.Concat(slices.Collect(maps.Keys(g.along)), slices.Collect(maps.Keys(g.listed)),
			slices.Collect(maps.Keys(g.refused)), slices.Collect(maps.Keys(g.holds)), slices.Collect(maps.Keys(g.partly))) {
			if other := group[action]; other != "" && other != name {
				return approvalRows{}, fmt.Errorf("server: the approval rows of %s and %s both have %s", other, name, action)
			}
			group[action] = name
		}
		for action := range g.along {
			if _, ok := g.holds[action]; ok {
				return approvalRows{}, fmt.Errorf("server: the approval rows of %s have %s in along and in holds", name, action)
			}
		}
		maps.Copy(all.along, g.along)
		maps.Copy(all.listed, g.listed)
		maps.Copy(all.refused, g.refused)
		maps.Copy(all.holds, g.holds)
		maps.Copy(all.partly, g.partly)
	}
	return all, nil
}

// checkListers compares the rows with the listers of the services. A lister
// beside a row in along would silently replace its refusal, and a row in
// holds without a lister would show a person nothing.
func checkListers(rows approvalRows, listers map[string]approval.Lister) error {
	for _, action := range slices.Sorted(maps.Keys(listers)) {
		if _, ok := rows.along[action]; ok {
			return fmt.Errorf("server: %s has a lister, and its approval row still says that nothing lists what it takes along", action)
		}
		if listers[action] == nil {
			return fmt.Errorf("server: the lister of %s is nil", action)
		}
	}
	for _, action := range slices.Sorted(maps.Keys(rows.holds)) {
		if listers[action] == nil {
			return fmt.Errorf("server: the approval row of %s says what its lister gives, and it has none", action)
		}
	}
	return nil
}

// Taken says that a call of Action also does what the actions in Also do.
type Taken struct {
	Action string
	Also   []string
	// Always is false when it depends on the request.
	Always bool
}

// TakesAlong returns the calls that a rule on one of the actions in Also
// refuses, because WeiStack cannot list for a person what goes along.
func TakesAlong() []Taken { return takenList(takesAlong) }

// AlsoHolds returns the calls that a rule on one of the actions in Also
// holds back for a person, who then sees what goes along.
func AlsoHolds() []Taken { return takenList(alsoHolds) }

func takenList(table map[string]taken) []Taken {
	out := make([]Taken, 0, len(table))
	for _, action := range slices.Sorted(maps.Keys(table)) {
		row := table[action]
		out = append(out, Taken{Action: action, Also: slices.Clone(row.actions), Always: row.always()})
	}
	return out
}

func (k taken) always() bool { return k.inBody == nil && k.when == nil }

// WhyNotApprovable returns why no call of action can be approved, or why
// some cannot, for the author of a rule on it: "it" is the call. When only
// some cannot, it starts with the action, to say which, or with "when it".
// It returns "" when each can.
func WhyNotApprovable(action string) string {
	if why := notApprovable[action]; why != "" {
		return why
	}
	if why := listed[action]; why != "" {
		return why
	}
	if which := partlyApprovable[action]; which != "" {
		return action + which
	}
	if readsWhatever[action] {
		return whyRead
	}
	row, ok := takesAlong[action]
	if !ok {
		return ""
	}
	does, them := row.does()
	if row.always() {
		return fmt.Sprintf("it %s, and WeiStack cannot list %s", does, them)
	}
	return fmt.Sprintf("when it %s, WeiStack cannot list %s", does, them)
}

// alongWords name what an action takes along, by the action that would do
// the same: "it takes <what> along".
var alongWords = map[string]string{
	"eip:bandwidths:delete":              "bandwidths",
	"eip:publicIps:delete":               "EIPs",
	"elb:healthmonitors:delete":          "health monitors",
	"elb:l7policies:delete":              "L7 policies",
	"elb:l7rules:delete":                 "L7 rules",
	"elb:listeners:delete":               "listeners",
	"elb:members:delete":                 "members",
	"elb:pools:delete":                   "pools",
	"evs:snapshots:delete":               "snapshots",
	"evs:volumes:delete":                 "disks",
	"iam::deleteAccessKey":               "access keys",
	"iam:credentials:deleteCredentialV5": "access keys",
	"smn:topic:deleteSubscription":       "subscriptions",
	"vpc:securityGroupRules:delete":      "rules",
}

// doesWords are for the actions that take nothing away: "it <does>".
var doesWords = map[string]string{
	"ecs:cloudServers:attach":            "attaches a disk to a server",
	"eip:bandwidths:insertPublicIps":     "puts an EIP into a shared bandwidth",
	"eip:publicIps:associateInstance":    "attaches an EIP",
	"eip:publicIps:disassociateInstance": "lets go of an EIP",
	"iam:policies:setDefaultVersionV5":   "changes the version of a policy that applies",
	"obs:bucket:createBucket":            "makes a bucket",
}

// does says what a call of the row does besides, and which pronoun stands
// for what it does that to.
func (k taken) does() (does, them string) {
	var along, others []string
	for _, a := range k.actions {
		if w := alongWords[a]; w != "" {
			along = append(along, w)
		} else {
			others = append(others, doesWords[a])
		}
	}
	if len(along) > 0 {
		others = append(others, "takes "+enumerate(along, "and")+" along")
		return enumerate(others, "or"), "them"
	}
	return enumerate(others, "or"), "it"
}

// enumerate joins words: "a, b and c".
func enumerate(words []string, last string) string {
	if len(words) < 2 {
		return strings.Join(words, "")
	}
	n := len(words) - 1
	return strings.Join(words[:n], ", ") + " " + last + " " + words[n]
}
