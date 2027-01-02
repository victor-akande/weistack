// Package approvaltext words what a person approves. The command and the
// approval page use the same words.
package approvaltext

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/policy"
	"github.com/victor-akande/weistack/internal/core/printable"
)

// Shown is a value of a request on a line of ours. The parts of a line are
// three spaces apart, so a value keeps no two spaces together: it cannot
// pass for the next part.
func Shown(s string) string {
	return strings.ReplaceAll(printable.Escape(s), "  ", ` \u0020`)
}

// Group is one thing that a call names, with what goes with it.
type Group struct {
	Target approval.Target
	Parts  []string // the action, what says which one it is, and its rules
	With   []string // whole lines, indented
}

// Groups sorts what a call acts on under what it names. Nothing in ts is
// left out: rest has the lines whose own target is not in ts, and note is
// what a person has to know that no line can show.
func Groups(ts []approval.Target) (groups []Group, rest []string, note string) {
	var mains []approval.Target
	var deps []approval.Target
	for _, t := range ts {
		if t.For == "" {
			mains = append(mains, t)
		} else {
			deps = append(deps, t)
		}
	}

	usedDep := make([]bool, len(deps))
	shownBuckets := map[string]bool{}
	// line is what says dep, or "" for a bucket that was shown before.
	line := func(dep approval.Target) string {
		if isBucketDetailEntry(dep) {
			key := dep.Name + "|" + dep.Created.UTC().Format(time.RFC3339Nano)
			if shownBuckets[key] {
				return ""
			}
			shownBuckets[key] = true
			return formatBucketDetail(dep)
		}
		if dep.For == "smn:topic:publish" && dep.Effect == approval.EffectUses && !isSelfTargetEntry(dep) {
			note = "This does not show the text of a template. Read it in SMN before you approve."
		}
		return formatDependentTarget(dep)
	}

	for _, t := range mains {
		g := Group{Target: t, Parts: mainParts(t)}
		for _, bucket := range []bool{true, false} { // buckets first
			for i, dep := range deps {
				if usedDep[i] || dep.For != t.Action || dep.Of != t.URN || isBucketDetailEntry(dep) != bucket {
					continue
				}
				usedDep[i] = true
				if l := line(dep); l != "" {
					g.With = append(g.With, l)
				}
			}
		}
		groups = append(groups, g)
	}
	for i, dep := range deps {
		if usedDep[i] {
			continue
		}
		if l := line(dep); l != "" {
			rest = append(rest, l)
		}
	}
	return groups, rest, note
}

// Targets says what a call acts on, one line for each resource. Each value
// is escaped, so that none can begin a line of its own. Lines of what goes
// with a resource are indented further than its own.
func Targets(ts []approval.Target) string {
	var b strings.Builder
	total := Resources(ts)
	ruled := countRuledResources(ts)
	switch {
	case total == 1:
		b.WriteString("It acts on 1 resource:\n")
	case ruled > 0:
		fmt.Fprintf(&b, "It acts on %d resources, %d of them named by a rule:\n", total, ruled)
	default:
		fmt.Fprintf(&b, "It acts on %d resources:\n", total)
	}
	groups, rest, note := Groups(ts)
	for _, g := range groups {
		b.WriteString("  " + strings.Join(g.Parts, "   ") + "\n" + strings.Join(g.With, ""))
	}
	b.WriteString(strings.Join(rest, ""))
	if note != "" {
		b.WriteString("  " + note + "\n")
	}
	return b.String()
}

func countRuledResources(ts []approval.Target) int {
	n := 0
	for _, t := range ts {
		if t.Refused || isSelfTargetEntry(t) || isMadeEntry(t) || isBucketDetailEntry(t) {
			continue
		}
		if len(t.Rules) > 0 {
			n++
		}
	}
	return n
}

func mainParts(t approval.Target) []string {
	var parts []string
	parts = append(parts, Shown(t.Action))

	switch {
	case t.Found:
		if t.Name != "" {
			parts = append(parts, Shown(t.Name))
		}
		if t.ID != "" && t.ID != t.Name {
			parts = append(parts, Shown(t.ID))
		}
		if !t.Created.IsZero() {
			parts = append(parts, "created "+t.Created.UTC().Format("2006-01-02 15:04:05"))
		}
		if t.Name == "" && t.ID == "" && t.URN != "" {
			parts = append(parts, Shown(t.URN))
		}
	case t.Name != "":
		parts = append(parts, Shown(t.Name))
		if t.ID != "" && t.ID != t.Name {
			parts = append(parts, Shown(t.ID))
		}
		if !t.Created.IsZero() {
			parts = append(parts, "created "+t.Created.UTC().Format("2006-01-02 15:04:05"))
		} else if t.Hash != "" {
			parts = append(parts, targetHash(t))
		}
	case t.ID != "":
		parts = append(parts, Shown(t.ID))
		if !t.Created.IsZero() {
			parts = append(parts, "created "+t.Created.UTC().Format("2006-01-02 15:04:05"))
		}
	case t.Refused:
		if t.URN != "" {
			parts = append(parts, Shown(t.URN))
		}
	case t.URN == "" || policy.NamesNone(t.URN):
		parts = append(parts, "does not exist yet: read Call")
	default:
		parts = append(parts, Shown(t.URN), "WeiStack has no name for this type")
	}

	return append(parts, formatRuleBracket(t))
}

func formatBucketDetail(dep approval.Target) string {
	desc := Shown(dep.Name)
	if desc == "" {
		desc = Shown(dep.ID)
	}
	if !dep.Created.IsZero() {
		desc += ", created " + dep.Created.UTC().Format("2006-01-02 15:04:05")
	}
	return fmt.Sprintf("    %-14s%s\n", "in bucket", desc)
}

// targetHash shows what pins t. An object's is not the SHA-256 of its
// content, and somebody could compare it with one.
func targetHash(t approval.Target) string {
	word := "sha256 "
	if u, ok := authz.ParseURN(t.URN); ok && u.Service == "obs" && u.Type == "object" {
		word = "version "
	}
	return word + ShortHash(t.Hash, 12)
}

// namesNoObject reports whether dep says that a write finds no object under
// its key, or replaces none yet: it has no version to show.
func namesNoObject(dep approval.Target) bool {
	u, ok := authz.ParseURN(dep.URN)
	return ok && u.Service == "obs" && u.Type == "object" && dep.Effect == approval.EffectUses && dep.ID == "" && dep.For != "obs:object:getObject"
}

func formatDependentTarget(dep approval.Target) string {
	self := isSelfTargetEntry(dep)
	label := dependentEffectLabel(dep.Effect, self)

	var prefix string
	if len(label) < 14 {
		prefix = fmt.Sprintf("    %-14s", label)
	} else {
		prefix = fmt.Sprintf("    %s   ", label)
	}

	noun := ""
	if !self {
		noun = dependentNoun(dep.Action)
	}

	var main string
	switch {
	case dep.Name != "":
		main = Shown(dep.Name)
	case dep.ID != "":
		main = Shown(dep.ID)
	case dep.URN != "":
		main = Shown(dep.URN)
	}
	if noun != "" {
		if main != "" {
			main = noun + " " + main
		} else {
			main = noun
		}
	}

	var details []string
	if main != "" {
		details = append(details, main)
	}
	if !self && dep.ID != "" && dep.ID != dep.Name && dep.Name != "" {
		details = append(details, Shown(dep.ID))
	}

	line := strings.Join(details, "   ")
	if !dep.Created.IsZero() {
		if line != "" {
			line += ", created " + dep.Created.UTC().Format("2006-01-02 15:04:05")
		} else {
			line = "created " + dep.Created.UTC().Format("2006-01-02 15:04:05")
		}
	}
	// The hash of a thing that is not there yet tells a person nothing. An
	// entry with an ID is of a thing that is, such as an EIP's port.
	unmade := dep.Effect == approval.EffectCreated || (dep.ID == "" && dep.URN != "" && policy.NamesNone(dep.URN))
	if dep.Hash != "" && !unmade && !namesNoObject(dep) {
		h := targetHash(dep)
		if line != "" {
			line += ", " + h
		} else {
			line = h
		}
	}

	if dep.Refused || dep.Action != "" || len(dep.Rules) > 0 {
		line += "   " + formatRuleBracket(dep)
	}
	return prefix + line + "\n"
}

func dependentEffectLabel(effect string, self bool) string {
	if self {
		switch effect {
		case approval.EffectDeleted:
			return "this one"
		case "replaced":
			return "replaces"
		case approval.EffectReleased:
			return "lets go"
		case approval.EffectAttached:
			return "attaches"
		case approval.EffectUses:
			return "now"
		default:
			return "now"
		}
	}
	switch effect {
	case approval.EffectDeleted:
		return "also deleted"
	case "replaced":
		return "also replaced"
	case approval.EffectReleased:
		return "also released"
	case approval.EffectAttached:
		return "also attached"
	case "created":
		return "also made"
	case approval.EffectSentTo:
		return "will be sent to"
	case approval.EffectUses:
		return "uses"
	default:
		return Shown(effect)
	}
}

func dependentNoun(action string) string {
	switch action {
	case "evs:volumes:delete":
		return "disk"
	case "evs:snapshots:delete":
		return "snapshot"
	case "eip:publicIps:delete", "eip:publicIps:associateInstance", "eip:publicIps:disassociateInstance":
		return "EIP"
	case "eip:bandwidths:delete", "eip:bandwidths:insertPublicIps":
		return "bandwidth"
	case "ecs:cloudServers:attach":
		return "server"
	case "elb:listeners:delete":
		return "listener"
	case "elb:pools:delete":
		return "pool"
	case "elb:members:delete":
		return "member"
	case "elb:healthmonitors:delete":
		return "health monitor"
	case "elb:l7policies:delete":
		return "L7 policy"
	case "elb:l7rules:delete":
		return "L7 rule"
	case "vpc:securityGroupRules:delete":
		return "rule:"
	case "smn:topic:deleteSubscription":
		return "subscription:"
	case "iam::deleteAccessKey", "iam:credentials:deleteCredentialV5":
		return "access key"
	case "obs:bucket:createBucket":
		return "bucket"
	default:
		return ""
	}
}

func formatRuleBracket(t approval.Target) string {
	if t.Refused {
		return "[will be refused by policy]"
	}
	if len(t.Rules) == 0 {
		return "[no rule]"
	}
	escaped := make([]string, len(t.Rules))
	for i, r := range t.Rules {
		escaped[i] = Shown(r)
	}
	if len(escaped) == 1 {
		return "[rule " + escaped[0] + "]"
	}
	return "[rules " + strings.Join(escaped, ", ") + "]"
}

// ShortHash is the first n characters of a hash.
func ShortHash(h string, n int) string {
	h = Shown(h)
	if len(h) > n {
		return h[:n]
	}
	return h
}

// isSelfTargetEntry reports whether t is a closer look at its parent
// target rather than another resource.
func isSelfTargetEntry(t approval.Target) bool {
	if t.For == "" || t.URN == "" || t.URN != t.Of {
		return false
	}
	return t.Action == "" || t.Effect == approval.EffectAttached || t.Effect == approval.EffectReleased
}

// isBucketDetailEntry reports whether t is the bucket entry that the
// server adds beside an OBS object target.
func isBucketDetailEntry(t approval.Target) bool {
	return t.For != "" && strings.HasPrefix(t.For, "obs:object:") &&
		t.Action == "" && t.Effect == approval.EffectUses && t.URN == "" && t.Found
}

// isMadeEntry reports whether t says what its parent target, a create, is
// going to make. A create names nothing yet, and neither does this entry.
func isMadeEntry(t approval.Target) bool {
	return t.For != "" && t.Action == "" && t.Effect == approval.EffectCreated && t.URN != "" && policy.NamesNone(t.URN)
}

// AlsoDeleted reports whether something is deleted with what is named.
func AlsoDeleted(ts []approval.Target) bool {
	return slices.ContainsFunc(ts, func(t approval.Target) bool {
		return t.For != "" && t.Effect == approval.EffectDeleted && !isSelfTargetEntry(t)
	})
}

// Resources counts targets and dependents acted on, excluding
// policy-refused entries, those that only say more of their target, and OBS
// object bucket rows.
func Resources(ts []approval.Target) int {
	n := 0
	for _, t := range ts {
		if t.Refused || isSelfTargetEntry(t) || isMadeEntry(t) || isBucketDetailEntry(t) {
			continue
		}
		n++
	}
	return n
}
