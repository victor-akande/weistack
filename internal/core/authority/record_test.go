package authority

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

const testRules = `{"version":1,"rules":[{"id":"databases","actions":["rds:instance:deleteInstance"]}]}`

func recordJSON(present bool, sha string) string {
	return fmt.Sprintf(`{"format":1,"mode":"administrator","epoch":3,"rules_present":%t,"rules_sha256":%q,"journal":[]}`, present, sha)
}

func TestParseRecord(t *testing.T) {
	good := recordJSON(true, hashOf([]byte(testRules)))
	journal := `{"id":"0123456789abcdef","time":"2027-01-02T10:00:00Z","op":"approval.rules_changed","detail":"rules=2"}`
	withJournal := strings.Replace(good, `[]`, "["+journal+"]", 1)
	for _, b := range []string{good, good + "\n", recordJSON(false, ""), withJournal} {
		if _, err := parseRecord([]byte(b)); err != nil {
			t.Errorf("%s: %v", b, err)
		}
	}
	with := func(from, old, repl string) string {
		s := strings.Replace(from, old, repl, 1)
		if s == from {
			t.Fatalf("%q is not in the record", old)
		}
		return s
	}
	for name, b := range map[string]string{
		"empty":                "",
		"not JSON":             "rules",
		"null":                 "null",
		"half":                 good[:len(good)/2],
		"two documents":        good + good,
		"trailing brace":       good + "}",
		"unknown field":        with(good, `"journal"`, `"extra":1,"journal"`),
		"another case":         with(good, `"epoch"`, `"Epoch"`),
		"repeated":             with(good, `"epoch":3`, `"epoch":3,"epoch":4`),
		"repeated, other case": with(good, `"epoch":3`, `"epoch":3,"Epoch":4`),
		"missing":              with(good, `"epoch":3,`, ``),
		"null field":           with(good, `"rules_present":true`, `"rules_present":null`),
		"null journal":         with(good, `[]`, `null`),
		"format 0":             with(good, `"format":1`, `"format":0`),
		"format is text":       with(good, `"format":1`, `"format":"1"`),
		"another mode":         with(good, `administrator`, `nobody`),
		"epoch 0":              with(good, `"epoch":3`, `"epoch":0`),
		"epoch at its end":     with(good, `"epoch":3`, `"epoch":9223372036854775807`),
		"rules without a hash": recordJSON(true, ""),
		"a hash without rules": recordJSON(false, hashOf(nil)),
		"a hash of 3 letters":  recordJSON(true, "abc"),
		"an entry's field":     with(withJournal, `"detail"`, `"x":1,"detail"`),
		"an entry without":     with(withJournal, `,"detail":"rules=2"`, ``),
		"format 2, no fields":  with(good, `"format":1`, `"format":2`),
		"passkeys in format 1": with(good, `"journal"`, `"passkeys":[],"journal"`),
		"passkey in format 1":  with(good, `administrator`, `passkey`),
		"an entry's ID":        with(withJournal, `0123456789abcdef`, `7`),
	} {
		if _, err := parseRecord([]byte(b)); !errors.Is(err, errDamaged) {
			t.Errorf("%s: %v, want damaged", name, err)
		}
	}
	for name, b := range map[string]string{
		"format 3":           with(good, `"format":1`, `"format":3`),
		"format 3, a field":  with(good, `"format":1`, `"format":3,"new":[]`),
		"format 3 and least": `{"format":3}`,
	} {
		if _, err := parseRecord([]byte(b)); !errors.Is(err, errNewer) {
			t.Errorf("%s: %v, want newer", name, err)
		}
	}
	r := record{base: base{Format: 1, Mode: modeAdministrator}}
	if _, err := r.marshal(); err == nil {
		t.Error("a record that could not be read again was written")
	}
}

// TestStartTable is the start table as a function, a case for each row
// and for rows that could hide one another. TestAuthorityStartupMatrix
// has the same rows on disk.
func TestStartTable(t *testing.T) {
	denied := errors.New("permission denied")
	file := func(name, data string) entry {
		return entry{path: "/t/authority/" + name, exists: true, data: []byte(data)}
	}
	base := func(rec string) found {
		return found{
			dir:     entry{path: "/t/authority", isDir: true, exists: true},
			created: entry{path: "/t/authority.created", exists: true},
			passkey: entry{path: "/t/authority.passkey"},
			record:  file(recordName, rec),
			rules:   entry{path: "/t/authority/rules.json"},
			next:    entry{path: "/t/authority/rules.json.next"},
		}
	}
	noRules := func() found { return base(recordJSON(false, "")) }
	rules := func() found {
		f := base(recordJSON(true, hashOf([]byte(testRules))))
		f.rules = file(rulesName, testRules)
		return f
	}
	nothing := func() found {
		f := noRules()
		f.dir.exists, f.created.exists, f.record.exists = false, false, false
		return f
	}
	const (
		none    = "none"
		start   = "start"
		problem = "problem"
	)
	for _, c := range []struct {
		name string
		f    found
		edit func(*found)
		want string // none, start, problem, or part of a refusal
	}{
		{"nothing", nothing(), nil, none},
		{"nothing now, but it was seen", nothing(), func(f *found) { f.seen = true }, "record is missing"},
		{"cannot look", nothing(), func(f *found) { f.lookErr = denied }, problem},
		{"cannot look, root's witness", nothing(), func(f *found) { f.lookErr, f.rootWitness = denied, true }, "cannot be read"},
		{"cannot look any more", nothing(), func(f *found) { f.lookErr, f.seen = denied, true }, "cannot be read"},
		{"passkey alone", nothing(), func(f *found) { f.passkey.exists = true }, "record is missing"},
		{"passkey and a good record", rules(), func(f *found) { f.passkey.exists = true }, start},
		{"passkey and a damaged record", base(`{`), func(f *found) { f.passkey.exists = true }, "damaged"},
		{"mode of passkey, no rules", noRules(), func(f *found) { f.passkey.exists, f.passkey.fault = true, faultMode }, problem},
		{"mode of passkey, rules", rules(), func(f *found) { f.passkey.exists, f.passkey.fault = true, faultMode }, "chmod 600"},
		{"owner of passkey", noRules(), func(f *found) { f.passkey.exists, f.passkey.fault = true, faultOwner }, "chown"},
		{"only the witness", nothing(), func(f *found) { f.created.exists = true }, "record is missing"},
		{"only root's witness", nothing(), func(f *found) { f.rootWitness = true }, "record is missing"},
		{"only the directory", nothing(), func(f *found) { f.dir.exists = true }, "record is missing"},
		{"mode of the directory, no rules", noRules(), func(f *found) { f.dir.fault = faultMode }, problem},
		{"mode of the record, no rules", noRules(), func(f *found) { f.record.fault = faultMode }, problem},
		{"mode of the witness, no rules", noRules(), func(f *found) { f.created.fault = faultMode }, problem},
		{"mode of the record, unreadable", noRules(), func(f *found) { f.record.fault, f.record.err = faultMode, denied }, "chmod 600"},
		{"mode of the directory, closed", noRules(), func(f *found) { f.dir.fault, f.insideErr = faultMode, denied }, "chmod 700"},
		{"mode of the directory, rules", rules(), func(f *found) { f.dir.fault = faultMode }, "chmod 700"},
		{"mode of the record, rules", rules(), func(f *found) { f.record.fault = faultMode }, "chmod 600"},
		{"mode of the rules", rules(), func(f *found) { f.rules.fault = faultMode }, "chmod 600"},
		{"mode of the witness, rules", rules(), func(f *found) { f.created.fault = faultMode }, "chmod 600"},
		{"mode, and a newer record", base(`{"format":3}`), func(f *found) { f.record.fault = faultMode }, "chmod 600"},
		{"owner of the directory, no rules", noRules(), func(f *found) { f.dir.fault = faultOwner }, "chown"},
		{"owner of the record, no rules", noRules(), func(f *found) { f.record.fault = faultOwner }, "chown"},
		{"owner of the witness", noRules(), func(f *found) { f.created.fault = faultOwner }, "chown"},
		{"type of the directory", nothing(), func(f *found) { f.dir.exists, f.dir.fault = true, faultType }, "by hand"},
		{"type of the record", noRules(), func(f *found) { f.record.fault = faultType }, "by hand"},
		{"type of the rules", rules(), func(f *found) { f.rules.fault = faultType }, "by hand"},
		{"format 3", base(`{"format":3}`), nil, "newer"},
		{"damaged", base(`{`), nil, "damaged"},
		{"good mode, unreadable", noRules(), func(f *found) { f.record.err = denied }, "cannot be read"},
		{"good mode, closed", noRules(), func(f *found) { f.insideErr = denied }, "cannot be read"},
		{"rules missing", rules(), func(f *found) { f.rules.exists = false }, "missing or changed"},
		{"rules changed", rules(), func(f *found) { f.rules.data = []byte(testRules + " ") }, "missing or changed"},
		{"rules in next", rules(), func(f *found) { f.next = file(nextName, testRules); f.rules.data = nil }, start},
		{"rules do not parse", base(recordJSON(true, hashOf([]byte("{}")))), func(f *found) { f.rules = file(rulesName, "{}") }, "missing or changed"},
		{"rules by hand", noRules(), func(f *found) { f.rules = file(rulesName, testRules) }, "put there by hand"},
		{"rules by hand, with a mode", noRules(), func(f *found) { f.rules = file(rulesName, testRules); f.rules.fault = faultMode }, "put there by hand"},
		{"good, no witness", rules(), func(f *found) { f.created.exists = false }, start},
		{"good", rules(), nil, start},
		{"good, no rules", noRules(), nil, start},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := c.f
			if c.edit != nil {
				c.edit(&f)
			}
			v := decide(f)
			got := start
			switch {
			case v.none:
				got = none
			case v.problem != nil:
				got = problem
			case v.refused != nil:
				got = v.refused.Error()
			}
			if !strings.Contains(got, c.want) {
				t.Fatalf("%s, want %s", got, c.want)
			}
			if wantRules := got == start && f.rules.exists; (v.rules != nil) != wantRules {
				t.Errorf("rules %v, want them: %t", v.rules, wantRules)
			}
			if got != start && got != problem && v.unusable() == nil && !v.none {
				t.Error("a command could write")
			}
		})
	}
}
