package authority

import (
	"flag"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "write the fixtures of this format again")

const fixtureRules = `{
  "version": 1,
  "rules": [
    {"id": "databases", "actions": ["rds:instance:deleteInstance", "rds:backup:delete"]},
    {
      "id": "agent-disks",
      "tier": "standard",
      "actions": ["evs:volumes:delete"],
      "resources": ["evs:*:*:volume:*"],
      "principals": ["agent:*", "user:alice"]
    }
  ]
}
`

var fixtureRoot = filepath.Join("testdata", "v0.8.0")

// writeFixtures makes them with the same functions that the commands use.
func writeFixtures(t *testing.T) {
	t.Helper()
	for name, make := range map[string]func(t *testing.T, o Options){
		"no-rules": func(t *testing.T, o Options) {
			if err := Init(o); err != nil {
				t.Fatal(err)
			}
		},
		"journal": func(t *testing.T, o Options) { mustApply(t, o, fixtureRules) },
		"rules": func(t *testing.T, o Options) {
			mustApply(t, o, fixtureRules)
			if err := mustOpen(t, o).Drain(func(Entry) error { return nil }); err != nil {
				t.Fatal(err)
			}
		},
	} {
		o := options(t)
		make(t, o)
		remove(t, o.inside(lockName)) // empty, and not needed
		to := filepath.Join(fixtureRoot, name)
		remove(t, to)
		if err := os.CopyFS(to, os.DirFS(o.TLSDir)); err != nil {
			t.Fatal(err)
		}
	}
}

// TestAuthorityFixtures: what this format wrote stays readable, with the
// rules in force. Never write the fixtures of a release again.
func TestAuthorityFixtures(t *testing.T) {
	if *update {
		writeFixtures(t)
	}
	witnessed := []string{DirName, inDir(recordName), WitnessName}
	ruled := []string{DirName, inDir(recordName), inDir(rulesName), WitnessName}
	for _, c := range []struct {
		name    string
		files   []string
		epoch   string
		rules   string
		journal int
	}{
		{"no-rules", witnessed, "1:", "none", 0},
		{"rules", ruled, "2:" + hashOf([]byte(fixtureRules)), "databases,agent-disks", 0},
		{"journal", ruled, "2:" + hashOf([]byte(fixtureRules)), "databases,agent-disks", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := options(t)
			if err := os.CopyFS(o.TLSDir, os.DirFS(filepath.Join(fixtureRoot, c.name))); err != nil {
				t.Fatal(err)
			}
			// Git keeps no modes.
			err := filepath.WalkDir(o.TLSDir, func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if d.IsDir() {
					return os.Chmod(p, dirMode)
				}
				return os.Chmod(p, fileMode)
			})
			if err != nil {
				t.Fatal(err)
			}
			before := tree(t, o.TLSDir)
			// The list is closed: no key and no credential may slip in.
			var files []string
			for _, p := range slices.Sorted(maps.Keys(before)) {
				if p != "." {
					files = append(files, p)
				}
			}
			slices.Sort(c.files)
			if !slices.Equal(files, c.files) {
				t.Fatalf("the fixture holds %v, want %v", files, c.files)
			}

			a := mustOpen(t, o)
			rules, epoch, err := a.Current()
			if err != nil || epoch != c.epoch || ids(rules) != c.rules {
				t.Fatalf("%s, %s, %v; want %s, %s", ids(rules), epoch, err, c.rules, c.epoch)
			}
			if after := tree(t, o.TLSDir); !maps.Equal(before, after) {
				t.Fatalf("a start changed\n%v\nto\n%v", before, after)
			}
			recorded := 0
			for range 2 {
				if err := a.Drain(func(e Entry) error {
					recorded++
					if e.Op != OpRulesChanged || !strings.HasPrefix(e.Detail, "rules=2 sha256=") {
						t.Errorf("the entry is %+v", e)
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			if recorded != c.journal {
				t.Errorf("%d entries recorded, want %d", recorded, c.journal)
			}
			if rules != nil {
				if b, err := os.ReadFile(o.inside(rulesName)); err != nil || string(b) != fixtureRules {
					t.Errorf("the rules are not kept byte for byte: %v", err)
				}
			}
			mustApply(t, o, testRules) // and a command can go on from there
			wantRules(t, o, "databases")
		})
	}
}
