//go:build !windows

package authority

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestOwnerForReal is the owner check without a fake. Only root can give
// a file away, so it runs as root, for example in a container.
func TestOwnerForReal(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root can give a file away")
	}
	for _, name := range []string{DirName, inDir(recordName), inDir(rulesName), WitnessName} {
		for _, rules := range []string{"", testRules} {
			o := options(t)
			if err := Init(o); err != nil {
				t.Fatal(err)
			}
			want := "none"
			if rules != "" {
				mustApply(t, o, rules)
				want = "databases"
			}
			if err := os.Lchown(o.path(name), 1, -1); errors.Is(err, os.ErrNotExist) {
				continue // there are no rules
			} else if err != nil {
				t.Skipf("this root cannot give a file away: %v", err)
			}
			_, err := Open(o)
			var re *RefusedError
			if !errors.As(err, &re) || re.Path != o.path(name) || !strings.HasPrefix(re.Why, "it belongs to user ID 1,") {
				t.Fatalf("%s: %v, want a refusal", name, err)
			}
			for op, err := range map[string]error{"Init": Init(o), "Apply": second(Apply(o, []byte(otherRules))), "Reset": second(Reset(o))} {
				if err == nil || err.Error() != re.Error() {
					t.Errorf("%s: %s: %v, want %v", name, op, err, re)
				}
			}
			if out, err := exec.Command("sh", "-c", re.Fix).CombinedOutput(); err != nil {
				t.Fatalf("%s: %v %s", re.Fix, err, out)
			}
			wantRules(t, o, want)
		}
	}
}
