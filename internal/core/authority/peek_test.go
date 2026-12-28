package authority

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPeek(t *testing.T) {
	t.Parallel()
	o := Options{TLSDir: t.TempDir()}
	check := func(when string, exist, usable bool) {
		t.Helper()
		if e, u := Peek(o); e != exist || u != usable {
			t.Errorf("%s: Peek = %v, %v, want %v, %v", when, e, u, exist, usable)
		}
	}
	check("a new machine", false, false)
	if left, _ := os.ReadDir(o.TLSDir); len(left) != 0 {
		t.Errorf("Peek made %v", left)
	}
	if err := Init(o); err != nil {
		t.Fatal(err)
	}
	check("before there are rules", false, false)
	if _, err := Apply(o, []byte(`{"version":1,"rules":[{"id":"n","actions":["vpc:vpcs:delete"]}]}`)); err != nil {
		t.Fatal(err)
	}
	check("with rules", true, true)
	if err := os.RemoveAll(filepath.Join(o.TLSDir, DirName)); err != nil {
		t.Fatal(err)
	}
	check("with rules that were lost", true, false)
}
