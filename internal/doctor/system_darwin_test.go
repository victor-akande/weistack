//go:build darwin

package doctor

import "testing"

func TestDarwinMajor(t *testing.T) {
	for in, want := range map[string]int{"23.6.0": 23, "22.0.0": 22, "21.6.0": 21, "": 0, "x": 0} {
		if got := darwinMajor(in); got != want {
			t.Errorf("darwinMajor(%q) = %d, want %d", in, got, want)
		}
	}
}
