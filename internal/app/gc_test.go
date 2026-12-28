package app

import "testing"

func TestGCPaceLeavesTheUsersGOGC(t *testing.T) {
	for _, tc := range []struct {
		name, gogc string
		want       int // 0: not set
	}{
		{"not set", "", gcPercent},
		{"a number", "50", 0},
		{"off", "off", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := 0
			setGCPace(func(k string) string {
				if k == "GOGC" {
					return tc.gogc
				}
				return ""
			}, func(p int) int { got = p; return 100 })
			if got != tc.want {
				t.Errorf("GOGC=%q: set %d, want %d", tc.gogc, got, tc.want)
			}
		})
	}
}
