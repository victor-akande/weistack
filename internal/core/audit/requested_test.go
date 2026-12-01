package audit

import (
	"strings"
	"testing"
)

func TestRequestedName(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("é", MaxRequestedName) // two bytes each
	tests := []struct {
		body, path, want string
	}{
		{`{"vpc":{"name":"web","cidr":"10.0.0.0/16"}}`, "vpc.name", "web"},
		{`{"name":"db"}`, "name", "db"},
		{`{"vpc":{"name":42}}`, "vpc.name", ""},
		{`{"vpc":["web"]}`, "vpc.name", ""},
		{`{"subnet":{"name":"x"}}`, "vpc.name", ""},
		{`not json`, "vpc.name", ""},
		{``, "name", ""},
		{`{"name":"` + long + `"}`, "name", strings.Repeat("é", (MaxRequestedName-1)/2)},
	}
	for _, tt := range tests {
		if got := RequestedName([]byte(tt.body), tt.path); got != tt.want {
			t.Errorf("RequestedName(%.40q, %q) = %.40q, want %.40q", tt.body, tt.path, got, tt.want)
		}
	}
}
