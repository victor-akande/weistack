package audit

import "testing"

func TestServiceType(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"vpc": "VPC", "sts": "IAM", "csms": "DEW", "kps": "DEW", "kms": "DEW", "eps": "EPS", "swr": "SWR", "": "",
	} {
		if got := ServiceType(name); got != want {
			t.Errorf("ServiceType(%q) = %q, want %q", name, got, want)
		}
	}
	if got := ServiceFor("vpc", []string{"eip:publicIps:list"}); got != "EIP" {
		t.Errorf("EIP's routes = %q, want EIP", got)
	}
	if got := ServiceFor("vpc", []string{"vpc:vpcs:list"}); got != "VPC" {
		t.Errorf("VPC's routes = %q, want VPC", got)
	}
}
