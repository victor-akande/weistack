package inventory

import "testing"

// The renames Huawei's examples show [user-rms_06_0301, rms_04_0401].
func TestCamelKey(t *testing.T) {
	for in, want := range map[string]string{
		"volume_type":                  "volumeType",
		"os-vol-tenant-attr:tenant_id": "volTenantAttrTenantId",
		"os-vol-host-attr:host":        "volHostAttrHost",
		"volume_image_metadata":        "volumeImageMetadata",
		"metering.image_id":            "meteringImageId",
		"replication_status":           "replicationStatus",
		"availability_zone":            "availabilityZone",
		"status":                       "status",
		"accessIPv4":                   "accessIPv4",
		"os":                           "os",
	} {
		if got := CamelKey(in); got != want {
			t.Errorf("CamelKey(%q) = %q, want %q", in, got, want)
		}
	}
}

// C-048-2: keys that would collide keep their own spelling.
func TestConfigPropertiesCollision(t *testing.T) {
	got := ConfigProperties(map[string]any{"meta": map[string]string{"cost_center": "a", "cost-center": "b"}})
	m := got["meta"].(map[string]any)
	if m["cost_center"] != "a" || m["cost-center"] != "b" || len(m) != 2 {
		t.Errorf("collided keys = %v", m)
	}
}

func TestConfigProperties(t *testing.T) {
	type inner struct {
		HostName string `json:"host_name"`
	}
	got := ConfigProperties(struct {
		Size  int               `json:"size"`
		Tags  map[string]string `json:"tags"`
		Items []inner           `json:"items"`
	}{40, map[string]string{"cost_center": "x"}, []inner{{"h"}}})
	if got["size"] != float64(40) || got["tags"].(map[string]any)["costCenter"] != "x" ||
		got["items"].([]any)[0].(map[string]any)["hostName"] != "h" {
		t.Errorf("ConfigProperties = %v", got)
	}
}
