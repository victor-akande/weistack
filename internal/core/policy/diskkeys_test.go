package policy

import "testing"

// A server created with disks that differ (#195): evs:Encrypted is
// single-valued, so an Allow must hold for both values and a Deny fires
// on either; ecs:KmsKeyId is multivalued, so its qualifiers decide.
func TestDiskKeysOfSeveralDisks(t *testing.T) {
	t.Parallel()
	const (
		allow = `{"Effect":"Allow","Action":["ecs:cloudServers:createServers"]`
		deny  = allow + `},{"Effect":"Deny","Action":["ecs:cloudServers:createServers"]`
	)
	both, one := []string{"true", "false"}, []string{"true"}
	for _, c := range []struct {
		name, stmt      string
		encrypted, keys []string
		want            bool
	}{
		{"allow encrypted", allow + `,"Condition":{"Bool":{"evs:Encrypted":["true"]}}}`, one, nil, true},
		{"allow encrypted, mixed", allow + `,"Condition":{"Bool":{"evs:Encrypted":["true"]}}}`, both, nil, false},
		{"deny unencrypted", deny + `,"Condition":{"Bool":{"evs:Encrypted":["false"]}}}`, one, nil, true},
		{"deny unencrypted, mixed", deny + `,"Condition":{"Bool":{"evs:Encrypted":["false"]}}}`, both, nil, false},
		{"all keys, one other", allow + `,"Condition":{"ForAllValues:StringEquals":{"ecs:KmsKeyId":["a"]}}}`, one, []string{"a", "b"}, false},
		{"all keys", allow + `,"Condition":{"ForAllValues:StringEquals":{"ecs:KmsKeyId":["a","b"]}}}`, one, []string{"a", "b"}, true},
		{"any key", allow + `,"Condition":{"ForAnyValue:StringEquals":{"ecs:KmsKeyId":["a"]}}}`, one, []string{"a", "b"}, true},
		{"deny one key", deny + `,"Condition":{"StringEquals":{"ecs:KmsKeyId":["b"]}}}`, one, []string{"a", "b"}, false},
	} {
		req := Request{Action: "ecs:cloudServers:createServers", Keys: map[string][]string{EVSEncryptedKey: c.encrypted}}
		if c.keys != nil {
			req.Keys[ECSKmsKeyIDKey] = c.keys
		}
		if got := Evaluate(req, sources(t, v5(c.stmt))).Allowed; got != c.want {
			t.Errorf("%s: allowed = %v, want %v", c.name, got, c.want)
		}
	}
}

// Huawei defines the keys on its pages of identity policies, so classic
// policies do not see them.
func TestClassicPoliciesDoNotSeeDiskKeys(t *testing.T) {
	t.Parallel()
	doc := `{"Version":"1.1","Statement":[{"Effect":"Allow","Action":["evs:volumes:create"],
		"Condition":{"StringEquals":{"evs:KmsKeyId":["a"]}}}]}`
	req := Request{Action: "evs:volumes:create", Keys: map[string][]string{EVSKmsKeyIDKey: {"a"}}}
	if Evaluate(req, sources(t, doc)).Allowed {
		t.Error("a classic policy saw evs:KmsKeyId")
	}
}
