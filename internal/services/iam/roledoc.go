package iam

import (
	"encoding/json"
	"fmt"
)

// RoleDocument returns an IAM 5.0 identity policy document that allows
// what the system roles with the given IDs allow. Classic roles cannot be
// granted to an IAM 5.0 trust agency, as on Huawei, so `weistack agent
// create` gives an agent's agency its rights in this form, from the same
// statements the roles are evaluated with.
func RoleDocument(roleIDs ...string) (string, error) {
	type statement struct {
		Effect    string   `json:"Effect"`
		Action    []string `json:"Action,omitempty"`
		NotAction []string `json:"NotAction,omitempty"`
	}
	doc := struct {
		Version   string      `json:"Version"`
		Statement []statement `json:"Statement"`
	}{Version: "5.0"}
	for _, id := range roleIDs {
		role, ok := systemRoleByID(id)
		if !ok {
			return "", fmt.Errorf("iam: no system role %q", id)
		}
		for _, st := range role.statements {
			if st.Not {
				doc.Statement = append(doc.Statement, statement{Effect: "Allow", NotAction: st.Actions})
			} else {
				doc.Statement = append(doc.Statement, statement{Effect: "Allow", Action: st.Actions})
			}
		}
	}
	b, err := json.Marshal(doc)
	return string(b), err
}

func systemRoleByID(id string) (systemRole, bool) {
	for _, r := range systemRoles {
		if r.name == id {
			return r, true
		}
	}
	return systemRole{}, false
}
