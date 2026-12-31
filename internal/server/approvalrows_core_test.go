package server

var coreAlong = map[string]alongCase{
	"iam:policies:createVersionV5": {
		takes: alongCall{"iam::a:policy:x", "/v5/policies/x/versions", `{"policy_document":"{}","set_as_default":true}`},
		not: []alongCall{
			{"iam::a:policy:x", "/v5/policies/x/versions", `{"policy_document":"{}"}`},
			{"iam::a:policy:x", "/v5/policies/x/versions", `{"policy_document":"{}","set_as_default":false}`},
		},
		also: []alongCall{
			{"iam::a:policy:x", "/v5/policies/x/versions", `{"set_as_default":false,"SET_as_default":true}`},
			{"iam::a:policy:x", "/v5/policies/x/versions", `{"set_as_default":"true"}`},
		},
	},
}
