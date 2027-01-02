package approval

import "testing"

func TestReach(t *testing.T) {
	t.Parallel()
	all := Starter().Reach()
	if all.Starter == 0 || all.StarterCovered != all.Starter || all.Covered < all.Starter || all.Changing <= all.Covered {
		t.Errorf("the starter: %+v", all)
	}
	for name, tc := range map[string]struct {
		rules string
		want  Reach
	}{
		"one":           {`{"id":"a","actions":["rds:instance:deleteInstance"]}`, Reach{Changing: all.Changing, Covered: 1, Starter: all.Starter, StarterCovered: 1}},
		"for one user":  {`{"id":"a","actions":["rds:instance:deleteInstance"],"principals":["user:ann"]}`, Reach{Changing: all.Changing, Starter: all.Starter}},
		"for one thing": {`{"id":"a","actions":["rds:instance:deleteInstance"],"resources":["rds:*:*:instance:x"]}`, Reach{Changing: all.Changing, Starter: all.Starter}},
	} {
		if got := mustParse(t, tc.rules).Reach(); got != tc.want {
			t.Errorf("%s: %+v, want %+v", name, got, tc.want)
		}
	}
}

func TestEffective(t *testing.T) {
	t.Parallel()
	users, agencies := []string{"ann"}, []string{"deploy", "weistack-agent-bot"}
	for rule, want := range map[string]int{
		`{"id":"a","actions":["rds:*"]}`:                                       1,
		`{"id":"a","actions":["rds:instance:list"]}`:                           0, // changes nothing
		`{"id":"a","actions":["rds:*"],"principals":["user:ann"]}`:             1,
		`{"id":"a","actions":["rds:*"],"principals":["user:bob"]}`:             0,
		`{"id":"a","actions":["rds:*"],"principals":["user:bob","user:a*"]}`:   1,
		`{"id":"a","actions":["rds:*"],"principals":["agency:deploy"]}`:        1,
		`{"id":"a","actions":["rds:*"],"principals":["agency:ann"]}`:           0,
		`{"id":"a","actions":["rds:*"],"principals":["agent:bot"]}`:            1,
		`{"id":"a","actions":["rds:*"],"principals":["agent:deploy"]}`:         0,
		`{"id":"a","actions":["rds:*"]},{"id":"b","actions":["vpc:*:delete"]}`: 2,
	} {
		if got := mustParse(t, rule).Effective(users, agencies); got != want {
			t.Errorf("%s: %d, want %d", rule, got, want)
		}
	}
	if mustParse(t, `{"id":"a","actions":["rds:*"]}`).NamesSome() || !mustParse(t, `{"id":"a","actions":["rds:*"],"principals":["user:x"]}`).NamesSome() {
		t.Error("NamesSome")
	}
}

func mustParse(t *testing.T, rules string) *Rules {
	t.Helper()
	rs, err := ParseRules([]byte(`{"version":1,"rules":[` + rules + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	return rs
}
