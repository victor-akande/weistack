package reqbody

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"
)

type tag struct {
	Key string `json:"key"`
}

type embedded struct {
	Shared *bool `json:"shared"`
}

type inner struct {
	embedded
	Name   string            `json:"name"`
	Size   *int              `json:"size,omitempty"`
	Tags   []tag             `json:"tags"`
	Labels map[string]string `json:"labels"`
	Deep   struct {
		Deeper struct {
			Hidden string `json:"hidden"`
		} `json:"deeper"`
	} `json:"deep"`
	Raw     json.RawMessage `json:"raw"`
	Flex    flexible        `json:"flex"`
	Opt     optional        `json:"opt"`
	Skipped string          `json:"-"`
	private string
}

type wrapped struct {
	Inner  inner `json:"inner"`
	DryRun bool  `json:"dry_run"`
}

type flat struct {
	Name string `json:"name"`
	Tags []tag  `json:"tags"`
}

type flexible int

func (*flexible) UnmarshalJSON([]byte) error { return nil }
func (*flexible) JSONType() any              { return "integer or string" }

type optional struct{ set bool }

func (*optional) UnmarshalJSON([]byte) error { return nil }
func (*optional) JSONType() any              { return tag{} }

type silent struct{ set bool }

func (*silent) UnmarshalJSON([]byte) error { return nil }

func TestDescribe(t *testing.T) {
	t.Parallel()
	_ = inner{private: ""}
	_, _ = optional{set: true}, silent{set: true}
	tests := map[string]struct {
		body reflect.Type
		want []Field
	}{
		"a wrapper adds a level": {Of[wrapped](), []Field{
			{Name: "inner", Type: "object"},
			{Name: "inner.shared", Type: "boolean"},
			{Name: "inner.name", Type: "string"},
			{Name: "inner.size", Type: "integer"},
			{Name: "inner.tags", Type: "array of object"},
			{Name: "inner.tags[].key", Type: "string"},
			{Name: "inner.labels", Type: "map of string"},
			{Name: "inner.deep", Type: "object"},
			{Name: "inner.deep.deeper", Type: "object", More: true},
			{Name: "inner.raw", Type: "any"},
			{Name: "inner.flex", Type: "integer or string"},
			{Name: "inner.opt", Type: "object"},
			{Name: "inner.opt.key", Type: "string"},
			{Name: "dry_run", Type: "boolean"},
		}},
		"no wrapper": {Of[flat](), []Field{
			{Name: "name", Type: "string"},
			{Name: "tags", Type: "array of object"},
			{Name: "tags[].key", Type: "string"},
		}},
		"an array": {Of[[]flat](), []Field{
			{Name: "[].name", Type: "string"},
			{Name: "[].tags", Type: "array of object"},
			{Name: "[].tags[].key", Type: "string"},
		}},
		"a type that hides what it accepts": {Of[struct {
			S silent `json:"s"`
		}](), []Field{{Name: "s", Type: Unknown}}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := Describe(tt.body); !slices.Equal(got, tt.want) {
				t.Errorf("Describe = %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func TestFieldsSetsRequiredWhereKnown(t *testing.T) {
	t.Parallel()
	for service, want := range map[string]string{"cts": RequiredYes, "nowhere": ""} {
		got := Fields(service, "AddResourceTag", Of[struct {
			Tag tag `json:"tag"`
		}]())
		if len(got) != 2 || got[1].Required != want {
			t.Errorf("%s: %+v, want required %q", service, got, want)
		}
	}
}
