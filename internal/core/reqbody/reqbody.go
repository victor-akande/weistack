// Package reqbody describes the request bodies operations take, from the
// Go types their handlers decode them into (#220).
//
// Each service lists its operations' types in one table and hands it to
// its routes with Use. The operation catalogue reads the table from the
// route, as it reads the operation's name and IAM actions. A test in
// internal/app holds every entry to the type the handler decodes.
package reqbody

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"

	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// Types maps an operation, as its route names it, to the type its
// handler decodes the body into.
type Types = map[string]reflect.Type

// Of returns T's type, for a Types table.
func Of[T any]() reflect.Type { return reflect.TypeFor[T]() }

// Use is middleware that records the body types of the routes under it.
func Use(types Types) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqctx.From(r.Context()).SetBodyTypes(types)
			next.ServeHTTP(w, r)
		})
	}
}

// Field is one field of a request body.
type Field struct {
	// Name is the field's path from the body's root, its parts joined by
	// dots: "vpc.name". "[]" stands for an array's items:
	// "servers[].id".
	Name string `json:"name"`
	// Type is string, integer, number, boolean, object, "array of" or
	// "map of" one of them, or any.
	Type string `json:"type"`
	// Required is one of the Required constants, or "" when it is not
	// known.
	Required string `json:"required,omitempty"`
	// More says that the field is, or holds, an object whose own fields
	// are not listed.
	More bool `json:"more,omitempty"`
}

// Values of Field.Required.
const (
	// RequiredYes: WeiStack refuses a request without the field.
	RequiredYes = "yes"
	// RequiredDepends: some requests need it, others do not.
	RequiredDepends = "depends"
	// RequiredNo: WeiStack accepts a request without it.
	RequiredNo = "no"
)

// Alternatives is implemented by a type whose UnmarshalJSON accepts what
// its fields do not show. JSONType returns the name of what it accepts,
// or a value of the type it decodes.
type Alternatives interface{ JSONType() any }

// kind is what a JSON value of a Go type looks like.
type kind struct {
	name string
	// path is what the value's own fields are named under: "" for an
	// object, "[]" for an array of objects.
	path string
	// object is the struct whose fields the value has, or nil.
	object reflect.Type
}

// Describe returns the fields of a body of type t: its top-level fields,
// and those of the objects in them. When the body only wraps one object,
// as {"vpc": {...}} does, it goes one level deeper, counted from inside
// the wrapper. Required is not set.
func Describe(t reflect.Type) []Field {
	k := kindOf(t)
	if k.object == nil {
		return []Field{{Name: k.path, Type: k.name}}
	}
	depth := 1
	if k.path == "" && wraps(k.object) {
		depth = 2
	}
	prefix := k.path
	if prefix != "" {
		prefix += "."
	}
	return fieldsOf(k.object, prefix, depth)
}

// wraps reports whether exactly one of t's fields is an object: the
// other fields, if any, are options beside it, such as dry_run.
func wraps(t reflect.Type) bool {
	objects := 0
	for _, f := range jsonFields(t) {
		if k := kindOf(f.typ); k.object != nil {
			if k.path != "" {
				return false
			}
			objects++
		}
	}
	return objects == 1
}

func fieldsOf(t reflect.Type, prefix string, depth int) []Field {
	var out []Field
	for _, f := range jsonFields(t) {
		k := kindOf(f.typ)
		field := Field{Name: prefix + f.name, Type: k.name, More: k.object != nil && depth == 0}
		out = append(out, field)
		if k.object != nil && depth > 0 {
			out = append(out, fieldsOf(k.object, field.Name+k.path+".", depth-1)...)
		}
	}
	return out
}

type jsonField struct {
	name string
	typ  reflect.Type
}

// jsonFields returns the fields encoding/json decodes into t, those of
// its embedded structs included.
func jsonFields(t reflect.Type) []jsonField {
	var out []jsonField
	for f := range t.Fields() {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		switch {
		case f.Tag.Get("json") == "-":
		case f.Anonymous && name == "" && deref(f.Type).Kind() == reflect.Struct:
			out = append(out, jsonFields(deref(f.Type))...)
		case !f.IsExported():
		case name == "":
			out = append(out, jsonField{f.Name, f.Type})
		default:
			out = append(out, jsonField{name, f.Type})
		}
	}
	return out
}

func deref(t reflect.Type) reflect.Type {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t
}

var (
	rawMessage  = reflect.TypeFor[json.RawMessage]()
	unmarshaler = reflect.TypeFor[json.Unmarshaler]()
)

func kindOf(t reflect.Type) kind {
	t = deref(t)
	if a, ok := reflect.New(t).Interface().(Alternatives); ok {
		v := a.JSONType()
		if name, ok := v.(string); ok {
			return kind{name: name}
		}
		return kindOf(reflect.TypeOf(v))
	}
	// A type that decodes itself shows its fields when it has some, and
	// is otherwise unknown: it must say what it accepts.
	custom := reflect.PointerTo(t).Implements(unmarshaler)
	switch {
	case t == rawMessage || t.Kind() == reflect.Interface:
		return kind{name: "any"}
	case custom && (t.Kind() != reflect.Struct || len(jsonFields(t)) == 0):
		return kind{name: Unknown}
	}
	switch t.Kind() {
	case reflect.String:
		return kind{name: "string"}
	case reflect.Bool:
		return kind{name: "boolean"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return kind{name: "integer"}
	case reflect.Float32, reflect.Float64:
		return kind{name: "number"}
	case reflect.Struct:
		return kind{name: "object", object: t}
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			return kind{name: "string (base64)"}
		}
		e := kindOf(t.Elem())
		return kind{name: "array of " + e.name, path: "[]" + e.path, object: e.object}
	case reflect.Map:
		return kind{name: "map of " + kindOf(t.Elem()).name}
	default:
		return kind{name: Unknown}
	}
}

// Unknown is the type of a value the package cannot describe. A test
// refuses it in the catalogue.
const Unknown = "unknown"
