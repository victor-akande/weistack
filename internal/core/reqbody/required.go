package reqbody

import (
	_ "embed"
	"encoding/json"
	"reflect"
	"sync"
)

// requiredJSON says which fields each operation needs. It is measured,
// not written by hand: TestRequiredBodyFields in internal/app sends each
// operation requests with and without its fields, and writes the file
// when run with -update.
//
//go:embed required.json
var requiredJSON []byte

// Required maps an operation ("vpc.CreateVpc") to its fields' Required
// values. A field that is not in it is not known.
type Required map[string]map[string]string

// Measured returns the content of required.json.
var Measured = sync.OnceValue(func() Required {
	var r Required
	if err := json.Unmarshal(requiredJSON, &r); err != nil {
		panic("reqbody: required.json: " + err.Error())
	}
	return r
})

// Fields is Describe for one operation of service, with Required set
// where it is known.
func Fields(service, operation string, t reflect.Type) []Field {
	fields := Describe(t)
	known := Measured()[service+"."+operation]
	for i := range fields {
		fields[i].Required = known[fields[i].Name]
	}
	return fields
}
