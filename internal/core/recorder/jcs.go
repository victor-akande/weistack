package recorder

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
)

// canonicalJSON encodes v according to RFC 8785 (JSON Canonicalization Scheme).
func canonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeCanonical(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
		return nil
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return nil
	case string:
		writeCanonicalString(buf, x)
		return nil
	case float64:
		return writeCanonicalFloat(buf, x)
	case float32:
		return writeCanonicalFloat(buf, float64(x))
	case int:
		return writeCanonicalFloat(buf, float64(x))
	case int8:
		return writeCanonicalFloat(buf, float64(x))
	case int16:
		return writeCanonicalFloat(buf, float64(x))
	case int32:
		return writeCanonicalFloat(buf, float64(x))
	case int64:
		return writeCanonicalInt64(buf, x)
	case uint:
		return writeCanonicalUint64(buf, uint64(x))
	case uint8:
		return writeCanonicalFloat(buf, float64(x))
	case uint16:
		return writeCanonicalFloat(buf, float64(x))
	case uint32:
		return writeCanonicalFloat(buf, float64(x))
	case uint64:
		return writeCanonicalUint64(buf, x)
	case json.Number:
		f, err := x.Float64()
		if err != nil {
			return fmt.Errorf("recorder: invalid JSON number %q: %w", x, err)
		}
		return writeCanonicalFloat(buf, f)
	case []any:
		buf.WriteByte('[')
		for i, elem := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case []string:
		buf.WriteByte('[')
		for i, elem := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalString(buf, elem)
		}
		buf.WriteByte(']')
		return nil
	case []Relation:
		buf.WriteByte('[')
		for i, rel := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalRelation(buf, rel); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case map[string]string:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, compareUTF16)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalString(buf, k)
			buf.WriteByte(':')
			writeCanonicalString(buf, x[k])
		}
		buf.WriteByte('}')
		return nil
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, compareUTF16)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalString(buf, k)
			buf.WriteByte(':')
			if err := writeCanonical(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	default:
		// Normalize arbitrary Go structs/slices in Properties through JSON
		// so every JSON-marshalable value produces deterministic RFC 8785 output.
		raw, err := json.Marshal(v)
		if err != nil {
			return fmt.Errorf("recorder: canonicalizing %T: %w", v, err)
		}
		var normalized any
		if err := json.Unmarshal(raw, &normalized); err != nil {
			return fmt.Errorf("recorder: decoding normalized %T: %w", v, err)
		}
		return writeCanonical(buf, normalized)
	}
}

// writeCanonicalRelation writes a Relation object in UTF-16 sorted key order:
// from_resource_id, from_resource_type, relation_type, to_resource_id, to_resource_type.
func writeCanonicalRelation(buf *bytes.Buffer, r Relation) error {
	buf.WriteString(`{"from_resource_id":`)
	writeCanonicalString(buf, r.FromResourceID)
	buf.WriteString(`,"from_resource_type":`)
	writeCanonicalString(buf, r.FromResourceType)
	buf.WriteString(`,"relation_type":`)
	writeCanonicalString(buf, r.RelationType)
	buf.WriteString(`,"to_resource_id":`)
	writeCanonicalString(buf, r.ToResourceID)
	buf.WriteString(`,"to_resource_type":`)
	writeCanonicalString(buf, r.ToResourceType)
	buf.WriteByte('}')
	return nil
}

// writeCanonicalString encodes s per RFC 8785 §3.2.2.2: control characters
// (< 0x20), '"' and '\' are escaped (lowercase hex for \u00xx); all other
// Unicode characters are emitted directly as UTF-8.
func writeCanonicalString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r >= 0 && r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

const maxSafeInt = 1<<53 - 1

func writeCanonicalInt64(buf *bytes.Buffer, v int64) error {
	if v >= -maxSafeInt && v <= maxSafeInt {
		buf.WriteString(strconv.FormatInt(v, 10))
		return nil
	}
	return writeCanonicalFloat(buf, float64(v))
}

func writeCanonicalUint64(buf *bytes.Buffer, v uint64) error {
	if v <= maxSafeInt {
		buf.WriteString(strconv.FormatUint(v, 10))
		return nil
	}
	return writeCanonicalFloat(buf, float64(v))
}

// writeCanonicalFloat formats f per RFC 8785 §3.2.2.3 (ECMAScript
// Number.prototype.toString).
func writeCanonicalFloat(buf *bytes.Buffer, f float64) error {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return errors.New("recorder: NaN and Infinity are not valid JSON numbers")
	}
	if f == 0 {
		// Normalizes both +0 and -0 to "0".
		buf.WriteByte('0')
		return nil
	}
	if f < 0 {
		buf.WriteByte('-')
		f = -f
	}
	// Shortest round-trip representation in scientific form: d[.ddd]e[+-]exp.
	s := strconv.FormatFloat(f, 'e', -1, 64)
	mant, expStr, _ := strings.Cut(s, "e")
	exp, err := strconv.Atoi(expStr)
	if err != nil {
		return fmt.Errorf("recorder: parsing exponent %q: %w", expStr, err)
	}
	digits := strings.ReplaceAll(mant, ".", "")
	k := len(digits)
	n := exp + 1 // number of digits before the decimal point

	switch {
	case k <= n && n <= 21:
		buf.WriteString(digits)
		for range n - k {
			buf.WriteByte('0')
		}
	case 0 < n && n <= 21:
		buf.WriteString(digits[:n])
		buf.WriteByte('.')
		buf.WriteString(digits[n:])
	case -6 < n && n <= 0:
		buf.WriteString("0.")
		for range -n {
			buf.WriteByte('0')
		}
		buf.WriteString(digits)
	default:
		buf.WriteByte(digits[0])
		if k > 1 {
			buf.WriteByte('.')
			buf.WriteString(digits[1:])
		}
		buf.WriteByte('e')
		if exp >= 0 {
			buf.WriteByte('+')
		}
		buf.WriteString(strconv.Itoa(exp))
	}
	return nil
}

// compareUTF16 compares two UTF-8 strings by UTF-16 code units as required by
// RFC 8785 §3.2.3.
func compareUTF16(a, b string) int {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] < ub[i] {
			return -1
		}
		if ua[i] > ub[i] {
			return 1
		}
	}
	switch {
	case len(ua) < len(ub):
		return -1
	case len(ua) > len(ub):
		return 1
	default:
		return 0
	}
}
