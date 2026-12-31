// Package printable makes caller-supplied text safe to show in a terminal
// or a log. It escapes characters that can split, hide or reorder a line,
// and leaves ordinary Unicode readable.
package printable

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Hidden reports whether r can split, hide or reorder a line, or cannot be
// seen in it: control characters (Cc), format characters (Cf, including
// bidirectional marks, zero-width and tag characters, soft hyphen and
// U+FEFF), line or paragraph separators (Zl, Zp), whatever Unicode says may
// be drawn as nothing (Default_Ignorable_Code_Point: the Hangul fillers,
// variation selectors and others), the empty braille pattern, and every
// space but U+0020.
func Hidden(r rune) bool {
	if r < 0x7f { // the common case
		return r < ' '
	}
	return r == 0x2800 || unicode.In(r, unicode.Cc, unicode.Cf, unicode.Z,
		unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// Escape replaces every Hidden rune and every byte that is not valid
// UTF-8 with an explicit escape (\uXXXX, \UXXXXXXXX or \xXX). Printable
// text is returned unchanged.
func Escape(s string) string {
	var b strings.Builder
	start := 0
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		bad := r == utf8.RuneError && size == 1
		if !bad && !Hidden(r) {
			i += size
			continue
		}
		if b.Len() == 0 {
			b.Grow(len(s) + 8)
		}
		b.WriteString(s[start:i])
		switch {
		case bad:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r <= 0xffff:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			fmt.Fprintf(&b, `\U%08x`, r)
		}
		i += size
		start = i
	}
	if start == 0 {
		return s
	}
	b.WriteString(s[start:])
	return b.String()
}
