package printable

import (
	"testing"
	"unicode"
)

func TestHidden(t *testing.T) {
	t.Parallel()

	// Control, format (bidi, zero-width, soft hyphen, BOM, tags), line
	// and paragraph separators are all hidden.
	for _, r := range []rune{
		0x0000, '\n', '\r', '\t', 0x001b, 0x007f, 0x009b, // Cc
		0x00ad, 0x200b, 0x202a, 0x202e, 0x2066, 0x2069, 0xfeff, 0xe0001, 0xe007f, // Cf
		0x2028,                                                                           // Zl
		0x2029,                                                                           // Zp
		0x034f, 0x115f, 0x1160, 0x17b4, 0x180b, 0x3164, 0xfe0f, 0xffa0, 0xe0100, 0xe0fff, // drawn as nothing
		0x2800,                                 // the empty braille pattern
		0x00a0, 0x1680, 0x2003, 0x202f, 0x3000, // spaces that are not U+0020
	} {
		if !Hidden(r) {
			t.Errorf("Hidden(%U) = false, want true", r)
		}
	}
	// Ordinary ASCII, spaces, accented letters, CJK, emoji and the
	// replacement character stay visible.
	for _, r := range []rune{' ', 'a', '/', 'é', '报', '😀', 0xfffd} {
		if Hidden(r) {
			t.Errorf("Hidden(%U) = true, want false", r)
		}
	}
}

// Every code point that Unicode calls default ignorable is hidden, those
// not assigned yet too: a terminal may draw nothing for them.
func TestDefaultIgnorableIsHidden(t *testing.T) {
	t.Parallel()
	n := 0
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if !unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector) {
			continue
		}
		n++
		if !Hidden(r) {
			t.Errorf("Hidden(%U) = false, want true", r)
		}
	}
	if n == 0 {
		t.Error("no code point was tested")
	}
}

func TestEscape(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		"":                    "",
		"orders-db":           "orders-db",
		"café/报告 1/😀":         "café/报告 1/😀",
		"a\r\nb":              `a\u000d\u000ab`,
		"a\x00\x1b\x7fb":      `a\u0000\u001b\u007fb`,
		"a\u009bb":            `a\u009bb`,
		"a\u00adb":            `a\u00adb`,
		"a\u200bb":            `a\u200bb`,
		"a\u202eb":            `a\u202eb`,
		"a\ufeffb":            `a\ufeffb`,
		"a\u2028\u2029b":      `a\u2028\u2029b`,
		"prod\u3164":          `prod\u3164`,
		"a\u00a0b":            `a\u00a0b`,
		"a\U000e0001b":        `a\U000e0001b`,
		"a\xffb\xe2\x80":      `a\xffb\xe2\x80`,
		"a\ufffdb":            "a\ufffdb",
		"\u202estart and end": `\u202estart and end`,
		"end\x1b":             `end\u001b`,
	} {
		if got := Escape(in); got != want {
			t.Errorf("Escape(%q) = %q, want %q", in, got, want)
		}
	}
}
