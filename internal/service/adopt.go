package service

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

const (
	// ExampleHashV03ToV06 is the SHA-256 of examples/web-app/weistack.service
	// published from v0.3.0 to v0.6.2 (commit ced1479).
	ExampleHashV03ToV06 = "8c5491d535dd0d67e1615b6862488f976ea4bd440e6d0bd3031d94cc61e11da0"
	// ExampleHashPR242 is the SHA-256 of examples/web-app/weistack.service
	// published on main since #242 (commit 5bad5a2).
	ExampleHashPR242 = "a3c1459221cb3e61d9317e7b1b250e192c4c2d52bb9fe30a105477f9aa86e574"
)

// IsPublishedExample reports whether data matches one of the published
// versions of examples/web-app/weistack.service.
func IsPublishedExample(data []byte) bool {
	sum := sha256.Sum256(data)
	h := hex.EncodeToString(sum[:])
	return h == ExampleHashV03ToV06 || h == ExampleHashPR242
}

// ExtractExampleExtras parses the ExecStart= directive of a published example
// systemd unit (joining trailing '\' continuations), strips the binary path
// and the six fixed service flags, and returns the remaining flags.
func ExtractExampleExtras(data []byte) ([]string, error) {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	var execStart string
	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		val, ok := strings.CutPrefix(trimmed, "ExecStart=")
		if !ok {
			continue
		}
		var joined strings.Builder
		cur := val
		for {
			if strings.HasSuffix(cur, `\`) {
				joined.WriteString(strings.TrimSuffix(cur, `\`))
				joined.WriteByte(' ')
				i++
				for i < len(lines) {
					next := strings.TrimSpace(lines[i])
					if strings.HasPrefix(next, "#") || strings.HasPrefix(next, ";") {
						i++
						continue
					}
					cur = next
					break
				}
				if i >= len(lines) {
					break
				}
				continue
			}
			joined.WriteString(cur)
			break
		}
		execStart = strings.TrimSpace(joined.String())
		if execStart != "" {
			break
		}
	}
	if execStart == "" {
		return nil, &Error{
			Kind: KindData,
			Err:  errors.New("example unit has no ExecStart= line"),
		}
	}

	words := strings.Fields(execStart)
	if len(words) < 1 {
		return nil, &Error{
			Kind: KindData,
			Err:  errors.New("example unit has empty ExecStart="),
		}
	}

	fixedSet := make(map[string]bool, len(Fixed))
	for _, f := range Fixed {
		fixedSet[f.Name] = true
	}

	var extras []string
	for i := 1; i < len(words); i++ {
		w := words[i]
		name, hasEq := parseFlagToken(w)
		if name != "" && fixedSet[name] {
			if !hasEq && !boolFlags[name] && i+1 < len(words) {
				i++
			}
			continue
		}
		extras = append(extras, w)
	}
	return extras, nil
}

func parseFlagToken(word string) (name string, hasEq bool) {
	if !strings.HasPrefix(word, "-") || word == "-" || word == "--" {
		return "", false
	}
	s := strings.TrimPrefix(word, "-")
	s = strings.TrimPrefix(s, "-")
	if n, _, ok := strings.Cut(s, "="); ok {
		return n, true
	}
	return s, false
}
