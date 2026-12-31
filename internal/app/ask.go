package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	coreprintable "github.com/victor-akande/weistack/internal/core/printable"
)

// askYes asks question on out, and reports whether the person answered yes.
// What was typed before the question does not count: it was not an answer
// to what is shown. Ctrl-C is a no.
func askYes(ctx context.Context, env Env, out io.Writer, question string) (bool, error) {
	in := env.stdinReader()
	if f, ok := in.(*os.File); ok {
		if err := dropTyped(f); err != nil {
			return false, fmt.Errorf("dropping what was typed before the question: %w", err)
		}
	}
	if _, err := io.WriteString(out, question); err != nil {
		return false, err
	}
	answer := make(chan bool, 1)
	go func() { answer <- saidYes(in) }() // a read of a terminal cannot be stopped
	select {
	case yes := <-answer:
		return yes && ctx.Err() == nil, nil
	case <-ctx.Done():
		_, err := io.WriteString(out, "\n") // after the terminal's own ^C
		return false, err
	}
}

// saidYes reads one line and reports whether it is yes, and nothing else.
func saidYes(r io.Reader) bool {
	var buf [1024]byte
	n := 0
	for n < len(buf) {
		k, err := r.Read(buf[n : n+1])
		if k > 0 {
			if buf[n] == '\n' {
				n++
				break
			}
			n++
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return false
		}
	}
	return strings.TrimRight(string(buf[:n]), "\r\n") == "yes"
}

const (
	// bodyMargin begins each line of a body, and moreMargin each further
	// line of whatever was too long for one. Neither begins a line of ours.
	bodyMargin = "    | "
	moreMargin = "    |> "
	// minShowWidth is the narrowest terminal that a request is shown in.
	minShowWidth = 20
)

// showWidth is how many columns a line on out may take: one less than the
// terminal has, since some wrap a line that fills them.
func showWidth(env Env, out io.Writer) (int, error) {
	width := terminalWidth
	if env.banner != nil && env.banner.termWidth != nil {
		width = env.banner.termWidth
	}
	n := width(out, env.Getenv)
	if n < minShowWidth {
		return 0, fmt.Errorf("the terminal is too narrow to show what is asked: make it at least %d columns wide", minShowWidth)
	}
	return n - 1, nil
}

// shown is a value of a request on a line of ours. The parts of a line are
// three spaces apart, so a value keeps no two spaces together: it cannot
// pass for the next part.
func shown(s string) string {
	return strings.ReplaceAll(coreprintable.Escape(s), "  ", ` \u0020`)
}

// wrapLines breaks what is longer than width, before a terminal does: there,
// the rest of a value would begin at the left edge, as our own lines do.
func wrapLines(text string, width int) string {
	var b strings.Builder
	for line := range strings.Lines(text) {
		line = strings.TrimSuffix(line, "\n")
		margin := ""
		for {
			n := fitting(line, max(width, minShowWidth-1)-len(margin))
			b.WriteString(margin + line[:n] + "\n")
			if line = line[n:]; line == "" {
				break
			}
			margin = moreMargin
		}
	}
	return b.String()
}

// fitting is how many bytes of s go into so many columns, up to a space if
// there is one in the second half. Terminals differ on how wide a character
// is, and none takes more than two columns for one.
func fitting(s string, columns int) int {
	used, space := 0, 0
	for i, r := range s {
		used++
		if r >= utf8.RuneSelf {
			used++
		}
		if used > columns {
			if space > i/2 {
				return space
			}
			return i
		}
		if r == ' ' {
			space = i + 1
		}
	}
	return len(s)
}
