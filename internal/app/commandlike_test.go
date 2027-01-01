package app

import (
	"io"
	"strings"
	"testing"
)

func TestCommandLike(t *testing.T) {
	t.Parallel()
	for arg, want := range map[string]string{
		"approval": "approvals", "backups": "backup", "agents": "agent", "doc": "doctor",
		"-port": "", "x": "", "ca": "", "serve": "", "start": "", "cats": "",
	} {
		if got := commandLike(arg); got != want {
			t.Errorf("%q: %q, want %q", arg, got, want)
		}
	}
	err := Run(t.Context(), Env{Args: []string{"approval", "list"}, Stdout: io.Discard, Stderr: io.Discard, Getenv: func(string) string { return "" }})
	if err == nil || !strings.Contains(err.Error(), "did you mean weistack approvals?") {
		t.Errorf("approval list: %v", err)
	}
}
