package app

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// terminal opens a pseudo-terminal: what is written to keyboard is typed.
func terminal(t *testing.T) (keyboard, tty *os.File) {
	t.Helper()
	keyboard, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo-terminals here: %v", err)
	}
	t.Cleanup(func() { _ = keyboard.Close() })
	fd := int(keyboard.Fd())
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	tty, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tty.Close() })
	return keyboard, tty
}

// typist types answer once it reads the question.
type typist struct {
	keyboard *os.File
	answer   string
}

func (w typist) Write(p []byte) (int, error) {
	if strings.Contains(string(p), "Type yes") {
		_, _ = w.keyboard.WriteString(w.answer)
	}
	return len(p), nil
}

func TestWhatIsTypedBeforeTheQuestionDoesNotCount(t *testing.T) {
	t.Parallel()
	for answer, want := range map[string]bool{"no\n": false, "\n": false, "yes\n": true} {
		keyboard, tty := terminal(t)
		if _, err := keyboard.WriteString("yes\n"); err != nil {
			t.Fatal(err)
		}
		// Until the terminal has the line, there is nothing to drop.
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
			if n, err := unix.IoctlGetInt(int(tty.Fd()), unix.TIOCINQ); err == nil && n > 0 {
				break
			}
			if time.Now().After(end) {
				t.Fatal("the terminal did not get what was typed")
			}
		}
		yes, err := askYes(t.Context(), Env{stdin: tty}, typist{keyboard, answer}, approveQuestion)
		if err != nil || yes != want {
			t.Errorf("yes, the question, %q: %v, %v, want %v", answer, yes, err, want)
		}
	}
}

// A pipe is not a terminal: what is in it is the answer.
func TestPipedAnswerCounts(t *testing.T) {
	t.Parallel()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	_, _ = w.WriteString("yes\n")
	_ = w.Close()
	if yes, err := askYes(t.Context(), Env{stdin: r}, typist{}, "?"); err != nil || !yes {
		t.Errorf("%v, %v", yes, err)
	}
}

// After Ctrl-C the child of a -service command ends by itself.
func TestServiceChildEndsByItself(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		script string
		signal bool // the terminal's Ctrl-C reaches the child too
		code   int
	}{
		"reached by Ctrl-C": {`trap 'sleep 0.2; exit 7' INT; trap 'exit 9' TERM; echo ready; while :; do sleep 0.05; done`, true, 7},
		"not reached":       {`trap 'exit 9' TERM; echo ready; while :; do sleep 0.05; done`, false, 9},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			cmd := exec.CommandContext(ctx, "/bin/sh", "-c", tt.script)
			stopGently(cmd)
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			if _, err := out.Read(make([]byte, 16)); err != nil {
				t.Fatal(err)
			}
			if tt.signal {
				_ = cmd.Process.Signal(syscall.SIGINT)
			}
			cancel()
			if _ = cmd.Wait(); cmd.ProcessState.ExitCode() != tt.code {
				t.Errorf("exit %d, want %d", cmd.ProcessState.ExitCode(), tt.code)
			}
		})
	}
}
