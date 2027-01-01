//go:build unix

package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/service"
)

func seedSentinelDir(t *testing.T, dir, marker string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tag.txt"), []byte(marker), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readSentinelDir(t *testing.T, dir string) (string, bool) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "tag.txt"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", false
		}
		t.Fatal(err)
	}
	return string(raw), true
}

func TestReconcileRestorePhaseDirectoriesTable(t *testing.T) {
	const stamp = "20261218T120000Z"

	type expectation struct {
		wantErr          bool
		wantRule         string
		wantDataTag      string // "" means data absent
		wantBefore       bool
		wantRestoring    bool
		wantFailed       bool
		wantFailedTag    string
		wantJournalPhase string // "" means journal removed
		wantWarnSub      string
		wantHintSub      string
	}

	// Enumerate every combination of phase x (data, before, restoring) plus
	// C-008-1 (failed-restore present) and Rule 1 collision rows.
	phases := []string{restorePhasePrepared, restorePhaseSwapped, restorePhaseStarted, restorePhaseUndone}
	bools := []bool{false, true}

	type testCase struct {
		name         string
		phase        string
		hasData      bool
		hasBefore    bool
		hasRestoring bool
		hasFailed    bool
		exp          expectation
	}

	var cases []testCase

	for _, phase := range phases {
		for _, hasData := range bools {
			for _, hasBefore := range bools {
				for _, hasRestoring := range bools {
					name := fmt.Sprintf("phase=%s/data=%v/before=%v/restoring=%v", phase, hasData, hasBefore, hasRestoring)
					var exp expectation
					switch phase {
					case restorePhasePrepared, restorePhaseSwapped:
						switch {
						case hasBefore && hasData:
							// Rule 1: rollback data -> failed, before -> data, phase = undone.
							exp = expectation{
								wantRule:         "rule1",
								wantDataTag:      "before",
								wantBefore:       false,
								wantRestoring:    hasRestoring,
								wantFailed:       true,
								wantFailedTag:    "data",
								wantJournalPhase: restorePhaseUndone,
								wantWarnSub:      "data.failed-restore-" + stamp,
							}
						case hasBefore && !hasData:
							// Rule 2: crash between renames; before -> data, leave restoring, phase = undone.
							exp = expectation{
								wantRule:         "rule2",
								wantDataTag:      "before",
								wantBefore:       false,
								wantRestoring:    hasRestoring,
								wantFailed:       false,
								wantJournalPhase: restorePhaseUndone,
								wantWarnSub:      "data.before-restore-" + stamp,
							}
						case !hasBefore && hasData:
							// Rule 3: nothing swapped; remove restoring if present, remove journal.
							exp = expectation{
								wantRule:         "rule3",
								wantDataTag:      "data",
								wantBefore:       false,
								wantRestoring:    false,
								wantFailed:       false,
								wantJournalPhase: "",
							}
						default:
							// Rule 6: data missing and no before -> refuse.
							exp = expectation{
								wantErr:          true,
								wantDataTag:      "",
								wantBefore:       false,
								wantRestoring:    hasRestoring,
								wantFailed:       false,
								wantJournalPhase: phase,
							}
						}
					case restorePhaseStarted:
						if hasData {
							// Rule 4: started with data -> keep data, ask for review, keep journal.
							exp = expectation{
								wantRule:         "rule4",
								wantDataTag:      "data",
								wantBefore:       hasBefore,
								wantRestoring:    hasRestoring,
								wantFailed:       false,
								wantJournalPhase: restorePhaseStarted,
								wantHintSub:      "weistack restore -service -review " + stamp,
							}
						} else {
							// Rule 6: started with data missing -> refuse.
							exp = expectation{
								wantErr:          true,
								wantDataTag:      "",
								wantBefore:       hasBefore,
								wantRestoring:    hasRestoring,
								wantFailed:       false,
								wantJournalPhase: restorePhaseStarted,
							}
						}
					case restorePhaseUndone:
						if hasData {
							// Rule 5: undone with data -> keep data, remove journal, log warning.
							exp = expectation{
								wantRule:         "rule5",
								wantDataTag:      "data",
								wantBefore:       hasBefore,
								wantRestoring:    hasRestoring,
								wantFailed:       false,
								wantJournalPhase: "",
								wantWarnSub:      "rolled back",
							}
						} else {
							// Rule 6: undone with data missing -> refuse.
							exp = expectation{
								wantErr:          true,
								wantDataTag:      "",
								wantBefore:       hasBefore,
								wantRestoring:    hasRestoring,
								wantFailed:       false,
								wantJournalPhase: restorePhaseUndone,
							}
						}
					}
					cases = append(cases, testCase{
						name:         name,
						phase:        phase,
						hasData:      hasData,
						hasBefore:    hasBefore,
						hasRestoring: hasRestoring,
						hasFailed:    false,
						exp:          exp,
					})
				}
			}
		}
	}

	// C-008-1 rows: rollback completed (before moved back to data, failed-restore
	// exists) but the phase write to undone was lost while journal still says
	// prepared or swapped.
	for _, phase := range []string{restorePhasePrepared, restorePhaseSwapped} {
		for _, hasRestoring := range bools {
			cases = append(cases, testCase{
				name:         fmt.Sprintf("c008-1/phase=%s/data=true/before=false/restoring=%v/failed=true", phase, hasRestoring),
				phase:        phase,
				hasData:      true,
				hasBefore:    false,
				hasRestoring: hasRestoring,
				hasFailed:    true,
				exp: expectation{
					wantRule:         "c008-1",
					wantDataTag:      "data",
					wantBefore:       false,
					wantRestoring:    hasRestoring,
					wantFailed:       true,
					wantFailedTag:    "failed",
					wantJournalPhase: "",
					wantWarnSub:      "data.failed-restore-" + stamp,
				},
			})
		}
	}

	// Undone with failed-restore present: warns naming data.failed-restore-STAMP,
	// keeps that directory, and removes the journal.
	cases = append(cases, testCase{
		name:         "rule5/phase=undone/data=true/failed=true",
		phase:        restorePhaseUndone,
		hasData:      true,
		hasBefore:    false,
		hasRestoring: false,
		hasFailed:    true,
		exp: expectation{
			wantRule:         "rule5",
			wantDataTag:      "data",
			wantBefore:       false,
			wantRestoring:    false,
			wantFailed:       true,
			wantFailedTag:    "failed",
			wantJournalPhase: "",
			wantWarnSub:      "data.failed-restore-" + stamp,
		},
	})

	// Rule 1 collision: before + data + failed already present -> refuse (Rule 6).
	cases = append(cases, testCase{
		name:         "rule6-collision/phase=swapped/data=true/before=true/failed=true",
		phase:        restorePhaseSwapped,
		hasData:      true,
		hasBefore:    true,
		hasRestoring: false,
		hasFailed:    true,
		exp: expectation{
			wantErr:          true,
			wantDataTag:      "data",
			wantBefore:       true,
			wantRestoring:    false,
			wantFailed:       true,
			wantFailedTag:    "failed",
			wantJournalPhase: restorePhaseSwapped,
		},
	})

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stateDir := t.TempDir()
			dataDir := filepath.Join(stateDir, "data")
			beforeDir := filepath.Join(stateDir, "data.before-restore-"+stamp)
			restoringDir := filepath.Join(stateDir, "data.restoring-"+stamp)
			failedDir := filepath.Join(stateDir, "data.failed-restore-"+stamp)

			if tc.hasData {
				seedSentinelDir(t, dataDir, "data")
			}
			if tc.hasBefore {
				seedSentinelDir(t, beforeDir, "before")
			}
			if tc.hasRestoring {
				seedSentinelDir(t, restoringDir, "restoring")
			}
			if tc.hasFailed {
				seedSentinelDir(t, failedDir, "failed")
			}
			if err := writeRestoreJournal(stateDir, restoreJournal{
				V:     restoreJournalVersion,
				Stamp: stamp,
				Phase: tc.phase,
			}, -1, -1); err != nil {
				t.Fatal(err)
			}

			res, err := reconcileRestoreState(stateDir, -1, -1)
			if tc.exp.wantErr {
				if err == nil {
					t.Fatalf("expected refusal error, got res=%+v", res)
				}
				if !strings.Contains(err.Error(), "a restore was interrupted") || !strings.Contains(err.Error(), restoreJournalFile) {
					t.Errorf("unexpected error text: %v", err)
				}
			} else {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if res.Rule != tc.exp.wantRule {
					t.Errorf("Rule = %q, want %q (res=%+v)", res.Rule, tc.exp.wantRule, res)
				}
				if tc.exp.wantWarnSub != "" && !strings.Contains(res.Warning, tc.exp.wantWarnSub) {
					t.Errorf("Warning = %q, want substring %q", res.Warning, tc.exp.wantWarnSub)
				}
				if tc.exp.wantHintSub != "" && !strings.Contains(res.Hint, tc.exp.wantHintSub) {
					t.Errorf("Hint = %q, want substring %q", res.Hint, tc.exp.wantHintSub)
				}
			}

			gotDataTag, gotData := readSentinelDir(t, dataDir)
			if (tc.exp.wantDataTag != "") != gotData || gotDataTag != tc.exp.wantDataTag {
				t.Errorf("data present=%v tag=%q, want tag=%q", gotData, gotDataTag, tc.exp.wantDataTag)
			}
			if _, gotBefore := readSentinelDir(t, beforeDir); gotBefore != tc.exp.wantBefore {
				t.Errorf("before present=%v, want %v", gotBefore, tc.exp.wantBefore)
			}
			if _, gotRestoring := readSentinelDir(t, restoringDir); gotRestoring != tc.exp.wantRestoring {
				t.Errorf("restoring present=%v, want %v", gotRestoring, tc.exp.wantRestoring)
			}
			gotFailedTag, gotFailed := readSentinelDir(t, failedDir)
			if gotFailed != tc.exp.wantFailed {
				t.Errorf("failed present=%v, want %v", gotFailed, tc.exp.wantFailed)
			}
			if tc.exp.wantFailed && gotFailedTag != tc.exp.wantFailedTag {
				t.Errorf("failed tag=%q, want %q", gotFailedTag, tc.exp.wantFailedTag)
			}

			j, jExists, jErr := readRestoreJournal(stateDir)
			if tc.exp.wantJournalPhase == "" {
				if jExists {
					t.Errorf("expected journal removed, still exists: %+v (err=%v)", j, jErr)
				}
			} else {
				if !jExists || jErr != nil {
					t.Fatalf("expected journal with phase %q, exists=%v err=%v", tc.exp.wantJournalPhase, jExists, jErr)
				}
				if j.Phase != tc.exp.wantJournalPhase {
					t.Errorf("journal phase = %q, want %q", j.Phase, tc.exp.wantJournalPhase)
				}
			}
		})
	}
}

func TestReconcileRestoreInvalidJournalRefused(t *testing.T) {
	badCases := []struct {
		name    string
		content string
		symlink bool
	}{
		{name: "corrupt-json", content: "{not json"},
		{name: "unknown-field", content: `{"v":1,"stamp":"20261218T120000Z","phase":"prepared","extra":true}`},
		{name: "wrong-version", content: `{"v":2,"stamp":"20261218T120000Z","phase":"prepared"}`},
		{name: "unknown-phase", content: `{"v":1,"stamp":"20261218T120000Z","phase":"mystery"}`},
		{name: "traversal-stamp", content: `{"v":1,"stamp":"../../etc","phase":"prepared"}`},
		{name: "symlink-journal", symlink: true},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			stateDir := t.TempDir()
			seedSentinelDir(t, filepath.Join(stateDir, "data"), "keep")
			jPath := filepath.Join(stateDir, restoreJournalFile)
			if tc.symlink {
				target := filepath.Join(stateDir, "target.json")
				if err := os.WriteFile(target, []byte(`{"v":1,"stamp":"20261218T120000Z","phase":"prepared"}`), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, jPath); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.WriteFile(jPath, []byte(tc.content), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			_, err := reconcileRestoreState(stateDir, -1, -1)
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			if !strings.Contains(err.Error(), "a restore was interrupted") {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func startDaemonAndCaptureLogs(t *testing.T, stateDir string) (logOutput string, projectID string, err error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan net.Addr, 1)
	done := make(chan error, 1)

	go func() {
		done <- Run(ctx, Env{
			Args: []string{
				"-persist",
				"-iam=enforce",
				"-log-format=json",
				"-data-dir=" + filepath.Join(stateDir, "data"),
				"-tls-dir=" + filepath.Join(stateDir, "tls"),
				"-proxy-passthrough=none",
				"-port=0",
			},
			Getenv:  func(string) string { return "" },
			Stdout:  &stdout,
			Stderr:  &stderr,
			OnReady: func(addr net.Addr) { ready <- addr },
		})
	}()

	select {
	case <-ready:
		cancel()
		runErr := <-done
		pidBytes, _ := os.ReadFile(filepath.Join(stateDir, "data", projectIDFile))
		return stdout.String() + stderr.String(), strings.TrimSpace(string(pidBytes)), runErr
	case runErr := <-done:
		cancel()
		return stdout.String() + stderr.String(), "", runErr
	case <-time.After(15 * time.Second):
		cancel()
		t.Fatal("timed out waiting for daemon")
		return "", "", nil
	}
}

func seedServiceDataWithProjectID(t *testing.T, stateDir, subdir, pid string) {
	t.Helper()
	dir := filepath.Join(stateDir, subdir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, projectIDFile), []byte(pid+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Seed a valid vault key so serve() starts cleanly.
	cfg := config.Config{Persist: true, DataDir: dir}
	if _, err := loadVault(cfg); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreCrashRecoveryAndDaemonStart(t *testing.T) {
	const (
		stamp        = "20261218T120000Z"
		oldProjectID = "11111111111111111111111111111111"
		newProjectID = "22222222222222222222222222222222"
	)

	t.Run("crash-between-renames-daemon-recovers-old-data", func(t *testing.T) {
		stateDir := t.TempDir()
		seedServiceDataWithProjectID(t, stateDir, "data.before-restore-"+stamp, oldProjectID)
		seedServiceDataWithProjectID(t, stateDir, "data.restoring-"+stamp, newProjectID)
		if err := writeRestoreJournal(stateDir, restoreJournal{
			V:     restoreJournalVersion,
			Stamp: stamp,
			Phase: restorePhasePrepared,
		}, -1, -1); err != nil {
			t.Fatal(err)
		}

		logs, pid, err := startDaemonAndCaptureLogs(t, stateDir)
		if err != nil {
			t.Fatalf("daemon failed after between-renames crash: %v (logs=%s)", err, logs)
		}
		if pid != oldProjectID {
			t.Errorf("served project_id = %q, want %s", pid, oldProjectID)
		}
		if _, err := os.Stat(filepath.Join(stateDir, "data.restoring-"+stamp)); err != nil {
			t.Errorf("expected data.restoring-%s left in place: %v", stamp, err)
		}
		j, ok, jerr := readRestoreJournal(stateDir)
		if !ok || jerr != nil || j.Phase != restorePhaseUndone {
			t.Errorf("expected journal phase undone after Rule 2, got ok=%v j=%+v err=%v", ok, j, jerr)
		}

		// Second start reconciles undone (Rule 5) and removes the journal.
		logs2, pid2, err2 := startDaemonAndCaptureLogs(t, stateDir)
		if err2 != nil {
			t.Fatalf("second daemon start failed: %v (logs=%s)", err2, logs2)
		}
		if pid2 != oldProjectID {
			t.Errorf("second start project_id = %q, want %s", pid2, oldProjectID)
		}
		if _, ok, _ := readRestoreJournal(stateDir); ok {
			t.Error("expected journal removed after Rule 5")
		}
	})

	t.Run("crash-after-rename-2-before-swapped-rolls-back", func(t *testing.T) {
		stateDir := t.TempDir()
		seedServiceDataWithProjectID(t, stateDir, "data.before-restore-"+stamp, oldProjectID)
		seedServiceDataWithProjectID(t, stateDir, "data", newProjectID)
		if err := writeRestoreJournal(stateDir, restoreJournal{
			V:     restoreJournalVersion,
			Stamp: stamp,
			Phase: restorePhasePrepared,
		}, -1, -1); err != nil {
			t.Fatal(err)
		}

		logs, pid, err := startDaemonAndCaptureLogs(t, stateDir)
		if err != nil {
			t.Fatalf("daemon failed after rename-2 crash: %v (logs=%s)", err, logs)
		}
		if pid != oldProjectID {
			t.Errorf("served project_id = %q, want %s (rollback beats roll-forward)", pid, oldProjectID)
		}
		if !strings.Contains(logs, "data.failed-restore-"+stamp) || !strings.Contains(logs, "data.before-restore-"+stamp) {
			t.Errorf("expected both dir names logged, got: %s", logs)
		}
		failedPID, err := os.ReadFile(filepath.Join(stateDir, "data.failed-restore-"+stamp, projectIDFile))
		if err != nil || strings.TrimSpace(string(failedPID)) != newProjectID {
			t.Errorf("expected unproved data in data.failed-restore-%s, got %q err=%v", stamp, failedPID, err)
		}
	})

	t.Run("c008-1-crash-after-rollback-before-undone-write", func(t *testing.T) {
		stateDir := t.TempDir()
		seedServiceDataWithProjectID(t, stateDir, "data", oldProjectID)
		seedServiceDataWithProjectID(t, stateDir, "data.failed-restore-"+stamp, newProjectID)
		if err := writeRestoreJournal(stateDir, restoreJournal{
			V:     restoreJournalVersion,
			Stamp: stamp,
			Phase: restorePhaseSwapped,
		}, -1, -1); err != nil {
			t.Fatal(err)
		}

		logs, pid, err := startDaemonAndCaptureLogs(t, stateDir)
		if err != nil {
			t.Fatalf("daemon failed on C-008-1 state: %v (logs=%s)", err, logs)
		}
		if pid != oldProjectID {
			t.Errorf("served project_id = %q, want %s", pid, oldProjectID)
		}
		if !strings.Contains(logs, "data.failed-restore-"+stamp) {
			t.Errorf("expected warning naming data.failed-restore-%s, got: %s", stamp, logs)
		}
		if _, err := os.Stat(filepath.Join(stateDir, "data.failed-restore-"+stamp)); err != nil {
			t.Errorf("expected failed-restore directory kept: %v", err)
		}
		if _, ok, _ := readRestoreJournal(stateDir); ok {
			t.Error("expected journal removed after C-008-1")
		}
	})

	t.Run("unrecoverable-missing-data-refuses-and-never-creates-empty-data", func(t *testing.T) {
		for _, phase := range []string{restorePhasePrepared, restorePhaseSwapped, restorePhaseStarted, restorePhaseUndone} {
			t.Run(phase, func(t *testing.T) {
				stateDir := t.TempDir()
				if err := writeRestoreJournal(stateDir, restoreJournal{
					V:     restoreJournalVersion,
					Stamp: stamp,
					Phase: phase,
				}, -1, -1); err != nil {
					t.Fatal(err)
				}

				_, _, err := startDaemonAndCaptureLogs(t, stateDir)
				if err == nil {
					t.Fatalf("expected daemon to refuse start when data is missing in phase %s", phase)
				}
				var ee *exitError
				if !errors.As(err, &ee) || ee.code != exitData {
					t.Errorf("expected exitData (5), got err=%v", err)
				}
				if !strings.Contains(err.Error(), "a restore was interrupted") {
					t.Errorf("unexpected error: %v", err)
				}
				if _, statErr := os.Stat(filepath.Join(stateDir, "data")); !errors.Is(statErr, os.ErrNotExist) {
					t.Errorf("daemon must never create empty data dir on refusal, statErr=%v", statErr)
				}
			})
		}
	})

	t.Run("started-phase-keeps-journal-until-restore-review-runs", func(t *testing.T) {
		h := newServiceTestHarness(t, 0, false)
		if err := writeRestoreJournal(h.stateDir, restoreJournal{
			V:     restoreJournalVersion,
			Stamp: stamp,
			Phase: restorePhaseStarted,
		}, -1, -1); err != nil {
			t.Fatal(err)
		}

		// Start real server: daemon sees started phase, starts up, leaves journal.
		port, stop := startRealServiceServer(t, h.stateDir, false)
		defer stop()

		j, ok, jerr := readRestoreJournal(h.stateDir)
		if !ok || jerr != nil || j.Phase != restorePhaseStarted {
			t.Fatalf("expected started journal kept after daemon start, got ok=%v j=%+v err=%v", ok, j, jerr)
		}

		h.marker.Port = port
		h.marker.ServerFlags = []string{fmt.Sprintf("-port=%d", port)}
		var err error
		h.markerBytes, err = h.marker.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		h.wireInProcessChild()

		serviceGetUID = func() int { return 0 }
		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"restore", "-service", "-review", stamp, "-output", "json"},
			Stdout: &out,
			Stderr: &errBuf,
		})
		if code != exitOK {
			t.Fatalf("restore -service -review failed: code=%d stderr=%q", code, errBuf.String())
		}
		var rev reviewJSONOutput
		if err := json.Unmarshal(out.Bytes(), &rev); err != nil {
			t.Fatalf("invalid review JSON: %v (stdout=%q)", err, out.String())
		}
		if rev.Stamp != stamp {
			t.Errorf("rev.Stamp = %q, want %q", rev.Stamp, stamp)
		}
		if _, ok, _ := readRestoreJournal(h.stateDir); ok {
			t.Error("expected restore.json removed after -review succeeded")
		}
	})
}

func TestRestoreLockConcurrencyAndDaemon(t *testing.T) {
	// Ensure 0600 even under umask 022.
	oldUmask := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(oldUmask) })

	t.Run("second-parent-refused-and-touches-nothing", func(t *testing.T) {
		h := newServiceTestHarness(t, 8780, false)
		h.wireInProcessChild()

		// First parent holds restore.lock.
		lock, err := acquireRestoreLock(h.stateDir, -1, -1)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = lock.Release() }()

		// Check lock mode is 0600 under umask 022.
		info, err := os.Lstat(filepath.Join(h.stateDir, restoreLockFile))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("restore.lock mode = %04o, want 0600", info.Mode().Perm())
		}

		// Second restore -service parent must be refused with exit 5 and touch nothing.
		archive := makeTestArchive(t, true)
		serviceGetUID = func() int { return 0 }
		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"restore", "-", "-service"},
			Stdout: &out,
			Stderr: &errBuf,
			stdin:  bytes.NewReader(archive),
		})
		if code != exitData {
			t.Fatalf("second parent code = %d, want %d (stderr=%q)", code, exitData, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "another restore is running") {
			t.Errorf("unexpected stderr: %q", errBuf.String())
		}
		if len(h.cmds) != 0 {
			t.Errorf("refused second parent ran commands: %v", h.cmds)
		}
		if _, err := os.Stat(filepath.Join(h.stateDir, restoreJournalFile)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("refused second parent wrote restore.json: %v", err)
		}
		entries, err := os.ReadDir(h.stateDir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "data.restoring-") {
				t.Errorf("refused second parent created %s", e.Name())
			}
		}
	})

	t.Run("daemon-refused-while-lock-held-in-prepared-or-no-journal", func(t *testing.T) {
		for _, withPrepared := range []bool{false, true} {
			name := "no-journal"
			if withPrepared {
				name = "prepared"
			}
			t.Run(name, func(t *testing.T) {
				stateDir := t.TempDir()
				seedServiceDataWithProjectID(t, stateDir, "data", "orig-pid")
				lock, err := acquireRestoreLock(stateDir, -1, -1)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = lock.Release() }()

				if withPrepared {
					if err := writeRestoreJournal(stateDir, restoreJournal{
						V:     restoreJournalVersion,
						Stamp: "20261218T120000Z",
						Phase: restorePhasePrepared,
					}, -1, -1); err != nil {
						t.Fatal(err)
					}
				}

				err = reconcileDaemonRestore(filepath.Join(stateDir, "data"), slog.New(slog.DiscardHandler))
				if err == nil {
					t.Fatalf("expected daemon refusal while restore.lock is held (%s)", name)
				}
				if !strings.Contains(err.Error(), "a restore is in progress") {
					t.Errorf("unexpected error: %v", err)
				}
			})
		}
	})

	t.Run("full-restore-starts-real-daemon-during-step-5-while-parent-holds-lock", func(t *testing.T) {
		h := newServiceTestHarness(t, 0, false)
		// Start an initial server to create a valid backup with vault key and project_id.
		origPort, stopOrig := startRealServiceServer(t, h.stateDir, false)
		h.marker.Port = origPort
		h.marker.ServerFlags = []string{fmt.Sprintf("-port=%d", origPort)}
		var err error
		h.markerBytes, err = h.marker.Marshal()
		if err != nil {
			stopOrig()
			t.Fatal(err)
		}
		h.wireInProcessChild()

		serviceGetUID = func() int { return 0 }
		var backupBuf, backupErr bytes.Buffer
		if code := Main(context.Background(), Env{
			Args:   []string{"backup", "-", "-service"},
			Stdout: &backupBuf,
			Stderr: &backupErr,
		}); code != exitOK {
			stopOrig()
			t.Fatalf("backup failed: code=%d stderr=%q", code, backupErr.String())
		}

		// Wire fake systemctl stop/start to actually stop the initial server and
		// start a real new serve() daemon in Step 5 while the parent holds restore.lock!
		var stopNew func()
		t.Cleanup(func() {
			if stopNew != nil {
				stopNew()
			}
		})
		origRunCmd := h.sys.RunCmd
		h.sys.RunCmd = func(ctx context.Context, p string, args, env []string) ([]byte, []byte, error) {
			if len(args) > 0 && args[0] == "stop" {
				if stopOrig != nil {
					stopOrig()
					stopOrig = nil
				}
			}
			if len(args) > 0 && args[0] == "start" && slices.Contains(args, "weistack.service") {
				// Start a REAL daemon on the SAME port (origPort) while parent holds restore.lock!
				// Because restore.json is in phase=swapped with data present, the daemon MUST
				// start without deadlocking and without rolling back!
				srvCtx, cancel := context.WithCancel(context.Background())
				ready := make(chan net.Addr, 1)
				done := make(chan error, 1)
				go func() {
					done <- Run(srvCtx, Env{
						Args: []string{
							"-persist",
							"-iam=enforce",
							"-log-format=json",
							"-data-dir=" + filepath.Join(h.stateDir, "data"),
							"-tls-dir=" + filepath.Join(h.stateDir, "tls"),
							"-proxy-passthrough=none",
							fmt.Sprintf("-port=%d", origPort),
						},
						Getenv:  func(string) string { return "" },
						Stdout:  io.Discard,
						Stderr:  io.Discard,
						OnReady: func(addr net.Addr) { ready <- addr },
					})
				}()
				select {
				case <-ready:
					stopNew = func() {
						cancel()
						if runErr := <-done; runErr != nil {
							t.Errorf("restarted daemon error: %v", runErr)
						}
					}
				case runErr := <-done:
					cancel()
					return nil, []byte(runErr.Error()), runErr
				case <-time.After(15 * time.Second):
					cancel()
					return nil, []byte("timeout"), errors.New("timeout waiting for restarted daemon")
				}
			}
			return origRunCmd(ctx, p, args, env)
		}
		h.sys.ProveFn = service.Prove

		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"restore", "-", "-service", "-output", "json"},
			Stdout: &out,
			Stderr: &errBuf,
			stdin:  bytes.NewReader(backupBuf.Bytes()),
		})
		if code != exitOK {
			t.Fatalf("full restore with real daemon restart failed: code=%d stderr=%q", code, errBuf.String())
		}
		if _, ok, _ := readRestoreJournal(h.stateDir); ok {
			t.Error("expected restore.json removed after completed restore and review")
		}
		if _, err := os.Stat(filepath.Join(h.stateDir, "review-pending.json")); err != nil {
			t.Errorf("expected review-pending.json written: %v", err)
		}
	})

	t.Run("journal-mode-0600-and-symlink-lock-refused", func(t *testing.T) {
		stateDir := t.TempDir()
		if err := writeRestoreJournal(stateDir, restoreJournal{
			V:     restoreJournalVersion,
			Stamp: "20261218T120000Z",
			Phase: restorePhasePrepared,
		}, -1, -1); err != nil {
			t.Fatal(err)
		}
		info, err := os.Lstat(filepath.Join(stateDir, restoreJournalFile))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("restore.json mode = %04o, want 0600", info.Mode().Perm())
		}

		// Symlinked restore.lock must be refused (O_NOFOLLOW).
		symState := t.TempDir()
		target := filepath.Join(symState, "other")
		if err := os.WriteFile(target, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(symState, restoreLockFile)); err != nil {
			t.Fatal(err)
		}
		if _, err := acquireRestoreLock(symState, -1, -1); err == nil {
			t.Fatal("expected symlinked restore.lock to be refused")
		}
	})
}
