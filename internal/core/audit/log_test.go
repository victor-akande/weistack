package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

var testKey = []byte("0123456789abcdef0123456789abcdef")

// clock is a fake clock that moves only when told.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)} }

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func testOptions(t *testing.T, c *clock) Options {
	t.Helper()
	return Options{
		Dir:           filepath.Join(t.TempDir(), "audit"),
		CheckpointKey: testKey,
		Now:           c.Now,
		Logger:        slog.New(slog.DiscardHandler),
	}
}

func open(t *testing.T, opts Options) *Log {
	t.Helper()
	l, err := Open(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func apiEvent(i int) Event {
	return Event{
		Kind:      KindAPI,
		Region:    "cn-north-4",
		ProjectID: "p1",
		Actor:     Actor{Type: ActorUser, PrincipalURN: "iam::acct:user:alice", Verified: true},
		Op:        Op{Service: "VPC", Operation: "CreateVpc", ResourceID: fmt.Sprintf("vpc-%d", i)},
		Result:    Result{Status: 200, Rating: RatingNormal},
		Decision:  Decision{Outcome: OutcomeAllowed, By: ByPolicy},
		Links:     Links{RequestID: fmt.Sprintf("req-%d", i)},
		Request:   `{"vpc":{"name":"<v>&"}}`,
	}
}

// queue records n events without waiting for them.
func queue(t *testing.T, l *Log, n int) {
	t.Helper()
	for i := range n {
		if err := l.Record(context.Background(), apiEvent(i)); err != nil {
			t.Fatal(err)
		}
	}
}

// record records n events and flushes, so that the writer has read the
// clock for each before a test moves it.
func record(t *testing.T, l *Log, n int) {
	t.Helper()
	queue(t, l, n)
	if err := l.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func verify(t *testing.T, opts Options) Report {
	t.Helper()
	rep, err := Verify(opts.Dir, opts.CheckpointKey)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	return rep
}

// systemEvents returns the system events with operation op, newest first.
func systemEvents(t *testing.T, l *Log, op string) []Event {
	t.Helper()
	if err := l.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	evs, _, err := l.Query(context.Background(), Filter{Kinds: []string{KindSystem}, Operation: op, Limit: MaxQueryLimit})
	if err != nil {
		t.Fatal(err)
	}
	return evs
}

func TestNewLogStartsAChain(t *testing.T) {
	t.Parallel()
	opts := testOptions(t, newClock())
	l := open(t, opts)
	started := systemEvents(t, l, "audit.started")
	if len(started) != 1 || started[0].Seq != 1 || started[0].PrevHash != zeroHash {
		t.Fatalf("audit.started = %+v", started)
	}
	if !started[0].Recorded.Equal(opts.Now()) {
		t.Fatalf("Recorded = %v, want the injected clock's %v", started[0].Recorded, opts.Now())
	}
	if l.LastSeq() != 1 || l.Size() == 0 {
		t.Fatalf("LastSeq = %d, Size = %d", l.LastSeq(), l.Size())
	}
}

func TestConcurrentChainIsGapless(t *testing.T) {
	t.Parallel()
	opts := testOptions(t, newClock())
	l := open(t, opts)
	const workers, each = 32, 100
	var wg sync.WaitGroup
	for g := range workers {
		wg.Go(func() {
			for i := range each {
				if err := l.Record(context.Background(), apiEvent(g*each+i)); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	rep := verify(t, opts)
	const total = workers*each + 1 // and audit.started
	if rep.Events != total || rep.FirstSeq != 1 || rep.LastSeq != total || rep.Truncated {
		t.Fatalf("Verify = %+v", rep)
	}
	// Every 1,000 events, and at Close.
	if rep.Checkpoints != total/checkpointEvery+1 {
		t.Fatalf("checkpoints = %d", rep.Checkpoints)
	}
	var out bytes.Buffer
	if err := Export(opts.Dir, &out); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for i, line := range strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n") {
		var e Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		if e.Seq != uint64(i+1) {
			t.Fatalf("line %d holds event %d", i, e.Seq)
		}
		seen[e.Links.RequestID] = true
	}
	if len(seen) != total {
		t.Fatalf("%d distinct events exported, want %d", len(seen), total)
	}
}

// tamperLog writes 20 events with a checkpoint every 5 and returns the
// options and the segment's lines.
func tamperLog(t *testing.T) (Options, string, []string) {
	t.Helper()
	opts := testOptions(t, newClock())
	opts.checkpointEvery = 5
	l := open(t, opts)
	record(t, l, 20)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(opts.Dir, segName(1))
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return opts, path, strings.SplitAfter(string(b), "\n")
}

// indexOf finds the line of event seq, or of the checkpoint after it.
func indexOf(t *testing.T, lines []string, seq uint64, cp bool) int {
	t.Helper()
	for i, line := range lines {
		var probe struct {
			Seq        *uint64 `json:"seq"`
			Checkpoint *uint64 `json:"checkpoint"`
		}
		if json.Unmarshal([]byte(line), &probe) != nil {
			continue
		}
		if !cp && probe.Seq != nil && *probe.Seq == seq || cp && probe.Checkpoint != nil && *probe.Checkpoint == seq {
			return i
		}
	}
	t.Fatalf("no line for %d", seq)
	return 0
}

func TestVerifyFindsTampering(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		seq  uint64
		edit func(t *testing.T, lines []string) []string
	}{
		{"flip a byte", 7, func(t *testing.T, lines []string) []string {
			i := indexOf(t, lines, 7, false)
			lines[i] = strings.Replace(lines[i], "CreateVpc", "CreateVpd", 1)
			return lines
		}},
		{"change a key's case", 7, func(t *testing.T, lines []string) []string {
			// json.Unmarshal accepts "Seq" for "seq": only the byte check
			// sees it.
			i := indexOf(t, lines, 7, false)
			lines[i] = strings.Replace(lines[i], `"seq"`, `"Seq"`, 1)
			return lines
		}},
		{"delete a record", 7, func(t *testing.T, lines []string) []string {
			i := indexOf(t, lines, 7, false)
			return append(lines[:i], lines[i+1:]...)
		}},
		{"reorder two records", 7, func(t *testing.T, lines []string) []string {
			i, j := indexOf(t, lines, 7, false), indexOf(t, lines, 8, false)
			lines[i], lines[j] = lines[j], lines[i]
			return lines
		}},
		{"edit a checkpoint's MAC", 10, func(t *testing.T, lines []string) []string {
			i := indexOf(t, lines, 10, true)
			at := strings.Index(lines[i], `"mac":"`) + len(`"mac":"`)
			c := byte('0')
			if lines[i][at] == '0' {
				c = '1'
			}
			lines[i] = lines[i][:at] + string(c) + lines[i][at+1:]
			return lines
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			opts, path, lines := tamperLog(t)
			verify(t, opts)
			lines = tc.edit(t, lines)
			if err := os.WriteFile(path, []byte(strings.Join(lines, "")), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Verify(opts.Dir, opts.CheckpointKey)
			var te *TamperError
			if !errors.As(err, &te) {
				t.Fatalf("Verify = %v, want a TamperError", err)
			}
			if te.Seq != tc.seq {
				t.Fatalf("TamperError at %d (%s), want %d", te.Seq, te.Reason, tc.seq)
			}
		})
	}
}

func TestVerifyNeedsTheKey(t *testing.T) {
	t.Parallel()
	opts, _, _ := tamperLog(t)
	_, err := Verify(opts.Dir, []byte("another key"))
	var te *TamperError
	if !errors.As(err, &te) || te.Seq != 5 {
		t.Fatalf("Verify with the wrong key = %v", err)
	}
}

func TestCrashRecovery(t *testing.T) {
	t.Parallel()
	opts := testOptions(t, newClock())
	l := open(t, opts)
	record(t, l, 10)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	// A crash in the middle of writing event 11: drop Close's checkpoint
	// and leave half a record.
	path := filepath.Join(opts.Dir, segName(1))
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b = b[:bytes.LastIndex(b[:len(b)-1], []byte("\n"))+1]
	half := `{"seq":12,"time":"2026-11-29T10:00:00Z","recor`
	b = append(b, half...)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	// Verify accepts the unfinished record, even before WeiStack restarts.
	if rep := verify(t, opts); !rep.Truncated || rep.LastSeq != 11 {
		t.Fatalf("Verify = %+v", rep)
	}

	l = open(t, opts)
	rec := systemEvents(t, l, "audit.recovered")
	if len(rec) != 1 || rec[0].Seq != 12 {
		t.Fatalf("audit.recovered = %+v", rec)
	}
	if want := fmt.Sprintf("bytes=%d segment=%s", len(half), segName(1)); rec[0].Decision.Detail != want {
		t.Fatalf("Detail = %q, want %q", rec[0].Decision.Detail, want)
	}
	record(t, l, 3)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if rep := verify(t, opts); rep.Truncated || rep.LastSeq != 15 {
		t.Fatalf("Verify = %+v", rep)
	}
}

func TestCrashWhileRotating(t *testing.T) {
	t.Parallel()
	opts := testOptions(t, newClock())
	l := open(t, opts)
	record(t, l, 3)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	// The next segment was being created: half a header.
	torn := filepath.Join(opts.Dir, segName(5))
	if err := os.WriteFile(torn, []byte(`{"format":1,"fir`), 0o600); err != nil {
		t.Fatal(err)
	}
	if rep := verify(t, opts); !rep.Truncated {
		t.Fatalf("Verify = %+v", rep)
	}
	l = open(t, opts)
	if rec := systemEvents(t, l, "audit.recovered"); len(rec) != 1 || rec[0].Seq != 5 {
		t.Fatalf("audit.recovered = %+v", rec)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if rep := verify(t, opts); rep.Truncated || rep.LastSeq != 5 || rep.Segments != 1 {
		t.Fatalf("Verify = %+v", rep)
	}
}

func TestCorruptionBeforeTheEndFailsOpen(t *testing.T) {
	t.Parallel()
	opts, path, lines := tamperLog(t)
	// Event 21, the last, is followed by Close's checkpoint: not the last line.
	i := indexOf(t, lines, 21, false)
	lines[i] = "not json\n"
	if err := os.WriteFile(path, []byte(strings.Join(lines, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	if l, err := Open(opts); err == nil {
		_ = l.Close()
		t.Fatal("Open accepted a corrupt record before the end")
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("Open changed a corrupt segment")
	}
}

func TestRotationBySize(t *testing.T) {
	t.Parallel()
	opts := testOptions(t, newClock())
	opts.segmentLimit = 4 << 10
	l := open(t, opts)
	record(t, l, 200)
	if err := l.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	segs, err := listSegments(opts.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(segs) < 5 {
		t.Fatalf("%d segments, want rotation", len(segs))
	}
	var total int64
	for _, s := range segs[:len(segs)-1] {
		info, err := os.Stat(s.path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Size() > opts.segmentLimit {
			t.Fatalf("%s has %d bytes, over the limit", s.path, info.Size())
		}
		total += info.Size()
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(segs[len(segs)-1].path)
	if l.Size() < total || l.Size() != total+info.Size() {
		t.Fatalf("Size = %d, files hold %d", l.Size(), total+info.Size())
	}
	rep := verify(t, opts)
	if rep.Events != 201 || rep.Segments != len(segs) {
		t.Fatalf("Verify = %+v", rep)
	}
	// A reopened log carries on in the newest segment.
	l = open(t, opts)
	record(t, l, 1)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if rep := verify(t, opts); rep.LastSeq != 202 {
		t.Fatalf("Verify = %+v", rep)
	}
}

func TestRotationByDate(t *testing.T) {
	t.Parallel()
	c := newClock()
	opts := testOptions(t, c)
	l := open(t, opts)
	record(t, l, 2)
	c.Add(14 * time.Hour) // past UTC midnight
	record(t, l, 2)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	segs, _ := listSegments(opts.Dir)
	if len(segs) != 2 || segs[1].first != 4 {
		t.Fatalf("segments = %+v", segs)
	}
	// Reopened the next day, the log starts a new segment too.
	c.Add(24 * time.Hour)
	l = open(t, opts)
	record(t, l, 1)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if segs, _ := listSegments(opts.Dir); len(segs) != 3 {
		t.Fatalf("segments = %+v", segs)
	}
	verify(t, opts)
}

// TestKeepSegments: nothing is pruned while somebody copies the log, and the
// prune that was put off runs once the last one is done.
func TestKeepSegments(t *testing.T) {
	t.Parallel()
	c := newClock()
	opts := testOptions(t, c)
	opts.Retention = 72 * time.Hour
	synced := make(chan struct{}, 1)
	opts.onSync = func() {
		select {
		case synced <- struct{}{}:
		default:
		}
	}
	l := open(t, opts)
	for range 5 { // a segment a day
		record(t, l, 3)
		c.Add(24 * time.Hour)
	}
	record(t, l, 1)
	before, _ := listSegments(opts.Dir)
	one, two := l.KeepSegments(), l.KeepSegments()
	one()
	one() // a second call is nothing
	if err := l.pruneNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if segs, _ := listSegments(opts.Dir); len(segs) != len(before) {
		t.Fatalf("%d segments of %d are left while somebody copies them", len(segs), len(before))
	}
	two()
	for {
		if segs, _ := listSegments(opts.Dir); len(segs) == len(before)-2 {
			break
		}
		select {
		case <-synced: // the prune's own event is synced after it
		case <-time.After(10 * time.Second):
			t.Fatal("the prune that was put off did not run")
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	verify(t, opts)
}

func TestRetention(t *testing.T) {
	t.Parallel()
	c := newClock()
	opts := testOptions(t, c)
	opts.Retention = 72 * time.Hour
	l := open(t, opts)
	for range 5 { // a segment a day
		record(t, l, 3)
		c.Add(24 * time.Hour)
	}
	record(t, l, 1)
	// The hourly run: days 0 and 1 are older than 72 hours.
	if err := l.pruneNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	pruned := systemEvents(t, l, "audit.pruned")
	if len(pruned) != 1 {
		t.Fatalf("audit.pruned = %+v", pruned)
	}
	segs, _ := listSegments(opts.Dir)
	if segs[0].first != 8 { // day 0 held 1-4, day 1 held 5-7
		t.Fatalf("oldest segment starts at %d", segs[0].first)
	}
	if !strings.HasPrefix(pruned[0].Decision.Detail, "first_seq=8 prev_hash=") {
		t.Fatalf("Detail = %q", pruned[0].Decision.Detail)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if rep := verify(t, opts); rep.FirstSeq != 8 || rep.LastSeq != pruned[0].Seq {
		t.Fatalf("Verify = %+v", rep)
	}

	// At Open too, and the active segment (17) is never deleted. The
	// audit.pruned event itself, on a new day, starts segment 19.
	c.Add(30 * 24 * time.Hour)
	l = open(t, opts)
	if pruned := systemEvents(t, l, "audit.pruned"); len(pruned) != 2 {
		t.Fatalf("audit.pruned = %+v", pruned)
	}
	segs, _ = listSegments(opts.Dir)
	if len(segs) != 2 || segs[0].first != 17 {
		t.Fatalf("segments after pruning = %+v", segs)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	verify(t, opts)
}

func TestSyncReturnsAfterFsync(t *testing.T) {
	t.Parallel()
	opts := testOptions(t, newClock())
	opts.Sync = true
	var mu sync.Mutex
	syncs := 0
	opts.onSync = func() { mu.Lock(); syncs++; mu.Unlock() }
	l := open(t, opts)
	mu.Lock()
	before := syncs
	mu.Unlock()
	for i := range 3 {
		if err := l.Record(context.Background(), apiEvent(i)); err != nil {
			t.Fatal(err)
		}
		// LastSeq moves only after an fsync.
		if got := l.LastSeq(); got != uint64(i+2) {
			t.Fatalf("after Record %d, LastSeq = %d", i, got)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if syncs-before != 3 {
		t.Fatalf("%d fsyncs for 3 events", syncs-before)
	}
}

func TestRecordBlocksWhenTheQueueIsFull(t *testing.T) {
	t.Parallel()
	opts := testOptions(t, newClock())
	opts.queueLen = 4
	gate := make(chan struct{})
	entered := make(chan struct{})
	var once sync.Once
	opts.beforeHandle = func() {
		once.Do(func() { close(entered) })
		<-gate
	}
	l := open(t, opts)
	ctx := context.Background()
	queue(t, l, 1)
	<-entered // the writer holds event 1
	queue(t, l, opts.queueLen)

	short, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if err := l.Record(short, apiEvent(0)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Record on a full queue = %v, want it to wait", err)
	}
	done := make(chan error, 1)
	go func() { done <- l.Record(ctx, apiEvent(0)) }()
	select {
	case err := <-done:
		t.Fatalf("Record on a full queue returned %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(gate)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if rep := verify(t, opts); rep.LastSeq != uint64(opts.queueLen)+3 {
		t.Fatalf("Verify = %+v", rep)
	}
}

func TestClose(t *testing.T) {
	t.Parallel()
	opts := testOptions(t, newClock())
	l := open(t, opts)
	if _, err := Open(opts); err == nil {
		t.Fatal("a second Open of the same directory succeeded")
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if err := l.Record(context.Background(), apiEvent(0)); !errors.Is(err, ErrClosed) {
		t.Fatalf("Record after Close = %v", err)
	}
	if err := l.Flush(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatalf("Flush after Close = %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("second Close = %v", err)
	}
	// Closed, the directory is free again.
	open(t, opts)
}

func TestWriteErrorIsReported(t *testing.T) {
	t.Parallel()
	opts := testOptions(t, newClock())
	var logged bytes.Buffer
	var logMu sync.Mutex
	opts.Logger = slog.New(slog.NewTextHandler(lockedWriter{&logMu, &logged}, nil))
	var l *Log
	var once sync.Once
	opts.beforeHandle = func() {
		// In the writer goroutine: break the file under it.
		once.Do(func() { _ = l.w.f.Close() })
	}
	l = open(t, opts)
	ctx := context.Background()
	queue(t, l, 1)
	if err := l.Flush(ctx); err == nil {
		t.Fatal("Flush succeeded on a closed file")
	}
	if err := l.Record(ctx, apiEvent(0)); err == nil {
		t.Fatal("Record succeeded after a write error")
	}
	logMu.Lock()
	defer logMu.Unlock()
	if !strings.Contains(logged.String(), "writing the log failed") {
		t.Fatalf("log = %q", logged.String())
	}
}

func TestFailedReportsAWriteFailure(t *testing.T) {
	t.Parallel()
	opts := testOptions(t, newClock())
	opts.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	var l *Log
	var once sync.Once
	opts.beforeHandle = func() {
		once.Do(func() { _ = l.w.f.Close() }) // break the file under the writer
	}
	l = open(t, opts)
	if l.Failed() {
		t.Fatal("Failed before any write failure")
	}
	ctx := context.Background()
	queue(t, l, 1)
	if err := l.Flush(ctx); err == nil {
		t.Fatal("Flush succeeded on a closed file")
	}
	if !l.Failed() {
		t.Fatal("Failed is false after a write failure")
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	b  *bytes.Buffer
}

func (w lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func TestNewerFormatIsRefused(t *testing.T) {
	t.Parallel()
	opts := testOptions(t, newClock())
	if err := os.MkdirAll(opts.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(opts.Dir, segName(1))
	content := []byte(`{"format":2,"first_seq":1,"prev_hash":"` + zeroHash + `"}` + "\n{\"whatever\":1}\n")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if l, err := Open(opts); !errors.Is(err, ErrNewerFormat) {
		if l != nil {
			_ = l.Close()
		}
		t.Fatalf("Open = %v, want ErrNewerFormat", err)
	}
	if b, _ := os.ReadFile(path); !bytes.Equal(b, content) {
		t.Fatal("Open changed a newer segment")
	}
	if segs, _ := listSegments(opts.Dir); len(segs) != 1 {
		t.Fatalf("segments = %+v", segs)
	}
	if _, err := Verify(opts.Dir, testKey); !errors.Is(err, ErrNewerFormat) {
		t.Fatalf("Verify = %v", err)
	}
	if err := Export(opts.Dir, &bytes.Buffer{}); !errors.Is(err, ErrNewerFormat) {
		t.Fatalf("Export = %v", err)
	}
}

func TestQuery(t *testing.T) {
	t.Parallel()
	c := newClock()
	opts := testOptions(t, c)
	opts.segmentLimit = 2 << 10 // paging crosses segments
	l := open(t, opts)
	ctx := context.Background()
	start := c.Now()
	for i := range 30 {
		e := apiEvent(i)
		e.Time = c.Now()
		if i%3 == 0 {
			e.Decision.Outcome = OutcomeDenied
			e.Region = "eu-west-101"
			e.ProjectID = "p2"
			e.Actor.PrincipalURN = "iam::acct:user:bob"
			e.Links.TraceID = "trace-x"
			e.Op.Operation = "DeleteVpc"
		}
		if err := l.Record(ctx, e); err != nil {
			t.Fatal(err)
		}
		c.Add(time.Minute)
	}
	if err := l.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	q := func(f Filter) ([]Event, bool) {
		t.Helper()
		evs, more, err := l.Query(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		return evs, more
	}

	all, more := q(Filter{})
	if len(all) != 31 || more || all[0].Seq != 31 || all[30].Seq != 1 {
		t.Fatalf("Query = %d events, more %v", len(all), more)
	}
	for _, tc := range []struct {
		name string
		f    Filter
		want int
	}{
		{"kinds", Filter{Kinds: []string{KindAPI}}, 30},
		{"request", Filter{RequestID: "req-4"}, 1},
		{"trace", Filter{TraceID: "trace-x"}, 10},
		{"principal", Filter{PrincipalURN: "iam::acct:user:bob"}, 10},
		{"resource", Filter{ResourceID: "vpc-7"}, 1},
		{"operation", Filter{Operation: "DeleteVpc"}, 10},
		{"outcome", Filter{Outcome: OutcomeDenied}, 10},
		{"region", Filter{Region: "eu-west-101"}, 10},
		{"project", Filter{ProjectID: "p2"}, 10},
		{"since", Filter{Since: start.Add(20 * time.Minute)}, 10},
		{"until", Filter{Kinds: []string{KindAPI}, Until: start.Add(5 * time.Minute)}, 5},
		{"two fields", Filter{Outcome: OutcomeDenied, Since: start.Add(15 * time.Minute)}, 5},
	} {
		if evs, _ := q(tc.f); len(evs) != tc.want {
			t.Errorf("%s: %d events, want %d", tc.name, len(evs), tc.want)
		}
	}

	// Paging backwards, newest first, gapless.
	var seqs []uint64
	f := Filter{Limit: 7}
	for {
		page, more := q(f)
		for _, e := range page {
			seqs = append(seqs, e.Seq)
		}
		if !more {
			break
		}
		f.Before = page[len(page)-1].Seq
	}
	if len(seqs) != 31 {
		t.Fatalf("paging gave %d events", len(seqs))
	}
	for i, s := range seqs {
		if s != uint64(31-i) {
			t.Fatalf("paging gave %v", seqs)
		}
	}
	if evs, _ := q(Filter{Limit: 5000}); len(evs) != 31 {
		t.Fatalf("a large limit gave %d", len(evs))
	}
}

func TestExport(t *testing.T) {
	t.Parallel()
	opts := testOptions(t, newClock())
	opts.segmentLimit = 2 << 10
	l := open(t, opts)
	record(t, l, 20)
	// Export reads the files while the log is open.
	if err := l.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := Export(opts.Dir, &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 21 {
		t.Fatalf("Export wrote %d lines", len(lines))
	}
	prev := zeroHash
	for i, line := range lines {
		e, err := checkEvent([]byte(line), prev, uint64(i+1))
		if err != nil {
			t.Fatalf("line %d: %v", i, err)
		}
		prev = e.Hash
	}
}

func TestOpenReadsOnlyTheTail(t *testing.T) {
	t.Parallel()
	opts := testOptions(t, newClock())
	l := open(t, opts)
	record(t, l, 3)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	// Corrupt a record far from the end: Open does not see it, Verify does.
	path := filepath.Join(opts.Dir, segName(1))
	b, _ := os.ReadFile(path)
	lines := strings.SplitAfter(string(b), "\n")
	lines[2] = strings.Replace(lines[2], "CreateVpc", "CreateVpd", 1)
	if err := os.WriteFile(path, []byte(strings.Join(lines, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	l = open(t, opts)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	var te *TamperError
	if _, err := Verify(opts.Dir, testKey); !errors.As(err, &te) || te.Seq != 2 {
		t.Fatalf("Verify = %v", err)
	}
}

func BenchmarkRecord(b *testing.B) {
	benchmarkRecord(b, false)
}

func BenchmarkRecordSync(b *testing.B) {
	benchmarkRecord(b, true)
}

func benchmarkRecord(b *testing.B, sync bool) {
	l, err := Open(Options{
		Dir:           b.TempDir(),
		Sync:          sync,
		CheckpointKey: testKey,
		Logger:        slog.New(slog.DiscardHandler),
	})
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	e := apiEvent(1)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if err := l.Record(ctx, e); err != nil {
				b.Error(err)
				return
			}
		}
	})
	if err := l.Flush(ctx); err != nil {
		b.Fatal(err)
	}
	b.StopTimer()
	if err := l.Close(); err != nil {
		b.Fatal(err)
	}
}

// TestReadsSeeEarlierEvents: Query and Select include every event
// recorded before them, even one the writer has not handled yet, as when
// a client reads the log right after its request was answered.
func TestReadsSeeEarlierEvents(t *testing.T) {
	t.Parallel()
	opts := testOptions(t, newClock())
	gate := make(chan struct{})
	entered := make(chan struct{})
	var once sync.Once
	opts.beforeHandle = func() {
		once.Do(func() {
			close(entered)
			<-gate
		})
	}
	l := open(t, opts)
	var released sync.Once
	release := func() { released.Do(func() { close(gate) }) }
	t.Cleanup(release) // runs before open's Close, so a failure cannot hang
	ctx := context.Background()
	queue(t, l, 1)
	<-entered // the writer holds the event, not yet written

	type result struct {
		n   int
		err error
	}
	reads := make(chan result, 2)
	go func() {
		evs, _, err := l.Query(ctx, Filter{Kinds: []string{KindAPI}})
		reads <- result{len(evs), err}
	}()
	go func() {
		evs, _, err := l.Select(ctx, Filter{Kinds: []string{KindAPI}}, nil)
		reads <- result{len(evs), err}
	}()
	select {
	case r := <-reads:
		t.Fatalf("a read returned %+v before the event it follows was written", r)
	case <-time.After(20 * time.Millisecond):
	}
	release()
	for range 2 {
		if r := <-reads; r.err != nil || r.n != 1 {
			t.Fatalf("read = %+v, want the one event", r)
		}
	}

	// A closed log is read as its files hold it.
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if evs, _, err := l.Query(ctx, Filter{Kinds: []string{KindAPI}}); err != nil || len(evs) != 1 {
		t.Fatalf("Query on a closed log = %d events, %v", len(evs), err)
	}
}

// TestIdleQueueIsSmall: the queue's room for a burst must not cost memory
// before events are queued. It held 3.3 MB, which an idle emulator kept,
// resident on some starts and not on others. It is not parallel, so
// nothing else allocates meanwhile.
func TestIdleQueueIsSmall(t *testing.T) {
	const most = 128 << 10
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	l := newLog(Options{})
	runtime.ReadMemStats(&after)
	if cap(l.ch) != queueLen {
		t.Fatalf("the queue holds %d requests, want %d", cap(l.ch), queueLen)
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > most {
		t.Errorf("a new log allocates %d bytes, want at most %d", got, most)
	}
}
