package audit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// Options configure a Log.
type Options struct {
	// Dir holds the segments: <data-dir>/audit with -persist, or a
	// temporary directory without it.
	Dir string
	// Sync makes Record return only once the event is on disk
	// (-audit-sync). Otherwise events are fsynced in batches.
	Sync bool
	// Retention is how long whole segments are kept (-audit-retention).
	// Zero keeps everything.
	Retention time.Duration
	// CheckpointKey signs checkpoints (HMAC-SHA-256). It is derived from
	// the vault key: vault.Derive("weistack:audit:checkpoint").
	CheckpointKey []byte
	// Anchors keeps the log's anchor outside its directory (anchor.go);
	// nil keeps none, for a log that does not outlive the process.
	Anchors AnchorStore
	// AcceptLoss opens a log that does not hold its anchored event,
	// recording audit.lost, instead of failing with a *LossError
	// (-audit-accept-loss).
	AcceptLoss bool
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// Logger reports writer failures.
	Logger *slog.Logger

	// For tests: zero means the constants in writer.go.
	segmentLimit    int64
	checkpointEvery uint64
	checkpointAfter time.Duration
	queueLen        int
	beforeHandle    func() // runs in the writer before each request
	onSync          func() // runs in the writer after each fsync
}

// ErrClosed is returned by Record after Close.
var ErrClosed = errors.New("audit: log closed")

// lockName is the file Open locks in Dir. Its content is unused: the lock
// is the OS's, so it dies with the process.
const lockName = "lock"

// Log is the audit log. One Log owns a directory; a second Open of the
// same directory fails while the first is open.
type Log struct {
	opts   Options
	now    func() time.Time
	logger *slog.Logger
	lock   *os.File

	// mu makes Close wait for Records that are queuing: they hold it for
	// reading, so none sends on ch after closed is set.
	mu     sync.RWMutex
	closed bool

	ch       chan *request // pointers: an idle queue then holds no memory for events
	quit     chan struct{}
	done     chan struct{}
	closeErr error // set by the writer before done closes

	err     atomic.Pointer[error] // the writer's failure, sticky
	lastSeq atomic.Uint64
	size    atomic.Int64

	// keepMu guards keepers, the callers of KeepSegments that are not done.
	// Pruning holds it, so it never runs beside one of them.
	keepMu  sync.Mutex
	keepers int

	// w is the writer, which only its goroutine may touch: tests reach it
	// from Options.beforeHandle.
	w *writer
}

// Open opens the log in opts.Dir, creating it (and a new chain, with an
// audit.started system event) when it has no segments. A truncated last
// record is cut off and an audit.recovered event records how many bytes.
// Retention pruning runs once at open and hourly after.
//
// Open reads only the headers and the end of the newest segment: checking
// the whole chain is Verify's job, and too slow for a cold start.
func Open(opts Options) (*Log, error) {
	l := newLog(opts)
	if err := os.MkdirAll(opts.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("audit: creating %s: %w", opts.Dir, err)
	}
	lock, err := os.OpenFile(filepath.Join(opts.Dir, lockName), os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // the log's own directory
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	if err := lockFile(lock); err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("audit: locking %s: %w", opts.Dir, err)
	}
	l.lock = lock
	w := &writer{l: l}
	l.w = w
	if err := w.open(); err != nil {
		_ = releaseLock(lock)
		return nil, err
	}
	go w.run()
	return l, nil
}

func newLog(opts Options) *Log {
	if opts.segmentLimit == 0 {
		opts.segmentLimit = segmentLimit
	}
	if opts.checkpointEvery == 0 {
		opts.checkpointEvery = checkpointEvery
	}
	if opts.checkpointAfter == 0 {
		opts.checkpointAfter = checkpointAfter
	}
	if opts.queueLen == 0 {
		opts.queueLen = queueLen
	}
	opts.CheckpointKey = append([]byte(nil), opts.CheckpointKey...)
	l := &Log{
		opts:   opts,
		now:    opts.Now,
		logger: opts.Logger,
		ch:     make(chan *request, opts.queueLen),
		quit:   make(chan struct{}),
		done:   make(chan struct{}),
	}
	if l.now == nil {
		l.now = time.Now
	}
	if l.logger == nil {
		l.logger = slog.Default()
	}
	return l
}

// open resumes the chain from the newest segment, or starts one, then
// records what it did and prunes, before the writer goroutine starts.
func (w *writer) open() error {
	segs, err := listSegments(w.l.opts.Dir)
	if err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	// Refuse a newer format before changing anything.
	if err := checkHeaders(segs); err != nil {
		return err
	}
	var notes []string
	existed := len(segs) > 0
	if existed {
		segs, notes, err = w.resume(segs)
		if err != nil {
			_ = w.closeFile()
			return err
		}
	}
	w.checkpointAt = w.l.now()
	found := w.seq // the newest event this start found
	lost, unanchored, err := w.anchorCheck(segs, existed)
	if err != nil {
		_ = w.closeFile()
		return err
	}
	if len(segs) == 0 {
		w.hash = zeroHash
		if err := w.create(); err != nil {
			return fmt.Errorf("audit: starting the log: %w", err)
		}
		w.system("audit.started", "")
	}
	for _, n := range notes {
		w.system("audit.recovered", n)
	}
	if lost != nil {
		w.system("audit.lost", fmt.Sprintf("anchor_seq=%d anchor_hash=%s last_seq=%d reason=%s",
			lost.Anchor.Seq, lost.Anchor.Hash, lost.LastSeq, lost.Reason))
	}
	if unanchored {
		w.system("audit.anchored", fmt.Sprintf("last_seq=%d", found))
	}
	w.prune()
	if w.l.opts.Anchors != nil && !w.checkpoint {
		// Anchor what this start found, and what it recorded.
		w.appendCheckpoint()
	}
	w.sync()
	if w.err != nil {
		_ = w.closeFile()
		return w.err
	}
	return nil
}

func (w *writer) closeFile() error {
	if w.f == nil {
		return nil
	}
	return w.f.Close()
}

// anchorCheck compares the resumed log with its anchor. It returns the
// loss to record when Options.AcceptLoss lets the log open anyway, and
// whether a log that existed had no anchor (one written before anchors,
// or whose state was reset), which Open records as audit.anchored.
func (w *writer) anchorCheck(segs []segment, existed bool) (*LossError, bool, error) {
	if w.l.opts.Anchors == nil {
		return nil, false, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), anchorSaveTimeout)
	defer cancel()
	a, ok, err := w.l.opts.Anchors.LoadAnchor(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("audit: reading the log's anchor: %w", err)
	}
	if !ok {
		return nil, existed && len(segs) > 0, nil
	}
	reason := w.checkAnchor(a, segs)
	if reason == "" {
		return nil, false, nil
	}
	lost := &LossError{Anchor: a, LastSeq: w.seq, Reason: reason}
	if len(segs) == 0 {
		lost.LastSeq = 0
	}
	if !w.l.opts.AcceptLoss {
		return nil, false, lost
	}
	w.l.logger.Warn("audit: opening a log that does not hold its anchored event (-audit-accept-loss)",
		"anchor_seq", a.Seq, "last_seq", lost.LastSeq, "reason", reason)
	return lost, false, nil
}

// checkHeaders reads every segment's header. Only the newest may be
// unfinished (a crash while rotating); resume handles it.
func checkHeaders(segs []segment) error {
	for i, s := range segs {
		f, err := os.Open(s.path)
		if err != nil {
			return fmt.Errorf("audit: %w", err)
		}
		h, _, complete, err := readHeader(f)
		_ = f.Close()
		switch {
		case errors.Is(err, ErrNewerFormat):
			return fmt.Errorf("audit: %s: %w", filepath.Base(s.path), err)
		case err != nil:
			return fmt.Errorf("audit: %s is corrupt: %w", filepath.Base(s.path), err)
		case !complete && i < len(segs)-1:
			return fmt.Errorf("audit: %s is corrupt: its header is unfinished", filepath.Base(s.path))
		case complete && h.FirstSeq != s.first:
			return fmt.Errorf("audit: %s is corrupt: its header says it starts at %d", filepath.Base(s.path), h.FirstSeq)
		}
	}
	return nil
}

// resume takes up the chain at the end of the newest segment, cutting off
// an unfinished last record. It returns the segments left and a note for
// each cut, for audit.recovered.
func (w *writer) resume(segs []segment) ([]segment, []string, error) {
	var notes []string
	last := segs[len(segs)-1]
	t, err := readTail(last.path)
	if err != nil {
		return nil, nil, fmt.Errorf("audit: %s is corrupt: %w", filepath.Base(last.path), err)
	}
	if t.torn {
		// A crash while creating the segment: it holds no event yet, so
		// the one before stays active.
		if err := os.Remove(last.path); err != nil {
			return nil, nil, fmt.Errorf("audit: %w", err)
		}
		notes = append(notes, fmt.Sprintf("bytes=%d segment=%s", t.cut, filepath.Base(last.path)))
		segs = segs[:len(segs)-1]
		if len(segs) == 0 {
			if last.first != 1 {
				return nil, nil, fmt.Errorf("audit: %s has no header and no segment before it", filepath.Base(last.path))
			}
			return nil, notes, nil
		}
		last = segs[len(segs)-1]
		if t, err = readTail(last.path); err != nil {
			return nil, nil, fmt.Errorf("audit: %s is corrupt: %w", filepath.Base(last.path), err)
		}
	}
	if t.cut > 0 {
		// By name: Windows cuts no file that is open for appending.
		if err := os.Truncate(last.path, t.size); err != nil {
			return nil, nil, fmt.Errorf("audit: cutting the unfinished record: %w", err)
		}
	}
	f, err := os.OpenFile(last.path, os.O_WRONLY|os.O_APPEND, 0o600) //nolint:gosec // the log's own directory
	if err != nil {
		return nil, nil, fmt.Errorf("audit: %w", err)
	}
	w.f = f
	if t.cut > 0 {
		if err := f.Sync(); err != nil {
			return nil, nil, fmt.Errorf("audit: %w", err)
		}
		notes = append(notes, fmt.Sprintf("bytes=%d segment=%s", t.cut, filepath.Base(last.path)))
	}
	w.segFirst, w.segPrev, w.segSize = last.first, t.header.PrevHash, t.size
	w.seq, w.hash = last.first-1, t.header.PrevHash
	if t.last != nil {
		w.seq, w.hash = t.last.Seq, t.last.Hash
		w.segEvents, w.segDay = 1, dayOf(t.last.Recorded)
		w.checkpoint = t.checkpoint
	}
	w.writtenSeq = w.seq
	w.l.lastSeq.Store(w.seq)
	for _, s := range segs[:len(segs)-1] {
		if info, err := os.Stat(s.path); err == nil {
			w.otherSize += info.Size()
		}
	}
	w.l.size.Store(w.otherSize + w.segSize)
	return segs, notes, nil
}

// Record implements Sink: it queues the event, and the writer assigns the
// next sequence number, Recorded, PrevHash and Hash. Any Seq, Recorded,
// PrevHash or Hash the caller set is replaced. Record waits while the
// queue is full, and with Options.Sync until the event is fsynced.
func (l *Log) Record(ctx context.Context, e Event) error {
	var done chan error
	if l.opts.Sync {
		done = make(chan error, 1)
	}
	return l.send(ctx, &request{op: opEvent, e: e, done: done})
}

// Flush returns once every event queued before it is on disk.
func (l *Log) Flush(ctx context.Context) error {
	return l.send(ctx, &request{op: opFlush, done: make(chan error, 1)})
}

// written returns once every event queued before it is written to the
// segment files, where readers find it; it does not wait for an fsync.
// Query and Select call it, so a read sees every event recorded before
// it, such as the one of a request a client has just had answered.
func (l *Log) written(ctx context.Context) error {
	return l.send(ctx, &request{op: opWritten, done: make(chan error, 1)})
}

// readable waits for written, unless ctx ends. A closed or failed log is
// read as its files hold it.
func (l *Log) readable(ctx context.Context) error {
	_ = l.written(ctx)
	return ctx.Err()
}

// KeepSegments stops retention pruning until the returned function is
// called, so that whoever copies the log finds every segment it has listed.
// A prune that falls due meanwhile runs soon after. It waits for a prune
// that is under way.
func (l *Log) KeepSegments() (done func()) {
	l.keepMu.Lock()
	defer l.keepMu.Unlock()
	l.keepers++
	return sync.OnceFunc(func() {
		l.keepMu.Lock()
		defer l.keepMu.Unlock()
		l.keepers--
	})
}

// pruneNow runs retention pruning now, for tests of the hourly run.
func (l *Log) pruneNow(ctx context.Context) error {
	return l.send(ctx, &request{op: opPrune, done: make(chan error, 1)})
}

func (l *Log) send(ctx context.Context, r *request) error {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.closed {
		return ErrClosed
	}
	if err := l.failure(); err != nil {
		return err
	}
	select {
	case l.ch <- r:
	case <-ctx.Done():
		return ctx.Err()
	}
	if r.done == nil {
		return nil
	}
	select {
	case err := <-r.done:
		return err
	case <-ctx.Done():
		// The event is queued and will be written; only the wait ends.
		return ctx.Err()
	}
}

func (l *Log) failure() error {
	if p := l.err.Load(); p != nil {
		return *p
	}
	return nil
}

// Failed reports whether the log has stopped recording: a write failed
// (the disk is full) or the log reached its data limit. Once this is
// true, nothing more is recorded until WeiStack restarts, so the server
// fails closed (refuses mutating requests, reports unhealthy) rather than
// serving changes it cannot account for.
func (l *Log) Failed() bool { return l.err.Load() != nil }

// releaseLock gives up the lock and closes the file. Closing alone is not
// enough at once: a program that this process starts at that moment has a
// copy of the open file until it runs, and the copy would keep the lock.
func releaseLock(f *os.File) error {
	err := unlockFile(f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func (l *Log) setErr(err error) { l.err.CompareAndSwap(nil, &err) }

// Close flushes, writes a checkpoint and closes the files. A second Close
// does nothing.
func (l *Log) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	l.mu.Unlock()
	close(l.quit)
	<-l.done
	err := l.closeErr
	if cerr := releaseLock(l.lock); err == nil {
		err = cerr
	}
	return err
}

// Size is the bytes the segments take, for -max-data-bytes.
func (l *Log) Size() int64 { return l.size.Load() }

// LastSeq is the sequence number of the newest event on disk (fsynced).
func (l *Log) LastSeq() uint64 { return l.lastSeq.Load() }

// Filter selects events for Query. Zero fields match everything.
type Filter struct {
	Since, Until time.Time // Since inclusive, Until exclusive
	Kinds        []string
	RequestID    string
	TraceID      string
	PrincipalURN string
	ResourceID   string
	Operation    string
	Outcome      string
	Region       string
	ProjectID    string
	// Before returns only events with Seq < Before (paging backwards).
	Before uint64
	// Limit is the most events returned; 0 means 100.
	Limit int
}

// Report is the result of Verify.
type Report struct {
	Events      uint64 `json:"events"`
	FirstSeq    uint64 `json:"first_seq"`
	LastSeq     uint64 `json:"last_seq"`
	Segments    int    `json:"segments"`
	Checkpoints int    `json:"checkpoints"`
	// Truncated is true when the last record was cut short (a crash), which
	// Verify accepts.
	Truncated bool `json:"truncated"`
}

// TamperError is returned by Verify when the chain is broken.
type TamperError struct {
	Seq    uint64 // the first event that does not verify
	Reason string
}

func (e *TamperError) Error() string {
	return "audit: tampered at event " + itoa(e.Seq) + ": " + e.Reason
}

func itoa(n uint64) string {
	var b [20]byte
	i := len(b)
	for {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
		if n == 0 {
			return string(b[i:])
		}
	}
}
