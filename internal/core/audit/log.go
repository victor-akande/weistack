package audit

import (
	"context"
	"errors"
	"io"
	"log/slog"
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
	Retention time.Duration
	// CheckpointKey signs checkpoints (HMAC-SHA-256). It is derived from
	// the vault key: vault.Derive("weistack:audit:checkpoint").
	CheckpointKey []byte
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// Logger reports writer failures.
	Logger *slog.Logger
}

// ErrClosed is returned by Record after Close.
var ErrClosed = errors.New("audit: log closed")

var errNotImplemented = errors.New("audit: not implemented")

// Log is the audit log. One Log owns a directory; a second Open of the
// same directory fails while the first is open.
type Log struct{}

// Open opens the log in opts.Dir, creating it (and a new chain, with an
// audit.started system event) when it has no segments. A truncated last
// record is cut off and an audit.recovered event records how many bytes.
// Retention pruning runs once at open and hourly after.
func Open(opts Options) (*Log, error) { return nil, errNotImplemented }

// Record implements Sink: it assigns the next sequence number, Recorded,
// PrevHash and Hash, and queues the event.
func (l *Log) Record(ctx context.Context, e Event) error { return errNotImplemented }

// Flush returns once every event queued before it is on disk.
func (l *Log) Flush(ctx context.Context) error { return errNotImplemented }

// Close flushes, writes a checkpoint and closes the files.
func (l *Log) Close() error { return errNotImplemented }

// Size is the bytes the segments take, for -max-data-bytes.
func (l *Log) Size() int64 { return 0 }

// LastSeq is the sequence number of the newest event on disk.
func (l *Log) LastSeq() uint64 { return 0 }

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

// Query returns matching events, newest first, and whether more match
// beyond Limit.
func (l *Log) Query(ctx context.Context, f Filter) ([]Event, bool, error) {
	return nil, false, errNotImplemented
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

func (e *TamperError) Error() string { return "audit: tampered at event " + itoa(e.Seq) + ": " + e.Reason }

// Verify checks every record of the log in dir: each hash, the chain, and
// every checkpoint's MAC with key. It reads the files only, so it works on
// a directory a running WeiStack has open.
func Verify(dir string, key []byte) (Report, error) { return Report{}, errNotImplemented }

// Export writes every event in dir, oldest first, as JSON lines.
func Export(dir string, w io.Writer) error { return errNotImplemented }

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
