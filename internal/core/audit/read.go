package audit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// segReader reads a segment's records in order. It reads the files only,
// with no lock, so it works on a log another process is writing: an
// unfinished last line is reported, never mistaken for a record.
type segReader struct {
	f      *os.File
	r      *bufio.Reader
	header header
	torn   bool // the file ends inside its header
}

func openSegment(path string) (*segReader, error) {
	f, err := os.Open(path) //nolint:gosec // a segment of the log's directory
	if err != nil {
		return nil, err
	}
	s := &segReader{f: f, r: bufio.NewReaderSize(f, 256<<10)}
	line, err := s.r.ReadBytes('\n')
	if errors.Is(err, io.EOF) {
		s.torn = true
		return s, nil
	}
	if err == nil {
		s.header, err = parseHeader(line[:len(line)-1])
	}
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("audit: %s: %w", filepath.Base(path), err)
	}
	return s, nil
}

// next returns the next full line without its newline, io.EOF at a clean
// end, or unfinished true when the file ends inside a line.
func (s *segReader) next() (line []byte, unfinished bool, err error) {
	line, err = s.r.ReadBytes('\n')
	if errors.Is(err, io.EOF) {
		return nil, len(line) > 0, io.EOF
	}
	if err != nil {
		return nil, false, err
	}
	return line[:len(line)-1], false, nil
}

func (s *segReader) close() { _ = s.f.Close() }

// Verify checks every record of the log in dir: each hash, the chain, and
// every checkpoint's MAC with key. It reads the files only, so it works on
// a directory a running WeiStack has open.
//
// The oldest remaining segment's header anchors the chain: after pruning,
// its prev_hash is the hash of the last deleted event. A log starting at
// sequence 1 must chain to 64 zeros; one starting later must be explained
// by its newest audit.pruned event, which names the first event kept and
// that hash. Segments deleted by hand have no such event.
func Verify(dir string, key []byte) (Report, error) {
	segs, err := listSegments(dir)
	if err != nil {
		return Report{}, err
	}
	v := verifier{key: key}
	for i, s := range segs {
		if err := v.segment(s, i == len(segs)-1); err != nil {
			return v.rep, err
		}
		if v.rep.Truncated {
			break
		}
	}
	return v.rep, v.checkStart()
}

// checkStart checks that a log starting after event 1 was pruned.
func (v *verifier) checkStart() error {
	if v.rep.FirstSeq <= 1 {
		return nil
	}
	want := fmt.Sprintf("first_seq=%d prev_hash=%s ", v.rep.FirstSeq, v.firstPrev)
	if !strings.HasPrefix(v.pruned+" ", want) {
		return v.tamper(v.rep.FirstSeq, "the log starts at event %d, but no audit.pruned event says the events before it were deleted by retention", v.rep.FirstSeq)
	}
	return nil
}

type verifier struct {
	key     []byte
	rep     Report
	started bool
	next    uint64 // the sequence the next event must have
	prev    string // the hash it must chain to

	firstPrev string // the oldest segment's prev_hash
	pruned    string // the newest audit.pruned event's detail
}

func (v *verifier) segment(s segment, last bool) error {
	sr, err := openSegment(s.path)
	if errors.Is(err, os.ErrNotExist) && !v.started {
		return nil // pruned while we listed: the next one anchors the chain
	}
	if err != nil {
		return err
	}
	defer sr.close()
	if sr.torn {
		if last {
			v.rep.Truncated = true
			return nil
		}
		return v.tamper(max(v.next, s.first), "the header of segment %s is unfinished", filepath.Base(s.path))
	}
	if err := v.header(s, sr.header); err != nil {
		return err
	}
	v.rep.Segments++
	for {
		line, unfinished, err := sr.next()
		if errors.Is(err, io.EOF) {
			if unfinished {
				if !last {
					return v.tamper(v.next, "segment %s ends inside a record", filepath.Base(s.path))
				}
				v.rep.Truncated = true
			}
			return nil
		}
		if err != nil {
			return err
		}
		if err := v.line(line); err != nil {
			return err
		}
	}
}

func (v *verifier) header(s segment, h header) error {
	if h.FirstSeq != s.first {
		return v.tamper(s.first, "segment %s says it starts at event %d", filepath.Base(s.path), h.FirstSeq)
	}
	if !v.started {
		if h.FirstSeq == 1 && h.PrevHash != zeroHash {
			return v.tamper(1, "the first event of the log does not chain to zero")
		}
		v.started, v.next, v.prev = true, h.FirstSeq, h.PrevHash
		v.rep.FirstSeq, v.firstPrev = h.FirstSeq, h.PrevHash
		return nil
	}
	if h.FirstSeq != v.next {
		return v.tamper(v.next, "event %d is missing: the next segment starts at %d", v.next, h.FirstSeq)
	}
	if h.PrevHash != v.prev {
		return v.tamper(v.next, "segment %s does not chain to the one before", filepath.Base(s.path))
	}
	return nil
}

func (v *verifier) line(line []byte) error {
	switch kindOf(line) {
	case lineHeader:
		return v.tamper(v.next, "a segment header inside a segment")
	case lineCheckpoint:
		return v.checkpoint(line)
	}
	e, err := checkEvent(line, v.prev, v.next)
	if err != nil {
		return err
	}
	if e.Kind == KindSystem && e.Op.Operation == "audit.pruned" {
		v.pruned = e.Decision.Detail
	}
	v.prev = e.Hash
	v.next++
	v.rep.Events++
	v.rep.LastSeq = e.Seq
	return nil
}

func (v *verifier) checkpoint(line []byte) error {
	var c checkpoint
	if err := json.Unmarshal(line, &c); err != nil {
		return v.tamper(v.next, "a checkpoint after event %d is not valid JSON", v.next-1)
	}
	if b, _ := json.Marshal(c); !bytes.Equal(b, line) {
		return v.tamper(c.Seq, "the checkpoint is not as WeiStack writes it")
	}
	if c.Seq != v.next-1 || c.Hash != v.prev {
		return v.tamper(c.Seq, "the checkpoint does not match the chain at event %d", v.next-1)
	}
	if !hmac.Equal([]byte(c.MAC), []byte(checkpointMAC(v.key, c.Seq, c.Hash))) {
		return v.tamper(c.Seq, "the checkpoint's MAC is wrong")
	}
	v.rep.Checkpoints++
	return nil
}

func (v *verifier) tamper(seq uint64, format string, args ...any) error {
	return &TamperError{Seq: seq, Reason: fmt.Sprintf(format, args...)}
}

// checkEvent parses line and checks it is event want, chained to prev,
// hashed right, and byte for byte what the writer writes.
func checkEvent(line []byte, prev string, want uint64) (*Event, error) {
	var e Event
	if err := json.Unmarshal(line, &e); err != nil {
		return nil, &TamperError{Seq: want, Reason: "the record is not valid JSON"}
	}
	switch {
	case e.Seq > want:
		return nil, &TamperError{Seq: want, Reason: fmt.Sprintf("event %d is missing: found event %d", want, e.Seq)}
	case e.Seq < want:
		return nil, &TamperError{Seq: want, Reason: fmt.Sprintf("found event %d where event %d belongs", e.Seq, want)}
	case e.PrevHash != prev:
		return nil, &TamperError{Seq: want, Reason: "prev_hash is not the hash of the event before"}
	case !isHash(e.Hash):
		return nil, &TamperError{Seq: want, Reason: "the hash is malformed"}
	}
	hash := e.Hash
	e.Hash = ""
	body, err := json.Marshal(&e)
	if err != nil {
		return nil, err
	}
	if full := withHash(body, hash); !bytes.Equal(full[:len(full)-1], line) {
		return nil, &TamperError{Seq: want, Reason: "the record was edited: it is not as WeiStack writes it"}
	}
	if chainHash(prev, body) != hash {
		return nil, &TamperError{Seq: want, Reason: "the hash does not match the record"}
	}
	e.Hash = hash
	return &e, nil
}

// Export writes every event in dir, oldest first, as JSON lines: the
// records exactly as stored, so each can still be checked against its
// hash. Headers, checkpoints and an unfinished last line are left out.
func Export(dir string, w io.Writer) error {
	segs, err := listSegments(dir)
	if err != nil {
		return err
	}
	bw := bufio.NewWriter(w)
	for _, s := range segs {
		err := eachLine(s.path, func(line []byte) error {
			if kindOf(line) != lineEvent {
				return nil
			}
			if _, err := bw.Write(line); err != nil {
				return err
			}
			return bw.WriteByte('\n')
		})
		if err != nil {
			return err
		}
	}
	return bw.Flush()
}

// eachLine calls fn on each full record of the segment at path, oldest
// first. A segment deleted meanwhile (pruned) has none.
func eachLine(path string, fn func(line []byte) error) error {
	sr, err := openSegment(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer sr.close()
	if sr.torn {
		return nil
	}
	for {
		line, _, err := sr.next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := fn(line); err != nil {
			return err
		}
	}
}

// Query limits.
const (
	defaultLimit = 100
	// MaxQueryLimit is the most events one Query returns; a larger Limit
	// is lowered to it. Page with Before for more.
	MaxQueryLimit = 1000
)

// Query returns matching events, newest first, and whether more match
// beyond Limit (0 means 100, at most MaxQueryLimit). Since and Until
// compare with Time, when the request arrived. It reads the segments,
// newest first, and skips whole segments at or after Before. Every event
// recorded before the call is included.
func (l *Log) Query(ctx context.Context, f Filter) ([]Event, bool, error) {
	if err := l.readable(ctx); err != nil {
		return nil, false, err
	}
	return QueryDir(ctx, l.opts.Dir, f)
}

// QueryDir is Query on the log in dir, read from the files only, with no
// lock: it works on a directory a running WeiStack has open, or none has.
func QueryDir(ctx context.Context, dir string, f Filter) ([]Event, bool, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = defaultLimit
	}
	limit = min(limit, MaxQueryLimit)
	segs, err := listSegments(dir)
	if err != nil {
		return nil, false, err
	}
	var out []Event
	for i := len(segs) - 1; i >= 0; i-- {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		if f.Before != 0 && segs[i].first >= f.Before {
			continue
		}
		matched, err := matchSegment(segs[i].path, &f)
		if err != nil {
			return nil, false, err
		}
		for j := len(matched) - 1; j >= 0; j-- {
			if len(out) == limit {
				return out, true, nil
			}
			out = append(out, matched[j])
		}
	}
	return out, false, nil
}

// matchSegment returns the segment's events that match f, oldest first.
func matchSegment(path string, f *Filter) ([]Event, error) {
	var out []Event
	err := eachLine(path, func(line []byte) error {
		if kindOf(line) != lineEvent {
			return nil
		}
		var e Event
		if err := json.Unmarshal(line, &e); err != nil {
			return fmt.Errorf("audit: %s: a record is corrupt: %w", filepath.Base(path), err)
		}
		if f.match(&e) {
			out = append(out, e)
		}
		return nil
	})
	return out, err
}

func (f *Filter) match(e *Event) bool {
	switch {
	case f.Before != 0 && e.Seq >= f.Before,
		!f.Since.IsZero() && e.Time.Before(f.Since),
		!f.Until.IsZero() && !e.Time.Before(f.Until),
		len(f.Kinds) > 0 && !contains(f.Kinds, e.Kind),
		f.RequestID != "" && e.Links.RequestID != f.RequestID,
		f.TraceID != "" && e.Links.TraceID != f.TraceID,
		f.PrincipalURN != "" && e.Actor.PrincipalURN != f.PrincipalURN,
		f.ResourceID != "" && e.Op.ResourceID != f.ResourceID,
		f.Operation != "" && e.Op.Operation != f.Operation,
		f.Outcome != "" && e.Decision.Outcome != f.Outcome,
		f.Region != "" && e.Region != f.Region,
		f.ProjectID != "" && e.ProjectID != f.ProjectID:
		return false
	}
	return true
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
