package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"time"
)

// Reader reads the audit log, newest first, for views such as CTS. It
// can neither write to the log nor delete from it. *Log and DirReader
// are Readers.
type Reader interface {
	// Select returns the events that match f and for which keep (nil
	// means every event) returns true, newest first, and whether more
	// match beyond f.Limit (0 means 100, at most MaxQueryLimit). keep
	// must not keep the pointer it is given.
	Select(ctx context.Context, f Filter, keep func(*Event) bool) ([]Event, bool, error)
}

// Select implements Reader on the log's directory. Every event recorded
// before the call is included.
func (l *Log) Select(ctx context.Context, f Filter, keep func(*Event) bool) ([]Event, bool, error) {
	if err := l.readable(ctx); err != nil {
		return nil, false, err
	}
	return SelectDir(ctx, l.opts.Dir, f, keep)
}

// DirReader is a Reader of the log in a directory, read from the files
// only, with no lock. A directory that does not exist is an empty log.
type DirReader string

// Select implements Reader.
func (d DirReader) Select(ctx context.Context, f Filter, keep func(*Event) bool) ([]Event, bool, error) {
	return SelectDir(ctx, string(d), f, keep)
}

// sinceSlack is how much earlier than its record time an event's Time
// may be: Time is when the request arrived (or a task started), a little
// before the writer recorded it.
const sinceSlack = time.Minute

// SelectDir is Reader.Select on the log in dir. Like QueryDir it reads
// the segments newest first and skips those at or after f.Before. With
// f.Since set it stops after the first segment whose oldest event was
// recorded well before Since: older segments hold only older events. A
// directory that does not exist holds no events.
func SelectDir(ctx context.Context, dir string, f Filter, keep func(*Event) bool) ([]Event, bool, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = defaultLimit
	}
	limit = min(limit, MaxQueryLimit)
	segs, err := listSegments(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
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
		matched, first, err := selectSegment(segs[i].path, &f, keep)
		if err != nil {
			return nil, false, err
		}
		for j := len(matched) - 1; j >= 0; j-- {
			if len(out) == limit {
				return out, true, nil
			}
			out = append(out, matched[j])
		}
		if !f.Since.IsZero() && !first.IsZero() && first.Before(f.Since.Add(-sinceSlack)) {
			break
		}
	}
	return out, false, nil
}

// selectSegment returns the segment's events that match f and keep,
// oldest first, and when its oldest event was recorded (zero when it
// has none).
func selectSegment(path string, f *Filter, keep func(*Event) bool) ([]Event, time.Time, error) {
	var (
		out   []Event
		first time.Time
	)
	err := eachLine(path, func(line []byte) error {
		if kindOf(line) != lineEvent {
			return nil
		}
		var e Event
		if err := json.Unmarshal(line, &e); err != nil {
			return fmt.Errorf("audit: %s: a record is corrupt: %w", filepath.Base(path), err)
		}
		if first.IsZero() {
			first = e.Recorded
		}
		if f.match(&e) && (keep == nil || keep(&e)) {
			out = append(out, e)
		}
		return nil
	})
	return out, first, err
}
