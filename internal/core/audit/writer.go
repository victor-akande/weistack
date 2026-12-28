package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Writer tuning. Without Sync, Record returns once the event is queued,
// so a killed process loses what is still in the queue, and a machine
// crash also loses what is written but not yet fsynced (at most 200 ms or
// 256 events). With Sync, Record returns only after the event's fsync.
const (
	queueLen        = 4096
	syncEvery       = 200 * time.Millisecond
	syncBatch       = 256
	checkpointEvery = 1000
	// checkpointAfter: a checkpoint is also written once the oldest event
	// after the last one is this old, so that a quiet log's unsigned tail
	// (and the anchor's lag) stays short.
	checkpointAfter = time.Minute
	segmentLimit    = 64 << 20
	pruneEvery      = time.Hour
)

// Request kinds.
const (
	opEvent = iota
	opFlush
	opPrune
	// opWritten replies once every request queued before it is written
	// to the segment, without waiting for an fsync, so readers see it.
	opWritten
)

type request struct {
	op   int
	e    Event
	done chan error // nil for an event recorded without Sync
}

// writer owns the chain and the files. Only its goroutine (or Open, before
// the goroutine starts) touches it.
type writer struct {
	l *Log

	seq  uint64 // the newest event in the chain
	hash string // its hash

	f          *os.File
	segFirst   uint64
	segPrev    string // the active segment's header prev_hash
	segSize    int64  // bytes in the active segment, buffered ones included
	segEvents  int
	segDay     int   // the UTC date of the active segment's events, yyyymmdd
	otherSize  int64 // bytes in every other segment
	checkpoint bool  // the last record written is a checkpoint
	// checkpointAt is when the last checkpoint was written (or the log
	// opened), for checkpointAfter.
	checkpointAt time.Time
	// pendingAnchor is the anchor of the newest checkpoint, saved once
	// that checkpoint is fsynced (anchor.go).
	pendingAnchor *Anchor

	buf        []byte       // records not yet written to the file
	dirty      bool         // the file has writes not yet fsynced
	writtenSeq uint64       // the newest event written to the file
	waiting    []chan error // replied to at the next fsync
	err        error        // sticky: once a write fails, nothing more is written
	lost       int          // events queued after the failure
	pruneDue   bool         // a prune was put off by KeepSegments
}

func (w *writer) run() {
	defer close(w.l.done)
	syncTick := time.NewTicker(syncEvery)
	defer syncTick.Stop()
	pruneTick := time.NewTicker(pruneEvery)
	defer pruneTick.Stop()
	for {
		select {
		case r := <-w.l.ch:
			w.handle(r)
			w.drain(syncBatch)
			w.endBatch()
		case <-syncTick.C:
			if w.pruneDue {
				w.prune()
			}
			w.checkpointIfDue()
			if w.dirty || len(w.buf) > 0 {
				w.sync()
			}
		case <-pruneTick.C:
			w.prune()
			w.endBatch()
		case <-w.l.quit:
			w.drain(-1)
			w.l.closeErr = w.finish()
			return
		}
	}
}

// drain handles up to n queued requests (all of them when n < 0) without
// waiting, so that a burst becomes one write and one fsync.
func (w *writer) drain(n int) {
	for ; n != 0; n-- {
		select {
		case r := <-w.l.ch:
			w.handle(r)
		default:
			return
		}
	}
}

func (w *writer) handle(r *request) {
	if hook := w.l.opts.beforeHandle; hook != nil {
		hook()
	}
	switch r.op {
	case opEvent:
		w.event(r.e, r.done)
	case opFlush:
		w.wait(r.done)
	case opPrune:
		w.prune()
		w.wait(r.done)
	case opWritten:
		w.writeOut()
		r.done <- w.err
	}
}

// wait replies to done at the next fsync, or now if the log has failed.
func (w *writer) wait(done chan error) {
	if done == nil {
		return
	}
	if w.err != nil {
		done <- w.err
		return
	}
	w.waiting = append(w.waiting, done)
}

// event chains e and buffers its line.
func (w *writer) event(e Event, done chan error) {
	if w.err != nil {
		w.lost++
		w.wait(done)
		return
	}
	normalize(&e, w.l.now().UTC())
	e.Seq = w.seq + 1
	line, err := encodeEvent(&e, w.hash)
	if err != nil {
		// Only a value json cannot encode gets here; the chain is intact,
		// so only this event is refused.
		w.l.logger.Error("audit: an event could not be encoded", "seq", e.Seq, "err", err)
		if done != nil {
			done <- fmt.Errorf("audit: encoding the event: %w", err)
		}
		return
	}
	day := dayOf(e.Recorded)
	if w.segEvents > 0 && (day != w.segDay || w.segSize+int64(len(line)) > w.l.opts.segmentLimit) {
		if err := w.rotate(); err != nil {
			w.fail(err)
			w.lost++
			w.wait(done)
			return
		}
	}
	if w.segEvents == 0 {
		w.segDay = day
	}
	w.append(line)
	w.seq, w.hash = e.Seq, e.Hash
	w.segEvents++
	if w.seq%w.l.opts.checkpointEvery == 0 {
		w.appendCheckpoint()
	}
	w.wait(done)
	if w.seq-w.l.LastSeq() >= syncBatch {
		w.sync()
	}
}

// normalize sets what the writer owns. Times are kept in UTC so that a
// record reads back, and re-encodes, byte for byte.
func normalize(e *Event, now time.Time) {
	e.Recorded = now
	if e.Time.IsZero() {
		e.Time = now
	}
	e.Time = e.Time.UTC()
	if !e.Actor.SessionCreated.IsZero() {
		e.Actor.SessionCreated = e.Actor.SessionCreated.UTC()
	}
}

func dayOf(t time.Time) int {
	y, m, d := t.UTC().Date()
	return y*10000 + int(m)*100 + d
}

func (w *writer) append(line []byte) {
	w.buf = append(w.buf, line...)
	w.segSize += int64(len(line))
	w.checkpoint = false
}

func (w *writer) appendCheckpoint() {
	w.append(encodeCheckpoint(w.l.opts.CheckpointKey, w.seq, w.hash))
	w.checkpoint, w.checkpointAt = true, w.l.now()
	a := newAnchor(w.l.opts.CheckpointKey, w.seq, w.hash)
	w.pendingAnchor = &a
}

// checkpointIfDue writes a checkpoint when events have waited for one
// for checkpointAfter.
func (w *writer) checkpointIfDue() {
	if w.err != nil || w.checkpoint || w.seq == 0 || w.l.now().Sub(w.checkpointAt) < w.l.opts.checkpointAfter {
		return
	}
	w.appendCheckpoint()
	w.sync()
}

// endBatch hands the batch to the kernel, so Query sees it, and fsyncs if
// anyone waits for it.
func (w *writer) endBatch() {
	w.writeOut()
	if len(w.waiting) > 0 {
		w.sync()
	}
}

func (w *writer) writeOut() {
	if w.err != nil || len(w.buf) == 0 {
		return
	}
	if _, err := w.f.Write(w.buf); err != nil {
		w.fail(err)
		return
	}
	w.buf = w.buf[:0]
	w.dirty = true
	w.writtenSeq = w.seq
	w.l.size.Store(w.otherSize + w.segSize)
}

// sync writes and fsyncs the batch, then releases everyone waiting for it.
func (w *writer) sync() {
	w.writeOut()
	if w.err == nil && w.dirty {
		if err := w.f.Sync(); err != nil {
			w.fail(err)
		} else {
			w.dirty = false
			w.saveAnchor()
			if hook := w.l.opts.onSync; hook != nil {
				hook()
			}
		}
	}
	if w.err == nil {
		w.l.lastSeq.Store(w.writtenSeq)
	}
	for _, done := range w.waiting {
		done <- w.err
	}
	w.waiting = w.waiting[:0]
}

// fail stops the writer for good: after a failed write the file's end is
// unknown, and appending to it could break the chain. Every later Record
// returns the error. The failure is logged before callers can see it, so
// that whoever gets the error finds it in the log too.
func (w *writer) fail(err error) {
	w.err = fmt.Errorf("audit: writing the log: %w", err)
	w.l.logger.Error("audit: writing the log failed; no more events are recorded",
		"err", err, "last_seq", w.l.LastSeq(), "unwritten", w.seq-w.l.LastSeq())
	w.l.setErr(w.err)
}

// rotate ends the active segment with a checkpoint and starts the next.
func (w *writer) rotate() error {
	if !w.checkpoint {
		w.appendCheckpoint()
	}
	w.sync()
	if w.err != nil {
		return w.err
	}
	if err := w.f.Close(); err != nil {
		return err
	}
	w.otherSize += w.segSize
	return w.create()
}

// create starts a segment after the newest event.
func (w *writer) create() error {
	first := w.seq + 1
	path := filepath.Join(w.l.opts.Dir, segName(first))
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // the log's own directory
	if err != nil {
		return err
	}
	hdr := encodeHeader(header{Format: FormatVersion, FirstSeq: first, PrevHash: w.hash})
	if _, err := f.Write(hdr); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := syncDir(w.l.opts.Dir); err != nil {
		_ = f.Close()
		return err
	}
	w.f, w.segFirst, w.segPrev = f, first, w.hash
	w.segSize, w.segEvents, w.checkpoint = int64(len(hdr)), 0, false
	w.l.size.Store(w.otherSize + w.segSize)
	return nil
}

// finish runs at Close: a last checkpoint, an fsync, and the files closed.
func (w *writer) finish() error {
	if w.err == nil && w.seq > 0 && !w.checkpoint {
		w.appendCheckpoint()
	}
	w.sync()
	if w.lost > 0 {
		w.l.logger.Error("audit: events were not recorded because the log had failed", "events", w.lost)
	}
	err := w.err
	if cerr := w.f.Close(); err == nil {
		err = cerr
	}
	return err
}

// system records an event WeiStack itself caused.
func (w *writer) system(op, detail string) {
	w.event(System(op, detail), nil)
}

// prune deletes the oldest segments whose newest event is older than the
// retention, never the active one, and records audit.pruned. Segments go
// oldest first and pruning stops at the first one it keeps, so what is
// left is always one unbroken run, anchored by its first header's
// prev_hash.
func (w *writer) prune() {
	if w.err != nil || w.l.opts.Retention <= 0 {
		return
	}
	w.l.keepMu.Lock()
	defer w.l.keepMu.Unlock()
	if w.pruneDue = w.l.keepers > 0; w.pruneDue {
		return
	}
	cutoff := w.l.now().Add(-w.l.opts.Retention)
	segs, err := listSegments(w.l.opts.Dir)
	if err != nil {
		w.l.logger.Error("audit: listing segments to prune", "err", err)
		return
	}
	removed := 0
	for _, s := range segs {
		if s.first >= w.segFirst {
			break
		}
		keep, size, err := expired(s.path, cutoff)
		if err != nil {
			// Pruning never repairs: a damaged segment stays for Verify.
			w.l.logger.Error("audit: reading a segment to prune", "segment", filepath.Base(s.path), "err", err)
			break
		}
		if keep {
			break
		}
		if err := os.Remove(s.path); err != nil {
			w.l.logger.Error("audit: deleting an expired segment", "segment", filepath.Base(s.path), "err", err)
			break
		}
		w.otherSize -= size
		removed++
	}
	if removed == 0 {
		return
	}
	if err := syncDir(w.l.opts.Dir); err != nil {
		w.l.logger.Error("audit: syncing the log directory", "err", err)
	}
	w.l.size.Store(w.otherSize + w.segSize)
	first, prev := w.segFirst, w.segPrev
	if removed < len(segs) {
		if s := segs[removed]; s.first != w.segFirst {
			first, prev = s.first, ""
			if t, err := readTail(s.path); err == nil {
				prev = t.header.PrevHash
			}
		}
	}
	w.system("audit.pruned", fmt.Sprintf("first_seq=%d prev_hash=%s segments=%d", first, prev, removed))
}

// expired reports whether the closed segment at path still holds an event
// recorded at or after cutoff, and its size.
func expired(path string, cutoff time.Time) (keep bool, size int64, err error) {
	t, err := readTail(path)
	if err != nil {
		return true, 0, err
	}
	if t.torn || t.cut > 0 {
		return true, 0, fmt.Errorf("a closed segment ends in an unfinished record")
	}
	if t.last == nil {
		return false, t.size, nil
	}
	return !t.last.Recorded.Before(cutoff), t.size, nil
}
