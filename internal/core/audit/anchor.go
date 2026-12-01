package audit

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"time"
)

// The anchor keeps the log's newest checkpoint outside its directory, in
// WeiStack's state database, so that a log deleted or cut behind
// WeiStack's back is caught at the next start (#145). The chain alone
// cannot show it: whoever can write the directory can delete it whole, or
// cut events after the last checkpoint, and what is left still verifies.
//
// The writer saves the anchor after each checkpoint is fsynced, so the
// anchor is never ahead of the disk: a crash leaves it behind the log,
// which is fine, and never ahead, which would refuse a sound log. Open
// then requires the anchored event, with the anchored hash.

// Anchor is the newest checkpoint as the state database keeps it.
type Anchor struct {
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
	MAC  string `json:"mac"`
}

// AnchorStore keeps the anchor outside the log's directory.
type AnchorStore interface {
	// LoadAnchor returns the anchor, or false when none is kept.
	LoadAnchor(ctx context.Context) (Anchor, bool, error)
	// SaveAnchor replaces the anchor.
	SaveAnchor(ctx context.Context, a Anchor) error
}

// anchorSaveTimeout bounds a save, which runs in the writer.
const anchorSaveTimeout = 5 * time.Second

// newAnchor returns the anchor of event seq, whose hash is hash.
func newAnchor(key []byte, seq uint64, hash string) Anchor {
	return Anchor{Seq: seq, Hash: hash, MAC: anchorMAC(key, seq, hash)}
}

// anchorMAC is hex HMAC-SHA-256(key, "weistack:audit:anchor" || seq as 8
// bytes big-endian || hash). The label keeps an anchor from passing for a
// checkpoint's MAC, or one for an anchor.
func anchorMAC(key []byte, seq uint64, hash string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("weistack:audit:anchor"))
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], seq)
	m.Write(b[:])
	m.Write([]byte(hash))
	return hex.EncodeToString(m.Sum(nil))
}

// LossError is returned by Open when the log does not hold its anchored
// event: it was deleted, cut or rewritten since WeiStack last wrote it.
// Options.AcceptLoss opens it anyway, recording audit.lost.
type LossError struct {
	Anchor  Anchor
	LastSeq uint64 // the newest event the log holds, 0 when it holds none
	Reason  string
}

func (e *LossError) Error() string {
	return fmt.Sprintf("audit: the log does not hold its anchored event %d: %s", e.Anchor.Seq, e.Reason)
}

// checkAnchor reports why the log, resumed into w, does not hold a: ""
// when it does. segs are the segments left after resume.
func (w *writer) checkAnchor(a Anchor, segs []segment) string {
	key := w.l.opts.CheckpointKey
	switch {
	case !hmac.Equal([]byte(a.MAC), []byte(anchorMAC(key, a.Seq, a.Hash))):
		return "the anchor's MAC is wrong (or the vault key is not the one the log was written with)"
	case len(segs) == 0:
		return "the log is gone"
	case w.seq < a.Seq:
		return fmt.Sprintf("the log ends at event %d", w.seq)
	case w.seq == a.Seq:
		if w.hash != a.Hash {
			return fmt.Sprintf("event %d is not the one anchored", a.Seq)
		}
		return ""
	}
	// The anchored event is older than the newest: find its segment.
	i := len(segs) - 1
	for i > 0 && segs[i].first > a.Seq {
		i--
	}
	s := segs[i]
	if a.Seq < s.first {
		if a.Seq+1 == s.first {
			return w.checkPrev(s, a)
		}
		return fmt.Sprintf("the log starts at event %d", s.first)
	}
	hash, err := eventHash(s.path, a.Seq)
	switch {
	case err != nil:
		return fmt.Sprintf("event %d cannot be read: %v", a.Seq, err)
	case hash == "":
		return fmt.Sprintf("event %d is missing from segment %s", a.Seq, filepath.Base(s.path))
	case hash != a.Hash:
		return fmt.Sprintf("event %d is not the one anchored", a.Seq)
	}
	return ""
}

// checkPrev checks that segment s, which starts just after the anchored
// event, chains to it: the anchor's segment was pruned.
func (w *writer) checkPrev(s segment, a Anchor) string {
	sr, err := openSegment(s.path)
	if err != nil {
		return fmt.Sprintf("segment %s cannot be read: %v", filepath.Base(s.path), err)
	}
	defer sr.close()
	if sr.torn || sr.header.PrevHash != a.Hash {
		return fmt.Sprintf("segment %s does not chain to anchored event %d", filepath.Base(s.path), a.Seq)
	}
	return ""
}

// eventHash returns the stored hash of event seq in the segment at path,
// or "" when the segment does not hold it. The record itself is Verify's
// to check: this is only the cheap check at start.
func eventHash(path string, seq uint64) (string, error) {
	sr, err := openSegment(path)
	if err != nil {
		return "", err
	}
	defer sr.close()
	for {
		line, _, err := sr.next()
		if errors.Is(err, io.EOF) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		if kindOf(line) != lineEvent {
			continue
		}
		var e struct {
			Seq  uint64 `json:"seq"`
			Hash string `json:"hash"`
		}
		if json.Unmarshal(line, &e) != nil {
			continue
		}
		if e.Seq == seq {
			return e.Hash, nil
		}
		if e.Seq > seq {
			return "", nil
		}
	}
}

// saveAnchor stores the anchor of the newest checkpoint once it is on
// disk. A failure is logged, not fatal: the anchor kept is older, which a
// start still accepts, and the next checkpoint tries again.
func (w *writer) saveAnchor() {
	if w.pendingAnchor == nil || w.l.opts.Anchors == nil {
		return
	}
	a := *w.pendingAnchor
	w.pendingAnchor = nil
	ctx, cancel := context.WithTimeout(context.Background(), anchorSaveTimeout)
	defer cancel()
	if err := w.l.opts.Anchors.SaveAnchor(ctx, a); err != nil {
		w.l.logger.Error("audit: saving the log's anchor", "seq", a.Seq, "err", err)
	}
}
