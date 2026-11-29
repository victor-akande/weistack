package audit

import (
	"errors"
	"io/fs"
)

// LockFile is the file in a log's directory that Open locks. It holds
// nothing, so copies of the directory (backups) leave it out.
const LockFile = lockName

// System returns a system event: a change WeiStack made itself, such as
// audit.started, audit.restored or admin.reset, with detail saying what
// (never a secret). Record it like any other event.
func System(op, detail string) Event {
	return Event{
		Kind:     KindSystem,
		Op:       Op{Service: "WeiStack", Operation: op},
		Decision: Decision{Outcome: OutcomeNotChecked, Detail: detail},
	}
}

// LastSeqIn returns the sequence number of the newest complete event of
// the log in dir, from the files only (no lock), or 0 when dir holds no
// log. It reads the end of the newest segments, not the whole log.
func LastSeqIn(dir string) (uint64, error) {
	segs, err := listSegments(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	for i := len(segs) - 1; i >= 0; i-- {
		t, err := readTail(segs[i].path)
		if err != nil {
			return 0, err
		}
		switch {
		case t.torn:
			continue // a crash while creating it: the one before is the end
		case t.last != nil:
			return t.last.Seq, nil
		default:
			return segs[i].first - 1, nil
		}
	}
	return 0, nil
}
