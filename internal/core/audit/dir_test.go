package audit

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestLastSeqIn(t *testing.T) {
	t.Parallel()
	opts := testOptions(t, newClock())
	if seq, err := LastSeqIn(opts.Dir); err != nil || seq != 0 {
		t.Fatalf("LastSeqIn of no log = %d, %v", seq, err)
	}
	l := open(t, opts)
	const events = 4
	record(t, l, events)
	if seq, err := LastSeqIn(opts.Dir); err != nil || seq != l.LastSeq() {
		t.Fatalf("LastSeqIn of an open log = %d, %v, want %d", seq, err, l.LastSeq())
	}
	want := l.LastSeq()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	// A segment torn while being created does not count.
	torn := filepath.Join(opts.Dir, segName(want+1))
	if err := os.WriteFile(torn, []byte(`{"format":1,"fir`), 0o600); err != nil {
		t.Fatal(err)
	}
	if seq, err := LastSeqIn(opts.Dir); err != nil || seq != want {
		t.Fatalf("LastSeqIn after a torn segment = %d, %v, want %d", seq, err, want)
	}
}

func TestQueryDirReadsAnOpenLog(t *testing.T) {
	t.Parallel()
	opts := testOptions(t, newClock())
	l := open(t, opts)
	const events = 3
	record(t, l, events)
	evs, more, err := QueryDir(context.Background(), opts.Dir, Filter{Kinds: []string{KindAPI}})
	if err != nil || more || len(evs) != events {
		t.Fatalf("QueryDir = %d events, more %v, %v", len(evs), more, err)
	}
	if evs[0].Seq != l.LastSeq() {
		t.Fatalf("QueryDir's first event is %d, want the newest, %d", evs[0].Seq, l.LastSeq())
	}
}

func TestSystemEvent(t *testing.T) {
	t.Parallel()
	opts := testOptions(t, newClock())
	l := open(t, opts)
	if err := l.Record(context.Background(), System("audit.restored", "archive=a.tar.gz")); err != nil {
		t.Fatal(err)
	}
	got := systemEvents(t, l, "audit.restored")
	if len(got) != 1 || got[0].Op.Service != "WeiStack" || got[0].Decision.Detail != "archive=a.tar.gz" {
		t.Fatalf("audit.restored = %+v", got)
	}
}
