package audit

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// The on-disk format.
//
// The log is a run of segments, <first-seq, 16 digits>.seg, each a file of
// JSON lines:
//
//	{"format":1,"first_seq":N,"prev_hash":"<hex>"}       the header
//	{"seq":N,...,"prev_hash":"<hex>","hash":"<hex>"}     an event
//	{"checkpoint":N,"hash":"<hex>","mac":"<hex>"}        a checkpoint
//
// An event's line is exactly json.Marshal of the Event: Verify re-encodes
// each one and compares bytes, so no edit, not even one json.Unmarshal
// would forgive (a key's case, a space), goes unnoticed.

// FormatVersion is the segment format this release writes.
const FormatVersion = 1

// ErrNewerFormat reports a segment written by a newer WeiStack. The files
// are left as they are.
var ErrNewerFormat = errors.New("audit: log written by a newer WeiStack")

var errLocked = errors.New("audit: the log directory is in use by another WeiStack")

// zeroHash is the PrevHash of a new chain's first event.
var zeroHash = strings.Repeat("0", sha256.Size*2)

const segExt = ".seg"

type header struct {
	Format   int    `json:"format"`
	FirstSeq uint64 `json:"first_seq"`
	PrevHash string `json:"prev_hash"`
}

type checkpoint struct {
	Seq  uint64 `json:"checkpoint"`
	Hash string `json:"hash"`
	MAC  string `json:"mac"`
}

func segName(first uint64) string { return fmt.Sprintf("%016d%s", first, segExt) }

func encodeHeader(h header) []byte {
	b, _ := json.Marshal(h) // a struct of numbers and a hex string cannot fail
	return append(b, '\n')
}

// hashSuffix ends every event encoded with Hash "": Hash is the last field
// and has no omitempty.
var hashSuffix = []byte(`"hash":""}`)

// encodeEvent sets e.PrevHash and e.Hash and returns e's line.
//
// Hash = hex(SHA-256(PrevHash || JSON of e with Hash "")), PrevHash being
// the hex string. The line is that JSON with the hash put in place, which
// is what json.Marshal of the hashed event gives, without a second encode.
func encodeEvent(e *Event, prev string) ([]byte, error) {
	e.PrevHash, e.Hash = prev, ""
	body, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	if !bytes.HasSuffix(body, hashSuffix) {
		// A field added after Hash would land here: new fields go before it.
		return nil, errors.New("audit: Hash must be the last field of Event")
	}
	e.Hash = chainHash(prev, body)
	return withHash(body, e.Hash), nil
}

func chainHash(prev string, body []byte) string {
	h := sha256.New()
	h.Write([]byte(prev))
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

// withHash turns the JSON of an event with Hash "" into its line, a new
// slice: Verify hashes body again afterwards. append sizes the copy, so
// no length is computed here.
func withHash(body []byte, hash string) []byte {
	line := append([]byte(nil), body[:len(body)-2]...) // drop `"}`
	line = append(line, hash...)
	return append(line, '"', '}', '\n')
}

// checkpointMAC is hex HMAC-SHA-256(key, seq as 8 bytes big-endian || hash).
func checkpointMAC(key []byte, seq uint64, hash string) string {
	m := hmac.New(sha256.New, key)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], seq)
	m.Write(b[:])
	m.Write([]byte(hash))
	return hex.EncodeToString(m.Sum(nil))
}

func encodeCheckpoint(key []byte, seq uint64, hash string) []byte {
	b, _ := json.Marshal(checkpoint{Seq: seq, Hash: hash, MAC: checkpointMAC(key, seq, hash)})
	return append(b, '\n')
}

// Line kinds.
const (
	lineEvent = iota
	lineCheckpoint
	lineHeader
)

// kindOf tells a line's kind by its first key, which each kind's encoder
// writes first.
func kindOf(line []byte) int {
	switch {
	case bytes.HasPrefix(line, []byte(`{"checkpoint":`)):
		return lineCheckpoint
	case bytes.HasPrefix(line, []byte(`{"format":`)):
		return lineHeader
	default:
		return lineEvent
	}
}

// parseHeader reads a segment's first line (without its newline).
func parseHeader(line []byte) (header, error) {
	var h header
	if kindOf(line) != lineHeader {
		return h, errors.New("the first line is not a segment header")
	}
	if err := json.Unmarshal(line, &h); err != nil {
		return h, err
	}
	if h.Format > FormatVersion {
		return h, ErrNewerFormat
	}
	if h.Format < 1 || !isHash(h.PrevHash) {
		return h, errors.New("the segment header is malformed")
	}
	return h, nil
}

func isHash(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// segment is one file of the log.
type segment struct {
	first uint64
	path  string
}

// listSegments returns dir's segments, oldest first. Other files (the
// lock) are ignored; a .seg file with a malformed name is an error, as it
// can only be a mistake or an edit.
func listSegments(dir string) ([]segment, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var segs []segment
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, segExt) {
			continue
		}
		stem := strings.TrimSuffix(name, segExt)
		first, err := strconv.ParseUint(stem, 10, 64)
		if err != nil || len(stem) != 16 || first == 0 {
			return nil, fmt.Errorf("audit: %s is not a segment name", name)
		}
		segs = append(segs, segment{first: first, path: filepath.Join(dir, name)})
	}
	sort.Slice(segs, func(i, j int) bool { return segs[i].first < segs[j].first })
	return segs, nil
}

// maxHeaderLen bounds the header line: its real length is under 120 bytes.
const maxHeaderLen = 512

// readHeader reads a segment's header. complete is false when the file
// ends before the header's newline (a crash while creating it); n is the
// header line's length with its newline.
func readHeader(f *os.File) (h header, n int64, complete bool, err error) {
	buf := make([]byte, maxHeaderLen)
	m, err := f.ReadAt(buf, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return h, 0, false, err
	}
	i := bytes.IndexByte(buf[:m], '\n')
	if i < 0 {
		if m == maxHeaderLen {
			return h, 0, false, errors.New("the segment header is too long")
		}
		return h, 0, false, nil
	}
	h, err = parseHeader(buf[:i])
	return h, int64(i) + 1, true, err
}

// tail is what Open needs from the end of a segment.
type tail struct {
	header header
	// last is the newest event, nil when the segment holds none.
	last *Event
	// size is the length of the good part; cut is the bytes after it: an
	// unfinished line, or an unparsable last line, that a crash left.
	size, cut int64
	// torn is true when even the header is unfinished.
	torn bool
	// checkpoint is true when the last good record is a checkpoint.
	checkpoint bool
}

// tailChunk is the first read from the end of a segment. It grows until it
// holds a whole event, so cold start reads kilobytes, not the segment.
const tailChunk = 64 << 10

// readTail reads the header and the end of the segment at path, never the
// whole of it unless the events are that large.
func readTail(path string) (tail, error) {
	var t tail
	f, err := os.Open(path) //nolint:gosec // a segment of the log's own directory
	if err != nil {
		return t, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return t, err
	}
	size := info.Size()
	h, hlen, complete, err := readHeader(f)
	if err != nil {
		return t, err
	}
	if !complete {
		return tail{torn: true, cut: size}, nil
	}
	t.header = h
	for chunk := int64(tailChunk); ; chunk *= 2 {
		start := max(hlen, size-chunk)
		buf := make([]byte, size-start)
		if _, err := f.ReadAt(buf, start); err != nil && !errors.Is(err, io.EOF) {
			return t, err
		}
		done, err := t.scan(buf, start, start == hlen)
		if err != nil || done {
			return t, err
		}
	}
}

// scan looks for the newest event in buf, the bytes of a segment from
// offset start to its end. whole says buf starts right after the header;
// otherwise its first piece may be part of a line and is not trusted. It
// returns false when buf is too short to tell.
func (t *tail) scan(buf []byte, start int64, whole bool) (bool, error) {
	end := bytes.LastIndexByte(buf, '\n') + 1 // the end of the last full line
	t.size = start + int64(end)
	t.cut = int64(len(buf) - end)
	lines := bytes.SplitAfter(buf[:end], []byte("\n"))
	if len(lines) > 0 && len(lines[len(lines)-1]) == 0 {
		lines = lines[:len(lines)-1]
	}
	first := 0
	if !whole {
		first = 1
	}
	t.checkpoint = false
	newest := true
	for i := len(lines) - 1; i >= first; i-- {
		line := bytes.TrimSuffix(lines[i], []byte("\n"))
		ev, kind, err := parseLine(line)
		if err != nil {
			if i == len(lines)-1 && t.size == start+int64(end) {
				// The last full line is unparsable: a torn write that
				// happened to end in a newline. Cut it with the rest.
				t.size -= int64(len(lines[i]))
				t.cut += int64(len(lines[i]))
				continue
			}
			return false, fmt.Errorf("a record before the end is corrupt: %w", err)
		}
		if newest {
			t.checkpoint, newest = kind == lineCheckpoint, false
		}
		if kind == lineEvent {
			t.last = ev
			return true, nil
		}
	}
	return whole, nil
}

// parseLine parses an event or checkpoint line (without its newline).
func parseLine(line []byte) (*Event, int, error) {
	kind := kindOf(line)
	switch kind {
	case lineCheckpoint:
		var c checkpoint
		return nil, kind, json.Unmarshal(line, &c)
	case lineHeader:
		return nil, kind, errors.New("a segment header inside a segment")
	}
	var e Event
	if err := json.Unmarshal(line, &e); err != nil {
		return nil, kind, err
	}
	return &e, kind, nil
}
