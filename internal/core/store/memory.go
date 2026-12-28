package store

import (
	"context"
	"sort"
	"sync"
)

// Memory is an in-process Store. State is lost when the process exits.
type Memory struct {
	mu         sync.RWMutex
	scopes     map[string]map[string]*memEntry
	bucketSeqs map[string]uint64
	seq        uint64
	bytes      int64 // the size of every record's data
	closed     bool
}

type memEntry struct {
	seq     uint64
	version uint64
	data    []byte
}

// NewMemory returns an empty in-memory store.
func NewMemory() *Memory {
	return &Memory{
		scopes:     make(map[string]map[string]*memEntry),
		bucketSeqs: make(map[string]uint64),
	}
}

var _ Store = (*Memory)(nil)

func (e *memEntry) record(id string) Record {
	return Record{ID: id, Version: e.version, Seq: e.seq, Data: clone(e.data)}
}

// ready validates the call. The caller must hold m.mu.
func (m *Memory) ready(ctx context.Context, scope Scope) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if m.closed {
		return "", ErrClosed
	}
	return scope.key()
}

// Get implements Store.
func (m *Memory) Get(ctx context.Context, scope Scope, id string) (Record, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	key, err := m.ready(ctx, scope)
	if err != nil {
		return Record{}, err
	}
	e, ok := m.scopes[key][id]
	if !ok {
		return Record{}, ErrNotFound
	}
	return e.record(id), nil
}

// List implements Store.
func (m *Memory) List(ctx context.Context, scope Scope) ([]Record, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	key, err := m.ready(ctx, scope)
	if err != nil {
		return nil, err
	}
	return sortedRecords(m.scopes[key]), nil
}

// Any implements Store.
func (m *Memory) Any(ctx context.Context, scope Scope) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	key, err := m.ready(ctx, scope)
	if err != nil {
		return false, err
	}
	return len(m.scopes[key]) > 0, nil
}

func sortedRecords(entries map[string]*memEntry) []Record {
	out := make([]Record, 0, len(entries))
	for id, e := range entries {
		out = append(out, e.record(id))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
	return out
}

// Create implements Store.
func (m *Memory) Create(ctx context.Context, scope Scope, id string, data []byte) (Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key, err := m.ready(ctx, scope)
	if err != nil {
		return Record{}, err
	}
	if _, ok := m.scopes[key][id]; ok {
		return Record{}, ErrExists
	}
	return m.insert(key, id, data), nil
}

// Put implements Store.
func (m *Memory) Put(ctx context.Context, scope Scope, id string, data []byte) (Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key, err := m.ready(ctx, scope)
	if err != nil {
		return Record{}, err
	}
	if e, ok := m.scopes[key][id]; ok {
		m.bytes += int64(len(data) - len(e.data))
		e.version++
		e.data = clone(data)
		return e.record(id), nil
	}
	return m.insert(key, id, data), nil
}

// insert adds a new entry. The caller must hold the write lock.
func (m *Memory) insert(key, id string, data []byte) Record {
	if m.scopes[key] == nil {
		m.scopes[key] = make(map[string]*memEntry)
	}
	m.seq++
	m.bytes += int64(len(data))
	e := &memEntry{seq: m.seq, version: 1, data: clone(data)}
	m.scopes[key][id] = e
	return e.record(id)
}

// CompareAndSwap implements Store.
func (m *Memory) CompareAndSwap(ctx context.Context, scope Scope, id string, version uint64, data []byte) (Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key, err := m.ready(ctx, scope)
	if err != nil {
		return Record{}, err
	}
	e, ok := m.scopes[key][id]
	if !ok {
		return Record{}, ErrNotFound
	}
	if e.version != version {
		return Record{}, ErrConflict
	}
	m.bytes += int64(len(data) - len(e.data))
	e.version++
	e.data = clone(data)
	return e.record(id), nil
}

// Delete implements Store.
func (m *Memory) Delete(ctx context.Context, scope Scope, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key, err := m.ready(ctx, scope)
	if err != nil {
		return err
	}
	e, ok := m.scopes[key][id]
	if !ok {
		return ErrNotFound
	}
	m.bytes -= int64(len(e.data))
	delete(m.scopes[key], id)
	if len(m.scopes[key]) == 0 {
		delete(m.scopes, key)
	}
	return nil
}

// UpdateTx implements Store. Changes and bucket sequence allocations are
// staged and applied atomically only if fn returns nil.
func (m *Memory) UpdateTx(ctx context.Context, fn func(Tx) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.closed {
		return ErrClosed
	}
	tx := &memTx{
		m:          m,
		puts:       make(map[string]map[string]*memEntry),
		deletes:    make(map[string]map[string]bool),
		bucketSeqs: make(map[string]uint64),
		globalSeq:  m.seq,
	}
	if err := fn(tx); err != nil {
		return err
	}
	for key, dels := range tx.deletes {
		for id := range dels {
			if e, ok := m.scopes[key][id]; ok {
				m.bytes -= int64(len(e.data))
				delete(m.scopes[key], id)
			}
		}
		if len(m.scopes[key]) == 0 {
			delete(m.scopes, key)
		}
	}
	for key, entries := range tx.puts {
		if m.scopes[key] == nil {
			m.scopes[key] = make(map[string]*memEntry, len(entries))
		}
		for id, e := range entries {
			if old, ok := m.scopes[key][id]; ok {
				m.bytes += int64(len(e.data) - len(old.data))
			} else {
				m.bytes += int64(len(e.data))
			}
			m.scopes[key][id] = e
		}
	}
	for key, seq := range tx.bucketSeqs {
		m.bucketSeqs[key] = seq
	}
	m.seq = tx.globalSeq
	return nil
}

type memTx struct {
	m          *Memory
	puts       map[string]map[string]*memEntry
	deletes    map[string]map[string]bool
	bucketSeqs map[string]uint64
	globalSeq  uint64
}

func (t *memTx) current(key, id string) (*memEntry, bool) {
	if e, ok := t.puts[key][id]; ok {
		return e, true
	}
	if t.deletes[key][id] {
		return nil, false
	}
	e, ok := t.m.scopes[key][id]
	return e, ok
}

func (t *memTx) nextBucketSeq(key string) uint64 {
	seq, ok := t.bucketSeqs[key]
	if !ok {
		seq = t.m.bucketSeqs[key]
	}
	seq++
	t.bucketSeqs[key] = seq
	return seq
}

func (t *memTx) Get(scope Scope, id string) (Record, error) {
	key, err := scope.key()
	if err != nil {
		return Record{}, err
	}
	e, ok := t.current(key, id)
	if !ok {
		return Record{}, ErrNotFound
	}
	return e.record(id), nil
}

func (t *memTx) List(scope Scope) ([]Record, error) {
	key, err := scope.key()
	if err != nil {
		return nil, err
	}
	merged := make(map[string]*memEntry)
	for id, e := range t.m.scopes[key] {
		if !t.deletes[key][id] {
			merged[id] = e
		}
	}
	for id, e := range t.puts[key] {
		merged[id] = e
	}
	return sortedRecords(merged), nil
}

func (t *memTx) Put(scope Scope, id string, data []byte) (Record, error) {
	key, err := scope.key()
	if err != nil {
		return Record{}, err
	}
	var e *memEntry
	if cur, ok := t.current(key, id); ok {
		e = &memEntry{seq: cur.seq, version: cur.version + 1, data: clone(data)}
	} else {
		t.globalSeq++
		e = &memEntry{seq: t.globalSeq, version: 1, data: clone(data)}
	}
	if t.puts[key] == nil {
		t.puts[key] = make(map[string]*memEntry)
	}
	t.puts[key][id] = e
	delete(t.deletes[key], id)
	return e.record(id), nil
}

func (t *memTx) Append(scope Scope, build func(seq uint64) (id string, data []byte, err error)) (Record, error) {
	key, err := scope.key()
	if err != nil {
		return Record{}, err
	}
	seq := t.nextBucketSeq(key)
	id, data, err := build(seq)
	if err != nil {
		return Record{}, err
	}
	if _, ok := t.current(key, id); ok {
		return Record{}, ErrExists
	}
	e := &memEntry{seq: seq, version: 1, data: clone(data)}
	if t.puts[key] == nil {
		t.puts[key] = make(map[string]*memEntry)
	}
	t.puts[key][id] = e
	delete(t.deletes[key], id)
	return e.record(id), nil
}

func (t *memTx) Delete(scope Scope, id string) error {
	key, err := scope.key()
	if err != nil {
		return err
	}
	if _, ok := t.current(key, id); !ok {
		return ErrNotFound
	}
	delete(t.puts[key], id)
	if t.deletes[key] == nil {
		t.deletes[key] = make(map[string]bool)
	}
	t.deletes[key][id] = true
	return nil
}

// Reset implements Store.
func (m *Memory) Reset(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.closed {
		return ErrClosed
	}
	m.scopes = make(map[string]map[string]*memEntry)
	m.bucketSeqs = make(map[string]uint64)
	m.bytes = 0
	return nil
}

// Size returns the size of the records' data.
func (m *Memory) Size() int64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.bytes
}

// Dump implements Store.
func (m *Memory) Dump(ctx context.Context) (map[string][]Record, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if m.closed {
		return nil, ErrClosed
	}
	out := make(map[string][]Record, len(m.scopes))
	for key, entries := range m.scopes {
		out[key] = sortedRecords(entries)
	}
	return out, nil
}

// Scopes implements Store.
func (m *Memory) Scopes(ctx context.Context, kind string) ([]Scope, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if m.closed {
		return nil, ErrClosed
	}
	var keys []string
	for key, entries := range m.scopes {
		if len(entries) > 0 {
			keys = append(keys, key)
		}
	}
	return scopesOf(keys, kind)
}

// Close implements Store. It is safe to call more than once.
func (m *Memory) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	m.scopes = nil
	return nil
}
