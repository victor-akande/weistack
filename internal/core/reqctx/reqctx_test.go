package reqctx

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestRoundTrip(t *testing.T) {
	t.Parallel()

	info := &Info{RequestID: "abc", Service: "vpc", Region: "ap-southeast-1"}
	ctx := With(context.Background(), info)

	if got := From(ctx); got != info {
		t.Fatalf("From returned %p, want the stored %p", got, info)
	}
	From(ctx).SetOperation("CreateVpc")
	if got := info.Operation(); got != "CreateVpc" {
		t.Fatalf("Operation() = %q, want CreateVpc", got)
	}
}

func TestFromEmptyContext(t *testing.T) {
	t.Parallel()

	got := From(context.Background())
	if got == nil {
		t.Fatal("From returned nil")
	}
	if got.RequestID != "" || got.Operation() != "" {
		t.Fatalf("expected empty Info, got %+v", got)
	}
}

func TestOperationConcurrent(t *testing.T) {
	t.Parallel()

	info := &Info{}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(2)
		go func() { defer wg.Done(); info.SetOperation("ListVpcs") }()
		go func() { defer wg.Done(); _ = info.Operation() }()
	}
	wg.Wait()
	if got := info.Operation(); got != "ListVpcs" {
		t.Fatalf("Operation() = %q", got)
	}
}

func TestRollbackDetachesCancellationWithDeadline(t *testing.T) {
	t.Parallel()

	info := &Info{RequestID: "req-rollback", Service: "ecs", Region: "ap-southeast-1"}
	parent, cancelParent := context.WithCancel(With(context.Background(), info))
	cancelParent()

	rctx, cancel := Rollback(parent)
	defer cancel()

	if err := rctx.Err(); err != nil {
		t.Fatalf("Rollback context already done: %v", err)
	}
	if got := From(rctx); got != info {
		t.Fatalf("Rollback dropped request Info: got %p, want %p", got, info)
	}
	deadline, ok := rctx.Deadline()
	if !ok {
		t.Fatal("Rollback context has no deadline")
	}
	if remaining := time.Until(deadline); remaining <= 0 || remaining > RollbackTimeout+time.Second {
		t.Fatalf("Rollback deadline remaining = %v, want within (0, %v]", remaining, RollbackTimeout)
	}
}
