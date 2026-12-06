package main

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// synDial acts like the userspace stack: a connect only succeeds if it
// started after the path came up at ready; otherwise it waits out its ctx
// (its SYN retransmit lands after the deadline).
func synDial(ready time.Time, calls *atomic.Int32) dialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		calls.Add(1)
		if !time.Now().Before(ready) {
			c, _ := net.Pipe()
			return c, nil
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
}

func shortAttempts(t *testing.T) {
	old := connectAttempt
	connectAttempt = 20 * time.Millisecond
	t.Cleanup(func() { connectAttempt = old })
}

func TestConnectRetriesUntilThePathIsUp(t *testing.T) {
	shortAttempts(t)
	var calls atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := connect(ctx, synDial(time.Now().Add(100*time.Millisecond), &calls), "tcp", "192.0.2.1:22")
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	conn.Close()
	if calls.Load() < 2 {
		t.Fatalf("connected without a retry: %d calls", calls.Load())
	}
}

func TestConnectKeepsTheDeadline(t *testing.T) {
	shortAttempts(t)
	var calls atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err := connect(ctx, synDial(time.Now().Add(time.Hour), &calls), "tcp", "192.0.2.1:22")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
	if took := time.Since(started); took > time.Second {
		t.Fatalf("ran past the deadline: %v", took)
	}
}

func TestConnectReturnsOtherErrorsAtOnce(t *testing.T) {
	shortAttempts(t)
	var calls atomic.Int32
	refused := errors.New("connection refused")
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		calls.Add(1)
		return nil, refused
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := connect(ctx, dial, "tcp", "192.0.2.1:22"); !errors.Is(err, refused) {
		t.Fatalf("err = %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("retried a refused connect: %d calls", calls.Load())
	}
}

func TestConnectLeavesOtherNetworksAlone(t *testing.T) {
	shortAttempts(t)
	var calls atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := connect(ctx, synDial(time.Now().Add(time.Hour), &calls), "udp", "192.0.2.1:53"); err == nil {
		t.Fatal("udp dial succeeded")
	}
	if calls.Load() != 1 {
		t.Fatalf("retried a udp dial: %d calls", calls.Load())
	}
}
