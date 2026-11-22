package media

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestPullSingleflightCancellationIsolation(t *testing.T) {
	var g Flights
	var calls atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	pull := func(ctx context.Context) (string, error) {
		calls.Add(1)
		close(started)
		select {
		case <-release:
			return "tar", nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	first, cancel := context.WithCancel(context.Background())
	result1 := make(chan error, 1)
	go func() { _, err := g.Do(first, "image-amd64", pull); result1 <- err }()
	<-started
	result2 := make(chan error, 1)
	go func() { _, err := g.Do(context.Background(), "image-amd64", pull); result2 <- err }()
	deadline := time.After(time.Second)
	for {
		g.mu.Lock()
		n := g.entries["image-amd64"].readers
		g.mu.Unlock()
		if n == 2 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("second waiter missing")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	cancel()
	if err := <-result1; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	close(release)
	if err := <-result2; err != nil {
		t.Fatal("cancellation killed another build", err)
	}
	if calls.Load() != 1 {
		t.Fatal("pull was not shared")
	}
}
