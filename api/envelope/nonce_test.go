package envelope

import (
	"encoding/binary"
	"errors"
	"sync"
	"testing"
	"time"
)

func nonceStatement(i int, expires int64) *Statement {
	n := make([]byte, NonceSize)
	binary.BigEndian.PutUint64(n, uint64(i))
	return &Statement{Nonce: n, Expires: expires}
}

func TestNonceSet(t *testing.T) {
	var s NonceSet
	exp := t0.Unix() + PushLifetime
	st := nonceStatement(1, exp)
	if err := s.Add(st, t0); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(st, t0.Add(time.Minute)); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay: %v", err)
	}
	// Held through Expires + Skew, the end of the window Open accepts.
	if err := s.Add(st, time.Unix(exp+Skew, 0)); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay at the window end: %v", err)
	}
	if err := s.Add(st, time.Unix(exp+Skew+1, 0)); err != nil || s.Len() != 1 {
		t.Fatalf("after expiry: %v len %d", err, s.Len())
	}
	if err := s.Add(&Statement{Nonce: make([]byte, 15)}, t0); !errors.Is(err, ErrMalformed) {
		t.Fatalf("short nonce: %v", err)
	}
	if err := s.Add(nil, t0); !errors.Is(err, ErrMalformed) {
		t.Fatalf("nil: %v", err)
	}
}

// Full of live entries, the oldest goes; expired entries go before that.
func TestNonceSetBound(t *testing.T) {
	var s NonceSet
	far := t0.Unix() + 3600
	for i := 0; i < MaxNonces; i++ {
		if err := s.Add(nonceStatement(i, far), t0); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Add(nonceStatement(MaxNonces, far), t0); err != nil || s.Len() != MaxNonces {
		t.Fatalf("full: %v len %d", err, s.Len())
	}
	if err := s.Add(nonceStatement(0, far), t0); err != nil {
		t.Fatalf("oldest was not dropped: %v", err)
	}
	if err := s.Add(nonceStatement(2, far), t0); !errors.Is(err, ErrReplay) {
		t.Fatalf("newer entry dropped: %v", err)
	}

	var e NonceSet
	short := t0.Unix()
	for i := 0; i < MaxNonces; i++ {
		x := far
		if i%2 == 1 {
			x = short
		}
		_ = e.Add(nonceStatement(i, x), t0)
	}
	later := time.Unix(short+Skew+1, 0)
	if err := e.Add(nonceStatement(MaxNonces, far), later); err != nil || e.Len() != MaxNonces/2+1 {
		t.Fatalf("expired not pruned: %v len %d", err, e.Len())
	}
	if err := e.Add(nonceStatement(0, far), later); !errors.Is(err, ErrReplay) {
		t.Fatalf("live oldest dropped while expired ones existed: %v", err)
	}
}

func TestNonceSetConcurrent(t *testing.T) {
	var s NonceSet
	var wg sync.WaitGroup
	var mu sync.Mutex
	accepted := 0
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				if s.Add(nonceStatement(i, t0.Unix()+60), t0) == nil {
					mu.Lock()
					accepted++
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	if accepted != 500 || s.Len() != 500 {
		t.Fatalf("accepted %d, len %d", accepted, s.Len())
	}
}
