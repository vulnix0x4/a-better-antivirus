package service

import (
	"sync"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

// Adding never waits, whatever the handlers are doing; one process's events
// come out in order, one at a time; a flood past maxQueued is dropped and said.
func TestDispatcherKeepsOrderAndNeverBlocks(t *testing.T) {
	done := make(chan struct{})
	defer close(done)
	var mu sync.Mutex
	var got []int
	busy := 0
	release := make(chan struct{})
	d := newDispatcher(done, func(oa *detect.Access) {
		mu.Lock()
		busy++
		if busy > 1 {
			t.Error("two of one process's events handled at once")
		}
		mu.Unlock()
		<-release
		mu.Lock()
		got = append(got, int(oa.Time.UnixNano()))
		busy--
		mu.Unlock()
	})
	start := time.Now()
	for i := 0; i < 1000; i++ {
		if !d.push(&detect.Access{PID: 7, Time: time.Unix(0, int64(i))}, nil) {
			t.Fatal("refused")
		}
	}
	if time.Since(start) > time.Second {
		t.Fatal("adding waited")
	}
	close(release)
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n == 1000 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d of 1000 handled", n)
		}
		time.Sleep(5 * time.Millisecond)
	}
	for i, v := range got {
		if v != i {
			t.Fatalf("out of order at %d: %d", i, v)
		}
	}

	stuck := make(chan struct{})
	defer close(stuck)
	flood := newDispatcher(done, func(*detect.Access) { <-stuck })
	said := 0
	for i := 0; i < maxQueued+5; i++ {
		flood.push(&detect.Access{PID: 9}, func(n int) { said += n })
	}
	if said == 0 {
		t.Fatal("a flood wasn't said")
	}
}

// Issue #149: one process's event taking long (its alert's checks, the
// popup) mustn't hold up another's, whichever it is: fifteen programs read
// baits at once, and some were frozen seconds late, behind others' alerts.
func TestDispatcherNeverQueuesOneProcessBehindAnother(t *testing.T) {
	done := make(chan struct{})
	defer close(done)
	slow := make(chan struct{})
	defer close(slow)
	handled := make(chan uint32, 200)
	d := newDispatcher(done, func(oa *detect.Access) {
		if oa.PID < 100 {
			<-slow // a long alert, for each of these
		}
		handled <- oa.PID
	})
	for pid := uint32(1); pid <= 15; pid++ {
		d.push(&detect.Access{PID: pid}, nil)
	}
	for pid := uint32(100); pid < 150; pid++ {
		d.push(&detect.Access{PID: pid}, nil)
	}
	seen := map[uint32]bool{}
	timeout := time.After(5 * time.Second)
	for len(seen) < 50 {
		select {
		case p := <-handled:
			if p < 100 {
				t.Fatalf("pid %d handled though it's held", p)
			}
			seen[p] = true
		case <-timeout:
			t.Fatalf("only %d of 50 processes handled while 15 others' alerts took long", len(seen))
		}
	}
}
