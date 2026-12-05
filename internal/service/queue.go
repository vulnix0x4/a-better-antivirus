package service

// The work queues between the main loop and the handlers of bait events.
//
// Events from one process are handled in order, one at a time (so they
// join one alert). Different processes never wait for each other: each has
// its own queue and its own handler while it has events. Handling one event
// can take seconds (the freeze comes first, then the signature, the
// program's details, the alert, the popup; up to a minute for a long check
// while a program is held frozen). With a fixed handful of workers shared
// by all processes, a burst of programs reading baits at once (issue #149:
// fifteen) queued the freeze of one behind all of that for another, and
// readers were frozen seconds late, after they had exited.
//
// The main loop must never wait on a handler either: it also takes ABA's
// own control messages (reload, check now) and keeps the heartbeat. So
// adding an event never blocks; past maxBusy processes being handled at
// once, the next waits for a turn in its own goroutine.

import (
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

// maxQueued: past this many waiting events in all (a flood), more are
// dropped (and that's logged), rather than growing without end.
const maxQueued = 65536

// maxBusy is how many processes' events may be handled at once.
const maxBusy = 64

type dispatcher struct {
	handle func(*detect.Access)
	done   <-chan struct{}
	slots  chan struct{}

	mu      sync.Mutex
	queues  map[uint32][]*detect.Access // a process with events waiting or being handled
	queued  int
	dropped int
	saidAt  time.Time
}

// newDispatcher hands events to handle until done is closed.
func newDispatcher(done <-chan struct{}, handle func(*detect.Access)) *dispatcher {
	return &dispatcher{handle: handle, done: done, slots: make(chan struct{}, maxBusy), queues: map[uint32][]*detect.Access{}}
}

// push adds oa without waiting; false (and dropped counted) when too many
// are waiting. say is called (at most once a minute) with how many were
// dropped.
func (d *dispatcher) push(oa *detect.Access, say func(dropped int)) bool {
	d.mu.Lock()
	if d.queued >= maxQueued {
		d.dropped++
		n := d.dropped
		tell := time.Since(d.saidAt) > time.Minute
		if tell {
			d.saidAt, d.dropped = time.Now(), 0
		}
		d.mu.Unlock()
		if tell && say != nil {
			say(n)
		}
		return false
	}
	items, busy := d.queues[oa.PID]
	d.queues[oa.PID] = append(items, oa)
	d.queued++
	d.mu.Unlock()
	if !busy {
		go d.run(oa.PID)
	}
	return true
}

// run handles pid's events in order until none are left.
func (d *dispatcher) run(pid uint32) {
	select {
	case d.slots <- struct{}{}:
	case <-d.done:
		d.forget(pid)
		return
	}
	defer func() { <-d.slots }()
	for {
		d.mu.Lock()
		items := d.queues[pid]
		stop := false
		select {
		case <-d.done:
			stop = true
		default:
		}
		if len(items) == 0 || stop {
			delete(d.queues, pid)
			d.queued -= len(items)
			d.mu.Unlock()
			return
		}
		oa := items[0]
		items[0] = nil
		// (The process stays listed, with nothing waiting, while its event
		// is handled: what arrives meanwhile waits for this handler.)
		d.queues[pid] = items[1:]
		d.queued--
		d.mu.Unlock()
		d.handle(oa)
	}
}

func (d *dispatcher) forget(pid uint32) {
	d.mu.Lock()
	d.queued -= len(d.queues[pid])
	delete(d.queues, pid)
	d.mu.Unlock()
}
