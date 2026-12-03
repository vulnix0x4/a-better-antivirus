package service

import (
	"testing"
	"time"
)

func TestTrayKeeper(t *testing.T) {
	now := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	k := newTrayKeeper()
	early := now.Add(-2 * time.Hour) // signed in long before the service looked
	fresh := now.Add(-20 * time.Second)

	// The service starts: the icon in every session, the window nowhere (on
	// or not: nobody just signed in).
	got := k.plan(map[uint32]time.Time{1: early}, true, true, now)
	if len(got) != 1 || !got[0].icon || got[0].window {
		t.Fatalf("start: %+v", got)
	}
	// Nothing new: nothing again.
	if got := k.plan(map[uint32]time.Time{1: early}, true, true, now.Add(3*time.Second)); len(got) != 0 {
		t.Fatalf("again: %+v", got)
	}
	// Someone signs in: the icon and (asked for) the window, once.
	got = k.plan(map[uint32]time.Time{1: early, 2: fresh}, true, true, now)
	if len(got) != 1 || got[0].logon.session != 2 || !got[0].icon || !got[0].window {
		t.Fatalf("sign-in: %+v", got)
	}
	if got := k.plan(map[uint32]time.Time{1: early, 2: fresh}, true, true, now.Add(time.Second)); len(got) != 0 {
		t.Fatalf("sign-in again: %+v", got)
	}
	// The window isn't asked for: only the icon.
	got = k.plan(map[uint32]time.Time{3: fresh}, true, false, now)
	if len(got) != 1 || !got[0].icon || got[0].window {
		t.Fatalf("no window: %+v", got)
	}
	// The icon switched off, then on: started again in the sessions there.
	if got := k.plan(map[uint32]time.Time{3: fresh}, false, false, now); len(got) != 0 {
		t.Fatalf("off: %+v", got)
	}
	got = k.plan(map[uint32]time.Time{3: fresh}, true, false, now)
	if len(got) != 1 || !got[0].icon {
		t.Fatalf("on again: %+v", got)
	}
	// Signing out and in again in a session of the same number is a new sign-in.
	later := now.Add(time.Hour)
	got = k.plan(map[uint32]time.Time{3: later.Add(-5 * time.Second)}, true, true, later)
	if len(got) != 1 || !got[0].icon || !got[0].window {
		t.Fatalf("new sign-in, same session: %+v", got)
	}
	// Forgotten once gone.
	k.plan(map[uint32]time.Time{}, true, true, later)
	if len(k.icon) != 0 || len(k.window) != 0 || len(k.tries) != 0 {
		t.Fatalf("left: %+v", k)
	}
}

// A start that fails (Windows not ready with the person's token yet) is
// tried again, a limited number of times; the window only while the
// sign-in is fresh.
func TestTrayKeeperRetries(t *testing.T) {
	now := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	k := newTrayKeeper()
	in := map[uint32]time.Time{1: now.Add(-time.Second)}
	tries := 0
	for i := 0; i < 40; i++ {
		at := now.Add(time.Duration(i) * 3 * time.Second)
		for _, st := range k.plan(in, true, true, at) {
			if st.icon {
				tries++
			}
			if st.window && at.Sub(now) >= trayFresh {
				t.Fatalf("window opened %v after sign-in", at.Sub(now))
			}
			k.failed(st.logon, st.icon, st.window)
		}
	}
	if tries != trayTries {
		t.Fatalf("%d tries, want %d", tries, trayTries)
	}
}
