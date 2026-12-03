package service

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/evtlog"
)

// The program to blame for what a look found is the last to open the file
// for writing before the look, not the first that set it going (Discord's
// updater writing its own line a moment before a stealer writes its code).
func TestLastWriter(t *testing.T) {
	t0 := time.Date(2026, 12, 3, 16, 50, 33, 0, time.UTC)
	upd := &evtlog.ObjectAccess{ProcessID: 1, Time: t0}
	thief := &evtlog.ObjectAccess{ProcessID: 2, Time: t0.Add(3900 * time.Millisecond)}
	later := &evtlog.ObjectAccess{ProcessID: 3, Time: t0.Add(6 * time.Second)}
	found := t0.Add(4 * time.Second)
	if w := lastWriter([]*evtlog.ObjectAccess{upd, thief, later}, found); w != thief {
		t.Fatalf("blamed pid %d", w.ProcessID)
	}
	if w := lastWriter([]*evtlog.ObjectAccess{later}, found); w != later {
		t.Fatalf("only a later write: pid %d", w.ProcessID)
	}
	if lastWriter(nil, found) != nil {
		t.Fatal("no writes")
	}
}
