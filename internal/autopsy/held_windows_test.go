package autopsy

import (
	"os"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
)

// pinned keeps pending oplock requests' buffers alive: Windows writes its
// answer into them at a break, whenever that is.
var pinned []any

// holdLikeAStealer opens the file or folder at p the way a caught program
// can to stall whoever opens it next: with delete access, then a
// read-handle oplock it never lets go of (it's frozen). An open that
// doesn't share delete (Go's os.Open) must break that oplock first, and
// waits for an answer that never comes; ABA's safe open shares it, and
// never waits on an oplock anyway. Close the handle to let go.
func holdLikeAStealer(t *testing.T, p string, dir bool) windows.Handle {
	t.Helper()
	u, _ := windows.UTF16PtrFromString(p)
	flags := uint32(windows.FILE_FLAG_OVERLAPPED)
	if dir {
		flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
	}
	h, err := windows.CreateFile(u, windows.GENERIC_READ|windows.DELETE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		t.Fatal(err)
	}
	// REQUEST_OPLOCK_INPUT_BUFFER: version 1, 12 bytes; level read|handle;
	// flags: request.
	in := &[3]uint32{1 | 12<<16, 1 | 4, 1}
	out := &[6]uint32{}
	ev, _ := windows.CreateEvent(nil, 1, 0, nil)
	ov := &windows.Overlapped{HEvent: ev}
	pinned = append(pinned, in, out, ov)
	if err := windows.DeviceIoControl(h, 0x00090240 /* FSCTL_REQUEST_OPLOCK */, (*byte)(unsafe.Pointer(&in[0])), 12, (*byte)(unsafe.Pointer(&out[0])), 24, nil, ov); err != windows.ERROR_IO_PENDING {
		windows.CloseHandle(h)
		t.Fatalf("no oplock on %s: %v", p, err)
	}
	return h
}

// runWithin runs the autopsy of w, failing if it takes longer than d.
func runWithin(t *testing.T, w world, d time.Duration) *alerts.Autopsy {
	t.Helper()
	done := make(chan *alerts.Autopsy, 1)
	go func() { done <- w.run(t, true) }()
	select {
	case a := <-done:
		return a
	case <-time.After(d):
		t.Fatalf("the autopsy was still going after %v", d)
	}
	return nil
}

// A staged zip the caught program holds an oplock on: the autopsy (and
// `aba kill`, which runs it when the service hasn't) lists it without
// waiting.
func TestHeldZipDoesNotStallTheAutopsy(t *testing.T) {
	w := newWorld(t, true)
	h := holdLikeAStealer(t, w.zip, false)
	defer windows.CloseHandle(h)
	a := runWithin(t, w, 30*time.Second)
	if len(a.Staged) != 1 || a.Staged[0].Archive != "zip" || len(a.Staged[0].Entries) != 3 {
		t.Fatalf("staged = %+v", a.Staged)
	}
}

// A folder the caught program holds an oplock on, where it staged files:
// looked through without waiting.
func TestHeldFolderDoesNotStallTheAutopsy(t *testing.T) {
	w := newWorld(t, true)
	held := filepath.Join(w.stage, "held")
	write(t, filepath.Join(held, "passwords.txt"), []byte("what it collected"))
	h := holdLikeAStealer(t, held, true)
	defer windows.CloseHandle(h)
	a := runWithin(t, w, 30*time.Second)
	found := false
	for _, s := range a.Staged {
		found = found || filepath.Base(s.Path) == "passwords.txt"
	}
	if !found {
		t.Fatalf("staged = %+v", a.Staged)
	}
	if _, err := os.Stat(held); err != nil {
		t.Fatal(err)
	}
}
