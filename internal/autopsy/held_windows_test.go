package autopsy

import (
	"archive/zip"
	"fmt"
	"os"
	"os/exec"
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

// A way a caught program can hold a file or folder: its handle's access and
// sharing, and the oplock it asks for on it (and never lets go of: it's
// frozen).
type hold struct {
	access, share, level uint32
}

func (h hold) String() string {
	return fmt.Sprintf("access %#x, sharing %#x, oplock level %#x", h.access, h.share, h.level)
}

const (
	oplockRead   = 1
	oplockWrite  = 2
	oplockHandle = 4
	shareAll     = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
)

// takeHold opens p as h says and asks for its oplock; ok: granted. Close
// the handle to let go.
func takeHold(t *testing.T, p string, dir bool, h hold) (windows.Handle, error) {
	t.Helper()
	u, _ := windows.UTF16PtrFromString(p)
	flags := uint32(windows.FILE_FLAG_OVERLAPPED)
	if dir {
		flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
	}
	fh, err := windows.CreateFile(u, h.access, h.share, nil, windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		return 0, err
	}
	// REQUEST_OPLOCK_INPUT_BUFFER: version 1, 12 bytes; the level; flags:
	// request.
	in := &[3]uint32{1 | 12<<16, h.level, 1}
	out := &[6]uint32{}
	ev, _ := windows.CreateEvent(nil, 1, 0, nil)
	ov := &windows.Overlapped{HEvent: ev}
	pinned = append(pinned, in, out, ov)
	if err := windows.DeviceIoControl(fh, 0x00090240 /* FSCTL_REQUEST_OPLOCK */, (*byte)(unsafe.Pointer(&in[0])), 12, (*byte)(unsafe.Pointer(&out[0])), 24, nil, ov); err != windows.ERROR_IO_PENDING {
		windows.CloseHandle(fh)
		return 0, err
	}
	return fh, nil
}

// waits says whether fn is still going after d (it's left to finish
// whenever it can).
func waits(fn func(), d time.Duration) bool {
	done := make(chan struct{})
	go func() { fn(); close(done) }()
	select {
	case <-done:
		return false
	case <-time.After(d):
		return true
	}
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

// A staged zip the caught program holds an oplock on: listing it (and the
// autopsy, and `aba kill`, which runs the autopsy when the service hasn't)
// never waits for the program, whichever way it holds it. Where a plain
// open (what read zips before) would have waited, the test says so.
func TestHeldZipDoesNotStall(t *testing.T) {
	for _, h := range []hold{
		{windows.GENERIC_READ | windows.DELETE, shareAll, oplockRead | oplockHandle},
		{windows.GENERIC_READ, shareAll, oplockRead | oplockWrite | oplockHandle},
		{windows.GENERIC_READ, windows.FILE_SHARE_READ, oplockRead | oplockHandle},
	} {
		t.Run(h.String(), func(t *testing.T) {
			w := newWorld(t, true)
			fh, err := takeHold(t, w.zip, false, h)
			if err != nil {
				t.Skipf("no such oplock: %v", err)
			}
			defer windows.CloseHandle(fh)
			plain := waits(func() {
				if zr, err := zip.OpenReader(w.zip); err == nil {
					zr.Close()
				}
			}, 3*time.Second)
			t.Logf("a plain open waits: %v", plain)

			k := newKnown(nil, nil, nil)
			var entries []alerts.ArchiveEntry
			var lerr error
			if waits(func() { entries, _, lerr = k.listArchive(w.zip, "zip") }, 10*time.Second) {
				t.Fatal("listing the zip waited for the program")
			}
			t.Logf("listed %d, %v", len(entries), lerr)
			a := runWithin(t, w, 30*time.Second)
			if len(a.Staged) != 1 {
				t.Fatalf("staged = %+v", a.Staged)
			}
			t.Logf("in the report: %q, %d entries", a.Staged[0].What, len(a.Staged[0].Entries))
		})
	}
}

// A folder the caught program holds an oplock on, where it staged a file:
// the search for staged files never waits for it. Folders take read and
// read-handle oplocks only; which one Windows grants, and whether a plain
// open (what the search did before) would have waited, the test says.
func TestHeldFolderDoesNotStall(t *testing.T) {
	granted := 0
	for _, h := range []hold{
		{windows.FILE_LIST_DIRECTORY | windows.FILE_READ_ATTRIBUTES | windows.DELETE | windows.SYNCHRONIZE, shareAll, oplockRead | oplockHandle},
		{windows.FILE_LIST_DIRECTORY | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE, windows.FILE_SHARE_READ, oplockRead | oplockHandle},
		{windows.FILE_LIST_DIRECTORY | windows.FILE_READ_ATTRIBUTES | windows.DELETE | windows.SYNCHRONIZE, shareAll, oplockRead},
		{windows.GENERIC_READ | windows.DELETE, shareAll, oplockRead | oplockHandle},
	} {
		t.Run(h.String(), func(t *testing.T) {
			w := newWorld(t, true)
			held := filepath.Join(w.stage, "held")
			write(t, filepath.Join(held, "passwords.txt"), []byte("what it collected"))
			fh, err := takeHold(t, held, true, h)
			if err != nil {
				t.Skipf("no such oplock on a folder: %v", err)
			}
			granted++
			defer windows.CloseHandle(fh)
			plain := waits(func() {
				if f, err := os.Open(held); err == nil {
					f.Close()
				}
			}, 3*time.Second)
			t.Logf("a plain open waits: %v", plain)

			a := runWithin(t, w, 30*time.Second)
			found := false
			for _, s := range a.Staged {
				found = found || filepath.Base(s.Path) == "passwords.txt"
			}
			t.Logf("the file in it found: %v", found)
			if !plain && !found && h.share == shareAll {
				t.Error("a folder that can be opened without waiting wasn't looked through")
			}
		})
	}
	if granted == 0 {
		t.Log("Windows granted no oplock on a folder here")
	}
}

// A staged folder that's a junction (to a folder elsewhere): not followed.
func TestStagedJunctionNotFollowed(t *testing.T) {
	w := newWorld(t, true)
	elsewhere := filepath.Join(t.TempDir(), "elsewhere")
	write(t, filepath.Join(elsewhere, "far.txt"), []byte("not staged here"))
	link := filepath.Join(w.stage, "link")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, elsewhere).CombinedOutput(); err != nil {
		t.Skipf("mklink: %v %s", err, out)
	}
	a := runWithin(t, w, 30*time.Second)
	for _, s := range a.Staged {
		if filepath.Base(s.Path) == "far.txt" {
			t.Fatalf("followed the junction: %+v", s)
		}
	}
}
