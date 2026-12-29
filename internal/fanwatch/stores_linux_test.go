package fanwatch

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// How late the real-data guard hears of a read on Linux (realdata-fast,
// 2026-12-10): another process opens one app's file, then another's 132 ms
// later (the F1 night's Chrome then Edge). Each open is reported once, in
// order, and as it happens: the gap from just before the opener ran to the
// report is printed (the sanity number in
// docs/test-runs/2026-12-10-realdata-fast.md) and must stay under 200 ms.
func TestStoresHearReadsAtOnce(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (fanotify)")
	}
	s, err := NewStores()
	if err != nil {
		t.Skip(err)
	}
	root := t.TempDir()
	chrome, edge := filepath.Join(root, "chrome"), filepath.Join(root, "edge")
	for _, d := range []string{chrome, edge} {
		os.MkdirAll(d, 0o755)
		os.WriteFile(filepath.Join(d, "Login Data"), []byte("SQLite format 3\x00 and more"), 0o644)
	}
	a, b := filepath.Join(chrome, "Login Data"), filepath.Join(edge, "Login Data")
	var mu sync.Mutex
	var got []StoreOpen
	s.OnOpen = func(o StoreOpen) {
		mu.Lock()
		got = append(got, o)
		mu.Unlock()
	}
	if errs := s.Sync([]string{chrome, edge}, []string{a, b}); len(errs) > 0 {
		t.Skip(errs) // (a file system fanotify can't mark: run with --tmpfs)
	}
	go s.Run()
	defer s.Close()
	// (date just before each open: the open is a little after it.)
	out, err := exec.Command("sh", "-c", `date +%s%N; head -c 16 "$1" >/dev/null; sleep 0.132; date +%s%N; head -c 16 "$2" >/dev/null`, "sh", a, b).Output()
	if err != nil {
		t.Fatal(err)
	}
	var before []time.Time
	for _, l := range strings.Fields(string(out)) {
		n, _ := strconv.ParseInt(l, 10, 64)
		before = append(before, time.Unix(0, n))
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n >= 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	var ours []StoreOpen
	for _, o := range got {
		if o.Path == a || o.Path == b {
			ours = append(ours, o)
		}
	}
	if len(ours) != 2 || ours[0].Path != a || ours[1].Path != b || len(before) != 2 {
		t.Fatalf("reported %+v", got)
	}
	for i, o := range ours {
		late := o.At.Sub(before[i])
		t.Logf("%s: reported %s after the opener's last step before it", filepath.Base(filepath.Dir(o.Path)), late)
		if late < 0 || late > 200*time.Millisecond {
			t.Errorf("%s reported %s after the open", o.Path, late)
		}
	}
}

// A store folder reached through a link (/home -> /var/home on Fedora's
// atomic desktops): the kernel names an open of a file made since the last
// sync by the folder's own path; it's handed on named as the folder was
// watched, so the store it belongs to still says it's its own.
func TestRespellThroughALinkedFolder(t *testing.T) {
	real := map[string]string{"/var/home/sam/.config/google-chrome/Default": "/home/sam/.config/google-chrome/Default"}
	if got := respell("/var/home/sam/.config/google-chrome/Default/Cookies", real); got != "/home/sam/.config/google-chrome/Default/Cookies" {
		t.Errorf("got %s", got)
	}
	for _, p := range []string{"/var/home/sam/.config/google-chrome/Default/Network/Cookies", "/home/sam/.config/google-chrome/Default/Cookies", "/tmp/x"} {
		if got := respell(p, real); got != p {
			t.Errorf("%s -> %s", p, got)
		}
	}
}

// A store file read by another name is reported under its own: by a hard
// link in another folder, after the browser made it anew under its name
// (a new file renamed over it: the first open of the new one marks it, so
// a link made to it after is heard), after its folder was renamed, and a
// file in the renamed folder the last sync never saw, under the folder's
// watched name. Another file isn't a store's.
func TestStoresKnowAFileByAnyName(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (fanotify)")
	}
	s, err := NewStores()
	if err != nil {
		t.Skip(err)
	}
	root := t.TempDir()
	chrome, elsewhere := filepath.Join(root, "chrome", "Default"), filepath.Join(root, "elsewhere")
	for _, d := range []string{chrome, elsewhere} {
		os.MkdirAll(d, 0o755)
	}
	ld := filepath.Join(chrome, "Login Data")
	os.WriteFile(ld, []byte("SQLite format 3\x00 and more"), 0o644)
	var mu sync.Mutex
	var got []string
	aliases := map[string]string{}
	s.OnOpen = func(o StoreOpen) {
		mu.Lock()
		got = append(got, o.Path)
		if o.Alias != "" {
			aliases[o.Alias] = o.Path
		}
		as := o.Path
		if o.Alias != "" {
			as = o.Alias
		}
		if id, _, ok := idOf(unix.AT_FDCWD, as); ok && (o.Dev != id.dev || o.Ino != id.ino) {
			t.Errorf("%s: said to be file %d:%d, is %d:%d", as, o.Dev, o.Ino, id.dev, id.ino)
		}
		mu.Unlock()
	}
	if errs := s.Sync([]string{chrome}, []string{ld}); len(errs) > 0 {
		t.Skip(errs)
	}
	defer func() {
		mu.Lock()
		defer mu.Unlock()
		if aliases[filepath.Join(elsewhere, "x.db")] != ld || aliases[ld] != "" {
			t.Errorf("the names it was opened by: %v", aliases)
		}
	}()
	go s.Run()
	defer s.Close()
	open := func(what, name, want string) {
		t.Helper()
		mu.Lock()
		got = nil
		mu.Unlock()
		if err := exec.Command("head", "-c", "16", name).Run(); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for {
			mu.Lock()
			g := append([]string(nil), got...)
			mu.Unlock()
			for _, p := range g {
				if p == want {
					return
				}
			}
			if want == "" && time.Now().After(deadline.Add(-1500*time.Millisecond)) {
				if len(g) > 0 {
					t.Errorf("%s (%s): reported %v", what, name, g)
				}
				return
			}
			if time.Now().After(deadline) {
				t.Errorf("%s (%s): reported %v, want %s", what, name, g, want)
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	other := filepath.Join(elsewhere, "notes.txt")
	os.WriteFile(other, []byte("x"), 0o644)
	open("another file", other, "")

	link := filepath.Join(elsewhere, "x.db")
	if err := os.Link(ld, link); err != nil {
		t.Fatal(err)
	}
	open("a hard link in another folder", link, ld)

	// The browser makes Login Data anew, and opens it.
	tmp := filepath.Join(chrome, "Login Data.tmp")
	os.WriteFile(tmp, []byte("SQLite format 3\x00 new"), 0o644)
	if err := os.Rename(tmp, ld); err != nil {
		t.Fatal(err)
	}
	open("the new file by its name", ld, ld)
	link2 := filepath.Join(elsewhere, "y.db")
	if err := os.Link(ld, link2); err != nil {
		t.Fatal(err)
	}
	open("a hard link to the new file", link2, ld)
	open("a hard link to the old file", link, ld)

	// (test case 5) Made anew by a rename over it, a link made at once, and
	// read ONLY through the link: the folder's moved-in event marked it.
	if s.names < 0 {
		t.Log("this kernel has no FAN_REPORT_DFID_NAME: the made-anew cases are skipped")
	} else {
		for i, how := range []string{"renamed over", "deleted and made again"} {
			if how == "renamed over" {
				os.WriteFile(tmp, []byte("SQLite format 3\x00 newer"), 0o644)
				if err := os.Rename(tmp, ld); err != nil {
					t.Fatal(err)
				}
			} else {
				os.Remove(ld)
				os.WriteFile(ld, []byte("SQLite format 3\x00 newest"), 0o644)
			}
			only := filepath.Join(elsewhere, fmt.Sprintf("only%d.db", i))
			if err := os.Link(ld, only); err != nil {
				t.Fatal(err)
			}
			open("a file "+how+", read only through a link made at once", only, ld)
		}
	}

	// (h) renamed first, read after
	moved := filepath.Join(root, "chrome", "Moved")
	if err := os.Rename(chrome, moved); err != nil {
		t.Fatal(err)
	}
	s.Sync(nil, nil) // the next check finds neither by name
	open("its folder renamed", filepath.Join(moved, "Login Data"), ld)
	os.WriteFile(filepath.Join(moved, "Cookies"), []byte("x"), 0o644)
	open("a newer file in the renamed folder", filepath.Join(moved, "Cookies"), filepath.Join(chrome, "Cookies"))
}
