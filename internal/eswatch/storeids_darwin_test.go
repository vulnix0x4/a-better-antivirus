package eswatch

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// esFile is a file as eslogger writes it: its path and its stat (device
// and inode among the rest, in eslogger's order).
func esFile(t *testing.T, p string) string {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	q, _ := json.Marshal(p)
	return fmt.Sprintf(`{"path":%s,"stat":{"st_blocks":8,"st_blksize":4096,"st_rdev":0,"st_dev":%d,"st_uid":501,"st_gid":20,"st_ino":%d,"st_birthtimespec":"2026-12-10T12:00:00.000000000Z","st_flags":0,"st_nlink":2,"st_mode":33188,"st_size":42},"path_truncated":false}`,
		q, uint32(st.Dev), st.Ino)
}

func esRead(file string) string {
	return `{"process":{"audit_token":{"euid":501,"pid":4242},"ppid":4200,"start_time":"2026-12-10T14:00:00.000001Z","executable":{"path":"/private/tmp/x/reader","stat":{"st_dev":1,"st_ino":77}}},"event_type":10,"time":"2026-12-10T14:00:02.5Z","event":{"open":{"fflag":1,"file":` + file + `}}}`
}

// A real store's file read by any name is handed to the recorder as that
// file (eslogger names it as opened; its stat says which file it is): by a
// hard link in another folder, after the browser made it anew under its
// name (the first open of the new file by its name makes it the one, so a
// link to it after is known; a link to the old file still has the old
// passwords and counts), renamed first, and a file in a watched folder
// that was renamed (followed from the rename on) even one written since.
// Another file isn't a store's.
func TestStoreReadByAnotherName(t *testing.T) {
	base, _ := filepath.EvalSymlinks(t.TempDir())
	prof := filepath.Join(base, "Chrome", "Default")
	elsewhere := filepath.Join(base, "Elsewhere")
	for _, d := range []string{prof, elsewhere} {
		os.MkdirAll(d, 0o700)
	}
	ld := filepath.Join(prof, "Login Data")
	other := filepath.Join(elsewhere, "notes.txt")
	for _, f := range []string{ld, other} {
		os.WriteFile(f, []byte("not a secret"), 0o600)
	}
	w := New()
	w.SyncStores([]string{filepath.Join(base, "Chrome") + "/"})
	w.SyncStoreFiles([]string{ld}, []string{prof})
	var got []Event
	w.OnStoreOpen = func(e Event) { got = append(got, e) }
	w.OnEvent = func(e Event) { t.Errorf("a store's read reported as a bait's: %+v", e) }
	read := func(what, line, want string) {
		t.Helper()
		got = nil
		w.line([]byte(line))
		switch {
		case want == "" && len(got) > 0:
			t.Errorf("%s: reported %+v", what, got)
		case want != "" && (len(got) != 1 || got[0].Path != want || got[0].Proc.PID != 4242):
			t.Errorf("%s: reported %+v, want %s", what, got, want)
		}
		for _, e := range got {
			if e.Ino == 0 || e.Dev == 0 || !strings.Contains(line, fmt.Sprintf(`"st_ino":%d,`, e.Ino)) {
				t.Errorf("%s: which file it was isn't said: %+v", what, e)
			}
		}
	}

	read("its own name", esRead(esFile(t, ld)), ld)
	read("another file", esRead(esFile(t, other)), "")
	read("another name with no stat", esRead(`{"path":"/private/tmp/x/y.db"}`), "")

	link := filepath.Join(elsewhere, "x.db")
	if err := os.Link(ld, link); err != nil {
		t.Fatal(err)
	}
	read("a hard link in another folder", esRead(esFile(t, link)), ld)
	if got[0].Alias != link {
		t.Errorf("read by %q, want %s", got[0].Alias, link)
	}

	// The browser makes Login Data anew, and opens it.
	tmp := filepath.Join(prof, "Login Data.tmp")
	os.WriteFile(tmp, []byte("new"), 0o600)
	if err := os.Rename(tmp, ld); err != nil {
		t.Fatal(err)
	}
	read("the new file by its name", esRead(esFile(t, ld)), ld)
	link2 := filepath.Join(elsewhere, "y.db")
	if err := os.Link(ld, link2); err != nil {
		t.Fatal(err)
	}
	read("a hard link to the new file", esRead(esFile(t, link2)), ld)
	read("a hard link to the old file", esRead(esFile(t, link)), ld)

	// (test case 5) Made anew and read ONLY through a link made at once,
	// never opened by its name: renamed over it (the rename event's source
	// is the new file), or made in its place (the link event's source is
	// it, by its name).
	tmp3 := filepath.Join(prof, "Login Data.tmp3")
	os.WriteFile(tmp3, []byte("newer"), 0o600)
	src3 := esFile(t, tmp3)
	before3 := esFile(t, ld)
	if err := os.Rename(tmp3, ld); err != nil {
		t.Fatal(err)
	}
	w.line([]byte(`{"process":{"audit_token":{"euid":501,"pid":4242},"executable":{"path":"/bin/mv"}},"event_type":25,"time":"2026-12-10T14:00:03Z","event":{"rename":{"source":` + src3 + `,"destination_type":0,"destination":{"existing_file":` + before3 + `}}}}`))
	only := filepath.Join(elsewhere, "only.db")
	if err := os.Link(ld, only); err != nil {
		t.Fatal(err)
	}
	read("renamed over it, read only through a link made at once", esRead(esFile(t, only)), ld)
	os.Remove(ld)
	os.WriteFile(ld, []byte("newest"), 0o600)
	only2 := filepath.Join(elsewhere, "only2.db")
	if err := os.Link(ld, only2); err != nil {
		t.Fatal(err)
	}
	w.line([]byte(`{"process":{"audit_token":{"euid":501,"pid":4242},"executable":{"path":"/bin/ln"}},"event_type":42,"time":"2026-12-10T14:00:03Z","event":{"link":{"source":` + esFile(t, ld) + `,"target_dir":` + esFile(t, elsewhere) + `,"target_filename":"only2.db"}}}`))
	read("made in its place, read only through a link made at once", esRead(esFile(t, only2)), ld)

	// (h) renamed first, read after
	away := filepath.Join(elsewhere, "ld")
	if err := os.Rename(ld, away); err != nil {
		t.Fatal(err)
	}
	read("the file renamed", esRead(esFile(t, away)), ld)

	moved := filepath.Join(base, "Chrome", "Moved")
	src := esFile(t, prof) // (as eslogger gives it: the stat from before)
	if err := os.Rename(prof, moved); err != nil {
		t.Fatal(err)
	}
	w.line([]byte(`{"process":{"audit_token":{"euid":501,"pid":4242},"executable":{"path":"/bin/mv"}},"event_type":25,"time":"2026-12-10T14:00:03Z","event":{"rename":{"source":` + strings.Replace(src, `"st_mode":33188`, `"st_mode":16877`, 1) + `,"destination_type":1,"destination":{"new_path":{"dir":` + esFile(t, filepath.Dir(moved)) + `,"filename":"Moved"}}}}}`))
	cookies := filepath.Join(moved, "Cookies")
	os.WriteFile(cookies, []byte("x"), 0o600)
	read("a file written since in the renamed folder", esRead(esFile(t, cookies)), filepath.Join(prof, "Cookies"))
	w.SyncStoreFiles([]string{ld}, []string{prof}) // the next check finds neither by name
	read("…and after the next check", esRead(esFile(t, cookies)), filepath.Join(prof, "Cookies"))
}

// A real eslogger line (the Mac VM, 2026-12-10: a hard link /private/tmp/hl/x.db
// to a store file, read by an unsigned program; nothing personal in it):
// slashes written \/, st_dev and st_ino apart with other keys between, and
// the program's own executable carrying a stat too. The read is the store
// file's by the opened file's own stat; the executable's inode, even when
// it's a watched one's number, never makes the read a store's.
func TestStoreReadFromARealESLine(t *testing.T) {
	line, err := os.ReadFile(filepath.Join("testdata", "eslogger-open-hardlink.json"))
	if err != nil {
		t.Fatal(err)
	}
	line = []byte(strings.TrimSpace(string(line)))
	const ld = "/Users/a/Library/Application Support/Google/Chrome/Default/Login Data"
	for _, c := range []struct {
		name string
		ids  map[uint64]storeNode
		want string
	}{
		{"the opened file's inode", map[uint64]storeNode{101892: {dev: 16777225, path: ld}}, ld},
		{"the same inode on another disk", map[uint64]storeNode{101892: {dev: 16777226, path: ld}}, ""},
		{"only the executable's inode", map[uint64]storeNode{369633: {dev: 16777225, path: ld}}, ""},
	} {
		w := New()
		w.SyncStores([]string{"/Users/a/Library/Application Support/Google/Chrome/"})
		w.storeID.ids = c.ids
		var got []Event
		w.OnStoreOpen = func(e Event) { got = append(got, e) }
		w.line(line)
		switch {
		case c.want == "" && len(got) > 0:
			t.Errorf("%s: reported %+v", c.name, got)
		case c.want != "" && (len(got) != 1 || got[0].Path != c.want || got[0].Alias != "/private/tmp/hl/x.db" || got[0].Proc.PID != 35804):
			t.Errorf("%s: reported %+v", c.name, got)
		}
	}
}
