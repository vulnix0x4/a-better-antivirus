package autopsy

// What a caught program can leave for the autopsy to list: archives made to
// cost it as much as possible. The program is frozen, so this can only hold
// up ABA's report (and `aba kill`, which waits for it); listing has a
// budget instead.

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// gzMember is one gzip member holding b.
func gzMember(t *testing.T, b []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&out, gzip.BestCompression)
	zw.Write(b)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// writeTarBomb writes a .tar.gz of files entries of zeros, each 4 GB once
// inflated, made of gzip members (a reader inflates them one after the
// other): a few MB on disk per 64 GB inflated.
func writeTarBomb(t *testing.T, p string, files int) {
	t.Helper()
	const chunk = 64 << 20
	const perFile = 64 // chunks: 4 GB
	zeros := gzMember(t, make([]byte, chunk))
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for i := 0; i < files; i++ {
		var hdr bytes.Buffer
		tw := tar.NewWriter(&hdr)
		if err := tw.WriteHeader(&tar.Header{Name: fmt.Sprintf("zeros-%d.bin", i), Mode: 0o644, Size: chunk * perFile, Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Flush() // (the header only: the data follows in members of its own)
		f.Write(gzMember(t, hdr.Bytes()))
		for j := 0; j < perFile; j++ {
			f.Write(zeros)
		}
	}
	f.Write(gzMember(t, make([]byte, 1024))) // the end of the tar
}

// listWithin lists the archive at p, failing if that takes longer than d.
func listWithin(t *testing.T, k *known, p, kind string, d time.Duration) (n, more int, err error) {
	t.Helper()
	type res struct {
		n, more int
		err     error
	}
	done := make(chan res, 1)
	go func() {
		e, m, err := k.listArchive(p, kind)
		done <- res{len(e), m, err}
	}()
	select {
	case r := <-done:
		return r.n, r.more, r.err
	case <-time.After(d):
		t.Fatalf("listing %s took longer than %v", filepath.Base(p), d)
	}
	return
}

// A .tar.gz that inflates to 64 GB: listing stops long before.
func TestArchiveBombStops(t *testing.T) {
	if testing.Short() {
		t.Skip("writes a 60 MB file")
	}
	p := filepath.Join(t.TempDir(), "bomb.tar.gz")
	writeTarBomb(t, p, 16)
	if kind := archiveKind(p); kind != "tar.gz" {
		t.Fatalf("kind = %q", kind)
	}
	k := newKnown(nil, nil, nil)
	start := time.Now()
	n, more, err := listWithin(t, k, p, "tar.gz", 30*time.Second)
	t.Logf("%d listed, %d more, %v, in %v", n, more, err, time.Since(start))
	if err != errSpent {
		t.Fatalf("a bomb was listed as if whole: %v", err)
	}
}

// A tar of 200 000 empty files: not all looked at.
func TestTarEntryFlood(t *testing.T) {
	p := filepath.Join(t.TempDir(), "flood.tar")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(f)
	for i := 0; i < 200000; i++ {
		tw.WriteHeader(&tar.Header{Name: fmt.Sprint(i), Mode: 0o644, Typeflag: tar.TypeReg})
	}
	tw.Close()
	f.Close()
	k := newKnown(nil, nil, nil)
	n, more, err := listWithin(t, k, p, "tar", 30*time.Second)
	if n+more > 100000 || err != errSpent {
		t.Fatalf("%d listed, %d more, %v: every entry was looked at", n, more, err)
	}
}

// writeZipFlood writes a zip of n empty files.
func writeZipFlood(t *testing.T, p string, n int) {
	t.Helper()
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for i := 0; i < n; i++ {
		if _, err := zw.CreateHeader(&zip.FileHeader{Name: fmt.Sprint(i), Method: zip.Store}); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()
}

// A zip of 300 000 empty files: its directory isn't taken into memory whole,
// and not every entry is looked at.
func TestZipEntryFlood(t *testing.T) {
	p := filepath.Join(t.TempDir(), "flood.zip")
	writeZipFlood(t, p, 300000)
	k := newKnown(nil, nil, nil)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	n, more, err := listWithin(t, k, p, "zip", 30*time.Second)
	runtime.ReadMemStats(&after)
	alloc := after.TotalAlloc - before.TotalAlloc
	t.Logf("%d listed, %d more, %v, %d MB allocated", n, more, err, alloc>>20)
	if n+more > 100000 || err != errSpent {
		t.Errorf("%d listed, %d more, %v: every entry was looked at", n, more, err)
	}
	if alloc > 16<<20 {
		t.Errorf("listing took %d MB of memory", alloc>>20)
	}
}

// withLimits sets listLimits for one test.
func withLimits(t *testing.T, bytes int64, entries int, d time.Duration) {
	t.Helper()
	old := listLimits
	listLimits.bytes, listLimits.entries, listLimits.time = bytes, entries, d
	t.Cleanup(func() { listLimits = old })
}

// writeZip writes a zip of the named files (contents: their names, deflated).
func writeZip(t *testing.T, p string, names ...string) {
	t.Helper()
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for _, n := range names {
		w, _ := zw.Create(n)
		w.Write([]byte(n))
	}
	zw.Close()
	f.Close()
}

// One budget for all the archives of an autopsy (a program can leave 200),
// and a new one for the next.
func TestArchiveBudgetShared(t *testing.T) {
	withLimits(t, 1<<30, 25, time.Minute)
	dir := t.TempDir()
	var zips []string
	for i := 0; i < 3; i++ {
		p := filepath.Join(dir, fmt.Sprintf("%d.zip", i))
		var names []string
		for j := 0; j < 10; j++ {
			names = append(names, fmt.Sprintf("f%d", j))
		}
		writeZip(t, p, names...)
		zips = append(zips, p)
	}
	k := newKnown(nil, nil, nil)
	got := []int{}
	var errs []error
	for _, p := range zips {
		e, more, err := k.listArchive(p, "zip")
		got = append(got, len(e)+more)
		errs = append(errs, err)
	}
	if got[0] != 10 || got[1] != 10 || got[2] >= 10 || errs[0] != nil || errs[1] != nil || errs[2] != errSpent {
		t.Fatalf("listed %v, %v", got, errs)
	}
	if e, _, err := k.listArchive(zips[0], "zip"); len(e) != 0 || err != errSpent {
		t.Fatalf("after the budget ran out: %d, %v", len(e), err)
	}
	if e, _, err := newKnown(nil, nil, nil).listArchive(zips[0], "zip"); len(e) != 10 || err != nil {
		t.Fatalf("the next autopsy: %d, %v", len(e), err)
	}
}

// The time limit: once it's past, nothing more is listed.
func TestArchiveBudgetTime(t *testing.T) {
	withLimits(t, 1<<30, 1000, 50*time.Millisecond)
	p := filepath.Join(t.TempDir(), "a.zip")
	writeZip(t, p, "a", "b")
	k := newKnown(nil, nil, nil)
	if e, _, err := k.listArchive(p, "zip"); len(e) != 2 || err != nil {
		t.Fatalf("%d, %v", len(e), err)
	}
	time.Sleep(60 * time.Millisecond)
	if _, _, err := k.listArchive(p, "zip"); err != errSpent {
		t.Fatalf("after the time limit: %v", err)
	}
	if _, ok := fileCRC(p, k.budget); ok {
		t.Fatal("a file was checksummed after the time limit")
	}
}

// Checksumming loose files (a copy of the program itself, of a real file)
// counts too: a program can leave 200 files of its own size, sparse ones
// cost it nothing.
func TestLooseFilesWithinBudget(t *testing.T) {
	withLimits(t, 1<<20, 1000, time.Minute)
	dir := t.TempDir()
	self := filepath.Join(dir, "self.exe")
	write(t, self, make([]byte, 300<<10))
	b := newBudget()
	s := newSelfCopy(self, b)
	same := 0
	for i := 0; i < 10; i++ {
		p := filepath.Join(dir, fmt.Sprintf("copy%d.exe", i))
		write(t, p, make([]byte, 300<<10))
		if s.is(p, 300<<10) {
			same++
		}
	}
	if same == 0 || same > 3 || !b.out {
		t.Fatalf("%d copies recognised, budget out %v", same, b.out)
	}
}

// A gzip of nothing but empty parts inflates to nothing: what's read from
// disk counts too.
func TestEmptyGzipMembersWithinBudget(t *testing.T) {
	withLimits(t, 1<<20, 1000, time.Minute)
	p := filepath.Join(t.TempDir(), "empty.tar.gz")
	one := gzMember(t, nil)
	var b bytes.Buffer
	for b.Len() < 4<<20 {
		b.Write(one)
	}
	write(t, p, b.Bytes())
	k := newKnown(nil, nil, nil)
	if _, _, err := listWithin(t, k, p, "tar.gz", 30*time.Second); err != errSpent {
		t.Fatalf("err = %v", err)
	}
}

// zipList lists p with zipEntries (a fresh, big budget).
func zipList(t *testing.T, b []byte) ([]zipEntry, error) {
	t.Helper()
	var out []zipEntry
	err := zipEntries(bytes.NewReader(b), int64(len(b)), newBudget(), func(e zipEntry) { out = append(out, e) })
	return out, err
}

// sameAsArchiveZip: zipEntries reads b as archive/zip does, as far as both
// go (archive/zip, unlike it, reads on to the end of the file).
func sameAsArchiveZip(t *testing.T, b []byte) {
	t.Helper()
	zr, zerr := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	got, err := zipList(t, b)
	if zerr != nil {
		return
	}
	if err != nil {
		t.Fatalf("archive/zip reads it, zipEntries doesn't: %v", err)
	}
	n := len(zr.File)
	if len(got) < n {
		n = len(got)
	}
	for i := 0; i < n; i++ {
		f, e := zr.File[i], got[i]
		if f.Name != e.name || f.UncompressedSize64 != e.size || f.CRC32 != e.crc || f.FileInfo().IsDir() != e.isDir {
			t.Fatalf("entry %d: archive/zip %q %d %08x dir %v; zipEntries %+v", i, f.Name, f.UncompressedSize64, f.CRC32, f.FileInfo().IsDir(), e)
		}
	}
}

// zipBytes is a zip made by archive/zip after prefix: files named, with
// contents, some folders, a comment.
func zipBytes(t *testing.T, prefix []byte, names ...string) []byte {
	t.Helper()
	b, err := makeZip(prefix, names...)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func makeZip(prefix []byte, names ...string) ([]byte, error) {
	var buf bytes.Buffer
	buf.Write(prefix)
	zw := zip.NewWriter(&buf)
	zw.SetOffset(int64(len(prefix)))
	for i, n := range names {
		h := &zip.FileHeader{Name: n, Method: zip.Deflate}
		if i%3 == 2 {
			h.Name += "/"
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			return nil, err
		}
		if !h.FileInfo().IsDir() {
			w.Write([]byte("contents of " + n))
		}
	}
	zw.SetComment("a comment")
	err := zw.Close()
	return buf.Bytes(), err
}

func TestZipEntriesLikeArchiveZip(t *testing.T) {
	names := []string{"Browsers/Chrome/Default/Login Data", "System.txt", "Wallets", "ü/ñ.txt", "a\\b.txt"}
	for _, c := range []struct {
		name   string
		prefix []byte
	}{{"plain", nil}, {"self-extracting", bytes.Repeat([]byte("MZ"), 5000)}} {
		b := zipBytes(t, c.prefix, names...)
		got, err := zipList(t, b)
		if err != nil || len(got) != len(names) {
			t.Fatalf("%s: %+v %v", c.name, got, err)
		}
		sameAsArchiveZip(t, b)
	}
	// An empty zip.
	var buf bytes.Buffer
	zip.NewWriter(&buf).Close()
	if got, err := zipList(t, buf.Bytes()); err != nil || len(got) != 0 {
		t.Fatalf("empty: %+v %v", got, err)
	}
	// One that says it holds one more file than its list has: read as far
	// as it goes, and said.
	b := zipBytes(t, nil, names...)
	end := bytes.LastIndex(b, []byte("PK\x05\x06"))
	binary.LittleEndian.PutUint16(b[end+8:], uint16(len(names)+1))
	binary.LittleEndian.PutUint16(b[end+10:], uint16(len(names)+1))
	if got, err := zipList(t, b); err != errZipShort || len(got) != len(names) {
		t.Fatalf("short: %d, %v", len(got), err)
	}
	// Not a zip.
	if _, err := zipList(t, []byte("PK\x03\x04 not really")); err == nil {
		t.Fatal("a broken zip was read")
	}
}

// A zip64 one (sizes past 4 GB in their own records).
func TestZipEntriesZip64(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i := 0; i < 70000; i++ { // (more than a zip32 count holds: a zip64 end record)
		zw.CreateHeader(&zip.FileHeader{Name: fmt.Sprint(i), Method: zip.Store})
	}
	zw.Close()
	got, err := zipList(t, buf.Bytes())
	if err != nil || len(got) != 70000 {
		t.Fatalf("%d, %v", len(got), err)
	}
	sameAsArchiveZip(t, buf.Bytes())
}

// The count a zip gives for its entries isn't trusted (archive/zip checks
// only its last 16 bits): the list is read entry by entry, within the
// budget, whatever the count says.
func TestZipEntriesCountLies(t *testing.T) {
	withLimits(t, 1<<30, 1000, time.Minute)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i := 0; i < 65537; i++ {
		zw.CreateHeader(&zip.FileHeader{Name: fmt.Sprint(i), Method: zip.Store})
	}
	zw.Close()
	b := buf.Bytes()
	// Say 1 (65537 mod 65536) in the zip32 end record, and no zip64 one.
	end := bytes.LastIndex(b, []byte("PK\x05\x06"))
	loc := bytes.LastIndex(b[:end], []byte("PK\x06\x07"))
	rec := bytes.LastIndex(b[:end], []byte("PK\x06\x06"))
	if loc < 0 || rec < 0 {
		t.Fatal("no zip64 records")
	}
	tail := append([]byte{}, b[end:]...)
	dirStart := int64(binary.LittleEndian.Uint64(b[rec+48:]))
	dirSize := int64(rec) - dirStart
	binary.LittleEndian.PutUint16(tail[8:], 1)
	binary.LittleEndian.PutUint16(tail[10:], 1)
	binary.LittleEndian.PutUint32(tail[12:], uint32(dirSize))
	binary.LittleEndian.PutUint32(tail[16:], uint32(dirStart))
	lied := append(append([]byte{}, b[:rec]...), tail...)
	if zr, err := zip.NewReader(bytes.NewReader(lied), int64(len(lied))); err != nil || len(zr.File) != 65537 {
		t.Fatalf("archive/zip on the lying zip: %v", err)
	}
	k := newKnown(nil, nil, nil)
	p := filepath.Join(t.TempDir(), "lies.zip")
	write(t, p, lied)
	if e, more, err := k.listArchive(p, "zip"); err != errSpent || len(e)+more > 1000 {
		t.Fatalf("%d listed, %d more, %v", len(e), more, err)
	}
}

// What the autopsy says when it stopped listing: in the archive's line and
// once in its notes.
func TestRunSaysListingStopped(t *testing.T) {
	withLimits(t, 1<<30, 2, time.Minute)
	w := newWorld(t, true)
	a := w.run(t, true)
	if len(a.Staged) != 1 || !strings.Contains(a.Staged[0].What, "ABA stopped listing it there") {
		t.Fatalf("staged = %+v", a.Staged)
	}
	found := false
	for _, n := range a.Notes {
		found = found || strings.Contains(n, "ABA stopped looking into the files the program left")
	}
	if !found {
		t.Fatalf("notes = %v", a.Notes)
	}
}
