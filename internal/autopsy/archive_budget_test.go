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
	"fmt"
	"os"
	"path/filepath"
	"runtime"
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
	if err == nil {
		t.Fatal("a bomb was listed as if whole")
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
	if n+more > 100000 || err == nil {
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
	if n+more > 100000 || err == nil {
		t.Errorf("%d listed, %d more, %v: every entry was looked at", n, more, err)
	}
	if alloc > 16<<20 {
		t.Errorf("listing took %d MB of memory", alloc>>20)
	}
}
