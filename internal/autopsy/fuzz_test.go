package autopsy

// Fuzz targets for what reads input a caught program made: its archives
// and the bytes of its file and memory. Their seeds run with the other
// tests; to fuzz for longer:
//
//	go test -run '^$' -fuzz FuzzZipEntries -fuzztime 5m ./internal/autopsy
//
// (likewise FuzzListArchive, FuzzScanner).

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// FuzzZipEntries: zipEntries never panics, stays within its budget, and
// reads what archive/zip reads the same way, as far as both go.
func FuzzZipEntries(f *testing.F) {
	for _, z := range []struct {
		prefix string
		names  []string
	}{{"", []string{"a", "b/c.txt", "d"}}, {"MZ prefix", []string{"Login Data"}}} {
		b, _ := makeZip([]byte(z.prefix), z.names...)
		f.Add(b)
	}
	f.Add([]byte("PK\x05\x06" + string(make([]byte, 18))))
	f.Fuzz(func(t *testing.T, b []byte) {
		withLimits(t, 1<<20, 2000, time.Minute)
		bud := newBudget()
		n := 0
		err := zipEntries(bytes.NewReader(b), int64(len(b)), bud, func(zipEntry) { n++ })
		if n > 2000 || bud.bytes < 0 || (err == errSpent) != bud.out {
			t.Fatalf("%d entries, %d bytes left, %v, out %v", n, bud.bytes, err, bud.out)
		}
		if err == nil && len(b) < 64<<10 {
			sameAsArchiveZip(t, b)
		}
	})
}

// FuzzListArchive: listing any file as any kind ABA reads never panics and
// stays within the budget.
func FuzzListArchive(f *testing.F) {
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	tw.WriteHeader(&tar.Header{Name: "Login Data", Mode: 0o644, Size: 5, Typeflag: tar.TypeReg})
	tw.Write([]byte("hello"))
	tw.Close()
	var gb bytes.Buffer
	gz := gzip.NewWriter(&gb)
	gz.Write(tb.Bytes())
	gz.Close()
	f.Add(tb.Bytes())
	f.Add(gb.Bytes())
	z, _ := makeZip(nil, "a", "b")
	f.Add(z)
	f.Fuzz(func(t *testing.T, b []byte) {
		withLimits(t, 1<<20, 1000, time.Minute)
		p := filepath.Join(t.TempDir(), "x")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		kind := archiveKind(p)
		if kind == "" || kind == "7z" || kind == "rar" {
			return
		}
		k := newKnown(nil, nil, nil)
		k.reals = []knownFile{{path: p, what: "x", size: 5}}
		e, more, _ := k.listArchive(p, kind)
		if len(e) > maxEntries || len(e)+more > 1000 || k.budget.bytes < 0 {
			t.Fatalf("%d listed, %d more, %d bytes left", len(e), more, k.budget.bytes)
		}
	})
}

// FuzzScanner: the address scanner never panics on any bytes, in one
// chunk or two.
func FuzzScanner(f *testing.F) {
	f.Add([]byte("https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyzABCDEF0123456789"), 10)
	f.Add([]byte("https://api.telegram.org/bot"+tok+"/sendDocument"), 30)
	f.Add(utf16le("http://panel.example.org/gate.php"), 3)
	f.Fuzz(func(t *testing.T, b []byte, cut int) {
		s := NewScanner()
		s.Feed(b)
		s.Found()
		if cut < 0 || cut > len(b) {
			cut = len(b) / 2
		}
		s = NewScanner()
		s.Feed(b[:cut])
		s.Feed(b[cut:])
		s.Break()
		s.Found()
	})
}
