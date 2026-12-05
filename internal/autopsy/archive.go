package autopsy

// What's inside an archive a stealer made: stealers zip up what they
// collected before they upload it, so the list of names in it is the list of
// what it took (or was about to). Each name is checked against the baits and
// the real stores: by its contents where the archive says what they are
// (a zip keeps a checksum of every file), by its name otherwise.

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
)

// maxEntries is how many names of one archive are listed.
const maxEntries = 500

// listLimits bound what one autopsy reads of the files the caught program
// left, to list its archives and compare files by their contents, all
// together: an archive can be made to cost whatever its maker wants (a
// .tar.gz that inflates to terabytes, a zip or tar of millions of empty
// files), and the report, and `aba kill` after it, wait for the autopsy.
// What's past them isn't listed, and the report says so.
var listLimits = struct {
	bytes   int64 // read from disk or inflated, data skipped over included
	entries int   // archive entries looked at
	time    time.Duration
}{2 << 30, 100000, 30 * time.Second}

// budget is what's left of listLimits in one autopsy.
type budget struct {
	bytes   int64
	entries int
	until   time.Time // (set at the first use)
	out     bool      // it ran out
}

func newBudget() *budget { return &budget{bytes: listLimits.bytes, entries: listLimits.entries} }

// errSpent: the budget ran out.
var errSpent = spentError{}

type spentError struct{}

func (spentError) Error() string {
	return fmt.Sprintf("ABA goes through at most %d GB, %d archive entries and %d seconds' worth of what a program left, in all",
		listLimits.bytes>>30, listLimits.entries, int(listLimits.time/time.Second))
}

// ok says whether there's any left (errSpent if not).
func (b *budget) ok() error {
	if b.until.IsZero() {
		b.until = time.Now().Add(listLimits.time)
	}
	if !b.out && (b.bytes <= 0 || b.entries <= 0 || !time.Now().Before(b.until)) {
		b.out = true
	}
	if b.out {
		return errSpent
	}
	return nil
}

// entry takes one archive entry.
func (b *budget) entry() error {
	if err := b.ok(); err != nil {
		return err
	}
	b.entries--
	return nil
}

// take takes n bytes that are about to be read, all or none.
func (b *budget) take(n int64) error {
	if err := b.ok(); err != nil {
		return err
	}
	if n > b.bytes {
		b.out = true
		return errSpent
	}
	b.bytes -= n
	return nil
}

// reader is r, each read taken from b.
func (b *budget) reader(r io.Reader) io.Reader { return &budgetReader{r, b} }

type budgetReader struct {
	r io.Reader
	b *budget
}

func (br *budgetReader) Read(p []byte) (int, error) {
	if err := br.b.ok(); err != nil {
		return 0, err
	}
	if int64(len(p)) > br.b.bytes {
		p = p[:br.b.bytes]
	}
	n, err := br.r.Read(p)
	br.b.bytes -= int64(n)
	return n, err
}

// crcOf checksums what r reads (at most 1 GB), within b.
func crcOf(r io.Reader, b *budget) (uint32, bool) {
	h := crc32.NewIEEE()
	if _, err := io.Copy(h, b.reader(io.LimitReader(r, 1<<30))); err != nil {
		return 0, false
	}
	return h.Sum32(), true
}

// archiveKind says what kind of archive a file is, from its first bytes
// ("" if none ABA can read; "7z" and "rar" are recognised but not read).
func archiveKind(p string) string {
	f, err := baits.OpenCaughtFile(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	head := make([]byte, 512)
	n, _ := io.ReadFull(f, head)
	head = head[:n]
	switch {
	case bytes.HasPrefix(head, []byte("PK\x03\x04")) || bytes.HasPrefix(head, []byte("PK\x05\x06")):
		return "zip"
	case bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
		return "tar.gz"
	case bytes.HasPrefix(head, []byte("7z\xbc\xaf\x27\x1c")):
		return "7z"
	case bytes.HasPrefix(head, []byte("Rar!\x1a\x07")):
		return "rar"
	case len(head) >= 262 && string(head[257:262]) == "ustar":
		return "tar"
	}
	return ""
}

// known is what an archive's entries (and loose staged files) are checked
// against: the baits and the real stores' files.
type known struct {
	noBaitReads bool // never checksum a bait (see Case.NoBaitReads)
	budget      *budget
	baits       []knownFile
	reals       []knownFile
	stores      []baits.Store
}

type knownFile struct {
	path, what string
	size       int64
	crc        uint32
	crcDone    bool
	crcOK      bool
}

func newKnown(baitFiles map[string]string, stores []baits.Store, realFiles map[string]string) *known {
	k := &known{stores: stores, budget: newBudget()}
	for p, name := range baitFiles {
		if fi, err := os.Stat(p); err == nil {
			k.baits = append(k.baits, knownFile{path: p, what: name, size: fi.Size()})
		}
	}
	for p, name := range realFiles {
		if fi, err := os.Stat(p); err == nil {
			k.reals = append(k.reals, knownFile{path: p, what: name, size: fi.Size()})
		}
	}
	return k
}

// crcOf reads a file to checksum it, at most once, within b (the program
// can have made a real store's file as big as it likes too). A real
// store's file is read only here, only to compare it with a copy found in
// what the program staged, and nothing of it is kept.
func (f *knownFile) crcOf(b *budget) (uint32, bool) {
	if f.crcDone {
		return f.crc, f.crcOK
	}
	f.crcDone = true
	f.crc, f.crcOK = fileCRC(f.path, b)
	return f.crc, f.crcOK
}

// tailMatch: name ends with the last two parts of p ("Default/Login Data"),
// or the last one when that's all name has.
func tailMatch(name, p string) bool {
	n := strings.Split(strings.Trim(strings.ReplaceAll(name, `\`, "/"), "/"), "/")
	q := strings.Split(filepath.ToSlash(p), "/")
	k := 2
	if len(n) < k {
		k = len(n)
	}
	if len(q) < k || k == 0 {
		return false
	}
	for i := 1; i <= k; i++ {
		// Archive names come from any system: compared without case.
		if !strings.EqualFold(n[len(n)-i], q[len(q)-i]) {
			return false
		}
	}
	return true
}

// Verdicts on a staged file or archive entry.
const (
	isBait     = "bait"
	isReal     = "real" // the same bytes as a real store's file now
	likeReal   = "like-real"
	likeBait   = "like-bait"
	notKnown   = ""
	realPrefix = "your real "
)

// classify says what a file named name (of size bytes, whose checksum crc
// gives if it can) is: a bait, a copy of a real store's file, or named like
// one.
func (k *known) classify(name string, size int64, crc func() (uint32, bool)) (verdict, what string) {
	if size == 0 {
		// Every empty file has the same (no) contents: matching an empty
		// bait or real file by them says nothing.
		crc = nil
	}
	sum, haveSum := uint32(0), false
	sumOnce := false
	getSum := func() (uint32, bool) {
		if !sumOnce {
			sumOnce = true
			if crc != nil {
				sum, haveSum = crc()
			}
		}
		return sum, haveSum
	}
	for i := range k.baits {
		b := &k.baits[i]
		if b.size != size || k.noBaitReads {
			continue
		}
		if s, ok := getSum(); ok {
			if bs, ok := b.crcOf(k.budget); ok && bs == s {
				return isBait, "a bait (" + b.what + "): fake, nothing lost"
			}
		}
	}
	for i := range k.reals {
		r := &k.reals[i]
		if r.size != size {
			continue
		}
		if s, ok := getSum(); ok {
			if rs, ok := r.crcOf(k.budget); ok && rs == s {
				return isReal, r.what + ": the same bytes as your real file " + r.path
			}
		}
	}
	for _, b := range k.baits {
		if tailMatch(name, b.path) {
			return likeBait, "named like a bait (" + b.what + ")"
		}
	}
	for _, r := range k.reals {
		if tailMatch(name, r.path) {
			return likeReal, "named like " + r.what + "'s file " + filepath.Base(r.path) + " (its contents don't match that file as it is now; it may have changed since)"
		}
	}
	for _, s := range k.stores {
		for _, f := range s.Files {
			if g := path.Base(f); !strings.ContainsAny(g, "*?[") && strings.EqualFold(path.Base(strings.ReplaceAll(name, `\`, "/")), g) {
				return likeReal, "named like a file of " + s.Name
			}
		}
	}
	return notKnown, ""
}

// listArchive lists what's in the archive at p (of kind), classifying each
// entry. More is how many weren't listed. Listing stops where k's budget
// runs out (errSpent).
func (k *known) listArchive(p, kind string) (entries []alerts.ArchiveEntry, more int, err error) {
	b := k.budget
	if err := b.ok(); err != nil {
		return nil, 0, err
	}
	add := func(name string, size int64, crc func() (uint32, bool)) {
		if len(entries) >= maxEntries {
			more++
			return
		}
		_, what := k.classify(name, size, crc)
		entries = append(entries, alerts.ArchiveEntry{Name: name, Size: size, What: what})
	}
	// The program's own file, opened the safe way (on Windows: no link, no
	// waiting on an oplock it holds).
	fh, err := baits.OpenCaughtFile(p)
	if err != nil {
		return nil, 0, err
	}
	defer fh.Close()
	switch kind {
	case "zip":
		fi, err := fh.Stat()
		if err != nil {
			return nil, 0, err
		}
		err = zipEntries(fh, fi.Size(), b, func(e zipEntry) {
			if e.isDir {
				return
			}
			size := int64(e.size)
			if size < 0 {
				size = -1 // (no file is that big: matches nothing)
			}
			add(e.name, size, func() (uint32, bool) { return e.crc, true })
		})
		return entries, more, err
	case "tar", "tar.gz":
		// Both what's read from disk and what it inflates to count: a
		// .tar.gz can inflate a thousand times, and a gzip of empty parts
		// inflates to nothing.
		var r io.Reader = bufio.NewReader(b.reader(fh))
		if kind == "tar.gz" {
			gz, err := gzip.NewReader(r)
			if err != nil {
				return nil, 0, err
			}
			defer gz.Close()
			r = b.reader(gz)
		}
		tr := tar.NewReader(r)
		for {
			if err := b.entry(); err != nil {
				return entries, more, err
			}
			h, err := tr.Next()
			if err == io.EOF {
				return entries, more, nil
			}
			if err != nil {
				if b.out {
					err = errSpent
				}
				return entries, more, err
			}
			if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA {
				continue
			}
			// A tar keeps no checksums: the entry is read (it's next in the
			// stream anyway) when its size is one worth comparing.
			size := h.Size
			add(h.Name, size, func() (uint32, bool) {
				if !k.sizeKnown(size) {
					return 0, false
				}
				return crcOf(tr, b)
			})
		}
	}
	return nil, 0, nil
}

func (k *known) sizeKnown(n int64) bool {
	for _, f := range k.baits {
		if f.size == n {
			return true
		}
	}
	for _, f := range k.reals {
		if f.size == n {
			return true
		}
	}
	return false
}

// fileCRC checksums a file (at most 1 GB of it), within b.
func fileCRC(p string, b *budget) (uint32, bool) {
	if b.ok() != nil {
		return 0, false
	}
	f, err := baits.OpenCaughtFile(p)
	if err != nil {
		return 0, false
	}
	defer f.Close()
	return crcOf(f, b)
}
