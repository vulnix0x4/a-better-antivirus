package autopsy

// A zip's list of files (its central directory), read one entry at a time:
// archive/zip takes the whole list into memory before anything can be
// counted, and the program that made the zip decides how long the list is
// (a few hundred MB on disk is millions of entries, gigabytes once in
// memory). Where to find the list is worked out as archive/zip does, so the
// two read the same zips the same way.

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
)

const (
	zipEndLen      = 22 // end of central directory record, before its comment
	zip64LocLen    = 20
	zip64EndLen    = 56
	zipDirEntryLen = 46
)

var (
	errZipFormat = errors.New("not a zip archive ABA can read")
	errZipShort  = errors.New("its list of files ends before the number it gives")
)

// zipEntry is what's listed of one file in a zip.
type zipEntry struct {
	name  string
	size  uint64 // uncompressed
	crc   uint32
	isDir bool
}

// zipEntries calls fn for each entry of the zip r (size bytes long), in
// order, until the list ends or b runs out (b's error). Everything read
// counts against b, and so does each entry; memory doesn't grow with the
// number of entries.
func zipEntries(r io.ReaderAt, size int64, b *budget, fn func(e zipEntry)) error {
	start, end, records, err := zipDirectory(r, size, b)
	if err != nil {
		return err
	}
	br := bufio.NewReaderSize(b.reader(io.NewSectionReader(r, start, end-start)), 64<<10)
	for n := uint64(0); ; n++ {
		if err := b.entry(); err != nil {
			return err
		}
		e, err := readZipDirEntry(br)
		if err != nil {
			if b.out {
				return errSpent
			}
			// The list ends at the first thing that isn't an entry (as in
			// archive/zip, which doesn't trust the count either: it checks
			// only its last 16 bits, and so does this).
			if uint16(n) != uint16(records) {
				return errZipShort
			}
			return nil
		}
		fn(e)
	}
}

// zipDirectory finds where a zip's central directory starts, where it can
// end at the latest (where the record saying where it is starts), and how
// many entries it says it holds.
func zipDirectory(r io.ReaderAt, size int64, b *budget) (start, end int64, records uint64, err error) {
	// The end record is in the last 1 KB, or else the last 65 KB (it can
	// have a comment of up to 64 KB after it).
	var buf []byte
	var endAt int64 = -1
	for _, n := range []int64{1024, 65 * 1024} {
		if n > size {
			n = size
		}
		buf = make([]byte, n)
		if err := b.take(n); err != nil {
			return 0, 0, 0, err
		}
		if _, err := r.ReadAt(buf, size-n); err != nil && err != io.EOF {
			return 0, 0, 0, err
		}
		if p := zipEndIn(buf); p >= 0 {
			buf, endAt = buf[p:], size-n+int64(p)
			break
		}
		if n == size {
			break
		}
	}
	if endAt < 0 {
		return 0, 0, 0, errZipFormat
	}
	le := binary.LittleEndian
	records = uint64(le.Uint16(buf[10:]))
	dirSize := uint64(le.Uint32(buf[12:]))
	dirOffset := uint64(le.Uint32(buf[16:]))
	if records == 0xffff || dirSize == 0xffffffff || dirOffset == 0xffffffff {
		// Zip64: the real numbers are in another record, found through a
		// locator just before this one.
		if endAt >= zip64LocLen {
			loc := make([]byte, zip64LocLen)
			if err := b.take(zip64LocLen); err != nil {
				return 0, 0, 0, err
			}
			if _, err := r.ReadAt(loc, endAt-zip64LocLen); err != nil {
				return 0, 0, 0, err
			}
			if le.Uint32(loc) == 0x07064b50 && le.Uint32(loc[4:]) == 0 && le.Uint32(loc[16:]) == 1 {
				at := le.Uint64(loc[8:])
				if at > 1<<62 {
					return 0, 0, 0, errZipFormat
				}
				rec := make([]byte, zip64EndLen)
				if err := b.take(zip64EndLen); err != nil {
					return 0, 0, 0, err
				}
				if _, err := r.ReadAt(rec, int64(at)); err != nil {
					return 0, 0, 0, err
				}
				if le.Uint32(rec) != 0x06064b50 {
					return 0, 0, 0, errZipFormat
				}
				endAt = int64(at)
				records, dirSize, dirOffset = le.Uint64(rec[32:]), le.Uint64(rec[40:]), le.Uint64(rec[48:])
			}
		}
	}
	if dirSize > 1<<62 || dirOffset > 1<<62 {
		return 0, 0, 0, errZipFormat
	}
	base := endAt - int64(dirSize) - int64(dirOffset)
	start = base + int64(dirOffset)
	if start < 0 || start >= size {
		return 0, 0, 0, errZipFormat
	}
	if base > 0 && int64(dirOffset) < size {
		// The record says data was put before the zip (a self-extracting
		// one), but the list is where it would be without: take that.
		if _, err := readZipDirEntry(b.reader(io.NewSectionReader(r, int64(dirOffset), size-int64(dirOffset)))); err == nil {
			start = int64(dirOffset)
		}
	}
	// (archive/zip reads on to the end of the file; the list can't go on
	// past the record that says where it is, except in a zip made to
	// differ.)
	end = endAt
	if end < start {
		end = size
	}
	return start, end, records, nil
}

// zipEndIn is where in b the end of central directory record is (-1: not
// there), looking from the end.
func zipEndIn(b []byte) int {
	for i := len(b) - zipEndLen; i >= 0; i-- {
		if b[i] == 'P' && b[i+1] == 'K' && b[i+2] == 0x05 && b[i+3] == 0x06 {
			if n := int(binary.LittleEndian.Uint16(b[i+zipEndLen-2:])); n+zipEndLen+i > len(b) {
				return -1 // (its comment runs past the end)
			}
			return i
		}
	}
	return -1
}

// readZipDirEntry reads one entry of a zip's central directory (an error:
// none there).
func readZipDirEntry(r io.Reader) (zipEntry, error) {
	var h [zipDirEntryLen]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return zipEntry{}, err
	}
	le := binary.LittleEndian
	if le.Uint32(h[:]) != 0x02014b50 {
		return zipEntry{}, errZipFormat
	}
	creator := le.Uint16(h[4:]) >> 8
	crc := le.Uint32(h[16:])
	csize, usize := le.Uint32(h[20:]), le.Uint32(h[24:])
	nameLen, extraLen, commentLen := int(le.Uint16(h[28:])), int(le.Uint16(h[30:])), int(le.Uint16(h[32:]))
	attrs := le.Uint32(h[38:])
	offset := uint64(le.Uint32(h[42:]))
	rest := make([]byte, nameLen+extraLen+commentLen) // (at most 192 KB)
	if _, err := io.ReadFull(r, rest); err != nil {
		return zipEntry{}, err
	}
	e := zipEntry{name: string(rest[:nameLen]), size: uint64(usize), crc: crc}
	// The zip64 field holds the sizes and offset too big for their places.
	extra := rest[nameLen : nameLen+extraLen]
	for len(extra) >= 4 {
		tag, n := le.Uint16(extra), int(le.Uint16(extra[2:]))
		extra = extra[4:]
		if len(extra) < n {
			break
		}
		field := extra[:n]
		extra = extra[n:]
		if tag != 0x0001 {
			continue
		}
		next := func() (uint64, bool) {
			if len(field) < 8 {
				return 0, false
			}
			v := le.Uint64(field)
			field = field[8:]
			return v, true
		}
		var ok bool
		if usize == 0xffffffff {
			if e.size, ok = next(); !ok {
				return zipEntry{}, errZipFormat
			}
		}
		if csize == 0xffffffff {
			if _, ok = next(); !ok {
				return zipEntry{}, errZipFormat
			}
		}
		if offset == 0xffffffff {
			if offset, ok = next(); !ok {
				return zipEntry{}, errZipFormat
			}
		}
	}
	// A folder: by its name, or the attributes of the system it was made on
	// (archive/zip's FileHeader.Mode).
	switch creator {
	case 3, 19: // Unix, macOS
		e.isDir = attrs>>16&0xf000 == 0x4000
	case 0, 11, 14: // FAT, NTFS, VFAT
		e.isDir = attrs&0x10 != 0
	}
	e.isDir = e.isDir || len(e.name) > 0 && e.name[len(e.name)-1] == '/'
	return e, nil
}
