//go:build !windows

package engine

import (
	"io"
	"os"
	"runtime"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

// npmrcNoToken reports whether the .npmrc read as oa certainly held no
// credential then. What it holds is never logged or kept. Only the very file
// that was read, still under its own name: another may be there by now, and the
// one read, with the token, moved elsewhere.
func npmrcNoToken(oa *detect.Access) bool {
	if oa.Real == nil || oa.Real.As != "" {
		return false
	}
	fd, err := unix.Open(oa.Path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	f := os.NewFile(uintptr(fd), oa.Path)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || !npmrcUntouched(&st, oa) {
		return false
	}
	b, err := io.ReadAll(io.LimitReader(f, npmrcMost+1))
	if err != nil || !npmrcPlain(b) {
		return false
	}
	// (Again, for a change made while it was read here.)
	return unix.Fstat(fd, &st) == nil && npmrcUntouched(&st, oa)
}

// npmrcSame reports whether the file read as oa is still at its path, untouched
// since well before the read.
func npmrcSame(oa *detect.Access) bool {
	var st unix.Stat_t
	return unix.Lstat(oa.Path, &st) == nil && npmrcUntouched(&st, oa)
}

// npmrcUntouched reports whether st is the ordinary file read as oa, left alone
// since well before then: by its change time, which its owner can't set back
// as they can the modified time.
func npmrcUntouched(st *unix.Stat_t, oa *detect.Access) bool {
	dev := uint64(st.Dev)
	if runtime.GOOS == "darwin" {
		dev = uint64(uint32(st.Dev)) // (a signed 32-bit number there: kept as its 32 bits)
	}
	return st.Mode&unix.S_IFMT == unix.S_IFREG && st.Size <= npmrcMost &&
		oa.Real.FileIno != 0 && st.Ino == oa.Real.FileIno && dev == oa.Real.FileDev &&
		!oa.Time.IsZero() && time.Unix(st.Ctim.Unix()).Before(oa.Time.Add(-npmrcSettled))
}
