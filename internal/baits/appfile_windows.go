package baits

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// appFS is newFS for an app's file: one an administrator made is taken too
// (a stealer run as administrator writes its file as Administrators', or as
// SYSTEM). It's still reached through no link and has no other name, so
// it's a file in the person's own folders all the same.
func appFS(u config.UserInfo) *bfs {
	f := newFS(u)
	for _, w := range []windows.WELL_KNOWN_SID_TYPE{windows.WinBuiltinAdministratorsSid, windows.WinLocalSystemSid} {
		if s, err := windows.CreateWellKnownSid(w); err == nil {
			f.owners = append(f.owners, s)
		}
	}
	return f
}

// ReadAppFile reads at most max bytes of file p, an app's file in the
// person u's folders (Discord's startup file, see package clientfix), the
// way bait files are read (see bfs): reached from their profile through no
// junction or link, theirs (or an administrator's: see appFS), with no
// other name. A bigger file gives its
// first max bytes' worth of nothing: an error.
func ReadAppFile(u config.UserInfo, p string, max int64) ([]byte, error) {
	b, size, err := appFS(u).readOwn(p, max)
	if err == nil && b == nil && size > max {
		return nil, ErrTooBig
	}
	return b, err
}

// RewriteAppFile replaces what file p holds with data, the same way. A file
// made read-only (Raid does that to the file it wrote, so it can't simply be
// written over) is made writable first.
func RewriteAppFile(u config.UserInfo, p string, data []byte) error {
	f := appFS(u)
	err := f.rewrite(p, data)
	if err != nil && f.notReadOnly(p) {
		err = f.rewrite(p, data)
	}
	return err
}

// notReadOnly takes the read-only attribute off file p (reached the same
// guarded way, with no other name); false if it wasn't read-only or that
// couldn't be done.
func (f *bfs) notReadOnly(p string) bool {
	h, _, err := f.open(p, windows.FILE_READ_ATTRIBUTES|windows.FILE_WRITE_ATTRIBUTES, windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	if !oneName(h) {
		return false
	}
	var bi fileBasicInfo
	if windows.GetFileInformationByHandleEx(h, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&bi)), uint32(unsafe.Sizeof(bi))) != nil ||
		bi.FileAttributes&windows.FILE_ATTRIBUTE_READONLY == 0 {
		return false
	}
	bi.FileAttributes &^= windows.FILE_ATTRIBUTE_READONLY
	if bi.FileAttributes == 0 {
		bi.FileAttributes = windows.FILE_ATTRIBUTE_NORMAL
	}
	bi.CreationTime, bi.LastAccessTime, bi.LastWriteTime, bi.ChangeTime = 0, 0, 0, 0 // (0: left as they are)
	return windows.SetFileInformationByHandle(h, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&bi)), uint32(unsafe.Sizeof(bi))) == nil
}

// AppFileChanged is when file p was last written (false: it can't be told
// the safe way).
func AppFileChanged(u config.UserInfo, p string) (time.Time, bool) {
	h, _, err := appFS(u).open(p, windows.FILE_READ_ATTRIBUTES, windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE)
	if err != nil {
		return time.Time{}, false
	}
	defer windows.CloseHandle(h)
	var fi windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &fi) != nil {
		return time.Time{}, false
	}
	return time.Unix(0, fi.LastWriteTime.Nanoseconds()), true
}
