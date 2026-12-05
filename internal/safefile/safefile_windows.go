package safefile

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// split takes p apart into its drive's root ("C:\") and the rest
// ("Users\bob\x.dll"), when p is a plain path on a drive with nothing to
// fold away ("..", ".", "\\" twice). Anything else isn't looked at.
func split(p string) (root, rest string, ok bool) {
	if len(p) < 4 || p[1] != ':' || p[2] != '\\' || !(p[0] >= 'A' && p[0] <= 'Z' || p[0] >= 'a' && p[0] <= 'z') {
		return "", "", false
	}
	rest = p[3:]
	for _, part := range strings.Split(rest, `\`) {
		// (No ":" either: "x.exe:y" is a stream of x.exe, which shares its
		// identity: never taken for the file itself.)
		if part == "" || part == "." || part == ".." || strings.ContainsAny(part, "/*?\"<>|:") {
			return "", "", false
		}
	}
	return p[:3], rest, true
}

// rootOf opens a local drive's root folder (not a network drive's: the
// service's drive letters are the machine's own, but an administrator can
// map one).
func rootOf(root string) (windows.Handle, error) {
	r, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return 0, err
	}
	switch windows.GetDriveType(r) {
	case windows.DRIVE_FIXED, windows.DRIVE_REMOVABLE, windows.DRIVE_CDROM: // (a mounted ISO is a CD drive)
	default:
		return 0, errors.New("not a local drive")
	}
	return windows.CreateFile(r, windows.FILE_LIST_DIRECTORY|windows.FILE_TRAVERSE|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
}

// sqos: a pipe that got past everything else could only identify ABA, never
// act as it.
var sqos = windows.SECURITY_QUALITY_OF_SERVICE{
	Length:             uint32(unsafe.Sizeof(windows.SECURITY_QUALITY_OF_SERVICE{})),
	ImpersonationLevel: windows.SecurityIdentification,
}

// ntOpen opens name relative to dir (an empty name: dir itself again; a
// name starting with ":" a stream of it), following no link on the way,
// never waiting on an oplock.
func ntOpen(dir windows.Handle, name string, access uint32) (windows.Handle, error) {
	return ntOpenOpts(dir, name, access, windows.FILE_NON_DIRECTORY_FILE)
}

func ntOpenOpts(dir windows.Handle, name string, access, opts uint32) (windows.Handle, error) {
	return ntCreate(dir, name, access, opts|windows.FILE_OPEN_REPARSE_POINT, windows.OBJ_CASE_INSENSITIVE|windows.OBJ_DONT_REPARSE)
}

// ntCreate is NtCreateFile relative to dir with these options and object
// attributes (never waiting on an oplock, identification only for a pipe).
func ntCreate(dir windows.Handle, name string, access, opts, attrs uint32) (windows.Handle, error) {
	us, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	q := sqos
	oa := windows.OBJECT_ATTRIBUTES{
		Length:        uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory: dir,
		ObjectName:    us,
		Attributes:    attrs,
		SecurityQoS:   &q,
	}
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&h, access|windows.SYNCHRONIZE, &oa, &iosb, nil, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN,
		opts|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_COMPLETE_IF_OPLOCKED,
		0, 0)
	if errors.Is(err, windows.STATUS_OPLOCK_BREAK_IN_PROGRESS) {
		// Opened, but someone holds an oplock on it: reading would wait for
		// them, maybe forever (a frozen program never lets go).
		windows.CloseHandle(h)
		return 0, errHeld
	}
	if err != nil {
		return 0, err
	}
	return h, nil
}

var errHeld = errors.New("held under an oplock")

// zoneOf reads the download mark (the Zone.Identifier stream) of the file
// open as h, through h: never by name, never waiting on an oplock on the
// stream, at most 8 KB.
func zoneOf(h windows.Handle) []byte {
	zh, err := ntOpen(h, ":Zone.Identifier", windows.FILE_READ_DATA)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(zh)
	buf := make([]byte, 8<<10)
	var n uint32
	if windows.ReadFile(zh, buf, &n, nil) != nil && n == 0 {
		return nil
	}
	return buf[:n]
}

// open opens path for its attributes: the first step of a look. filtered:
// the file is a reparse point that isn't a link (WOF, dedup): read it
// through its filter (readHandle).
func open(path string) (h windows.Handle, fi windows.ByHandleFileInformation, skip string, missing bool) {
	h, fi, skip, missing, _ = openF(path)
	return
}

func openF(path string) (h windows.Handle, fi windows.ByHandleFileInformation, skip string, missing, filtered bool) {
	return openFor(path, false)
}

// openFor is openF; attrsOnly: only the file's attributes will be asked
// for, so a cloud file that isn't on this PC is fine (asking for its
// attributes doesn't download it). A cloud file that is on this PC (an
// in-sync OneDrive file) is read like any (see contents).
func openFor(path string, attrsOnly bool) (h windows.Handle, fi windows.ByHandleFileInformation, skip string, missing, filtered bool) {
	root, rest, ok := split(path)
	if !ok {
		if len(path) > 3 && path[1] == ':' && strings.Contains(path[2:], ":") {
			return 0, fi, SkipStream, false, false
		}
		return 0, fi, NotLocalWord(path), false, false
	}
	r, err := rootOf(root)
	if err != nil {
		return 0, fi, SkipNoDrive, false, false
	}
	defer windows.CloseHandle(r)
	h, err = ntOpen(r, rest, windows.FILE_READ_ATTRIBUTES)
	if errors.Is(err, windows.STATUS_REPARSE_POINT_ENCOUNTERED) {
		// Cloud folders (OneDrive's Desktop and Documents) are reparse
		// points that lead nowhere else: the path is opened again one
		// part at a time, each relative to the last, letting those
		// through and nothing else.
		var skip string
		if h, skip, err = walkOpen(r, rest, windows.FILE_NON_DIRECTORY_FILE); skip != "" {
			return 0, fi, skip, false, false
		}
	}
	switch {
	case errors.Is(err, windows.STATUS_INVALID_PARAMETER):
		// A Windows from before OBJ_DONT_REPARSE: no safe way to look.
		return 0, fi, SkipOldWin, false, false
	case errors.Is(err, errHeld):
		return 0, fi, SkipHeld, false, false
	case errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND), errors.Is(err, windows.STATUS_OBJECT_PATH_NOT_FOUND):
		return 0, fi, "", true, false
	case errors.Is(err, windows.STATUS_FILE_IS_A_DIRECTORY):
		return 0, fi, SkipNotFile, false, false
	case err != nil:
		return 0, fi, SkipFailed, false, false
	}
	t, _ := windows.GetFileType(h)
	if t != windows.FILE_TYPE_DISK || windows.GetFileInformationByHandle(h, &fi) != nil {
		windows.CloseHandle(h)
		return 0, fi, SkipNotFile, false, false
	}
	tag := uint32(0)
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		tag = tagOf(h)
	}
	skip, filtered = contents(fi.FileAttributes, tag)
	switch {
	case skip == SkipCloud && attrsOnly:
		return h, fi, "", false, false
	case skip != "":
		windows.CloseHandle(h)
		return 0, fi, skip, false, false
	}
	return h, fi, "", false, filtered
}

// readHandle opens the file open as h again, for reading, through no name
// (it can't have been swapped). A filtered file (WOF, dedup) is opened
// without "open the reparse point itself", so its filter serves the real
// contents; then the file opened must still be the same one (its ID).
func readHandle(h windows.Handle, fi windows.ByHandleFileInformation, filtered bool) (windows.Handle, error) {
	if !filtered {
		return ntOpen(h, "", windows.FILE_READ_DATA|windows.FILE_READ_ATTRIBUTES)
	}
	rh, err := ntCreate(h, "", windows.FILE_READ_DATA|windows.FILE_READ_ATTRIBUTES, windows.FILE_NON_DIRECTORY_FILE, windows.OBJ_CASE_INSENSITIVE)
	if errors.Is(err, windows.STATUS_OPLOCK_BREAK_IN_PROGRESS) {
		windows.CloseHandle(rh)
		return 0, errHeld
	}
	if err != nil {
		return 0, err
	}
	var now windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(rh, &now) != nil || idOfHandle(rh, now) != idOfHandle(h, fi) {
		windows.CloseHandle(rh)
		return 0, errNotSame
	}
	return rh, nil
}

var errNotSame = errors.New("not the same file")

// walkOpen opens rest under root one part at a time, each relative to the
// one before, following nothing: a part that's a link (a junction, a
// symbolic link, a mount point: a name-surrogate reparse point) stops it
// (skip says so); cloud folders and filtered files (WOF) don't. err is the
// last open's; last are the last part's open options (a file's or a
// folder's).
func walkOpen(root windows.Handle, rest string, last uint32) (h windows.Handle, skip string, err error) {
	parts := strings.Split(rest, `\`)
	cur := root
	for i, part := range parts {
		opts := uint32(0)
		if i == len(parts)-1 {
			opts = last
		}
		next, err := ntOpenOpts(cur, part, windows.FILE_READ_ATTRIBUTES, opts)
		if cur != root {
			windows.CloseHandle(cur)
		}
		if err != nil {
			return 0, "", err
		}
		if tag := tagOf(next); tag != 0 && !placeholderTag(tag) && linkTag(tag) {
			windows.CloseHandle(next)
			return 0, SkipLink, nil
		}
		cur = next
	}
	return cur, "", nil
}

// tagOf is the reparse tag of the file open as h (0: none).
func tagOf(h windows.Handle) uint32 {
	var info struct{ Attributes, Tag uint32 }
	if windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))) != nil {
		return 0
	}
	if info.Attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
		return 0
	}
	return info.Tag
}

func idOf(fi windows.ByHandleFileInformation) string {
	const hexd = "0123456789abcdef"
	b := make([]byte, 0, 24)
	for _, v := range []uint32{fi.VolumeSerialNumber, fi.FileIndexHigh, fi.FileIndexLow} {
		for sh := 28; sh >= 0; sh -= 4 {
			b = append(b, hexd[(v>>uint(sh))&0xf])
		}
	}
	return string(b)
}

// idOfHandle is idOf, with the full 128-bit file ID where the 64-bit index
// isn't all of it (ReFS, a Dev Drive): then the rest is added after a "-".
// (On NTFS the high half is zero, so the ID is the same as idOf's and
// paths.FileID's.)
func idOfHandle(h windows.Handle, fi windows.ByHandleFileInformation) string {
	id := idOf(fi)
	var info struct {
		Volume uint64
		ID     [16]byte
	}
	if windows.GetFileInformationByHandleEx(h, windows.FileIdInfo, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))) != nil {
		return id
	}
	high := info.ID[8:]
	for _, c := range high {
		if c != 0 {
			const hexd = "0123456789abcdef"
			b := []byte(id + "-")
			for i := len(high) - 1; i >= 0; i-- {
				b = append(b, hexd[high[i]>>4], hexd[high[i]&0xf])
			}
			return string(b)
		}
	}
	return id
}

// Probe reports whether path is a plain file on a local drive (asking for
// its attributes only). skip says why ABA couldn't tell (a link in the
// way, a cloud file, another program holding it): a search for a file
// should stop there rather than try the next folder.
func Probe(path string) (found bool, skip string) {
	h, _, skip, _ := open(path)
	if h == 0 {
		if skip == SkipRemote || skip == SkipNoDrive || skip == SkipNotFile {
			skip = "" // simply not a file here
		}
		return false, skip
	}
	windows.CloseHandle(h)
	return true, ""
}

// ID is the file ID (paths.FileID's form) of the plain file at path,
// reached without following any link ("" with ok false otherwise).
func ID(path string) (string, bool) {
	h, fi, _, _, _ := openFor(path, true)
	if h == 0 {
		return "", false
	}
	defer windows.CloseHandle(h)
	return idOfHandle(h, fi), true
}

// BaitID is the identity of one of ABA's baits at path (attributes only).
// Unlike ID it goes through links in the folders on the way, as long as
// they lead to another folder on a local drive (a profile or a Chrome
// "User Data" folder moved by a junction), checking each such link's
// target the same way; a link to anywhere else (another computer, a
// device) or a link at the bait itself (it says nothing about the bait)
// gives no identity.
func BaitID(path string) (string, bool) {
	h, ok := openLocal(path, false, 0)
	if !ok {
		return "", false
	}
	defer windows.CloseHandle(h)
	var fi windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &fi) != nil {
		return "", false
	}
	return idOfHandle(h, fi), true
}

// Attrs is what a file's attributes say (opened as BaitID opens it): its
// identity, size, last write and creation times.
type Attrs struct {
	ID               string
	Size             int64
	Written, Created time.Time
}

// FileAttrs is the Attrs of the plain file at path, reached as BaitID
// reaches it (attributes only: no oplock is broken or waited on).
func FileAttrs(path string) (Attrs, bool) {
	h, ok := openLocal(path, false, 0)
	if !ok {
		return Attrs{}, false
	}
	defer windows.CloseHandle(h)
	var fi windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &fi) != nil {
		return Attrs{}, false
	}
	return Attrs{ID: idOfHandle(h, fi), Size: int64(fi.FileSizeHigh)<<32 | int64(fi.FileSizeLow),
		Written: time.Unix(0, fi.LastWriteTime.Nanoseconds()), Created: time.Unix(0, fi.CreationTime.Nanoseconds())}, true
}

// DirCreated is when the folder at path was made, reached as BaitID
// reaches a file (never a link in its own place).
func DirCreated(path string) (time.Time, bool) {
	h, ok := openLocal(path, true, 0)
	if !ok {
		return time.Time{}, false
	}
	defer windows.CloseHandle(h)
	var fi windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &fi) != nil {
		return time.Time{}, false
	}
	return time.Unix(0, fi.CreationTime.Nanoseconds()), true
}

// openLocal opens path for its attributes (dir: a folder, else a plain
// file), through links in the folders on the way that lead to another
// local folder (each checked the same way), never a link at path itself.
func openLocal(path string, dir bool, depth int) (windows.Handle, bool) {
	root, rest, ok := split(path)
	if !ok || depth > 8 {
		return 0, false
	}
	r, err := rootOf(root)
	if err != nil {
		return 0, false
	}
	defer windows.CloseHandle(r)
	parts := strings.Split(rest, `\`)
	cur := r
	closeCur := func() {
		if cur != r {
			windows.CloseHandle(cur)
		}
		cur = r
	}
	for i, part := range parts {
		last := i == len(parts)-1
		opts := uint32(windows.FILE_DIRECTORY_FILE)
		if last && !dir {
			opts = windows.FILE_NON_DIRECTORY_FILE
		}
		next, err := ntOpenOpts(cur, part, windows.FILE_READ_ATTRIBUTES, opts)
		closeCur()
		if err != nil {
			return 0, false
		}
		cur = next
		tag := tagOf(cur)
		if tag == 0 || placeholderTag(tag) || !linkTag(tag) {
			continue
		}
		if last {
			closeCur()
			return 0, false // (a link in its own place)
		}
		target, ok := localLinkTarget(cur, root+strings.Join(parts[:i], `\`))
		closeCur()
		if !ok {
			return 0, false
		}
		return openLocal(target+`\`+strings.Join(parts[i+1:], `\`), dir, depth+1)
	}
	if t, _ := windows.GetFileType(cur); t != windows.FILE_TYPE_DISK {
		closeCur()
		return 0, false
	}
	h := cur
	cur = r // (kept open: the caller closes it)
	return h, true
}

// localLinkTarget is where the junction or symbolic link open as h leads,
// as a plain path on a drive letter (parent: the folder it's in, for a
// relative symbolic link); ok false for anywhere else.
func localLinkTarget(h windows.Handle, parent string) (string, bool) {
	const fsctlGetReparsePoint = 0x000900A8
	buf := make([]byte, 16*1024)
	var n uint32
	if windows.DeviceIoControl(h, fsctlGetReparsePoint, nil, 0, &buf[0], uint32(len(buf)), &n, nil) != nil || n < 20 {
		return "", false
	}
	tag := binary.LittleEndian.Uint32(buf[0:])
	subOff, subLen := int(binary.LittleEndian.Uint16(buf[8:])), int(binary.LittleEndian.Uint16(buf[10:]))
	pathBuf := 16
	relative := false
	switch tag {
	case 0xA0000003: // junction (mount point)
	case 0xA000000C: // symbolic link: Flags first
		pathBuf = 20
		relative = binary.LittleEndian.Uint32(buf[16:])&1 != 0
	default:
		return "", false
	}
	if pathBuf+subOff+subLen > int(n) || subLen%2 != 0 {
		return "", false
	}
	u := make([]uint16, subLen/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(buf[pathBuf+subOff+2*i:])
	}
	t := windows.UTF16ToString(u)
	switch {
	case relative:
		t = filepath.Clean(parent + `\` + t)
	case strings.HasPrefix(t, `\??\`) && len(t) >= 7 && t[5] == ':' && t[6] == '\\':
		t = t[4:]
	default:
		return "", false // (a volume GUID, another computer, a device)
	}
	t = strings.TrimRight(t, `\`)
	if _, _, ok := split(t + `\x`); !ok {
		return "", false
	}
	return t, true
}

// Look fingerprints path and checks its signature, safely (see the package
// comment).
func Look(path string, o Options) Facts {
	h, fi, skip, missing, filtered := openF(path)
	if h == 0 {
		return Facts{Skip: skip, Missing: missing}
	}
	defer windows.CloseHandle(h)
	f := Facts{ID: idOfHandle(h, fi), Size: int64(fi.FileSizeHigh)<<32 | int64(fi.FileSizeLow), Changed: changeTime(h, fi), USN: usnOf(h)}
	if o.Bait != nil {
		if b := o.Bait(f.ID); b != "" {
			f.Bait = b // never read
			return f
		}
	}
	f.Zone = zoneOf(h)
	if o.ZoneOnly {
		return f
	}
	if !o.NoHash && o.MaxHash > 0 && f.Size > o.MaxHash {
		f.Skip = SkipBig
		return f
	}
	// The same file again, for reading: no name involved, so it can't have
	// been swapped meanwhile.
	rh, err := readHandle(h, fi, filtered)
	switch {
	case errors.Is(err, errNotSame):
		f.Skip = SkipLink
		return f
	case errors.Is(err, errHeld):
		f.Skip = SkipHeld
		return f
	case err != nil:
		f.Skip = SkipFailed
		return f
	}
	defer windows.CloseHandle(rh)
	if o.NoHash {
		if !o.NoSignature {
			sig := provenance.VerifyHandle(path, rh, f.Size)
			f.Signature = &sig
		}
		return f
	}
	sum := sha256.New()
	buf := make([]byte, 1<<20)
	var total int64
	for {
		if !o.Deadline.IsZero() && time.Now().After(o.Deadline) {
			f.Skip = SkipSlow
			return f
		}
		var n uint32
		err := windows.ReadFile(rh, buf, &n, nil)
		if n > 0 {
			sum.Write(buf[:n])
			total += int64(n)
		}
		if err != nil && err != windows.ERROR_HANDLE_EOF {
			f.Skip = SkipFailed
			return f
		}
		if n == 0 || err == windows.ERROR_HANDLE_EOF {
			break
		}
		if o.MaxHash > 0 && total > o.MaxHash {
			f.Skip = SkipBig // grew meanwhile
			return f
		}
	}
	f.SHA256 = hex.EncodeToString(sum.Sum(nil))
	// (Windows' checkers read through the handle, scripts' too: see
	// TestVerifyHandleByName.)
	if _, err := windows.Seek(rh, 0, 0); err == nil && !o.NoSignature {
		sig := provenance.VerifyHandle(path, rh, f.Size)
		f.Signature = &sig
	}
	return f
}

// Stat is a file's Stamp (for keeping what's found about it), reached
// without following a link (attributes only); skip says why not.
func Stat(path string) (st Stamp, skip string) {
	h, fi, skip, missing, _ := openFor(path, true)
	if h == 0 {
		if missing && skip == "" {
			skip = SkipGone
		}
		return Stamp{}, skip
	}
	defer windows.CloseHandle(h)
	return Stamp{ID: idOfHandle(h, fi), Size: int64(fi.FileSizeHigh)<<32 | int64(fi.FileSizeLow), Changed: changeTime(h, fi), USN: usnOf(h)}, ""
}

// usnOf is the update sequence number of the file open as h
// (FSCTL_READ_FILE_USN_DATA; 0: none, the drive keeps no change journal).
func usnOf(h windows.Handle) int64 {
	const fsctlReadFileUsnData = 0x000900eb
	in := [2]uint16{2, 3} // READ_FILE_USN_DATA: USN_RECORD_V2 or V3
	var out [1024]byte    // a record and a name of at most 255 characters
	var n uint32
	if windows.DeviceIoControl(h, fsctlReadFileUsnData, (*byte)(unsafe.Pointer(&in[0])), 4, &out[0], uint32(len(out)), &n, nil) != nil || n < 32 {
		return 0
	}
	switch binary.LittleEndian.Uint16(out[4:]) {
	case 2: // 64-bit file references
		return int64(binary.LittleEndian.Uint64(out[24:]))
	case 3: // 128-bit ones
		if n >= 48 {
			return int64(binary.LittleEndian.Uint64(out[40:]))
		}
	}
	return 0
}

// changeTime is when the file last changed in any way (FILE_BASIC_INFO's
// ChangeTime). Its owner can set it back (SetFileInformationByHandle), so
// it's never enough on its own to tell a file hasn't changed: Stamp has
// the change journal's USN for that.
func changeTime(h windows.Handle, fi windows.ByHandleFileInformation) int64 {
	var b struct {
		Creation, LastAccess, LastWrite, Change int64
		Attributes                              uint32
		_                                       uint32
	}
	if windows.GetFileInformationByHandleEx(h, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&b)), uint32(unsafe.Sizeof(b))) != nil {
		return int64(fi.LastWriteTime.HighDateTime)<<32 | int64(fi.LastWriteTime.LowDateTime)
	}
	return b.Change
}

// OpenRead opens the plain file at path for reading the way Look does: a
// local drive only, no link followed, never waiting on someone's oplock.
// The file returned reads through that one handle.
func OpenRead(path string) (*os.File, error) {
	h, _, skip, missing := open(path)
	if h == 0 {
		if missing {
			return nil, &os.PathError{Op: "open", Path: path, Err: os.ErrNotExist}
		}
		return nil, &os.PathError{Op: "open", Path: path, Err: errors.New(skip)}
	}
	defer windows.CloseHandle(h)
	rh, err := ntOpen(h, "", windows.FILE_READ_DATA|windows.FILE_READ_ATTRIBUTES)
	switch {
	case errors.Is(err, errHeld):
		return nil, &os.PathError{Op: "open", Path: path, Err: errors.New(SkipHeld)}
	case err != nil:
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(rh), path), nil
}

// OpenDir opens the folder at path to list it, the way OpenRead opens a
// file: a local drive only, no link followed (cloud folders are let
// through, as Look lets them), never waiting on someone's oplock. A program
// can hold an oplock on a folder too (read-handle, with delete access): a
// plain open that doesn't share delete (Go's os.Open) waits for it to let
// go, which a frozen program never does.
func OpenDir(path string) (*os.File, error) {
	root, rest, ok := split(path)
	if !ok {
		return nil, &os.PathError{Op: "open", Path: path, Err: errors.New(NotLocalWord(path))}
	}
	r, err := rootOf(root)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: errors.New(SkipNoDrive)}
	}
	defer windows.CloseHandle(r)
	h, err := ntOpenOpts(r, rest, windows.FILE_READ_ATTRIBUTES, windows.FILE_DIRECTORY_FILE)
	if errors.Is(err, windows.STATUS_REPARSE_POINT_ENCOUNTERED) {
		var skip string
		if h, skip, err = walkOpen(r, rest, windows.FILE_DIRECTORY_FILE); skip != "" {
			return nil, &os.PathError{Op: "open", Path: path, Err: errors.New(skip)}
		}
	}
	return listable(h, path, err)
}

// OpenDirAt opens the folder name in the folder open as dir (see OpenDir),
// to list it: by that handle, so nothing on the way can have been swapped
// for a link since dir was opened.
func OpenDirAt(dir *os.File, name string) (*os.File, error) {
	p := filepath.Join(dir.Name(), name)
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `\/:`) {
		return nil, &os.PathError{Op: "open", Path: p, Err: os.ErrInvalid}
	}
	h, err := ntOpenOpts(windows.Handle(dir.Fd()), name, windows.FILE_READ_ATTRIBUTES, windows.FILE_DIRECTORY_FILE)
	return listable(h, p, err)
}

// listable checks that h (the folder at path, opened for its attributes,
// as err says) is no link, and opens it again through h to list it.
func listable(h windows.Handle, path string, err error) (*os.File, error) {
	fail := func(why string) (*os.File, error) {
		return nil, &os.PathError{Op: "open", Path: path, Err: errors.New(why)}
	}
	switch {
	case errors.Is(err, errHeld):
		return fail(SkipHeld)
	case errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND), errors.Is(err, windows.STATUS_OBJECT_PATH_NOT_FOUND):
		return nil, &os.PathError{Op: "open", Path: path, Err: os.ErrNotExist}
	case errors.Is(err, windows.STATUS_REPARSE_POINT_ENCOUNTERED):
		return fail(SkipLink)
	case err != nil:
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	defer windows.CloseHandle(h)
	if tag := tagOf(h); tag != 0 && !placeholderTag(tag) && linkTag(tag) {
		return fail(SkipLink)
	}
	if t, _ := windows.GetFileType(h); t != windows.FILE_TYPE_DISK {
		return fail(SkipNotFile)
	}
	lh, err := ntOpenOpts(h, "", windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES, windows.FILE_DIRECTORY_FILE)
	switch {
	case errors.Is(err, errHeld):
		return fail(SkipHeld)
	case err != nil:
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(lh), path), nil
}

// FinalPath is the kernel's name for the plain file at path
// (\Device\HarddiskVolume3\…), reached the safe way: a local drive only,
// no link followed, attributes only (nothing read, no oplock broken).
func FinalPath(path string) (string, error) {
	h, fi, skip, missing, _ := openFor(path, true)
	_ = fi
	if h == 0 {
		if missing {
			return "", &os.PathError{Op: "open", Path: path, Err: os.ErrNotExist}
		}
		return "", &os.PathError{Op: "open", Path: path, Err: errors.New(skip)}
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 512)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0x2) // VOLUME_NAME_NT
		if err != nil {
			return "", err
		}
		if int(n) < len(buf) {
			return windows.UTF16ToString(buf[:n]), nil
		}
		buf = make([]uint16, n+1)
	}
}

// Own is Look for one of ABA's own installed programs, by the plain route
// (links followed: Program Files moved to another drive by a junction is
// still where an administrator put ABA): its identity, size and
// fingerprint. Never for a file a caught program could have chosen.
func Own(path string) Facts {
	f, err := os.Open(path)
	if err != nil {
		return Facts{Skip: SkipFailed, Missing: errors.Is(err, os.ErrNotExist)}
	}
	defer f.Close()
	h := windows.Handle(f.Fd())
	var fi windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &fi) != nil {
		return Facts{Skip: SkipFailed}
	}
	out := Facts{ID: idOfHandle(h, fi), Size: int64(fi.FileSizeHigh)<<32 | int64(fi.FileSizeLow), Changed: changeTime(h, fi), USN: usnOf(h)}
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		out.Skip = SkipFailed
		return out
	}
	out.SHA256 = hex.EncodeToString(sum.Sum(nil))
	return out
}

// EmbeddedSignature reports whether the program or DLL at path carries a
// signature of its own, from its headers alone, read the safe way: a
// certificate table that's plausible (inside the file, ending where it ends
// or at most certSlack before, a WIN_CERTIFICATE of revision 2 holding
// PKCS#7 signed data), not
// just a number in its security directory, which anyone can write. Whether
// that signature checks out is for its check. size is the file's size;
// skip says why it couldn't be read. Without one, only a Windows catalog
// can vouch for it.
func EmbeddedSignature(path string) (signed bool, size int64, skip string) {
	signed, size, skip = embeddedSignature(path)
	return
}

// certSlack: how much a signed file may carry after its certificate table.
const certSlack = 8 << 10

func embeddedSignature(path string) (signed bool, size int64, skip string) {
	h, fi, skip, missing, filtered := openF(path)
	if h == 0 {
		if missing {
			return false, 0, SkipGone
		}
		return false, 0, skip
	}
	defer windows.CloseHandle(h)
	size = int64(fi.FileSizeHigh)<<32 | int64(fi.FileSizeLow)
	rh, err := readHandle(h, fi, filtered)
	switch {
	case errors.Is(err, errNotSame):
		return false, size, SkipLink
	case errors.Is(err, errHeld):
		return false, size, SkipHeld
	case err != nil:
		return false, size, SkipFailed
	}
	defer windows.CloseHandle(rh)
	read := func(off int64, n int) []byte {
		if off < 0 || off >= size {
			return nil
		}
		if _, err := windows.Seek(rh, off, 0); err != nil {
			return nil
		}
		b := make([]byte, n)
		var got uint32
		if windows.ReadFile(rh, b, &got, nil) != nil {
			return nil
		}
		return b[:got]
	}
	dos := read(0, 64)
	if len(dos) < 64 || dos[0] != 'M' || dos[1] != 'Z' {
		return false, size, "" // not a program: nothing of its own
	}
	pe := int64(binary.LittleEndian.Uint32(dos[0x3c:]))
	hdr := read(pe, 24+2)
	if len(hdr) < 26 || string(hdr[:4]) != "PE\x00\x00" {
		return false, size, ""
	}
	dirs := pe + 24 + 96 // PE32
	if binary.LittleEndian.Uint16(hdr[24:]) == 0x20b {
		dirs = pe + 24 + 112 // PE32+
	}
	sec := read(dirs+4*8, 8) // IMAGE_DIRECTORY_ENTRY_SECURITY: file offset, size
	if len(sec) < 8 {
		return false, size, ""
	}
	off, n := int64(binary.LittleEndian.Uint32(sec)), int64(binary.LittleEndian.Uint32(sec[4:]))
	// (At the end of the file, or a little before it: some tools add a few
	// KB after a signature, a tag that leaves it valid.)
	if off <= 0 || n < 8 || off+n > size || size-(off+n) > certSlack {
		return false, size, ""
	}
	cert := read(off, 8) // WIN_CERTIFICATE: dwLength, wRevision, wCertificateType
	if len(cert) < 8 {
		return false, size, ""
	}
	length := int64(binary.LittleEndian.Uint32(cert))
	return length > 8 && length <= n && binary.LittleEndian.Uint16(cert[4:]) == 0x0200 && binary.LittleEndian.Uint16(cert[6:]) == 0x0002, size, ""
}

// Fingerprint is path's SHA-256, read the safe way (Look) within d, if
// it's at most max bytes; skip says why not.
func Fingerprint(path string, d time.Duration, max int64) (sum, skip string) {
	f, skip := BoundedWhy(d, func() Facts {
		return Look(path, Options{NoSignature: true, MaxHash: max, Deadline: time.Now().Add(d)})
	})
	switch {
	case skip != "":
		return "", skip
	case f.Missing:
		return "", SkipGone
	case f.SHA256 == "" && f.Skip == "":
		return "", SkipFailed
	}
	return f.SHA256, f.Skip
}

// Signature checks path's signature the safe way within d (see Unchecked
// for what it is when it couldn't be).
func Signature(path string, d time.Duration) provenance.Result {
	f, skip := BoundedWhy(d, func() Facts { return Look(path, Options{NoHash: true}) })
	switch {
	case skip != "":
		return Unchecked(skip)
	case f.Missing:
		return Unchecked(SkipGone)
	case f.Signature == nil:
		return Unchecked(f.Skip)
	}
	return *f.Signature
}
