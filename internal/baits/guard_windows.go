package baits

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
	"github.com/vulnix0x4/a-better-antivirus/internal/sysenv"
	"github.com/vulnix0x4/a-better-antivirus/internal/winsec"
)

// Bait files on Windows: every change ABA makes to a bait or to a folder it
// made for one, and every read of a file it adopts, goes through handles
// opened one folder at a time from a folder that is the person's own (their
// profile, from the machine's list of profiles), never through a junction,
// a symbolic link or anything else that leads somewhere else, and never by
// a path Windows would read differently (8.3 short names, devices, streams).
//
// Why: ABA does these things as an administrator (the CLI) or as SYSTEM (the
// service), in folders the person, and so any program running as them, can
// change. Any user can make a junction in a folder of theirs (no privilege
// needed): one planted on the way to a bait would turn an administrator's
// write into a DLL dropped in Program Files, an owner change into someone
// else's file handed to the person, an adopted file into an admin-only file
// read back through `aba bait show`, and a cleanup into an arbitrary folder
// deleted (which is all it takes to become SYSTEM). Taking on the person's
// identity instead isn't possible here: the CLI may be another account's
// (an administrator's password typed for a standard user) and the service
// has no token of theirs when they're signed out.
//
// So: a path is split into its parts below a root (refused if it isn't below
// one), each part opened relative to the folder before it with
// FILE_OPEN_REPARSE_POINT and refused if it's a junction or link; the work
// is then done on the handle, so nothing renamed or swapped meanwhile can
// send it elsewhere. A file ABA reads or rewrites (instead of making it)
// must be the person's (its owner) and have no other name (a hard link to a
// file elsewhere). Enumerating a folder (to age or remove it) still goes by
// path, but only after the folder checked out this way, and whatever it
// finds is changed through here again.

// bfs does the file work for baits (see above); newFS gives one for a person.
type bfs struct {
	sid    *windows.SID   // the person: what ABA makes is handed to them
	owners []*windows.SID // whose a file must be for ABA to read or rewrite it
	roots  []fsRoot
	// own are the person's own folders that hold baits (Desktop, Documents,
	// Downloads): ABA never makes one of them, or a folder on the way to one
	// (see ErrNoUserFolder).
	own []string
}

type fsRoot struct {
	path string
	// owned: a user folder of the person's outside their profile (Documents
	// moved to D:\…): used only while it belongs to them.
	owned bool
}

func newFS(u config.UserInfo) *bfs {
	f := &bfs{}
	if s, err := windows.StringToSid(u.SID); err == nil {
		f.sid = s
		f.owners = []*windows.SID{s}
	}
	prof := sysenv.ProfileDir(u.SID)
	if prof == "" && u.SID == "" && testing.Testing() {
		// Tests plant baits in a folder of their own, as whoever runs them
		// (an elevated process's files belong to Administrators).
		prof = u.Profile
		if tu, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil {
			f.owners = append(f.owners, tu.User.Sid)
		}
		if a, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid); err == nil {
			f.owners = append(f.owners, a)
		}
	}
	if prof != "" {
		f.roots = append(f.roots, fsRoot{path: filepath.Clean(prof)})
	}
	for _, d := range []string{u.Desktop, u.Documents, u.Downloads} {
		if d != "" && filepath.IsAbs(d) {
			f.own = append(f.own, filepath.Clean(d), paths.Long(filepath.Clean(d)))
		}
	}
	if f.sid != nil {
		for _, d := range []string{u.Desktop, u.Documents, u.Downloads, u.LocalAppData, u.RoamingAppData} {
			if d == "" || !filepath.IsAbs(d) {
				continue
			}
			if _, ok := below(d, prof); !ok && !paths.Same(d, prof) {
				f.roots = append(f.roots, fsRoot{path: filepath.Clean(d), owned: true})
			}
		}
	}
	return f
}

// ErrRedirect is what a junction, a symbolic link or a hard link on the way
// to a bait gets.
var ErrRedirect = errors.New("leads somewhere else (a junction or link)")

// ErrNoUserFolder: a bait goes in a folder of the person's own (Documents,
// say) that isn't there. ABA doesn't make it: a Documents that's missing is
// one moved to OneDrive that isn't set up on this PC, or to a drive that's
// gone, and a folder made in its place would be one that Windows, OneDrive
// and the person don't use. The bait waits until it's there (see Refused).
var ErrNoUserFolder = errors.New("isn't there, and ABA doesn't make your own folders")

// refusal is Windows not letting ABA make a bait's file or folder in a
// folder it opened fine (see Refused): what Controlled folder access
// answers a program it doesn't know ("The system cannot find the file
// specified", issue #116), a cloud folder whose app isn't running, an
// antivirus that takes the new file for a threat.
type refusal struct{ error }

func (r refusal) Unwrap() error { return r.error }

// refusedErrno: what Windows answers when something filtering the file
// system doesn't let a file or folder be made (rather than the disk being
// full, the name being taken or a junction in the way): not found
// (Controlled folder access), access denied (to an administrator with the
// restore privilege, whom no permission stops: so a filter), a virus found
// in it, a cloud folder's errors.
func refusedErrno(err error) bool {
	var e windows.Errno
	if !errors.As(err, &e) {
		return false
	}
	switch {
	case e == windows.ERROR_FILE_NOT_FOUND, e == windows.ERROR_PATH_NOT_FOUND, e == windows.ERROR_ACCESS_DENIED,
		e == windows.ERROR_VIRUS_INFECTED, e == windows.ERROR_VIRUS_DELETED:
		return true
	case e >= windows.ERROR_CLOUD_FILE_SYNC_ROOT_METADATA_CORRUPT && e <= windows.ERROR_CLOUD_FILE_PROVIDER_TERMINATED,
		e == windows.ERROR_CLOUD_FILE_REQUEST_TIMEOUT:
		return true
	}
	return false
}

// ownOrAbove: p is one of the person's own folders (bfs.own) or a folder on
// the way to one.
func (f *bfs) ownOrAbove(p string) bool {
	for _, d := range f.own {
		if _, ok := below(d, p); ok {
			return true
		}
	}
	return false
}

// below returns p's parts below root, if p is below it (or is it: none).
func below(p, root string) ([]string, bool) {
	if root == "" {
		return nil, false
	}
	root = strings.TrimRight(root, `\`)
	if len(p) == len(root) && strings.EqualFold(p, root) {
		return nil, true
	}
	if len(p) <= len(root)+1 || !strings.EqualFold(p[:len(root)], root) || p[len(root)] != '\\' {
		return nil, false
	}
	return strings.Split(p[len(root)+1:], `\`), true
}

// winPath checks the shape of a path ABA works on: a full path on a drive
// ("C:\…"), not a device, network or \\?\ path, nothing Windows would tidy
// into something else, every part a plain name (paths.WinName).
func winPath(p string) error {
	if len(p) < 4 || len(p) > 2000 || p[1] != ':' || p[2] != '\\' || !(p[0] >= 'A' && p[0] <= 'Z' || p[0] >= 'a' && p[0] <= 'z') {
		return fmt.Errorf("%q isn't a full path on a drive of this PC (C:\\…)", p)
	}
	if strings.Contains(p, "/") || filepath.Clean(p) != p {
		return fmt.Errorf("%q isn't written plainly (doubled \\, a . or .. part, a / or a trailing \\)", p)
	}
	for _, part := range strings.Split(p[3:], `\`) {
		if err := paths.WinName(part); err != nil {
			return err
		}
	}
	return nil
}

// resolve finds the root p is below and p's parts below it.
func (f *bfs) resolve(p string) (fsRoot, []string, error) {
	if err := winPath(p); err != nil {
		return fsRoot{}, nil, err
	}
	for _, r := range f.roots {
		for _, base := range []string{r.path, paths.Long(r.path)} {
			if parts, ok := below(p, base); ok {
				return r, parts, nil
			}
		}
	}
	return fsRoot{}, nil, fmt.Errorf("%s isn't in your own user folder: ABA only puts baits there", p)
}

func (f *bfs) openRoot(r fsRoot) (windows.Handle, error) {
	u, err := windows.UTF16PtrFromString(r.path)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateFile(u, windows.FILE_TRAVERSE|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		if r.owned && errors.Is(err, os.ErrNotExist) {
			// Documents moved to D:\… (say), and not there now.
			return 0, fmt.Errorf("%s %w (%w)", r.path, ErrNoUserFolder, err)
		}
		return 0, fmt.Errorf("%s: %w", r.path, err)
	}
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil || fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		windows.CloseHandle(h)
		return 0, fmt.Errorf("%s isn't a folder", r.path)
	}
	if r.owned && !f.ownedByPerson(h) {
		windows.CloseHandle(h)
		return 0, fmt.Errorf("%s doesn't belong to you, so ABA puts no baits there", r.path)
	}
	return h, nil
}

const (
	fileCreated     = 2          // IO_STATUS_BLOCK.Information: FILE_CREATED
	nameSurrogate   = 0x20000000 // a reparse tag's "this leads to another name" bit
	shareAll        = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	settableAttribs = windows.FILE_ATTRIBUTE_READONLY | windows.FILE_ATTRIBUTE_HIDDEN | windows.FILE_ATTRIBUTE_SYSTEM | windows.FILE_ATTRIBUTE_ARCHIVE |
		windows.FILE_ATTRIBUTE_TEMPORARY | windows.FILE_ATTRIBUTE_OFFLINE | windows.FILE_ATTRIBUTE_NOT_CONTENT_INDEXED
)

// ntOpen opens name in dir (one part, relative to the handle). Unless plain,
// a reparse point at name is opened itself, not followed.
func ntOpen(dir windows.Handle, name string, access, disposition, options uint32, plain bool) (windows.Handle, uintptr, error) {
	return ntOpenShare(dir, name, access, disposition, options, shareAll, plain)
}

// ntOpenShare is ntOpen letting others only share (FILE_SHARE_*) access.
func ntOpenShare(dir windows.Handle, name string, access, disposition, options, share uint32, plain bool) (windows.Handle, uintptr, error) {
	u, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, 0, err
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: dir, ObjectName: u, Attributes: windows.OBJ_CASE_INSENSITIVE}
	oa.Length = uint32(unsafe.Sizeof(oa))
	options |= windows.FILE_SYNCHRONOUS_IO_NONALERT
	if !plain {
		options |= windows.FILE_OPEN_REPARSE_POINT
	}
	var iosb windows.IO_STATUS_BLOCK
	var h windows.Handle
	st := windows.NtCreateFile(&h, access|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, &oa, &iosb, nil, windows.FILE_ATTRIBUTE_NORMAL, share, disposition, options, 0, 0)
	if st != nil {
		s, ok := st.(windows.NTStatus)
		if !ok {
			return 0, 0, st
		}
		if uint32(s) >= 0x80000000 || h == 0 { // not a success or information status
			return 0, 0, s.Errno()
		}
	}
	return h, iosb.Information, nil
}

type attrTag struct{ Attributes, ReparseTag uint32 }

func attrs(h windows.Handle) (attrTag, error) {
	var t attrTag
	err := windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo, (*byte)(unsafe.Pointer(&t)), uint32(unsafe.Sizeof(t)))
	return t, err
}

// noRedirect: what h is isn't a junction or link (OneDrive's placeholders
// and the like are reparse points too, but lead nowhere else: fine).
func noRedirect(h windows.Handle, p string) error {
	t, err := attrs(h)
	if err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	if t.Attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 && t.ReparseTag&nameSurrogate != 0 {
		return fmt.Errorf("%s %w: ABA doesn't follow it", p, ErrRedirect)
	}
	return nil
}

// oneName: h (a file) has no other names, i.e. isn't a hard link to a file
// somewhere else. Folders can't be.
func oneName(h windows.Handle) bool {
	var fi windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &fi) != nil {
		return false
	}
	return fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 || fi.NumberOfLinks == 1
}

func sameFile(a, b windows.Handle) bool {
	var x, y windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(a, &x) != nil || windows.GetFileInformationByHandle(b, &y) != nil {
		return false
	}
	return x.VolumeSerialNumber == y.VolumeSerialNumber && x.FileIndexHigh == y.FileIndexHigh && x.FileIndexLow == y.FileIndexLow
}

func owner(h windows.Handle) *windows.SID {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return nil
	}
	o, _, err := sd.Owner()
	if err != nil {
		return nil
	}
	return o
}

func (f *bfs) ownedByPerson(h windows.Handle) bool {
	o := owner(h)
	return o != nil && f.sid != nil && o.Equals(f.sid)
}

// dirs opens the folders parts name below r, one after the other (making
// them with mkdir; made gets the paths of those it made), and returns the
// last one. p is r's path plus parts, for messages.
func (f *bfs) dirs(r fsRoot, parts []string, mkdir bool) (h windows.Handle, made []string, err error) {
	h, err = f.openRoot(r)
	if err != nil {
		return 0, nil, err
	}
	cur := r.path
	for _, part := range parts {
		cur += `\` + part
		disposition, own := uint32(windows.FILE_OPEN), f.ownOrAbove(cur)
		if mkdir && !own {
			disposition = windows.FILE_OPEN_IF
		}
		next, info, err := ntOpen(h, part, windows.FILE_TRAVERSE, disposition, windows.FILE_DIRECTORY_FILE, false)
		if err != nil {
			windows.CloseHandle(h)
			switch {
			case mkdir && own && errors.Is(err, os.ErrNotExist):
				return 0, made, fmt.Errorf("%s %w (%w)", cur, ErrNoUserFolder, err)
			case mkdir && refusedErrno(err):
				return 0, made, refusal{fmt.Errorf("%s: %w", cur, err)}
			}
			return 0, made, fmt.Errorf("%s: %w", cur, err)
		}
		if info == fileCreated {
			made = append(made, cur)
		}
		if rerr := noRedirect(next, cur); rerr != nil {
			if !f.ownLink(cur) {
				windows.CloseHandle(next)
				windows.CloseHandle(h)
				return 0, made, rerr
			}
			// Documents is a link: follow it, but only to a target that checks out.
			windows.CloseHandle(next)
			followed, _, ferr := ntOpen(h, part, windows.FILE_TRAVERSE|windows.READ_CONTROL, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE, true)
			if ferr != nil {
				windows.CloseHandle(h)
				return 0, made, fmt.Errorf("%s: %w", cur, ferr)
			}
			if verr := f.linkTargetOK(followed, cur); verr != nil {
				windows.CloseHandle(followed)
				windows.CloseHandle(h)
				return 0, made, verr
			}
			next = followed
		}
		windows.CloseHandle(h)
		h = next
	}
	return h, made, nil
}

// parent opens p's folder (checked all the way) and gives p's own name.
func (f *bfs) parent(p string) (windows.Handle, string, error) {
	r, parts, err := f.resolve(p)
	if err != nil {
		return 0, "", err
	}
	if len(parts) == 0 {
		return 0, "", fmt.Errorf("%s is a user folder itself", p)
	}
	h, _, err := f.dirs(r, parts[:len(parts)-1], false)
	if err == nil && afterParent != nil {
		afterParent(p)
	}
	return h, parts[len(parts)-1], err
}

// afterParent, set only by tests, runs once p's folder is open: what a
// program swapping folders for junctions between ABA's look and its write
// could do there (see links_windows_test.go).
var afterParent func(p string)

// open opens p itself (a file or a folder, as options say), checked all the
// way, and not followed if it's a junction or link (refused).
func (f *bfs) open(p string, access, disposition, options uint32) (windows.Handle, uintptr, error) {
	dir, name, err := f.parent(p)
	if err != nil {
		return 0, 0, err
	}
	defer windows.CloseHandle(dir)
	h, info, err := ntOpen(dir, name, access, disposition, options, false)
	if err != nil {
		return 0, 0, fmt.Errorf("%s: %w", p, err)
	}
	if err := noRedirect(h, p); err != nil {
		windows.CloseHandle(h)
		return 0, 0, err
	}
	return h, info, nil
}

// openTheirs opens file p for access once it checked out as the person's own
// with no other name.
func (f *bfs) openTheirs(p string, access uint32) (windows.Handle, error) {
	dir, name, err := f.parent(p)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(dir)
	h, _, err := ntOpen(dir, name, windows.READ_CONTROL, windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE, false)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", p, err)
	}
	defer windows.CloseHandle(h)
	if err := noRedirect(h, p); err != nil {
		return 0, err
	}
	if !oneName(h) {
		return 0, fmt.Errorf("%s %w (it has another name: a hard link): ABA won't use it", p, ErrRedirect)
	}
	if err := f.theirs(h, p); err != nil {
		return 0, err
	}
	// A placeholder of OneDrive's and the like is opened the ordinary way for
	// its contents (opened as itself, it may have none here yet); it must
	// still be the very same file.
	t, _ := attrs(h)
	h2, _, err := ntOpen(dir, name, access, windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE, t.Attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", p, err)
	}
	if !sameFile(h, h2) {
		windows.CloseHandle(h2)
		return 0, fmt.Errorf("%s changed while ABA looked at it: left alone", p)
	}
	return h2, nil
}

func (f *bfs) theirs(h windows.Handle, p string) error {
	o := owner(h)
	if o == nil {
		return fmt.Errorf("couldn't tell whose %s is: left alone", p)
	}
	for _, x := range f.owners {
		if o.Equals(x) {
			return nil
		}
	}
	who := o.String()
	if a, d, _, err := o.LookupAccount(""); err == nil {
		who = d + `\` + a
	}
	return fmt.Errorf("%s %w (it belongs to %s): ABA makes baits only of your own files", p, ErrNotYours, who)
}

// mkdirAll makes dir and the folders on the way, and returns the highest it
// made ("" if none).
func (f *bfs) mkdirAll(dir string) (string, error) {
	if !filepath.IsAbs(dir) {
		// A catalog bait in a folder of yours Windows didn't say where it is
		// (an empty Documents: "passwords.txt" alone).
		return "", fmt.Errorf("Windows didn't say where your folder for it is (%q): it %w", dir, ErrNoUserFolder)
	}
	r, parts, err := f.resolve(dir)
	if err != nil {
		return "", err
	}
	h, made, err := f.dirs(r, parts, true)
	if err == nil {
		windows.CloseHandle(h)
	}
	if len(made) > 0 {
		return made[0], err
	}
	return "", err
}

// exists: p is there (not followed), without opening it.
func (f *bfs) exists(p string) (bool, error) {
	h, _, err := f.open(p, 0, windows.FILE_OPEN, 0)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	windows.CloseHandle(h)
	return true, nil
}

// readOwn reads a file you chose to make a bait: yours, with no other name,
// and at most max bytes (a bigger one gives its size and no contents).
func (f *bfs) readOwn(p string, max int64) ([]byte, int64, error) {
	h, err := f.openTheirs(p, windows.FILE_READ_DATA)
	if err != nil {
		return nil, 0, err
	}
	file := os.NewFile(uintptr(h), p)
	defer file.Close()
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return nil, 0, err
	}
	size := int64(fi.FileSizeHigh)<<32 | int64(fi.FileSizeLow)
	if size > max {
		return nil, size, nil
	}
	b := make([]byte, 0, size)
	buf := make([]byte, 32<<10)
	for int64(len(b)) <= max {
		n, err := file.Read(buf)
		b = append(b, buf[:n]...)
		if err != nil {
			break
		}
	}
	if int64(len(b)) > max {
		return nil, int64(len(b)), nil
	}
	return b, int64(len(b)), nil
}

func writeAll(h windows.Handle, data []byte) error {
	for len(data) > 0 {
		var n uint32
		if err := windows.WriteFile(h, data, &n, nil); err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

// writeNew makes file p with data, handed to the person (on the handle that
// made it: nothing swapped in at that name meanwhile gets it instead). It's
// never there already: if something is by now, it's left as it is.
func (f *bfs) writeNew(p string, data []byte) error {
	access, options := uint32(windows.FILE_WRITE_DATA), uint32(windows.FILE_NON_DIRECTORY_FILE)
	// (The restore privilege, which an elevated installer and the service
	// have, lets an owner be set that isn't the caller.)
	own := f.sid != nil && winsec.EnablePrivilege("SeRestorePrivilege") == nil
	if own {
		access |= windows.WRITE_OWNER | windows.READ_CONTROL
		options |= windows.FILE_OPEN_FOR_BACKUP_INTENT
	}
	dir, name, err := f.parent(p)
	if err != nil {
		return err
	}
	h, _, err := ntOpen(dir, name, access, windows.FILE_CREATE, options, false)
	windows.CloseHandle(dir)
	if err != nil {
		if refusedErrno(err) {
			// Its folder opened fine, and nothing is there: something
			// doesn't let the file be made (Controlled folder access: #116).
			return refusal{fmt.Errorf("%s: %w", p, err)}
		}
		return fmt.Errorf("%s: %w", p, err)
	}
	defer windows.CloseHandle(h)
	if err := noRedirect(h, p); err != nil {
		return err
	}
	if err := writeAll(h, data); err != nil {
		return err
	}
	if own && !f.ownedByPerson(h) {
		windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, f.sid, nil, nil, nil)
	}
	return nil
}

// rewrite replaces what file p (a bait ABA made, handed to you since) holds.
func (f *bfs) rewrite(p string, data []byte) error {
	h, err := f.openTheirs(p, windows.FILE_WRITE_DATA)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if err := windows.Ftruncate(h, 0); err != nil {
		return err
	}
	return writeAll(h, data)
}

func deleteOnHandle(h windows.Handle) error {
	ex := uint32(windows.FILE_DISPOSITION_DELETE | windows.FILE_DISPOSITION_POSIX_SEMANTICS | windows.FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE)
	err := windows.SetFileInformationByHandle(h, windows.FileDispositionInfoEx, (*byte)(unsafe.Pointer(&ex)), 4)
	if err == nil || errors.Is(err, windows.ERROR_DIR_NOT_EMPTY) {
		return err
	}
	del := byte(1) // FILE_DISPOSITION_INFO (volumes without POSIX deletes, e.g. FAT)
	return windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, &del, 1)
}

// remove deletes file p (a junction or link with its name is left alone).
func (f *bfs) remove(p string) error {
	h, _, err := f.open(p, windows.DELETE, windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return deleteOnHandle(h)
}

// removeDir deletes folder p if it's empty.
func (f *bfs) removeDir(p string) bool {
	h, _, err := f.open(p, windows.DELETE, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	return deleteOnHandle(h) == nil
}

// plainDir: p is a folder reached without a junction or link, so it's worth
// listing.
func (f *bfs) plainDir(p string) bool {
	h, _, err := f.open(p, 0, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE)
	if err != nil {
		return false
	}
	windows.CloseHandle(h)
	return true
}

func fileTime(t time.Time) *windows.Filetime {
	ft := windows.NsecToFiletime(t.UnixNano())
	return &ft
}

// setTimes sets p's dates, its change time too (NTFS keeps a fourth date,
// when anything about the file last changed, which any program can read
// without opening the file: left at the moment ABA made it, it gave a
// months-old bait away).
func (f *bfs) setTimes(p string, created, accessed, written time.Time) {
	h, _, err := f.open(p, windows.FILE_WRITE_ATTRIBUTES, windows.FILE_OPEN, 0)
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	if oneName(h) {
		bi := fileBasicInfo{CreationTime: ntTime(created), LastAccessTime: ntTime(accessed), LastWriteTime: ntTime(written),
			ChangeTime: ntTime(written)}
		if windows.SetFileInformationByHandle(h, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&bi)), uint32(unsafe.Sizeof(bi))) != nil {
			windows.SetFileTime(h, fileTime(created), fileTime(accessed), fileTime(written))
		}
	}
}

// ntTime is t as NTFS keeps it (100 ns since 1601).
func ntTime(t time.Time) int64 {
	ft := windows.NsecToFiletime(t.UnixNano())
	return int64(ft.HighDateTime)<<32 | int64(ft.LowDateTime)
}

// settleChange puts p's change time back to when it was last written, plus
// a moment: ABA's own later steps on a new bait (its owner, its audit rule,
// hiding it) each move the change time to now.
func (f *bfs) settleChange(p string) {
	h, _, err := f.open(p, windows.FILE_READ_ATTRIBUTES|windows.FILE_WRITE_ATTRIBUTES, windows.FILE_OPEN, 0)
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	if !oneName(h) {
		return
	}
	var cur fileBasicInfo
	if windows.GetFileInformationByHandleEx(h, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&cur)), uint32(unsafe.Sizeof(cur))) != nil || cur.LastWriteTime <= 0 {
		return
	}
	bi := fileBasicInfo{ChangeTime: cur.LastWriteTime + int64(rint(10_000_000))} // (a zero date: left as it is)
	windows.SetFileInformationByHandle(h, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&bi)), uint32(unsafe.Sizeof(bi)))
}

// ChangeTime is p's NTFS change time (tests).
func ChangeTime(p string) (changed, written time.Time, err error) {
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(p), windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	defer windows.CloseHandle(h)
	var bi fileBasicInfo
	if err := windows.GetFileInformationByHandleEx(h, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&bi)), uint32(unsafe.Sizeof(bi))); err != nil {
		return time.Time{}, time.Time{}, err
	}
	at := func(v int64) time.Time {
		ft := windows.Filetime{LowDateTime: uint32(v), HighDateTime: uint32(v >> 32)}
		return time.Unix(0, ft.Nanoseconds())
	}
	return at(bi.ChangeTime), at(bi.LastWriteTime), nil
}

// ownedBy makes the person the owner of p, when they aren't already: for a
// folder ABA made, or a bait an older version made (writeNew hands over what
// it makes itself). (Needs the restore privilege, which an elevated
// installer and the service have.)
func (f *bfs) ownedBy(p string) {
	if f.sid == nil || winsec.EnablePrivilege("SeRestorePrivilege") != nil {
		return
	}
	h, _, err := f.open(p, windows.WRITE_OWNER|windows.READ_CONTROL, windows.FILE_OPEN, windows.FILE_OPEN_FOR_BACKUP_INTENT)
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	if !oneName(h) || f.ownedByPerson(h) {
		return
	}
	windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, f.sid, nil, nil, nil)
}

// ownedNew: a file writeNew just made is handed over already, on the
// handle that made it.
func (f *bfs) ownedNew(string) {}

// fileBasicInfo is FILE_BASIC_INFO (a zero time: left as it is).
type fileBasicInfo struct {
	CreationTime, LastAccessTime, LastWriteTime, ChangeTime int64
	FileAttributes                                          uint32
	_                                                       uint32
}

// indexedLikeFolder gives a bait the same "index this file" setting as the
// folder it's in (which is what any file created there gets).
func (f *bfs) indexedLikeFolder(p string) {
	dir, name, err := f.parent(p)
	if err != nil {
		return
	}
	defer windows.CloseHandle(dir)
	h, _, err := ntOpen(dir, name, windows.FILE_WRITE_ATTRIBUTES, windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE, false)
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	if noRedirect(h, p) != nil || !oneName(h) {
		return
	}
	fa, err1 := attrs(h)
	da, err2 := attrs(dir)
	const noIndex = windows.FILE_ATTRIBUTE_NOT_CONTENT_INDEXED
	if err1 != nil || err2 != nil || fa.Attributes&noIndex == da.Attributes&noIndex {
		return
	}
	bi := fileBasicInfo{FileAttributes: (fa.Attributes&^noIndex | da.Attributes&noIndex) & settableAttribs}
	if bi.FileAttributes == 0 {
		bi.FileAttributes = windows.FILE_ATTRIBUTE_NORMAL
	}
	windows.SetFileInformationByHandle(h, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&bi)), uint32(unsafe.Sizeof(bi)))
}

func (f *bfs) sacl(p string, set func(windows.Handle) error) error {
	if err := winsec.EnablePrivilege(winsec.SeSecurityPrivilege); err != nil {
		return err
	}
	// (SetSecurityInfo reads what's there first: READ_CONTROL too.)
	h, _, err := f.open(p, windows.ACCESS_SYSTEM_SECURITY|windows.READ_CONTROL, windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if !oneName(h) {
		return fmt.Errorf("%s %w (it has another name: a hard link): ABA won't use it", p, ErrRedirect)
	}
	return set(h)
}

func (f *bfs) setTripwire(p string) error   { return f.sacl(p, winsec.SetBaitAuditHandle) }
func (f *bfs) clearTripwire(p string) error { return f.sacl(p, winsec.ClearAuditHandle) }

// asOwner runs fn, which plants or removes files at or around path. On
// Windows ABA doesn't take on the person's identity for this (see bfs):
// every change fn makes goes through bfs instead.
func asOwner(path string, fn func()) error {
	fn()
	return nil
}

// CustomPath checks file p (a full path) before it's made a bait, and gives
// it as ABA keeps it: short (8.3) names spelled out. It has to be in your own
// user folder, reached without junctions or links, not a folder, and if it's
// there already, yours, with no other name (a hard link).
func CustomPath(p string, u config.UserInfo) (string, error) {
	if err := winPath(p); err != nil {
		return "", err
	}
	// Spell out short names in the part that's there (Lstat: nothing opened).
	have := p
	for {
		if _, err := os.Lstat(have); err == nil {
			break
		}
		up := filepath.Dir(have)
		if up == have {
			break
		}
		have = up
	}
	long := p
	if l := paths.Long(have); l != have {
		long = l + p[len(have):]
	}
	if err := winPath(long); err != nil {
		return "", err
	}
	f := newFS(u)
	r, parts, err := f.resolve(long)
	if err != nil {
		return "", err
	}
	if len(parts) == 0 {
		return "", fmt.Errorf("%s is a folder: a bait is a file", long)
	}
	h, err := f.openRoot(r)
	if err != nil {
		return "", err
	}
	cur := r.path
	for i, part := range parts {
		cur += `\` + part
		options := uint32(windows.FILE_DIRECTORY_FILE)
		if i == len(parts)-1 {
			options = 0
		}
		next, _, err := ntOpen(h, part, windows.READ_CONTROL, windows.FILE_OPEN, options, false)
		windows.CloseHandle(h)
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return long, nil // made when it's planted (and checked again then)
		}
		if err != nil {
			return "", fmt.Errorf("%s: %w", cur, err)
		}
		h = next
		if err := noRedirect(h, cur); err != nil {
			windows.CloseHandle(h)
			return "", err
		}
	}
	defer windows.CloseHandle(h)
	t, _ := attrs(h)
	if t.Attributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return "", fmt.Errorf("%s is a folder: a bait is a file", long)
	}
	if !oneName(h) {
		return "", fmt.Errorf("%s %w (it has another name: a hard link): ABA won't use it", long, ErrRedirect)
	}
	if err := f.theirs(h, long); err != nil {
		return "", err
	}
	return long, nil
}

// busy: a delete that failed with err may work in a moment (a program has
// the file open without letting others delete it, or it's on its way out).
func busy(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_LOCK_VIOLATION)
}

// WriteNewFile makes file p (in a user folder of u's) with data, the way
// baits are made: no junction or link on the way, never over something
// that's there already (os.ErrExist), then handed to u.
func WriteNewFile(u config.UserInfo, p string, data []byte) error {
	return newFS(u).writeNew(p, data)
}

// RemoveFile deletes file p in a user folder of u's, the same way.
func RemoveFile(u config.UserInfo, p string) error { return newFS(u).remove(p) }

// Downloads is u's Downloads folder, inside their profile: where Windows
// keeps it for them if that's in their profile (it's theirs to move), else
// the usual place. "" if their profile isn't known.
func Downloads(u config.UserInfo) string {
	prof := sysenv.ProfileDir(u.SID)
	if prof == "" && u.SID == "" && testing.Testing() {
		prof = u.Profile
	}
	if prof == "" {
		return ""
	}
	if d := filepath.Clean(u.Downloads); u.Downloads != "" {
		if parts, ok := below(d, prof); ok && len(parts) > 0 {
			return d
		}
	}
	return filepath.Join(prof, "Downloads")
}

// asPerson: on Windows every change goes through bfs instead (see asOwner).
func asPerson(u config.UserInfo, path string, fn func()) error {
	fn()
	return nil
}

// OpenUserFile opens the ordinary file at p, to read it.
func OpenUserFile(p string) (*os.File, error) { return paths.OpenRegular(p) }

// OpenCaughtFile opens a file a caught program chose (its own, what it
// staged), to read it: the safe way (safefile.OpenRead), on a local drive,
// through no link, and never waiting on an oplock the program holds (it's
// frozen: it would never let go, and the background check and the kill after it
// would wait forever). Not for the person's own files (a browser profile
// behind a junction is theirs to have): that's OpenUserFile.
func OpenCaughtFile(p string) (*os.File, error) { return safefile.OpenRead(p) }

// ReadUserFile reads at most max bytes of the file at p.
func ReadUserFile(p string, max int64) ([]byte, error) {
	f, err := OpenUserFile(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max))
}

// MakeDirFor makes folder dir, and the folders on the way, in a user folder
// of u's the way bait folders are made: part by part from their profile,
// never through a junction or link.
func MakeDirFor(u config.UserInfo, dir string) error {
	_, err := newFS(u).mkdirAll(dir)
	return err
}

// RemoveTreeFor deletes folder dir in a user folder of u's and everything in
// it, through handles: dir is reached part by part from their profile (a
// junction or link on the way: refused), and a junction or link inside it is
// deleted itself, never followed. false: it wasn't there.
func RemoveTreeFor(u config.UserInfo, dir string) (bool, error) {
	f := newFS(u)
	h, _, err := f.open(dir, windows.DELETE|windows.FILE_LIST_DIRECTORY, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer windows.CloseHandle(h)
	if err := removeIn(h, dir, 0); err != nil {
		return true, err
	}
	if err := deleteOnHandle(h); err != nil {
		return true, fmt.Errorf("%s: %w", dir, err)
	}
	return true, nil
}

// removeIn empties the folder open as h (FILE_LIST_DIRECTORY).
func removeIn(h windows.Handle, p string, depth int) error {
	if depth > 64 {
		return fmt.Errorf("%s: too many folders deep", p)
	}
	ents, err := listDir(h)
	if err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	var errs []error
	for _, e := range ents {
		cp := p + `\` + e.name
		access := uint32(windows.DELETE)
		if e.attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 && e.attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
			access |= windows.FILE_LIST_DIRECTORY
		}
		// Opened as itself (FILE_OPEN_REPARSE_POINT): a junction or link is
		// what gets deleted, not what it leads to.
		c, _, err := ntOpen(h, e.name, access, windows.FILE_OPEN, 0, false)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", cp, err))
			continue
		}
		t, err := attrs(c)
		if err == nil && t.Attributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 && t.Attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 && access&windows.FILE_LIST_DIRECTORY != 0 {
			err = removeIn(c, cp, depth+1)
		}
		if err == nil {
			if err = deleteOnHandle(c); err != nil {
				err = fmt.Errorf("%s: %w", cp, err)
			}
		}
		windows.CloseHandle(c)
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// RemoveDirFor deletes folder dir in a user folder of u's if it's empty.
func RemoveDirFor(u config.UserInfo, dir string) bool { return newFS(u).removeDir(dir) }

// HoldDir opens folder dir in a user folder of u's the bfs way (part by part
// from their profile, no junction or link on the way) and keeps it open
// until release, letting others read and write in it but not rename or
// delete it; and while something in a folder is open, Windows doesn't let
// that folder be renamed either, nor any folder above it. So a call that
// can only take a path (SetNamedSecurityInfo, which passes an inherited
// audit rule on to the files in the folder) made before release reaches
// this very folder, not one swapped in for it.
//
// What's left: the folder emptied and made a junction itself while held
// (only an empty folder can be one). The flight recorder's audit rule, the
// one thing set this way, would then audit reads of another folder's
// files: noise in the Security log, no access to anything (and the service
// takes a rule off a folder that logs too much: tooBusy).
func HoldDir(u config.UserInfo, dir string) (release func(), err error) {
	f := newFS(u)
	r, parts, err := f.resolve(dir)
	if err != nil {
		return nil, err
	}
	if len(parts) == 0 {
		// A user folder itself (the profile: where ~/.ssh and a real
		// ~/.git-credentials are): held the same way, as itself.
		h, err := f.holdRoot(r)
		if err != nil {
			return nil, err
		}
		return func() { windows.CloseHandle(h) }, nil
	}
	pd, name, err := f.parent(dir)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(pd)
	h, _, err := ntOpenShare(pd, name, windows.FILE_TRAVERSE, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, false)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", dir, err)
	}
	if err := noRedirect(h, dir); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return func() { windows.CloseHandle(h) }, nil
}

// holdRoot opens user folder r itself for HoldDir: not followed if it's a
// junction or link (refused), letting others read and write in it but not
// rename or delete it.
func (f *bfs) holdRoot(r fsRoot) (windows.Handle, error) {
	u, err := windows.UTF16PtrFromString(r.path)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateFile(u, windows.FILE_TRAVERSE|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", r.path, err)
	}
	t, err := attrs(h)
	switch {
	case err != nil || t.Attributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0:
		err = fmt.Errorf("%s isn't a folder", r.path)
	default:
		err = noRedirect(h, r.path)
	}
	if err == nil && r.owned && !f.ownedByPerson(h) {
		err = fmt.Errorf("%s doesn't belong to you", r.path)
	}
	if err != nil {
		windows.CloseHandle(h)
		return 0, err
	}
	return h, nil
}

// OnHeldDir runs fn(dir) while dir is held (HoldDir).
func OnHeldDir(u config.UserInfo, dir string, fn func(string) error) error {
	release, err := HoldDir(u, dir)
	if err != nil {
		return err
	}
	defer release()
	return fn(dir)
}

// RemoveChildTree deletes name (one part) in folder root and everything in
// it, through handles: root is opened as itself (a junction or link there:
// refused), and name and everything in it are opened relative to their
// folder's handle, a junction or link deleted itself, never followed. For
// a folder only administrators can change whose contents someone else
// could (the app's full-view browser data). false: it wasn't there.
func RemoveChildTree(root, name string) (bool, error) {
	if name == "" || strings.ContainsAny(name, `\/:`) || name == "." || name == ".." {
		return false, fmt.Errorf("%q isn't a name", name)
	}
	u, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return false, err
	}
	r, err := windows.CreateFile(u, windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, shareAll, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return false, fmt.Errorf("%s: %w", root, err)
	}
	defer windows.CloseHandle(r)
	if t, err := attrs(r); err != nil || t.Attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || t.Attributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return false, fmt.Errorf("%s %w: ABA doesn't follow it", root, ErrRedirect)
	}
	cp := root + `\` + name
	h, _, err := ntOpen(r, name, windows.DELETE|windows.FILE_LIST_DIRECTORY, windows.FILE_OPEN, 0, false)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		h, _, err = ntOpen(r, name, windows.DELETE, windows.FILE_OPEN, 0, false) // (a file: no listing)
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("%s: %w", cp, err)
	}
	defer windows.CloseHandle(h)
	t, err := attrs(h)
	if err != nil {
		return true, fmt.Errorf("%s: %w", cp, err)
	}
	if t.Attributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 && t.Attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
		if err := removeIn(h, cp, 0); err != nil {
			return true, err
		}
	}
	if err := deleteOnHandle(h); err != nil {
		return true, fmt.Errorf("%s: %w", cp, err)
	}
	return true, nil
}

// ownLink: p is one of the person's own folders (Desktop, Documents, Downloads),
// by the paths Windows gave or by name directly under their profile.
func (f *bfs) ownLink(p string) bool {
	for _, d := range f.own {
		if parts, ok := below(p, d); ok && len(parts) == 0 {
			return true
		}
	}
	if len(f.roots) > 0 {
		if parts, ok := below(p, f.roots[0].path); ok && len(parts) == 1 {
			switch strings.ToLower(parts[0]) {
			case "documents", "desktop", "downloads":
				return true
			}
		}
	}
	return false
}

// linkTargetOK: where one of the person's own folders leads (h is the opened
// target) is theirs, or is the root of a drive other than the system drive.
func (f *bfs) linkTargetOK(h windows.Handle, p string) error {
	buf := make([]uint16, 1024)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err != nil || int(n) >= len(buf) {
		return fmt.Errorf("%s %w: couldn't tell where it leads", p, ErrRedirect)
	}
	target := strings.TrimPrefix(windows.UTF16ToString(buf[:n]), `\\?\`)
	if f.ownedByPerson(h) {
		return nil
	}
	sys := os.Getenv("SystemDrive")
	if len(target) == 3 && target[1] == ':' && target[2] == '\\' && !strings.EqualFold(target[:2], sys) {
		return nil
	}
	return fmt.Errorf("%s %w (to %s): ABA only follows it to a folder of yours or another drive's root", p, ErrRedirect, target)
}
