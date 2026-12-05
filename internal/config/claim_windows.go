package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/winsec"
)

// The data folder is C:\ProgramData\FileAccessMonitor, and anyone may make a
// folder in C:\ProgramData. So a program running as a standard user could
// make that folder before ABA is installed (or after it's uninstalled,
// before it's installed again): a folder of its own (whose owner can always
// change who may read and write it: ABA's settings, secrets and records
// included), or a junction to a folder elsewhere (ABA, as SYSTEM, would then
// write its files there and lock that folder's permissions down). claimDir
// makes sure the folder ABA uses is one only an administrator could have
// made; one that isn't is moved aside (renamed: nothing in it is read or
// deleted) and a new one made.

// claimDir makes sure dir is a plain folder an administrator (or SYSTEM)
// made, making it if it isn't there: private from the start (made the plain
// way, it would have C:\ProgramData's permissions for a moment, which let
// anyone add files to it).
func claimDir(dir string) error {
	var why string
	for try := 0; try < 3; try++ {
		h, err := openItself(dir, 0)
		if errors.Is(err, os.ErrNotExist) {
			err = makePrivateDir(dir)
			if errors.Is(err, os.ErrExist) {
				continue // something made it meanwhile: looked at again
			}
			return err
		}
		if err != nil {
			return fmt.Errorf("%s: %w", dir, err)
		}
		why = notAdmins(h)
		windows.CloseHandle(h)
		if why == "" {
			return nil
		}
		// Opened again to be moved (only now: ABA's own folder may be open in
		// a program that doesn't let it be), and looked at again on that
		// handle: what's moved is what was found wanting.
		if h, err = openItself(dir, windows.DELETE); err == nil {
			if why = notAdmins(h); why != "" {
				err = renameHandle(h, filepath.Base(dir)+".moved-aside-"+time.Now().Format("20060102-150405"))
			}
			windows.CloseHandle(h)
		}
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("%s %s, and couldn't be moved aside (%w): ABA won't use it; an administrator can delete it", dir, why, err)
		}
	}
	return fmt.Errorf("%s %s, and keeps being made again: ABA won't use it", dir, why)
}

// openItself opens p as itself (a junction or link there is opened, not
// followed) to look at it, and for access (DELETE: to rename it, even where
// its owner denied administrators that: the restore privilege).
func openItself(p string, access uint32) (windows.Handle, error) {
	winsec.EnablePrivilege("SeBackupPrivilege")
	winsec.EnablePrivilege("SeRestorePrivilege")
	u, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(u, access|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
}

// makePrivateDir makes folder dir with the data folder's private
// permissions from the start (os.ErrExist if something is there).
func makePrivateDir(dir string) error {
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(privateSDDL)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	u, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	if err := windows.CreateDirectory(u, sa); err != nil {
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return os.ErrExist
		}
		return fmt.Errorf("%s: %w", dir, err)
	}
	return nil
}

// notAdmins says why the folder open as h isn't one an administrator made
// ("" when it is): a junction or link, not a folder, or someone else's.
func notAdmins(h windows.Handle) string {
	var t struct{ Attributes, ReparseTag uint32 }
	if err := windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo, (*byte)(unsafe.Pointer(&t)), uint32(unsafe.Sizeof(t))); err != nil {
		return "couldn't be looked at (" + err.Error() + ")"
	}
	switch {
	case t.Attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
		return "is a junction or link (ABA never makes one)"
	case t.Attributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0:
		return "isn't a folder"
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "couldn't be looked at (" + err.Error() + ")"
	}
	o, _, err := sd.Owner()
	if err != nil || o == nil {
		return "has no owner"
	}
	if adminOwner(o) {
		return ""
	}
	who := o.String()
	if a, d, _, err := o.LookupAccount(""); err == nil {
		who = d + `\` + a
	}
	return "was made by " + who + ", who isn't an administrator"
}

// trustedInstaller is NT SERVICE\TrustedInstaller (Windows' own installer).
const trustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// adminOwner: o, a folder's owner, is SYSTEM, the Administrators group,
// Windows' installer, whoever runs this (the elevated installer or the
// service), or an account of this PC's that is an administrator (with
// User Account Control off, what an administrator makes is theirs, not the
// group's).
func adminOwner(o *windows.SID) bool {
	for _, w := range []windows.WELL_KNOWN_SID_TYPE{windows.WinLocalSystemSid, windows.WinBuiltinAdministratorsSid} {
		if s, err := windows.CreateWellKnownSid(w); err == nil && o.Equals(s) {
			return true
		}
	}
	if s, err := windows.StringToSid(trustedInstaller); err == nil && o.Equals(s) {
		return true
	}
	if tu, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil && o.Equals(tu.User.Sid) {
		return true
	}
	return localAdmin(o)
}

// localAdmin: o is an account of this PC's that is an administrator.
func localAdmin(o *windows.SID) bool {
	name, _, use, err := o.LookupAccount("")
	if err != nil || use != windows.SidTypeUser {
		return false
	}
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return false
	}
	var buf *byte
	if err := windows.NetUserGetInfo(nil, n, 1, &buf); err != nil || buf == nil {
		return false
	}
	defer windows.NetApiBufferFree(buf)
	// USER_INFO_1: usri1_name, usri1_password, usri1_password_age, usri1_priv, ...
	type userInfo1 struct {
		Name, Password *uint16
		PasswordAge    uint32
		Priv           uint32
	}
	const userPrivAdmin = 2
	ui := (*userInfo1)(unsafe.Pointer(buf))
	if ui.Priv != userPrivAdmin {
		return false
	}
	// The same account (a local one with the name of a domain one, say).
	got, _, _, err := windows.LookupSID("", windows.UTF16PtrToString(ui.Name))
	return err == nil && got.Equals(o)
}

// renameHandle gives the file or folder open as h (with DELETE) the name
// name in the folder it's in.
func renameHandle(h windows.Handle, name string) error {
	n, err := windows.UTF16FromString(name)
	if err != nil {
		return err
	}
	n = n[:len(n)-1]
	// FILE_RENAME_INFO: ReplaceIfExists (a BOOLEAN, padded), RootDirectory,
	// FileNameLength (bytes), FileName.
	type renameInfo struct {
		Replace uint32
		Root    windows.Handle
		Length  uint32
	}
	head := int(unsafe.Offsetof(renameInfo{}.Length)) + 4
	buf := make([]byte, head+len(n)*2+2)
	ri := (*renameInfo)(unsafe.Pointer(&buf[0]))
	ri.Length = uint32(len(n) * 2)
	copy(unsafe.Slice((*uint16)(unsafe.Pointer(&buf[head])), len(n)), n)
	return windows.SetFileInformationByHandle(h, windows.FileRenameInfo, &buf[0], uint32(len(buf)))
}
