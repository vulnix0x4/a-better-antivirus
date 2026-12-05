package elevtrap

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/winsec"
)

// audited are the audit subcategories the traps need on: Registry
// successes (who writes at a hijack point: 4657), Other Object Access
// Events successes (a scheduled task was made or deleted: 4698, 4699) and
// Handle Manipulation failures (a refused write in the look-alike folder:
// 4656). (File System failures, also needed for that, are restored with
// the File System audit setting ABA keeps already.)
var audited = []struct {
	guid windows.GUID
	name string
	want uint32
}{
	{winsec.RegistryAuditGUID, "Registry", winsec.AuditSuccess},
	{winsec.OtherObjectAccessGUID, "Other Object Access Events", winsec.AuditSuccess},
	{winsec.HandleManipulationGUID, "Handle Manipulation", winsec.AuditFailure},
}

// EnsureAudit turns on what the traps need in Windows' audit policy,
// noting in st how each was before ABA first changed it. changed lists
// what was found off (something switched it off since, if ABA had it on).
func EnsureAudit(st *Store) (changed []string, err error) {
	var errs []error
	for _, a := range audited {
		key := a.guid.String()
		cur, e := winsec.SubcategoryAudit(a.guid)
		if e != nil {
			errs = append(errs, fmt.Errorf("%s: %w", a.name, e))
			continue
		}
		if cur&a.want != 0 {
			continue
		}
		if _, known := st.Read().Audit[key]; !known {
			st.Update(func(s *State) {
				if s.Audit == nil {
					s.Audit = map[string]uint32{}
				}
				s.Audit[key] = cur
			})
		}
		if e := winsec.SetSubcategoryAudit(a.guid, cur|a.want); e != nil {
			errs = append(errs, fmt.Errorf("%s: %w", a.name, e))
			continue
		}
		changed = append(changed, a.name)
	}
	if _, e := winsec.EnsureFileSystemFailures(); e != nil {
		errs = append(errs, fmt.Errorf("File System failures: %w", e))
	}
	return changed, errors.Join(errs...)
}

// RestoreAudit puts the audit subcategories ABA changed back as they were.
func RestoreAudit(st *Store) error {
	var errs []error
	for _, a := range audited {
		orig, ok := st.Read().Audit[a.guid.String()]
		if !ok {
			continue
		}
		if err := winsec.SetSubcategoryAudit(a.guid, orig); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", a.name, err))
		}
	}
	return errors.Join(errs...)
}

// ---- The audit rules on each person's registry ----

// Hives lists the people's registries loaded now (names right under
// HKEY_USERS: <SID> and <SID>_Classes), everyone signed in.
func Hives() ([]string, error) {
	k, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil, err
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, n := range names {
		if _, _, ok := UserHive(n); ok {
			out = append(out, n)
		}
	}
	return out, nil
}

// ruleMask is what the rule logs: values set (4657 says the key, the value,
// what was written and which program wrote it).
const ruleMask = winsec.KeySetValue

// watchKeys are the keys of one person's registry (hive, a name from
// Hives) that carry ABA's audit rule, and whether keys made under each
// later inherit it. In the file types: the top (so a hijack point's key,
// which doesn't exist on a clean PC, is audited the moment it's made; see
// Contain for the other keys made there) and every part of a hijack
// point's path that exists already. In their own part: the environment
// (for %windir%).
func watchKeys(hive string) map[string]bool {
	_, classes, _ := UserHive(hive)
	out := map[string]bool{}
	if !classes {
		for _, h := range classify.HijackPoints {
			if !h.Classes {
				out[hive+`\`+h.Key] = false
			}
		}
		return out
	}
	out[hive] = true
	for _, h := range classify.HijackPoints {
		if !h.Classes {
			continue
		}
		path := hive
		for _, part := range strings.Split(h.Key, `\`) {
			path += `\` + part
			k, err := registry.OpenKey(registry.USERS, path, registry.QUERY_VALUE)
			if err != nil {
				break
			}
			k.Close()
			out[path] = true
		}
	}
	return out
}

// Arm puts ABA's audit rule on every signed-in person's hijack points (a
// person who signs in later is armed the next time round). It returns how
// many people's registries it armed, and what failed.
func Arm(st *Store) (n int, err error) {
	hives, err := Hives()
	if err != nil {
		return 0, err
	}
	var errs []error
	armed, people, failed := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, hive := range hives {
		sid, _, _ := UserHive(hive)
		people[sid] = true
		for key, inherit := range watchKeys(hive) {
			if e := winsec.SetKeyAudit(key, ruleMask, inherit); e != nil {
				if !errors.Is(e, windows.ERROR_FILE_NOT_FOUND) {
					errs = append(errs, fmt.Errorf("%s: %w", key, e))
					failed[sid] = true
				}
				continue
			}
			armed[key] = inherit
		}
	}
	known := st.Read().Keys
	fresh := false
	for k := range armed {
		if _, ok := known[k]; !ok {
			fresh = true
		}
	}
	if fresh {
		st.Update(func(s *State) {
			if s.Keys == nil {
				s.Keys = map[string]bool{}
			}
			for k, v := range armed {
				s.Keys[k] = v
			}
		})
	}
	for sid := range people {
		if !failed[sid] {
			n++
		}
	}
	return n, errors.Join(errs...)
}

// Contain keeps the rule on a person's file types (hive, <SID>_Classes)
// from spreading: every key made right under it since ABA put the rule
// there inherited it, and so do the keys made under those, which would
// log their writes for no reason (a new profile's Explorer settings, an
// app's registrations). Each such key that isn't a hijack point's top has
// its copy taken off, with those below it. seen are the keys looked at
// already, with the time each was last written then (nil the first time:
// all of them are looked at, once); it returns them as they are now, and
// how many keys it changed. A key whose time changed is looked at again:
// one deleted and made again under the same name between two rounds
// (Windows does that to a Store app's keys whenever it registers the app
// again) is a new key, with the rule inherited anew.
func Contain(hive string, seen map[string]uint64) (now map[string]uint64, changed int, err error) {
	k, err := registry.OpenKey(registry.USERS, hive, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return seen, 0, err
	}
	tops, err := subKeys(k)
	k.Close()
	if err != nil {
		return seen, 0, err
	}
	now = make(map[string]uint64, len(tops))
	var errs []error
	for _, t := range tops {
		low := strings.ToLower(t.name)
		now[low] = t.written
		if was, ok := seen[low]; ok && was == t.written || HijackTop(t.name) {
			continue
		}
		ok, e := winsec.StripInheritedKeyAudit(hive+`\`+t.name, ruleMask)
		if ok {
			changed++
		}
		if e != nil {
			errs = append(errs, fmt.Errorf("%s: %w", t.name, e))
		}
	}
	return now, changed, errors.Join(errs...)
}

type subKey struct {
	name    string
	written uint64 // last written (a FILETIME)
}

// subKeys lists k's keys, each with the time it was last written, without
// opening any of them.
func subKeys(k registry.Key) ([]subKey, error) {
	var out []subKey
	buf := make([]uint16, 256) // (a key's name is at most 255 characters)
	for i := uint32(0); ; i++ {
		n := uint32(len(buf))
		var ft windows.Filetime
		err := windows.RegEnumKeyEx(windows.Handle(k), i, &buf[0], &n, nil, nil, nil, &ft)
		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		out = append(out, subKey{name: windows.UTF16ToString(buf[:n]), written: uint64(ft.HighDateTime)<<32 | uint64(ft.LowDateTime)})
	}
}

// Disarm takes ABA's audit rule off every key it put it on (those of
// people signed in now; the rest stay in their registry file, logging
// nothing with the audit policy put back), and lets the keys Contain
// kept from inheriting it inherit again, as they did before ABA.
func Disarm(st *Store) error {
	var errs []error
	keys := st.Read().Keys
	for key, inherit := range keys {
		if err := winsec.ClearKeyAudit(key, ruleMask, inherit); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", key, err))
		}
	}
	for key, inherit := range keys {
		if _, classes, _ := UserHive(key); !inherit || !classes {
			continue // (only a person's file types' top: Contain's)
		}
		if _, err := winsec.UnprotectKeyAudits(key); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", key, err))
		}
	}
	return errors.Join(errs...)
}

// ---- Taking a command out again ----

// Remove takes out what was written at a hijack point (h, from the audit
// log). Elsewhere than the folder point nothing legitimate writes, and an
// empty key left there would change how Windows opens Settings: the whole
// command key goes, then whatever above it up to the hijack point's top is
// left empty. At the folder point only the value written goes (a file
// manager may have more there). It reports whether anything was there to
// take out.
func Remove(h Hit) (bool, error) {
	if !h.Point.Classes {
		k, err := registry.OpenKey(registry.USERS, h.Key, registry.SET_VALUE|registry.QUERY_VALUE)
		if err != nil {
			return false, ignoreGone(err)
		}
		defer k.Close()
		return deleteValue(k, h.Value)
	}
	if h.Point.Folder {
		k, err := registry.OpenKey(registry.USERS, h.Key, registry.SET_VALUE|registry.QUERY_VALUE)
		if err != nil {
			return false, ignoreGone(err)
		}
		did, err := deleteValue(k, h.Value)
		// The trick writes an empty DelegateExecute next to its command (so
		// the command is used, not Explorer's handler). Left behind, it
		// would break opening folders for this person: it goes too.
		if s, _, e := k.GetStringValue("DelegateExecute"); err == nil && e == nil && strings.TrimSpace(s) == "" {
			_, err = deleteValue(k, "DelegateExecute")
		}
		k.Close()
		if err == nil {
			pruneEmpty(h.Key, len(strings.Split(h.Point.Key, `\`))-1)
		}
		return did, err
	}
	did, err := deleteTree(h.Key)
	if err == nil {
		pruneEmpty(parentOf(h.Key), len(strings.Split(h.Point.Key, `\`))-1)
	}
	return did, err
}

func deleteValue(k registry.Key, name string) (bool, error) {
	if _, _, err := k.GetValue(name, nil); err != nil {
		return false, nil
	}
	return true, ignoreGone(k.DeleteValue(name))
}

// deleteTree deletes HKEY_USERS\key with what's in it.
func deleteTree(key string) (bool, error) {
	k, err := registry.OpenKey(registry.USERS, key, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return false, ignoreGone(err)
	}
	subs, _ := k.ReadSubKeyNames(-1)
	k.Close()
	for _, s := range subs {
		if _, err := deleteTree(key + `\` + s); err != nil {
			return false, err
		}
	}
	return true, ignoreGone(registry.DeleteKey(registry.USERS, key))
}

// pruneEmpty deletes key if it has no values and no keys under it, then
// its parent the same way: at most levels keys up (never a hive's top).
func pruneEmpty(key string, levels int) {
	for i := 0; i < levels && strings.Contains(key, `\`); i++ {
		k, err := registry.OpenKey(registry.USERS, key, registry.QUERY_VALUE)
		if err != nil {
			return
		}
		info, err := k.Stat()
		k.Close()
		if err != nil || info.SubKeyCount > 0 || info.ValueCount > 0 {
			return
		}
		if registry.DeleteKey(registry.USERS, key) != nil {
			return
		}
		key = parentOf(key)
	}
}

func parentOf(key string) string {
	if i := strings.LastIndexByte(key, '\\'); i >= 0 {
		return key[:i]
	}
	return key
}

func ignoreGone(err error) error {
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_KEY_DELETED) {
		return nil
	}
	return err
}

// ---- The look-alike Windows folder ----

// SystemDrive is the drive Windows is on ("C:").
func SystemDrive() string {
	if d := os.Getenv("SystemDrive"); len(d) == 2 && d[1] == ':' {
		return d
	}
	if w, err := windows.GetWindowsDirectory(); err == nil && len(w) >= 2 {
		return w[:2]
	}
	return "C:"
}

func long(p string) string { return `\\?\` + p }

// MockState is how the look-alike Windows folder is.
type MockState int

const (
	MockMissing MockState = iota
	MockOurs              // there, owned by Windows' own account, as ABA makes it
	MockOther             // there, but not as ABA makes it: someone else's
)

// Mock reports how the look-alike folder at path is.
func Mock(path string) MockState {
	fi, err := os.Lstat(long(path))
	if err != nil {
		return MockMissing
	}
	if !fi.IsDir() || fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return MockOther
	}
	sd, err := windows.GetNamedSecurityInfo(long(path), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return MockOther
	}
	owner, _, err := sd.Owner()
	system, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil || system == nil || !owner.Equals(system) {
		return MockOther
	}
	want, err := windows.SecurityDescriptorFromString(winsec.MockFolderSDDL)
	if err != nil {
		return MockOther
	}
	gotD, _, err1 := sd.DACL()
	wantD, _, err2 := want.DACL()
	if err1 != nil || err2 != nil || aclString(gotD) != aclString(wantD) {
		return MockOther
	}
	if _, err := os.Lstat(long(path + `\System32`)); err != nil {
		return MockOther
	}
	return MockOurs
}

// aclString is an ACL's entries as text, to compare two.
func aclString(acl *windows.ACL) string {
	if acl == nil {
		return ""
	}
	size := *(*uint16)(unsafe.Add(unsafe.Pointer(acl), 2))
	return string(unsafe.Slice((*byte)(unsafe.Pointer(acl)), int(size)))
}

// MakeMock makes the look-alike folder at path, with System32 in it,
// owned by Windows' own account, read-only to everyone else, auditing every
// attempt to change it, and hidden like a system folder.
//
// Anyone may make a folder at the top of the system drive, where it goes.
// So it's made (or, half made by an earlier try, opened) as itself, never
// through a junction or link that's there instead, and only a plain folder
// of SYSTEM's is taken as that earlier try's: anything else at its name is
// someone else's and left alone (Mock then says so). Its permissions are
// set on the handle that made or checked it, never by name.
func MakeMock(path string) error {
	sd, err := windows.SecurityDescriptorFromString(winsec.MockFolderSDDL)
	if err != nil {
		return err
	}
	// (Setting an audit rule needs the privilege on: with it off, a
	// security descriptor that has one is refused. The restore privilege
	// lets an administrator, not only SYSTEM, make it SYSTEM's.)
	if err := winsec.EnablePrivilege(winsec.SeSecurityPrivilege); err != nil {
		return err
	}
	winsec.EnablePrivilege("SeRestorePrivilege")
	// Made with its permissions and audit rule from the start (nobody but
	// administrators can do anything in it at any moment); its owner, which
	// the maker can't always name at that point, is set right after, on the
	// handle (setSD).
	made := sd
	if rest, ok := strings.CutPrefix(winsec.MockFolderSDDL, "O:SYG:SY"); ok {
		if m, err := windows.SecurityDescriptorFromString(rest); err == nil {
			made = m
		}
	}
	top, err := mockDir(0, `\??\`+path, made)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	defer windows.CloseHandle(top)
	sub, err := mockDir(top, "System32", made)
	if err != nil {
		return fmt.Errorf("%s\\System32: %w", path, err)
	}
	defer windows.CloseHandle(sub)
	// (Set again all the same: a folder that was there already, half made
	// by an earlier try, gets it too.)
	for _, h := range []windows.Handle{top, sub} {
		if err := setSD(h, sd); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	bi := fileBasicInfo{FileAttributes: windows.FILE_ATTRIBUTE_HIDDEN | windows.FILE_ATTRIBUTE_SYSTEM | windows.FILE_ATTRIBUTE_DIRECTORY}
	return windows.SetFileInformationByHandle(top, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&bi)), uint32(unsafe.Sizeof(bi)))
}

// fileBasicInfo is FILE_BASIC_INFO (a zero time: left as it is).
type fileBasicInfo struct {
	CreationTime, LastAccessTime, LastWriteTime, ChangeTime int64
	FileAttributes                                          uint32
	_                                                       uint32
}

// ErrNotOurs: something other than ABA has the look-alike folder's name.
var ErrNotOurs = errors.New("is there already and isn't ABA's (a junction or link, or someone else's folder): left alone")

// mockDir makes folder name (in folder dir, or a full NT path when dir is
// 0) with sd, or opens it if it's there, as itself: a junction or link is
// opened, not followed, and refused, and so is a folder that isn't
// SYSTEM's (only SYSTEM, ABA's service, makes one SYSTEM's own).
func mockDir(dir windows.Handle, name string, sd *windows.SECURITY_DESCRIPTOR) (windows.Handle, error) {
	u, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: dir, ObjectName: u, Attributes: windows.OBJ_CASE_INSENSITIVE, SecurityDescriptor: sd}
	oa.Length = uint32(unsafe.Sizeof(oa))
	const access = windows.READ_CONTROL | windows.WRITE_DAC | windows.WRITE_OWNER | windows.ACCESS_SYSTEM_SECURITY |
		windows.FILE_READ_ATTRIBUTES | windows.FILE_WRITE_ATTRIBUTES | windows.FILE_TRAVERSE | windows.SYNCHRONIZE
	var iosb windows.IO_STATUS_BLOCK
	var h windows.Handle
	st := windows.NtCreateFile(&h, access, &oa, &iosb, nil, windows.FILE_ATTRIBUTE_NORMAL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_OPEN_IF,
		windows.FILE_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_OPEN_FOR_BACKUP_INTENT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if st != nil {
		s, ok := st.(windows.NTStatus)
		if !ok {
			return 0, st
		}
		if uint32(s) >= 0x80000000 || h == 0 {
			if s == windows.STATUS_NOT_A_DIRECTORY {
				return 0, ErrNotOurs
			}
			return 0, s.Errno()
		}
	}
	const fileCreated = 2 // IO_STATUS_BLOCK.Information
	if iosb.Information == fileCreated {
		return h, nil
	}
	var t struct{ Attributes, ReparseTag uint32 }
	err = windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo, (*byte)(unsafe.Pointer(&t)), uint32(unsafe.Sizeof(t)))
	if err == nil && (t.Attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || t.Attributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0) {
		err = ErrNotOurs
	}
	if err == nil {
		sd, e := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
		system, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
		var o *windows.SID
		if e == nil {
			o, _, e = sd.Owner()
		}
		if e != nil || o == nil || system == nil || !o.Equals(system) {
			err = ErrNotOurs
		}
	}
	if err != nil {
		windows.CloseHandle(h)
		return 0, err
	}
	return h, nil
}

func setSD(h windows.Handle, sd *windows.SECURITY_DESCRIPTOR) error {
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	group, _, _ := sd.Group()
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	sacl, _, err := sd.SACL()
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|
			windows.PROTECTED_DACL_SECURITY_INFORMATION|windows.SACL_SECURITY_INFORMATION|windows.PROTECTED_SACL_SECURITY_INFORMATION,
		owner, group, dacl, sacl)
}

// RemoveMock removes the look-alike folder ABA made at path (and only if
// it's still as ABA made it, with nothing in it).
func RemoveMock(path string) error {
	if Mock(path) != MockOurs {
		return nil
	}
	if err := os.Remove(long(path + `\System32`)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(long(path)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
