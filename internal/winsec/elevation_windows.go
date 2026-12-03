package winsec

// What the elevation traps (package elevtrap) need from Windows' security
// plumbing: audit rules on registry keys, the "Registry" and "Other Object
// Access Events" audit subcategories, and the look-alike Windows folder's
// permissions.
//
// A registry audit rule is set on the key alone (RegSetKeySecurity), never
// passed on to the keys already below it: your Classes key has thousands,
// and some (Explorer's folder views) are written all day. One that keys
// made later inherit is how a key that doesn't exist yet (where a way
// around the admin prompt writes) is audited the moment it's made, without
// ABA ever making it; StripInheritedKeyAudit takes the inherited copy off
// a key made later that isn't one of those.

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Audit subcategories (locale-independent).
var (
	// (RegistryAuditGUID, "Registry", is in watch_windows.go: 4657, a value
	// was changed, on keys with an audit rule.)

	// OtherObjectAccessGUID is "Other Object Access Events": 4698 (a
	// scheduled task was made), 4699 (deleted), 4702 (changed).
	OtherObjectAccessGUID = windows.GUID{Data1: 0x0CCE9227, Data2: 0x69AE, Data3: 0x11D9, Data4: [8]byte{0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30}}
	// HandleManipulationGUID is "Handle Manipulation". Its failures are
	// what make Windows log a refused file open or create (4656 "Audit
	// Failure") on an object whose rule logs failures: with "File System"
	// failures alone, Windows 11 24H2 logs nothing (seen in the lab).
	HandleManipulationGUID = windows.GUID{Data1: 0x0CCE9223, Data2: 0x69AE, Data3: 0x11D9, Data4: [8]byte{0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30}}
)

// EnsureSubcategoryAudit turns on want in a subcategory, keeping what else
// is on. It returns whether it had to change anything.
func EnsureSubcategoryAudit(g windows.GUID, want uint32) (changed bool, err error) {
	cur, err := SubcategoryAudit(g)
	if err != nil {
		return false, err
	}
	if cur&want == want {
		return false, nil
	}
	return true, SetSubcategoryAudit(g, cur|want)
}

// ---- Audit rules on registry keys ----

const (
	// KeySetValue is the registry right audited.
	KeySetValue  = 0x0002
	readControl  = 0x00020000
	accessSysSec = 0x01000000 // ACCESS_SYSTEM_SECURITY
)

var procRegSetKeySecurity = advapi.NewProc("RegSetKeySecurity")

// openKeySecurity opens HKEY_USERS\path to read and change its audit rules.
func openKeySecurity(path string) (registry.Key, error) {
	if err := EnablePrivilege(SeSecurityPrivilege); err != nil {
		return 0, err
	}
	return registry.OpenKey(registry.USERS, path, accessSysSec|readControl)
}

func keySACL(k registry.Key) (*windows.ACL, error) {
	sd, err := windows.GetSecurityInfo(windows.Handle(k), windows.SE_REGISTRY_KEY, windows.SACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	sacl, _, err := sd.SACL()
	if err != nil {
		return nil, nil // no SACL at all
	}
	return sacl, nil
}

// keyACEs lists the indexes of ABA's rule (Everyone, successes, exactly
// mask, inherited by new keys or not) in acl. Copies a key inherited
// aren't ABA's rule (they go when it goes).
func keyACEs(acl *windows.ACL, mask uint32, inherit bool) []uint32 {
	return aceIndexes(acl, mask, func(f uint8) bool {
		return f&windows.INHERITED_ACE == 0 && (f&windows.CONTAINER_INHERIT_ACE != 0) == inherit
	})
}

// inheritedACEs lists the indexes of the copies of ABA's rule (mask) that
// acl's key inherited from the key above it.
func inheritedACEs(acl *windows.ACL, mask uint32) []uint32 {
	return aceIndexes(acl, mask, func(f uint8) bool { return f&windows.INHERITED_ACE != 0 })
}

// aceIndexes lists the indexes of the audit entries in acl for Everyone's
// successful uses of exactly mask whose flags pass want.
func aceIndexes(acl *windows.ACL, mask uint32, want func(flags uint8) bool) []uint32 {
	if acl == nil {
		return nil
	}
	everyone, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		return nil
	}
	var out []uint32
	n := aclAceCount(acl)
	for i := uint32(0); i < n; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil {
			continue
		}
		if ace.Header.AceType != systemAuditAceType || uint32(ace.Mask) != mask {
			continue
		}
		if f := ace.Header.AceFlags; f&successfulAccessAceFlag == 0 || !want(f) {
			continue
		}
		if (*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(everyone) {
			out = append(out, i)
		}
	}
	return out
}

// HasKeyAudit reports whether ABA's rule (mask; passed on to keys made
// later or not) is on HKEY_USERS\path.
func HasKeyAudit(path string, mask uint32, inherit bool) (bool, error) {
	k, err := openKeySecurity(path)
	if err != nil {
		return false, err
	}
	defer k.Close()
	sacl, err := keySACL(k)
	if err != nil {
		return false, err
	}
	return len(keyACEs(sacl, mask, inherit)) > 0, nil
}

// SetKeyAudit adds ABA's rule to HKEY_USERS\path, keeping its other audit
// rules: successful uses of mask by anyone are logged. inherit: keys made
// under it from now on get the rule too (keys already there don't).
func SetKeyAudit(path string, mask uint32, inherit bool) error {
	var flags uint32
	if inherit {
		flags = windows.CONTAINER_INHERIT_ACE
	}
	return setKeyAudit(path, mask, inherit, flags)
}

func setKeyAudit(path string, mask uint32, inherit bool, flags uint32) error {
	k, err := openKeySecurity(path)
	if err != nil {
		return err
	}
	defer k.Close()
	sacl, err := keySACL(k)
	if err != nil {
		return err
	}
	if len(keyACEs(sacl, mask, inherit)) > 0 {
		return nil
	}
	everyone, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		return err
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.ACCESS_MASK(mask),
		AccessMode:        windows.SET_AUDIT_SUCCESS,
		Inheritance:       flags,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(everyone),
		},
	}}, sacl)
	if err != nil {
		return err
	}
	sd, err := windows.NewSecurityDescriptor()
	if err != nil {
		return err
	}
	if err := sd.SetSACL(acl, true, false); err != nil {
		return err
	}
	// (RegSetKeySecurity, not SetSecurityInfo: that one would pass the
	// rule on to every key already below this one.)
	if r, _, _ := procRegSetKeySecurity.Call(uintptr(k), uintptr(windows.SACL_SECURITY_INFORMATION), uintptr(unsafe.Pointer(sd))); r != 0 {
		return fmt.Errorf("RegSetKeySecurity: %w", windows.Errno(r))
	}
	return nil
}

// ClearKeyAudit takes ABA's rule off HKEY_USERS\path, and the copies keys
// made under it since inherited (Windows passes the change on), and
// nothing else. A key that's gone is fine.
func ClearKeyAudit(path string, mask uint32, inherit bool) error {
	k, err := openKeySecurity(path)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return nil
	}
	if err != nil {
		return err
	}
	defer k.Close()
	sacl, err := keySACL(k)
	if err != nil {
		return err
	}
	idx := keyACEs(sacl, mask, inherit)
	if len(idx) == 0 {
		return nil
	}
	acl, err := withoutACEs(sacl, idx)
	if err != nil {
		return err
	}
	k2, err := registry.OpenKey(registry.USERS, path, accessSysSec|readControl|windows.WRITE_DAC)
	if err != nil {
		return err
	}
	defer k2.Close()
	return windows.SetSecurityInfo(windows.Handle(k2), windows.SE_REGISTRY_KEY, windows.SACL_SECURITY_INFORMATION, nil, nil, nil, acl)
}

// withoutACEs is a copy of acl without the entries at idx (ascending).
func withoutACEs(acl *windows.ACL, idx []uint32) (*windows.ACL, error) {
	size := *(*uint16)(unsafe.Add(unsafe.Pointer(acl), 2))
	buf := make([]uint64, (int(size)+7)/8)
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), int(size)), unsafe.Slice((*byte)(unsafe.Pointer(acl)), int(size)))
	out := (*windows.ACL)(unsafe.Pointer(&buf[0]))
	for i := len(idx) - 1; i >= 0; i-- {
		if r, _, e := procDeleteAce.Call(uintptr(unsafe.Pointer(out)), uintptr(idx[i])); r == 0 {
			return nil, e
		}
	}
	return out, nil
}

// StripInheritedKeyAudit takes the copy of ABA's rule (mask) that
// HKEY_USERS\path inherited off it, and off the keys below it, leaving
// every other rule as it is: a key made under one where ABA's rule is
// passed on, that has nothing to do with what that rule is for. The key
// stops taking rules from the key above it (its other inherited rules
// stay, as its own), and Windows passes that on to the keys below it:
// taking an inherited copy off a key with RegSetKeySecurity alone doesn't
// hold (the lab: the keys below kept logging). It says whether it changed
// the key. A key that's gone is fine.
func StripInheritedKeyAudit(path string, mask uint32) (bool, error) {
	k, err := openKeySecurity(path)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	sacl, err := keySACL(k)
	k.Close()
	if err != nil {
		return false, err
	}
	idx := inheritedACEs(sacl, mask)
	if len(idx) == 0 {
		return false, nil
	}
	acl, err := withoutACEs(sacl, idx)
	if err != nil {
		return false, err
	}
	ownACEs(acl)
	err = windows.SetNamedSecurityInfo(`USERS\`+path, windows.SE_REGISTRY_KEY,
		windows.SACL_SECURITY_INFORMATION|windows.PROTECTED_SACL_SECURITY_INFORMATION, nil, nil, nil, acl)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return false, nil
	}
	return err == nil, err
}

// ownACEs makes the entries acl's key inherited its own (once it stops
// taking rules from the key above it, they'd go otherwise).
func ownACEs(acl *windows.ACL) {
	n := aclAceCount(acl)
	for i := uint32(0); i < n; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) == nil {
			ace.Header.AceFlags &^= windows.INHERITED_ACE
		}
	}
}

// UnprotectKeyAudits puts back how the keys right under HKEY_USERS\path
// took audit rules from it before StripInheritedKeyAudit: each one it
// stopped taking them that has none of its own (a protected, empty audit
// list) takes them from path again. Run once ABA's rule is off path, so
// there is nothing left there for them to take. It says how many keys it
// changed. A key that's gone is fine.
func UnprotectKeyAudits(path string) (int, error) {
	k, err := registry.OpenKey(registry.USERS, path, registry.ENUMERATE_SUB_KEYS)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	names, err := k.ReadSubKeyNames(-1)
	k.Close()
	if err != nil {
		return 0, err
	}
	n := 0
	var errs []error
	for _, name := range names {
		changed, err := unprotectKeyAudit(path + `\` + name)
		if changed {
			n++
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
	}
	return n, errors.Join(errs...)
}

// unprotectKeyAudit lets HKEY_USERS\path take audit rules from the key
// above it again, if it doesn't and has none of its own.
func unprotectKeyAudit(path string) (bool, error) {
	k, err := openKeySecurity(path)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(k), windows.SE_REGISTRY_KEY, windows.SACL_SECURITY_INFORMATION)
	k.Close()
	if err != nil {
		return false, err
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_SACL_PROTECTED == 0 {
		return false, err
	}
	sacl, _, err := sd.SACL()
	if err == nil && sacl != nil && aclAceCount(sacl) > 0 {
		return false, nil // rules of its own: not one ABA left
	}
	err = windows.SetNamedSecurityInfo(`USERS\`+path, windows.SE_REGISTRY_KEY,
		windows.SACL_SECURITY_INFORMATION|windows.UNPROTECTED_SACL_SECURITY_INFORMATION, nil, nil, nil, EmptyACL())
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return false, nil
	}
	return err == nil, err
}

// ---- The look-alike Windows folder ----

// MockFolderSDDL is the look-alike Windows folder's security: Windows'
// own account owns it and alone may change anything in it;
// administrators and everyone signed in may look (Explorer, backups and
// disk tools list it without errors); every attempt to write, make
// something in it, delete it or change its permissions is logged, refused
// or not.
const MockFolderSDDL = "O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;0x1300a9;;;BA)(A;OICI;0x1200a9;;;AU)S:PAI(AU;OICISAFA;0xd0116;;;WD)"

// MockFolderWrite are the rights MockFolderSDDL logs (making a file or a
// folder, changing attributes, deleting, changing the permissions).
const MockFolderWrite = 0xd0116

// EnsureFileSystemFailures turns on failure auditing in the "File System"
// subcategory, keeping what else is on: a refused attempt on an object
// whose rule logs failures (the look-alike Windows folder) is logged then.
func EnsureFileSystemFailures() (changed bool, err error) {
	return EnsureSubcategoryAudit(FileSystemAuditGUID, AuditFailure)
}
