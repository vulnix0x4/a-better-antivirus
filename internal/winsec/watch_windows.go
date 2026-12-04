package winsec

// The Defender watch's audit rules (see package defblind): on
// HKLM\SOFTWARE\Policies, so the Security log names the program that sets a
// policy value (event 4657), and on the browsers' install folders, so it
// names the program that makes or changes a file there (event 4663). Both
// only log changes, only successes, and only by their exact shape are they
// ABA's: they're added to whatever audit rules there are, and removing them
// takes only them.

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// A rule ABA adds: its mask and inheritance, which together say it's ABA's.
type AuditRule struct {
	Type    windows.SE_OBJECT_TYPE
	Mask    uint32
	Inherit uint32
}

// PolicyAudit audits setting a value or adding a key under the policies key
// and every key below it.
var PolicyAudit = AuditRule{Type: windows.SE_REGISTRY_KEY, Mask: windows.KEY_SET_VALUE | windows.KEY_CREATE_SUB_KEY,
	Inherit: windows.CONTAINER_INHERIT_ACE}

// BrowserFolderAudit audits making a file or folder in a browser's install
// folder (a folder's AddFile and AddSubdirectory are a file's WriteData and
// AppendData) and writing to a file in it, all the way down.
var BrowserFolderAudit = AuditRule{Type: windows.SE_FILE_OBJECT, Mask: fileWriteData | fileAppendData,
	Inherit: windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE}

// RegistryAuditGUID is the locale-independent "Registry" audit subcategory.
var RegistryAuditGUID = windows.GUID{Data1: 0x0CCE921E, Data2: 0x69AE, Data3: 0x11D9, Data4: [8]byte{0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30}}

func objectSACL(r AuditRule, name string) (*windows.ACL, error) {
	if err := EnablePrivilege(SeSecurityPrivilege); err != nil {
		return nil, err
	}
	sd, err := windows.GetNamedSecurityInfo(name, r.Type, windows.SACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	sacl, _, err := sd.SACL()
	if err != nil || sacl == nil {
		return nil, nil // none at all
	}
	return sacl, nil
}

// ruleACEs lists the indexes of r in acl.
func (r AuditRule) ruleACEs(acl *windows.ACL) []uint32 {
	if acl == nil {
		return nil
	}
	everyone, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		return nil
	}
	var out []uint32
	for i := uint32(0); i < aclAceCount(acl); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil {
			continue
		}
		if ace.Header.AceType != systemAuditAceType || uint32(ace.Mask) != r.Mask {
			continue
		}
		flags := uint32(ace.Header.AceFlags)
		if flags&(windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE|windows.NO_PROPAGATE_INHERIT_ACE|windows.INHERIT_ONLY_ACE) != r.Inherit ||
			flags&successfulAccessAceFlag == 0 || flags&windows.INHERITED_ACE != 0 {
			continue
		}
		if (*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(everyone) {
			out = append(out, i)
		}
	}
	return out
}

// Has reports whether rule r is on the object name (a registry key as
// "MACHINE\SOFTWARE\...", or a folder).
func (r AuditRule) Has(name string) (bool, error) {
	sacl, err := objectSACL(r, name)
	if err != nil {
		return false, err
	}
	return len(r.ruleACEs(sacl)) > 0, nil
}

// Set adds rule r to name (if it isn't there), keeping its other audit
// rules. Windows passes it on to what's below, now and from then on.
func (r AuditRule) Set(name string) error {
	sacl, err := objectSACL(r, name)
	if err != nil {
		return err
	}
	if len(r.ruleACEs(sacl)) > 0 {
		return nil
	}
	everyone, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		return err
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.ACCESS_MASK(r.Mask),
		AccessMode:        windows.SET_AUDIT_SUCCESS,
		Inheritance:       r.Inherit,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(everyone),
		},
	}}, sacl)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(name, r.Type, windows.SACL_SECURITY_INFORMATION, nil, nil, nil, acl)
}

// Clear removes rule r from name, and nothing else.
func (r AuditRule) Clear(name string) error {
	sacl, err := objectSACL(r, name)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil
		}
		return err
	}
	idx := r.ruleACEs(sacl)
	if len(idx) == 0 {
		return nil
	}
	size := *(*uint16)(unsafe.Add(unsafe.Pointer(sacl), 2))
	buf := make([]uint64, (int(size)+7)/8)
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), int(size)), unsafe.Slice((*byte)(unsafe.Pointer(sacl)), int(size)))
	acl := (*windows.ACL)(unsafe.Pointer(&buf[0]))
	for i := len(idx) - 1; i >= 0; i-- {
		if r, _, e := procDeleteAce.Call(uintptr(unsafe.Pointer(acl)), uintptr(idx[i])); r == 0 {
			return e
		}
	}
	return windows.SetNamedSecurityInfo(name, r.Type, windows.SACL_SECURITY_INFORMATION, nil, nil, nil, acl)
}

// SubcategoryAudit returns an audit subcategory's flags (AuditSuccess|AuditFailure).
func SubcategoryAudit(g windows.GUID) (uint32, error) {
	if err := EnablePrivilege(SeSecurityPrivilege); err != nil {
		return 0, err
	}
	var out *auditPolicyInformation
	r, _, e := procAuditQuerySystemPolicy.Call(uintptr(unsafe.Pointer(&g)), 1, uintptr(unsafe.Pointer(&out)))
	if r == 0 {
		return 0, fmt.Errorf("AuditQuerySystemPolicy: %w", e)
	}
	defer procAuditFree.Call(uintptr(unsafe.Pointer(out)))
	return out.Info & (AuditSuccess | AuditFailure), nil
}

// SetSubcategoryAudit sets an audit subcategory's flags exactly.
// AuditSetSystemPolicy only adds: given Success while Success and Failure
// are on, it leaves both on (the lab: an uninstall left Failure on that
// way). So a flag that has to go is cleared first, by setting none.
func SetSubcategoryAudit(g windows.GUID, flags uint32) error {
	if err := EnablePrivilege(SeSecurityPrivilege); err != nil {
		return err
	}
	info := flags & (AuditSuccess | AuditFailure)
	if cur, err := SubcategoryAudit(g); err == nil && info != 0 && cur&^info != 0 {
		if err := setAuditInfo(g, auditNone); err != nil {
			return err
		}
	}
	if info == 0 {
		info = auditNone
	}
	return setAuditInfo(g, info)
}

func setAuditInfo(g windows.GUID, info uint32) error {
	p := auditPolicyInformation{SubCategory: g, Info: info}
	r, _, e := procAuditSetSystemPolicy.Call(uintptr(unsafe.Pointer(&p)), 1)
	if r == 0 {
		return fmt.Errorf("AuditSetSystemPolicy: %w", e)
	}
	return nil
}
