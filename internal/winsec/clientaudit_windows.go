package winsec

// The audit rule on a Discord app's modules folder (see package clientfix):
// every file and folder below it inherits "audit writing data, by
// Everyone", so a program that rewrites Discord's startup file, or makes a
// module folder of its own with one in it (Raid), is named in the Security
// log with its process ID. Nothing below the modules folder is written while
// Discord runs: only Discord's own updater, when it installs a module.
//
// Like the flight recorder's rule (recorder_windows.go), it's added to
// whatever audit rules the folder has, never on the folder itself
// (INHERIT_ONLY), and recognised as ABA's by its exact shape (that mask,
// those flags, Everyone), so removing it takes only it.

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// ClientAuditMask is what's audited below a modules folder: writing a
// file's data (on a folder the same bits are adding a file or a folder).
const ClientAuditMask = fileWriteData | fileAppendData

const clientInherit = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE | windows.INHERIT_ONLY_ACE

// clientACEs lists the indexes of ABA's client rules in acl.
func clientACEs(acl *windows.ACL) []uint32 {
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
		if ace.Header.AceType != systemAuditAceType || uint32(ace.Mask) != ClientAuditMask {
			continue
		}
		flags := ace.Header.AceFlags
		if flags&clientInherit != clientInherit || flags&windows.NO_PROPAGATE_INHERIT_ACE != 0 ||
			flags&successfulAccessAceFlag == 0 || flags&windows.INHERITED_ACE != 0 {
			continue
		}
		if (*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(everyone) {
			out = append(out, i)
		}
	}
	return out
}

// HasClientAudit reports whether ABA's client rule is on dir.
func HasClientAudit(dir string) (bool, error) {
	sacl, _, err := folderSACL(dir)
	if err != nil {
		return false, err
	}
	return len(clientACEs(sacl)) > 0, nil
}

// SetClientAudit adds ABA's client rule to dir (if it isn't there), keeping
// any audit rules the folder has. Windows passes it on to everything below
// dir, there now and made later.
func SetClientAudit(dir string) error {
	sacl, _, err := folderSACL(dir)
	if err != nil {
		return err
	}
	if len(clientACEs(sacl)) > 0 {
		return nil
	}
	everyone, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		return err
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: ClientAuditMask,
		AccessMode:        windows.SET_AUDIT_SUCCESS,
		Inheritance:       clientInherit,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(everyone),
		},
	}}, sacl)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.SACL_SECURITY_INFORMATION, nil, nil, nil, acl)
}

// ClearClientAudit removes ABA's client rule from dir (and so from what's
// below it), and nothing else.
func ClearClientAudit(dir string) error {
	sacl, _, err := folderSACL(dir)
	if err != nil {
		return err
	}
	idx := clientACEs(sacl)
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
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.SACL_SECURITY_INFORMATION, nil, nil, nil, acl)
}
