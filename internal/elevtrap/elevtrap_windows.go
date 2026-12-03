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

// childMask is what the rule on a person's file types logs about the keys
// made right under it (only those, and only from then on): a key made
// under one (4663). A hijack point's path is made that way, from its top
// (ms-settings, exefile…) down; any other key made there (an installer
// registering a file type) is one event, judged by its name.
const childMask = winsec.KeyCreateSubKey

// watchKeys are the keys of one person's registry (hive, a name from
// Hives) that carry ABA's rule on values set, and whether keys made under
// each later inherit it: in the file types, every part of a hijack point's
// path that exists already (its top made later is caught by the rule on
// the file types themselves: see childMask); in their own part, the
// environment (for %windir%). Never the file types' own top: keys made
// anywhere under it (Explorer's folder views, apps' registrations) would
// all log their writes.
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

// Arm puts ABA's audit rules on every signed-in person's hijack points (a
// person who signs in later is armed the next time round). It returns how
// many people's registries it armed, and what failed. It takes off the
// rule versions before 0.12 put on the top of each person's file types
// (every key made there inherited it).
func Arm(st *Store) (n int, err error) {
	hives, err := Hives()
	if err != nil {
		return 0, err
	}
	var errs []error
	known := st.Read()
	armed, children, people, failed := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	var unrooted []string
	for _, hive := range hives {
		sid, classes, _ := UserHive(hive)
		people[sid] = true
		if classes {
			if inherit, ok := known.Keys[hive]; ok && inherit {
				if e := winsec.ClearKeyAudit(hive, ruleMask, true); e != nil {
					errs = append(errs, fmt.Errorf("%s: taking off the old rule: %w", hive, e))
				} else {
					unrooted = append(unrooted, hive)
				}
			}
			if e := winsec.SetKeyAuditChildren(hive, childMask); e != nil {
				errs = append(errs, fmt.Errorf("%s: %w", hive, e))
				failed[sid] = true
			} else {
				children[hive] = true
			}
		}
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
	fresh := len(unrooted) > 0
	for k := range armed {
		if _, ok := known.Keys[k]; !ok {
			fresh = true
		}
	}
	for k := range children {
		fresh = fresh || !known.Children[k]
	}
	if fresh {
		st.Update(func(s *State) {
			for _, k := range unrooted {
				delete(s.Keys, k)
			}
			if s.Keys == nil {
				s.Keys = map[string]bool{}
			}
			for k, v := range armed {
				s.Keys[k] = v
			}
			if s.Children == nil {
				s.Children = map[string]bool{}
			}
			for k := range children {
				s.Children[k] = true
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

// ArmTop puts ABA's rule on values set on a hijack point's top, made just
// now (t), passed on to the keys made under it from then on.
func ArmTop(st *Store, t Top) error {
	if err := winsec.SetKeyAudit(t.Key, ruleMask, true); err != nil {
		return err
	}
	if _, ok := st.Read().Keys[t.Key]; ok {
		return nil
	}
	return st.Update(func(s *State) {
		if s.Keys == nil {
			s.Keys = map[string]bool{}
		}
		s.Keys[t.Key] = true
	})
}

// Command is what's at hijack point h of the top t now: its command (the
// key's default value), and whether the key is there at all.
func Command(t Top, h classify.HijackPoint) (cmd string, there bool) {
	k, err := registry.OpenKey(registry.USERS, t.PointKey(h), registry.QUERY_VALUE)
	if err != nil {
		return "", false
	}
	defer k.Close()
	cmd, _, _ = k.GetStringValue(h.Value)
	return cmd, true
}

// Disarm takes ABA's audit rules off every key it put them on (those of
// people signed in now; the rest stay in their registry file, logging
// nothing with the audit policy put back).
func Disarm(st *Store) error {
	var errs []error
	s := st.Read()
	for key, inherit := range s.Keys {
		if err := winsec.ClearKeyAudit(key, ruleMask, inherit); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", key, err))
		}
	}
	for key := range s.Children {
		if err := winsec.ClearKeyAudit(key, childMask, true); err != nil {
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
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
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
func MakeMock(path string) error {
	sd, err := windows.SecurityDescriptorFromString(winsec.MockFolderSDDL)
	if err != nil {
		return err
	}
	// (Setting an audit rule needs the privilege on: with it off,
	// CreateDirectory refuses a security descriptor that has one.)
	if err := winsec.EnablePrivilege(winsec.SeSecurityPrivilege); err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	for _, p := range []string{path, path + `\System32`} {
		u, err := windows.UTF16PtrFromString(long(p))
		if err != nil {
			return err
		}
		if err := windows.CreateDirectory(u, sa); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	// (Set again all the same: a folder that was there already, half made
	// by an earlier try, gets it too.)
	for _, p := range []string{path, path + `\System32`} {
		if err := setSD(p, sd); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	u, _ := windows.UTF16PtrFromString(long(path))
	return windows.SetFileAttributes(u, windows.FILE_ATTRIBUTE_HIDDEN|windows.FILE_ATTRIBUTE_SYSTEM)
}

func setSD(path string, sd *windows.SECURITY_DESCRIPTOR) error {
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
	return windows.SetNamedSecurityInfo(long(path), windows.SE_FILE_OBJECT,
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
