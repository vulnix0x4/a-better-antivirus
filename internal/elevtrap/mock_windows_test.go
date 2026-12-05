package elevtrap

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/winsec"
)

// The look-alike folder goes at the top of the system drive, where anyone
// may make a folder. Made where something else is at its name already (a
// junction a program put there just before, or a folder of its own), ABA
// leaves that alone: it never makes folders, sets permissions or audit rules
// or changes attributes through it. (In a folder of the test's own, not C:\.)

func mockSetup(t *testing.T) string {
	t.Helper()
	if !windows.GetCurrentProcessToken().IsElevated() || winsec.EnablePrivilege(winsec.SeSecurityPrivilege) != nil {
		t.Skip("needs an elevated test run (audit rules, owners)")
	}
	return t.TempDir()
}

// sdOf is everything about p's security and attributes, as text.
func sdOf(t *testing.T, p string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.SACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("%s: %v", p, err)
	}
	u, _ := windows.UTF16PtrFromString(p)
	a, _ := windows.GetFileAttributes(u)
	return fmt.Sprintf("%s attributes %#x", sd, a)
}

func TestMakeMock(t *testing.T) {
	dir := mockSetup(t)
	p := filepath.Join(dir, "Windows ")
	if Mock(p) != MockMissing {
		t.Fatal("there before it was made")
	}
	if err := MakeMock(p); err != nil {
		t.Fatal(err)
	}
	if got := Mock(p); got != MockOurs {
		t.Fatalf("Mock = %v after MakeMock, want MockOurs", got)
	}
	// Made again over an earlier try's: fine.
	if err := MakeMock(p); err != nil {
		t.Errorf("MakeMock over its own folder: %v", err)
	}
	if err := RemoveMock(p); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(`\\?\` + p); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("still there after RemoveMock: %v", err)
	}
}

func TestMakeMockLeavesAJunctionAlone(t *testing.T) {
	dir := mockSetup(t)
	target := filepath.Join(dir, "System folder")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(target, "keep.txt"), []byte("x"), 0o644)
	// (Named without the trailing space, which mklink can't make.)
	p := filepath.Join(dir, "Windows")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", p, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v %s", err, out)
	}
	before := sdOf(t, target)
	if err := MakeMock(p); !errors.Is(err, ErrNotOurs) {
		t.Errorf("MakeMock on a junction: %v, want ErrNotOurs", err)
	}
	if after := sdOf(t, target); after != before {
		t.Errorf("the junction's target was changed:\n was %s\n now %s", before, after)
	}
	if _, err := os.Lstat(filepath.Join(target, "System32")); err == nil {
		t.Error("a System32 folder was made through the junction")
	}
	if Mock(p) != MockOther {
		t.Error("a junction isn't reported as someone else's")
	}
	if err := RemoveMock(p); err != nil {
		t.Errorf("RemoveMock: %v", err)
	}
	if _, err := os.Stat(filepath.Join(target, "keep.txt")); err != nil {
		t.Errorf("the junction's target lost its file: %v", err)
	}
}

// A folder somebody else made at its name (here owned by an ordinary
// account) isn't taken over either.
func TestMakeMockLeavesSomeonesFolderAlone(t *testing.T) {
	dir := mockSetup(t)
	p := filepath.Join(dir, "Windows ")
	if err := os.Mkdir(`\\?\`+p, 0o755); err != nil {
		t.Fatal(err)
	}
	other, _ := windows.CreateWellKnownSid(windows.WinNetworkServiceSid)
	if err := winsec.EnablePrivilege("SeRestorePrivilege"); err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(`\\?\`+p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, other, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	before := sdOf(t, `\\?\`+p)
	if err := MakeMock(p); !errors.Is(err, ErrNotOurs) {
		t.Errorf("MakeMock on someone's folder: %v, want ErrNotOurs", err)
	}
	if after := sdOf(t, `\\?\`+p); after != before {
		t.Errorf("someone's folder was changed:\n was %s\n now %s", before, after)
	}
	if _, err := os.Lstat(`\\?\` + p + `\System32`); err == nil {
		t.Error("a System32 folder was made in someone's folder")
	}
}
