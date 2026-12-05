package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/winsec"
)

// The data folder made before ABA by someone who isn't an administrator
// (anyone may make a folder in C:\ProgramData): a junction to another
// folder, or a folder of their own. ABA moves it aside and makes its own;
// it never locks, writes into or reads the other folder. One an
// administrator made (an older ABA) is kept as it is. (In a folder of the
// test's own standing for C:\ProgramData.)

func claimSetup(t *testing.T) (programData string) {
	t.Helper()
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated test run (owners)")
	}
	return t.TempDir()
}

func dacl(t *testing.T, p string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("%s: %v", p, err)
	}
	return sd.String()
}

// movedAside is the folder the data folder in programData was moved to.
func movedAside(t *testing.T, programData string) string {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(programData, "FileAccessMonitor.moved-aside-*"))
	if len(m) != 1 {
		t.Fatalf("moved aside: %v, want one", m)
	}
	return m[0]
}

// ours checks dir is a plain folder now, private, with nothing in it but
// what lockDir makes.
func ours(t *testing.T, dir string) {
	t.Helper()
	h, err := openItself(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	if why := notAdmins(h); why != "" {
		t.Errorf("the data folder %s", why)
	}
	if d := dacl(t, dir); !strings.Contains(d, "D:P") || strings.Contains(d, ";;;BU)") || strings.Contains(d, ";;;AU)") {
		t.Errorf("the data folder's permissions: %s", d)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 || ents[0].Name() != "public" {
		t.Errorf("the new data folder has %v in it", ents)
	}
}

func TestDataFolderThatIsAJunction(t *testing.T) {
	pd := claimSetup(t)
	target := filepath.Join(pd, "Elsewhere")
	os.MkdirAll(target, 0o755)
	os.WriteFile(filepath.Join(target, "keep.txt"), []byte("x"), 0o644)
	dir := filepath.Join(pd, "FileAccessMonitor")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", dir, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v %s", err, out)
	}
	before := dacl(t, target)
	if err := lockDir(dir, filepath.Join(dir, "public")); err != nil {
		t.Fatal(err)
	}
	if after := dacl(t, target); after != before {
		t.Errorf("the junction's target had its permissions changed:\n was %s\n now %s", before, after)
	}
	ents, _ := os.ReadDir(target)
	if len(ents) != 1 || ents[0].Name() != "keep.txt" {
		t.Errorf("the junction's target now has %v in it", ents)
	}
	ours(t, dir)
	aside, _ := windows.UTF16PtrFromString(movedAside(t, pd))
	if a, err := windows.GetFileAttributes(aside); err != nil || a&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
		t.Errorf("what was moved aside isn't the junction (attributes %#x, %v)", a, err)
	}
}

func TestDataFolderSomeoneElseMade(t *testing.T) {
	pd := claimSetup(t)
	dir := filepath.Join(pd, "FileAccessMonitor")
	os.MkdirAll(dir, 0o755)
	planted := filepath.Join(dir, "config.json")
	os.WriteFile(planted, []byte(`{"planted":true}`), 0o644)
	// Theirs: an account that isn't an administrator's (and denies
	// administrators everything, as its owner may).
	other, _ := windows.CreateWellKnownSid(windows.WinNetworkServiceSid)
	if err := winsec.EnablePrivilege("SeRestorePrivilege"); err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, other, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := SetSDDL(dir, "D:P(D;OICI;FA;;;BA)(A;OICI;FA;;;NS)"); err != nil {
		t.Fatal(err)
	}
	if err := lockDir(dir, filepath.Join(dir, "public")); err != nil {
		t.Fatal(err)
	}
	ours(t, dir)
	aside := movedAside(t, pd)
	// (Handed back so the test can look, and clean up.)
	winsec.EnablePrivilege("SeTakeOwnershipPrivilege")
	ba, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	open, _ := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)")
	openDACL, _, _ := open.DACL()
	if err := windows.SetNamedSecurityInfo(aside, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, ba, nil, openDACL, nil); err != nil {
		t.Fatalf("handing the moved folder back: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(aside, "config.json")); err != nil || string(b) != `{"planted":true}` {
		t.Errorf("what they planted should be kept where it was moved, untouched: %q %v", b, err)
	}
}

func TestDataFolderAnAdministratorMade(t *testing.T) {
	pd := claimSetup(t)
	dir := filepath.Join(pd, "FileAccessMonitor")
	os.MkdirAll(dir, 0o755)
	ba, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, ba, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state.json")
	os.WriteFile(state, []byte(`{"baits":{}}`), 0o644)
	if err := lockDir(dir, filepath.Join(dir, "public")); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(state); err != nil || string(b) != `{"baits":{}}` {
		t.Errorf("an older install's records: %q %v", b, err)
	}
	if m, _ := filepath.Glob(filepath.Join(pd, "FileAccessMonitor.moved-aside-*")); len(m) != 0 {
		t.Errorf("an administrator's data folder was moved aside: %v", m)
	}
}

func TestDataFolderMadePrivate(t *testing.T) {
	pd := claimSetup(t)
	dir := filepath.Join(pd, "FileAccessMonitor")
	if err := lockDir(dir, filepath.Join(dir, "public")); err != nil {
		t.Fatal(err)
	}
	ours(t, dir)
}
