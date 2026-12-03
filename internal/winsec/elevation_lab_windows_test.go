package winsec

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// A lab check, run by hand in a test VM as an administrator (ABA_LAB=1):
// it changes the audit policy and your registry's audit rules for a while
// (best without ABA installed).
// It shows that a rule on the Classes key that new keys inherit logs who
// writes a value into a key made after the rule (4657, with the process),
// and that keys already there don't get it.
func TestLabKeyAuditLogsWritesToNewKeys(t *testing.T) {
	if os.Getenv("ABA_LAB") != "1" || !IsElevated() {
		t.Skip("lab only: ABA_LAB=1, as administrator")
	}
	sid, _, err := CurrentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	orig, err := SubcategoryAudit(RegistryAuditGUID)
	if err != nil {
		t.Fatal(err)
	}
	defer SetSubcategoryAudit(RegistryAuditGUID, orig)
	if _, err := EnsureSubcategoryAudit(RegistryAuditGUID, AuditSuccess); err != nil {
		t.Fatal(err)
	}
	root := sid + "_Classes"
	// (ABA's own mask: a rule for Everyone with another one would be merged
	// into ABA's by SetEntriesInAcl, and clearing it afterwards would take
	// ABA's away too.)
	const mask = KeySetValue
	had, _ := HasKeyAudit(root, mask, true)
	if err := SetKeyAudit(root, mask, true); err != nil {
		t.Fatal(err)
	}
	if !had {
		defer func() {
			if err := ClearKeyAudit(root, mask, true); err != nil {
				t.Error(err)
			}
		}()
	}
	if ok, err := HasKeyAudit(root, mask, true); !ok || err != nil {
		t.Fatalf("rule not there: %v %v", ok, err)
	}
	name := fmt.Sprintf("aba-lab-%d", time.Now().UnixNano()%100000)
	start := time.Now().Add(-time.Second)
	out, err := exec.Command("reg.exe", "add", `HKCU\Software\Classes\`+name+`\Shell\Open\command`, "/ve", "/d", `C:\lab\payload.exe`, "/f").CombinedOutput()
	if err != nil {
		t.Fatalf("reg add: %v %s", err, out)
	}
	defer registry.DeleteKey(registry.CURRENT_USER, `Software\Classes\`+name+`\Shell\Open\command`)
	defer registry.DeleteKey(registry.CURRENT_USER, `Software\Classes\`+name+`\Shell\Open`)
	defer registry.DeleteKey(registry.CURRENT_USER, `Software\Classes\`+name+`\Shell`)
	defer registry.DeleteKey(registry.CURRENT_USER, `Software\Classes\`+name)
	// An old key, made before the rule existed: not audited.
	out, _ = exec.Command("reg.exe", "add", `HKCU\Software\Classes\Local Settings`, "/v", "aba-lab", "/d", "x", "/f").CombinedOutput()
	defer exec.Command("reg.exe", "delete", `HKCU\Software\Classes\Local Settings`, "/v", "aba-lab", "/f").Run()
	time.Sleep(3 * time.Second)
	q := fmt.Sprintf("*[System[(EventID=4657 or EventID=4663) and TimeCreated[@SystemTime>='%s']]]", start.UTC().Format("2006-01-02T15:04:05.000Z"))
	ev, err := exec.Command("wevtutil.exe", "qe", "Security", "/q:"+q, "/f:text").CombinedOutput()
	if err != nil {
		t.Fatalf("wevtutil: %v %s", err, ev)
	}
	t.Logf("events:\n%s", ev)
	s := string(ev)
	if !strings.Contains(s, name+`\Shell\Open\command`) || !strings.Contains(s, "payload.exe") || !strings.Contains(strings.ToLower(s), "reg.exe") {
		t.Errorf("no 4657 naming reg.exe and the command")
	}
	if strings.Contains(s, "aba-lab\r\n") && strings.Contains(s, "Local Settings") {
		t.Errorf("an old key was audited too")
	}
}

// A lab check, as above: a key made under the Classes key after the rule
// inherits it, with the keys made under it; StripInheritedKeyAudit takes
// that copy off one such key and the keys below it, so writes there aren't
// logged, while another such key still logs its writes.
func TestLabStripInheritedRule(t *testing.T) {
	if os.Getenv("ABA_LAB") != "1" || !IsElevated() {
		t.Skip("lab only: ABA_LAB=1, as administrator")
	}
	sid, _, err := CurrentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	orig, err := SubcategoryAudit(RegistryAuditGUID)
	if err != nil {
		t.Fatal(err)
	}
	defer SetSubcategoryAudit(RegistryAuditGUID, orig)
	if _, err := EnsureSubcategoryAudit(RegistryAuditGUID, AuditSuccess); err != nil {
		t.Fatal(err)
	}
	root := sid + "_Classes"
	had, _ := HasKeyAudit(root, KeySetValue, true)
	if err := SetKeyAudit(root, KeySetValue, true); err != nil {
		t.Fatal(err)
	}
	if !had {
		defer func() {
			if err := ClearKeyAudit(root, KeySetValue, true); err != nil {
				t.Error(err)
			}
		}()
	}
	n := time.Now().UnixNano() % 100000
	keep, strip := fmt.Sprintf("aba-lab-keep%d", n), fmt.Sprintf("aba-lab-strip%d", n)
	mk := func(path string) registry.Key {
		k, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Classes\`+path, registry.SET_VALUE)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	mk(keep + `\Shell\Open\command`).Close()
	mk(strip + `\Sub\Deeper`).Close()
	defer func() {
		for _, p := range []string{keep + `\Shell\Open\command`, keep + `\Shell\Open`, keep + `\Shell`, keep, strip + `\Sub\Deeper`, strip + `\Sub`, strip} {
			registry.DeleteKey(registry.CURRENT_USER, `Software\Classes\`+p)
		}
	}()
	changed, err := StripInheritedKeyAudit(root+`\`+strip, KeySetValue)
	if err != nil || !changed {
		t.Errorf("not stripped: %v", err)
	}
	if again, _ := StripInheritedKeyAudit(root+`\`+strip, KeySetValue); again {
		t.Errorf("stripped again")
	}
	for _, p := range []string{keep + `\Shell\Open\command`, strip, strip + `\Sub\Deeper`} {
		t.Logf("%s: %s", p, keySDDL(t, root+`\`+p))
	}
	start := time.Now().Add(-time.Second)
	for _, p := range []string{keep + `\Shell\Open\command`, strip + `\Sub\Deeper`, strip} {
		k := mk(p)
		k.SetStringValue("", `C:\lab\payload.exe`)
		k.Close()
	}
	time.Sleep(3 * time.Second)
	q := fmt.Sprintf("*[System[(EventID=4657) and TimeCreated[@SystemTime>='%s']]]", start.UTC().Format("2006-01-02T15:04:05.000Z"))
	ev, err := exec.Command("wevtutil.exe", "qe", "Security", "/q:"+q, "/f:text").CombinedOutput()
	if err != nil {
		t.Fatalf("wevtutil: %v %s", err, ev)
	}
	t.Logf("events:\n%s", ev)
	s := string(ev)
	if !strings.Contains(s, keep+`\Shell\Open\command`) {
		t.Errorf("no 4657 for the key that keeps the rule")
	}
	if strings.Contains(s, strip) {
		t.Errorf("a write under the stripped key was logged")
	}
}

// keySDDL is HKEY_USERS\path's audit rules, for the lab logs.
func keySDDL(t *testing.T, path string) string {
	k, err := openKeySecurity(path)
	if err != nil {
		return err.Error()
	}
	defer k.Close()
	sd, err := windows.GetSecurityInfo(windows.Handle(k), windows.SE_REGISTRY_KEY, windows.SACL_SECURITY_INFORMATION)
	if err != nil {
		return err.Error()
	}
	return sd.String()
}
