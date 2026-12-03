package winsec

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"
)

// A lab check, run by hand in a test VM as an administrator (ABA_LAB=1):
// it changes the audit policy and your registry's audit rules for a while.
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
	const mask = KeySetValue | KeyCreateSubKey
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

// A lab check, as above: the rule only the keys made right under the
// Classes key get (SetKeyAuditChildren) logs a key made under such a key
// (4663, "Create sub-key", with the process), however the path is made:
// reg.exe, or one call that makes every level (as a program's
// RegCreateKeyEx does). Keys deeper down, and keys made under keys that
// were there before, aren't logged.
func TestLabChildRuleLogsTheTopOfNewPaths(t *testing.T) {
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
	had, _ := HasKeyAudit(root, KeyCreateSubKey, true)
	if err := SetKeyAuditChildren(root, KeyCreateSubKey); err != nil {
		t.Fatal(err)
	}
	if !had {
		defer func() {
			if err := ClearKeyAudit(root, KeyCreateSubKey, true); err != nil {
				t.Error(err)
			}
		}()
	}
	n := time.Now().UnixNano() % 100000
	byReg, byAPI := fmt.Sprintf("aba-lab-r%d", n), fmt.Sprintf("aba-lab-a%d", n)
	start := time.Now().Add(-time.Second)
	if out, err := exec.Command("reg.exe", "add", `HKCU\Software\Classes\`+byReg+`\Shell\Open\command`, "/ve", "/d", `C:\lab\payload.exe`, "/f").CombinedOutput(); err != nil {
		t.Fatalf("reg add: %v %s", err, out)
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Classes\`+byAPI+`\Shell\Open\command`, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	k.SetStringValue("", `C:\lab\payload.exe`)
	k.Close()
	for _, name := range []string{byReg, byAPI} {
		for _, p := range []string{`\Shell\Open\command`, `\Shell\Open`, `\Shell`, ""} {
			defer registry.DeleteKey(registry.CURRENT_USER, `Software\Classes\`+name+p)
		}
	}
	// A key made under a key there before the rule: not logged.
	if k, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Classes\Local Settings\aba-lab-old`, registry.SET_VALUE); err == nil {
		k.Close()
		defer registry.DeleteKey(registry.CURRENT_USER, `Software\Classes\Local Settings\aba-lab-old`)
	}
	time.Sleep(3 * time.Second)
	q := fmt.Sprintf("*[System[(EventID=4657 or EventID=4663) and TimeCreated[@SystemTime>='%s']]]", start.UTC().Format("2006-01-02T15:04:05.000Z"))
	ev, err := exec.Command("wevtutil.exe", "qe", "Security", "/q:"+q, "/f:text").CombinedOutput()
	if err != nil {
		t.Fatalf("wevtutil: %v %s", err, ev)
	}
	t.Logf("events:\n%s", ev)
	s := string(ev)
	for _, name := range []string{byReg, byAPI} {
		if !strings.Contains(s, `_Classes\`+name+"\r\n") {
			t.Errorf("%s: no event for a key made under it", name)
		}
		if strings.Contains(s, name+`\Shell`) {
			t.Errorf("%s: a deeper key was logged too", name)
		}
	}
	if strings.Contains(s, "Local Settings") {
		t.Errorf("a key made under an old key was logged")
	}
}
