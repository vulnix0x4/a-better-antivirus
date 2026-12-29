package engine

import (
	"os"
	"testing"

	"golang.org/x/sys/windows/registry"

	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

func TestArkeDelegateWrite(t *testing.T) {
	oa := &detect.Access{
		Op: detect.OpElevate, PID: uint32(os.Getpid()), Created: 1, UserID: "S-1-5-21-1-2-3-1001",
		Elevate: &detect.Elevate{
			Point: "folder", Where: `HKCU\Software\Classes\Folder\shell\open\command`,
			Value: "DelegateExecute", Data: arkeClass,
		},
	}
	if !arkeDelegateWrite(oa) {
		t.Fatal("expected the Arke registration")
	}
	e, _ := elSetup("balanced")
	if e.IsVerifiedFolderRegistration(oa) {
		t.Fatal("accepted the test runner as Arke")
	}
	for _, edit := range []func(*detect.Elevate){
		func(el *detect.Elevate) { el.Value = "" },
		func(el *detect.Elevate) { el.Data += " extra" },
		func(el *detect.Elevate) { el.Point = "ms-settings" },
		func(el *detect.Elevate) { el.Writer = "reg.exe" },
		func(el *detect.Elevate) { el.Removed = true },
	} {
		el := *oa.Elevate
		edit(&el)
		other := *oa
		other.Elevate = &el
		if arkeDelegateWrite(&other) {
			t.Fatalf("accepted an unrelated write: %+v", el)
		}
	}
	if bad, _ := e.FolderCommandBad(arkeClass, nil); !bad {
		t.Fatal("a class ID alone is not a verified registration")
	}
}
func TestArkeRegistration(t *testing.T) {
	const sid = "S-1-5-21-1-2-3-1001"
	const exe = `C:\Users\Example\AppData\Local\Programs\Arke\arke.exe`
	type entry struct {
		root       registry.Key
		path, name string
	}
	command := sid + `_Classes\Folder\shell\open\command`
	server := `\CLSID\` + arkeClass + `\LocalServer32`
	values := map[entry]string{
		{registry.USERS, command, "DelegateExecute"}:                             arkeClass,
		{registry.USERS, command, ""}:                                            `"` + exe + `" "%1"`,
		{registry.USERS, sid + "_Classes" + server, ""}:                          `"` + exe + `"`,
		{registry.LOCAL_MACHINE, `Software\Classes` + server, ""}:                `"` + exe + `"`,
		{registry.LOCAL_MACHINE, `Software\Classes\AppID\` + arkeClass, "RunAs"}: "Interactive User",
	}
	matches := func(root registry.Key, path, name, expected string) bool {
		return values[entry{root, path, name}] == expected
	}
	if !arkeRegistrationMatches(sid, exe, arke152, matches) {
		t.Fatal("rejected the verified registration")
	}
	if arkeRegistrationMatches(sid, exe, "different hash", matches) {
		t.Fatal("accepted a different binary")
	}
	for key, value := range values {
		values[key] = value + " extra"
		if arkeRegistrationMatches(sid, exe, arke152, matches) {
			t.Fatalf("accepted a changed registry value: %+v", key)
		}
		values[key] = value
	}
}
