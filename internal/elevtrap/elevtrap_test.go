package elevtrap

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sid = "S-1-5-21-1111111111-2222222222-3333333333-1001"

func TestFromRegistry(t *testing.T) {
	cases := []struct {
		object, value, data string
		want                string // hijack point ID, "" for none
	}{
		// fodhelper.exe / ComputerDefaults.exe, through either name of
		// the person's file types.
		{`\REGISTRY\USER\` + sid + `_Classes\ms-settings\Shell\Open\command`, "", `C:\Users\a\AppData\Local\Temp\p.exe`, "ms-settings"},
		{`\REGISTRY\USER\` + sid + `\SOFTWARE\Classes\ms-settings\shell\open\command`, "DelegateExecute", "", "ms-settings"},
		{`\REGISTRY\USER\` + sid + `_Classes\Folder\shell\open\command`, "", `cmd.exe /c p`, "folder"},
		{`\REGISTRY\USER\` + sid + `_Classes\exefile\shell\runas\command`, "IsolatedCommand", `p.exe`, "exefile-runas"},
		{`\REGISTRY\USER\` + sid + `_Classes\mscfile\shell\open\command`, "", `p.exe`, "mscfile"},
		{`\REGISTRY\USER\` + sid + `_Classes\Launcher.SystemSettings\Shell\Open\command`, "", `p.exe`, "launcher.systemsettings"},
		{`\REGISTRY\USER\` + sid + `_Classes\AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2\Shell\open\command`, "", `p.exe`, "wsreset"},
		// Work or school accounts too.
		{`\REGISTRY\USER\S-1-12-1-1-2-3-4_Classes\ms-settings\Shell\Open\command`, "", `p.exe`, "ms-settings"},
		// SilentCleanup's %windir%.
		{`\REGISTRY\USER\` + sid + `\Environment`, "windir", `cmd /c p.exe &&`, "windir"},
		{`\REGISTRY\USER\` + sid + `\Environment`, "SystemRoot", `C:\evil`, "systemroot"},
		// Nothing to do with it.
		{`\REGISTRY\USER\` + sid + `\Environment`, "Path", `C:\x`, ""},
		{`\REGISTRY\USER\` + sid + `_Classes\ms-settings\Shell\Open`, "", `x`, ""},
		{`\REGISTRY\USER\` + sid + `_Classes\.txt`, "", `txtfile`, ""},
		{`\REGISTRY\USER\` + sid + `_Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU`, "0", `x`, ""},
		{`\REGISTRY\MACHINE\SOFTWARE\Classes\ms-settings\Shell\Open\command`, "", `p.exe`, ""},
		// Windows' own accounts aren't a person's.
		{`\REGISTRY\USER\S-1-5-18\Environment`, "windir", `x`, ""},
		{`\REGISTRY\USER\.DEFAULT\Environment`, "windir", `x`, ""},
	}
	for _, c := range cases {
		h, ok := FromRegistry(c.object, c.value, c.data)
		got := ""
		if ok {
			got = h.Point.ID
		}
		if got != c.want {
			t.Errorf("%s (%s): %q, want %q", c.object, c.value, got, c.want)
		}
		if ok && (h.Data != c.data || h.Value != c.value || !strings.HasPrefix(h.Key, "S-1-") || strings.HasSuffix(h.SID, "_Classes")) {
			t.Errorf("%s: %+v", c.object, h)
		}
	}
}

// A key made under a key made right under the person's file types: only a
// hijack point's top counts, and only ms-settings' and
// Launcher.SystemSettings' making is the trick on its own.
func TestTopFromRegistry(t *testing.T) {
	cases := []struct {
		object string
		points int  // hijack points under it, 0 for none
		sure   bool // making it is the trick on its own
		root   string
	}{
		{`\REGISTRY\USER\` + sid + `_Classes\ms-settings`, 1, true, sid + `_Classes`},
		{`\REGISTRY\USER\` + sid + `\SOFTWARE\Classes\MS-SETTINGS`, 1, true, sid + `\SOFTWARE\Classes`},
		{`\REGISTRY\USER\` + sid + `_Classes\Launcher.SystemSettings`, 1, true, sid + `_Classes`},
		{`\REGISTRY\USER\` + sid + `_Classes\exefile`, 2, false, sid + `_Classes`},
		{`\REGISTRY\USER\` + sid + `_Classes\Folder`, 1, false, sid + `_Classes`},
		{`\REGISTRY\USER\` + sid + `_Classes\mscfile`, 1, false, sid + `_Classes`},
		{`\REGISTRY\USER\` + sid + `_Classes\AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2`, 1, false, sid + `_Classes`},
		// Not a top: deeper, another key, not a person's, the machine's.
		{`\REGISTRY\USER\` + sid + `_Classes\ms-settings\Shell`, 0, false, ""},
		{`\REGISTRY\USER\` + sid + `_Classes\.txt`, 0, false, ""},
		{`\REGISTRY\USER\` + sid + `_Classes\Local Settings`, 0, false, ""},
		{`\REGISTRY\USER\` + sid + `\Environment`, 0, false, ""},
		{`\REGISTRY\USER\S-1-5-18_Classes\ms-settings`, 0, false, ""},
		{`\REGISTRY\MACHINE\SOFTWARE\Classes\ms-settings`, 0, false, ""},
		{`\REGISTRY\USER\` + sid + `_Classes`, 0, false, ""},
	}
	for _, c := range cases {
		top, ok := TopFromRegistry(c.object)
		if ok != (c.points > 0) || len(top.Points) != c.points {
			t.Errorf("%s: %v %+v", c.object, ok, top)
			continue
		}
		if !ok {
			continue
		}
		if top.Sure() != c.sure || top.Root != c.root || top.SID != sid || !strings.HasSuffix(c.object, top.Key) {
			t.Errorf("%s: sure %v root %q sid %q key %q", c.object, top.Sure(), top.Root, top.SID, top.Key)
		}
		for _, p := range top.Points {
			if pk := top.PointKey(p); !strings.HasPrefix(pk, c.root+`\`) || !strings.HasSuffix(pk, p.Key) {
				t.Errorf("%s: point key %q", c.object, pk)
			}
		}
	}
}

func TestIgnored(t *testing.T) {
	ms, _ := FromRegistry(`\REGISTRY\USER\`+sid+`_Classes\ms-settings\Shell\Open\command`, "DelegateExecute", "")
	if Ignored(ms) {
		t.Error("fodhelper's trick's first step (DelegateExecute emptied): not judged")
	}
	ms.Data = "{01234567-89ab-cdef-0123-456789abcdef}"
	if Ignored(ms) {
		t.Error("a handler of its own at ms-settings: not judged")
	}
	ms.Deleted, ms.Data = true, ""
	if !Ignored(ms) {
		t.Error("a value deleted (ABA taking it out): judged")
	}
	env, _ := FromRegistry(`\REGISTRY\USER\`+sid+`\Environment`, "windir", "")
	if !Ignored(env) {
		t.Error("an empty windir: judged")
	}
	env.Data = `cmd /c start p.exe &&`
	if Ignored(env) {
		t.Error("windir pointed elsewhere: not judged")
	}
	f, _ := FromRegistry(`\REGISTRY\USER\`+sid+`_Classes\Folder\shell\open\command`, "DelegateExecute", "{11DBB47C-A525-400B-9E80-A54615A090C0}")
	if !Ignored(f) {
		t.Error("Explorer's own folder handler put back: judged")
	}
	f.Data = `"C:\Program Files\GPSoftware\Directory Opus\dopus.exe" "%1"`
	if Ignored(f) {
		t.Error("a folder command: not judged")
	}
}

func TestProgram(t *testing.T) {
	for cmd, want := range map[string]string{
		`"C:\Program Files\GPSoftware\Directory Opus\dopus.exe" "%1"`: `C:\Program Files\GPSoftware\Directory Opus\dopus.exe`,
		`C:\Program Files\XYplorer\XYplorer.exe "%1"`:                 `C:\Program Files\XYplorer\XYplorer.exe`,
		`cmd.exe /c start p.exe`:                                      `cmd.exe`,
		`powershell -w hidden -c iex`:                                 `powershell`,
		`C:\Users\a\AppData\Local\Temp\p.exe`:                         `C:\Users\a\AppData\Local\Temp\p.exe`,
		`  `:                                                          ``,
		`"C:\unterminated`:                                            `C:\unterminated`,
	} {
		if got := Program(cmd); got != want {
			t.Errorf("Program(%q) = %q, want %q", cmd, got, want)
		}
	}
}

func TestUserHive(t *testing.T) {
	if s, c, ok := UserHive(sid + "_Classes"); !ok || !c || s != sid {
		t.Errorf("classes: %q %v %v", s, c, ok)
	}
	if s, c, ok := UserHive(sid); !ok || c || s != sid {
		t.Errorf("own: %q %v %v", s, c, ok)
	}
	for _, n := range []string{".DEFAULT", "S-1-5-18", "S-1-5-19_Classes", "S-1-5-20"} {
		if _, _, ok := UserHive(n); ok {
			t.Errorf("%s taken for a person's", n)
		}
	}
}

func TestArmed(t *testing.T) {
	var a Armed
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	if a.Get("ms-settings", now) != "" {
		t.Fatal("empty: armed")
	}
	a.Set("ms-settings", "stealer.exe", now)
	if a.Get("ms-settings", now.Add(30*time.Second)) != "stealer.exe" {
		t.Error("not linked a moment later")
	}
	if a.Get("folder", now) != "" {
		t.Error("another point: linked")
	}
	if a.Get("ms-settings", now.Add(10*time.Minute)) != "" {
		t.Error("linked long after")
	}
}

func TestInMock(t *testing.T) {
	for o, want := range map[string]bool{
		`C:\Windows \System32\WinSAT.exe`:     true,
		`C:\Windows `:                         true,
		`\\?\C:\Windows \System32`:            true,
		`c:\windows \system32\x.dll`:          true,
		`C:\Windows\System32\WinSAT.exe`:      false,
		`C:\Windows  \System32\WinSAT.exe`:    false,
		`D:\Windows \System32\WinSAT.exe`:     false,
		`C:\Windows Kits\10\bin\x64\signtool`: false,
	} {
		if got := InMock(o, "C:"); got != want {
			t.Errorf("InMock(%q) = %v", o, got)
		}
	}
	if MockPath(`C:\`) != `C:\Windows ` {
		t.Errorf("MockPath = %q", MockPath(`C:\`))
	}
}

// BigoApp (issue #101) has its Java run at every sign-in, as administrator
// without the prompt, through a task like this one.
const bigoTask = `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><URI>\App_Admin</URI></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>DESKTOP\Admin</UserId></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-21-1-2-3-1001</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><Hidden>true</Hidden></Settings>
  <Actions Context="Author"><Exec><Command>"C:\Users\Admin\AppData\Local\java\java\bin\javaw.exe"</Command><Arguments>-jar "C:\Users\Admin\AppData\Local\java\app.jar" --run</Arguments></Exec></Actions>
</Task>`

func TestParseTask(t *testing.T) {
	task, err := ParseTask(bigoTask)
	if err != nil {
		t.Fatal(err)
	}
	if !task.AtLogon || task.AtBoot || !task.Highest || !task.Hidden || len(task.Actions) != 1 {
		t.Fatalf("%+v", task)
	}
	if a := task.Actions[0]; a.Command != `C:\Users\Admin\AppData\Local\java\java\bin\javaw.exe` || !strings.HasPrefix(a.Args, "-jar") {
		t.Fatalf("%+v", a)
	}
	if _, err := ParseTask("<not a task"); err == nil {
		t.Error("garbage parsed")
	}
}

func TestRuns(t *testing.T) {
	javaw := `C:\Users\Admin\AppData\Local\java\java\bin\javaw.exe`
	args := `-jar "C:\Users\Admin\AppData\Local\java\app.jar" --run`
	expand := func(s string) string {
		return strings.NewReplacer("%windir%", `C:\Windows`, "%WINDIR%", `C:\Windows`).Replace(s)
	}
	cases := []struct {
		command, args, image, cmdline string
		want                          bool
	}{
		{javaw, args, javaw, `"` + javaw + `" -jar "C:\Users\Admin\AppData\Local\java\app.jar" --run`, true},
		{javaw, args, strings.ToUpper(javaw), `javaw.exe  -jar C:\Users\Admin\AppData\Local\java\app.jar --run`, true},
		// The same Java on another jar: not that task's.
		{javaw, args, javaw, `"` + javaw + `" -jar C:\other.jar`, false},
		{javaw, args, `C:\Program Files\Java\bin\javaw.exe`, `javaw -jar "C:\Users\Admin\AppData\Local\java\app.jar" --run`, false},
		{`%windir%\System32\cmd.exe`, `/c p.exe`, `C:\Windows\System32\cmd.exe`, `C:\Windows\System32\cmd.exe /c p.exe`, true},
		// A variable it can't fill in: the rest of the path must match.
		{`%LOCALAPPDATA%\x\run.exe`, ``, `C:\Users\a\AppData\Local\x\run.exe`, `run.exe`, true},
		{`%LOCALAPPDATA%\x\run.exe`, ``, `C:\Users\a\AppData\Local\y\run.exe`, `run.exe`, false},
		// A bare name.
		{`wscript.exe`, `//B C:\u\a.vbs`, `C:\Windows\System32\wscript.exe`, `"C:\Windows\System32\WScript.exe" //B C:\u\a.vbs`, true},
		{`wscript`, ``, `C:\Windows\System32\wscript.exe`, `wscript`, true},
		{`wscript`, ``, `C:\Windows\System32\cscript.exe`, `cscript`, false},
		{``, ``, javaw, javaw, false},
	}
	for _, c := range cases {
		if got := Runs(c.command, c.args, c.image, c.cmdline, expand); got != c.want {
			t.Errorf("Runs(%q, %q, %q, %q) = %v", c.command, c.args, c.image, c.cmdline, got)
		}
	}
}

func TestStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "elevation.json")
	s := Open(path)
	javaw := `C:\Users\Admin\AppData\Local\java\java\bin\javaw.exe`
	at := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	if err := s.AddTask(Born{Task: `\App_Admin`, Command: javaw, Args: `-jar app.jar`, Why: "was made by BigoApp.exe", At: at}); err != nil {
		t.Fatal(err)
	}
	s.Update(func(st *State) {
		st.Audit = map[string]uint32{"{0CCE921E-69AE-11D9-BED3-505054503030}": 0}
		st.Keys = map[string]bool{sid + "_Classes": true}
		st.Mock = `C:\Windows `
	})
	// After a restart: read back from disk.
	s = Open(path)
	b, ok := s.Match(javaw, `"`+javaw+`" -jar app.jar`, nil)
	if !ok || b.Why != "was made by BigoApp.exe" {
		t.Fatalf("not matched after a restart: %+v %v", b, ok)
	}
	if st := s.Read(); st.Mock == "" || !st.Keys[sid+"_Classes"] || len(st.Audit) != 1 {
		t.Fatalf("state lost: %+v", st)
	}
	// Made again: replaced, not doubled.
	s.AddTask(Born{Task: `\app_admin`, Command: javaw, Args: `-jar app2.jar`, Why: "again", At: at.Add(time.Hour)})
	if st := s.Read(); len(st.Tasks) != 1 || st.Tasks[0].Why != "again" {
		t.Fatalf("%+v", st.Tasks)
	}
	if err := s.RemoveTask(`\App_Admin`); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Match(javaw, `"`+javaw+`" -jar app2.jar`, nil); ok {
		t.Fatal("a deleted task still on record")
	}
	// Bounded: the oldest go.
	for i := 0; i < MaxTasks+20; i++ {
		s.AddTask(Born{Task: fmt.Sprintf(`\t%d`, i), Command: `C:\x\p.exe`, Args: fmt.Sprint(i), At: at.Add(time.Duration(i) * time.Minute)})
	}
	st := s.Read()
	if len(st.Tasks) != MaxTasks || st.Tasks[0].Task != `\t20` {
		t.Fatalf("%d tasks, first %s", len(st.Tasks), st.Tasks[0].Task)
	}
	// A damaged file is an empty record, not a crash.
	s2 := Open(filepath.Join(t.TempDir(), "missing.json"))
	if len(s2.Read().Tasks) != 0 {
		t.Fatal("missing file not empty")
	}
}
