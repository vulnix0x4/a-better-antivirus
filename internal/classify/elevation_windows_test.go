package classify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

const (
	elJavaw     = `C:\Users\Admin\AppData\Local\java\java\bin\javaw.exe`
	elPython    = `C:\Users\Admin\AppData\Local\Programs\Python\Python312\python.exe`
	elLauncher  = `C:\Users\Admin\AppData\Local\Programs\m14i33\BigoApp.exe`
	elFod       = `C:\Windows\System32\fodhelper.exe`
	elCD        = `C:\Windows\System32\ComputerDefaults.exe`
	elSdclt     = `C:\Windows\System32\sdclt.exe`
	elControl   = `C:\Windows\System32\control.exe`
	elEventvwr  = `C:\Windows\System32\eventvwr.exe`
	elMmc       = `C:\Windows\System32\mmc.exe`
	elFakeMmc   = `C:\Users\Admin\AppData\Roaming\mmc.exe`
	elCmd       = `C:\Windows\System32\cmd.exe`
	elNotepad   = `C:\Windows\System32\notepad.exe`
	elSvchost   = `C:\Windows\System32\svchost.exe`
	elDllhost   = `C:\Windows\System32\dllhost.exe`
	elCleanmgr  = `C:\Windows\System32\cleanmgr.exe`
	elFakeFod   = `C:\Users\Admin\AppData\Local\Temp\fodhelper.exe`
	elExplorer  = `C:\Windows\explorer.exe`
	elSchtasks  = `C:\Windows\System32\schtasks.exe`
	elPS        = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	elSevenZip  = `C:\Program Files\7-Zip\7zFM.exe`
	elCMSTPLUA  = `C:\Windows\system32\DllHost.exe /Processid:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}`
	elCleanLine = `cmd /c C:\Users\Admin\AppData\Local\Temp\x.exe &REM \system32\cleanmgr.exe /autoclean /d C:`
)

var elSigs = map[string]provenance.Result{
	elJavaw:  {Signed: true, Valid: true, Signer: "Eclipse.org Foundation, Inc."},
	elPython: {Signed: true, Valid: true, Signer: "Python Software Foundation"},
	elFod:    ms, elCD: ms, elSdclt: ms, elControl: ms, elEventvwr: ms, elMmc: ms, elCmd: ms, elNotepad: ms,
	elSvchost: ms, elDllhost: ms, elCleanmgr: ms, elExplorer: ms, elSchtasks: ms, elPS: ms,
	elSevenZip: {Signed: true, Valid: true, Signer: "Igor Pavlov"},
	elLauncher: unsigned, elFakeMmc: unsigned, elFakeFod: ms,
}

// elNode is one process in a test chain: the reader first.
type elNode struct {
	image, cmd string
	exited     bool
}

// elClassifier is a classifier that sees chain (the reader first), with
// elevated telling which of them run as administrator (by index).
func elClassifier(chain []elNode, elevated map[int]bool, sigs map[string]provenance.Result) *Classifier {
	anc := map[uint32][]procinfo.Ancestor{}
	cmds := map[uint32]string{}
	var all []procinfo.Ancestor
	for i, n := range chain {
		pid := uint32(1000 + 10*i)
		if !n.exited {
			cmds[pid] = n.cmd
		}
		if i > 0 {
			all = append(all, procinfo.Ancestor{PID: pid, Image: n.image, CreateTime: int64(100 - i), Exited: n.exited, CmdLine: n.cmd})
		}
	}
	for i := range chain {
		anc[uint32(1000+10*i)] = all[min(i, len(all)):]
	}
	verify := func(img string) provenance.Result {
		if s, ok := sigs[img]; ok {
			return s
		}
		return elSigs[img]
	}
	return &Classifier{Env: env,
		CommandLine: func(pid uint32) string { return cmds[pid] },
		Ancestors:   func(pid uint32) []procinfo.Ancestor { return anc[pid] },
		Verify:      verify,
		Elevated:    func(pid uint32) bool { return elevated[int(pid-1000)/10] },
		UserSession: func(uint32) bool { return true },
	}
}

// A program running as administrator because a part of Windows that skips
// the prompt was tricked into starting it (or what it started) is a
// stealer at work, whatever it is; the same parts of Windows doing their
// normal job aren't.
func TestElevatedByATrick(t *testing.T) {
	all := map[int]bool{0: true, 1: true, 2: true, 3: true}
	cases := []struct {
		name     string
		chain    []elNode
		elevated map[int]bool
		sigs     map[string]provenance.Result
		rules    []config.IgnoreRule
		tier     config.Tier
		route    string // Verdict.Elevation ("" none)
		why      string
	}{
		{"signed Java through ComputerDefaults (Blank Grabber's way)", []elNode{{elJavaw, "", false}, {elCD, "", true}, {elLauncher, "", true}}, all, nil, nil,
			config.TierCritical, "ComputerDefaults.exe", "javaw.exe got administrator rights without the prompt: it was started through ComputerDefaults.exe, a part of Windows that runs as administrator without asking you"},
		{"through fodhelper and a console", []elNode{{elPython, "", false}, {elCmd, "", false}, {elFod, "", true}}, all, nil, nil,
			config.TierCritical, "fodhelper.exe", "started through fodhelper.exe (by way of cmd.exe)"},
		{"a Windows program it started (a hollowed Notepad)", []elNode{{elNotepad, "", false}, {elLauncher, "", true}, {elCmd, "", true}, {elFod, "", true}}, all, nil, nil,
			config.TierCritical, "fodhelper.exe", "notepad.exe got administrator rights without the prompt"},
		{"sdclt starting something else", []elNode{{elPython, "", false}, {elSdclt, "", false}}, all, nil, nil, config.TierCritical, "sdclt.exe", "Folder"},
		// What the folder trick looks like in Windows 11: sdclt.exe opens
		// its panel (control.exe), which runs the folder command.
		{"sdclt's panel running the folder command", []elNode{{elPS, "", false}, {elControl, "", false}, {elSdclt, "", false}}, all, nil, nil,
			config.TierCritical, "sdclt.exe", "(by way of control.exe)"},
		{"sdclt's panel running a program of its own", []elNode{{elPython, "", false}, {elControl, "", false}, {elSdclt, "", false}}, all, nil, nil,
			config.TierCritical, "sdclt.exe", "sdclt.exe"},
		{"what the folder command started after", []elNode{{elNotepad, "", false}, {elCmd, "", false}, {elControl, "", false}, {elSdclt, "", false}}, all, nil, nil,
			config.TierCritical, "sdclt.exe", "notepad.exe got administrator rights without the prompt"},
		{"a fake mmc.exe from eventvwr", []elNode{{elFakeMmc, "", false}, {elEventvwr, "", false}}, all, nil, nil, config.TierCritical, "eventvwr.exe", "mscfile"},
		{"CMSTPLUA starting a Windows program", []elNode{{elNotepad, "", false}, {elDllhost, elCMSTPLUA, true}, {elSvchost, "", false}}, all, nil, nil,
			config.TierCritical, "CMSTPLUA", "through CMSTPLUA"},
		{"SilentCleanup with %windir% set", []elNode{{elPython, "", false}, {elCmd, elCleanLine, false}, {elSvchost, "", false}}, all, nil, nil,
			config.TierCritical, "the SilentCleanup task", "SilentCleanup task"},
		{"SilentCleanup, the reader itself", []elNode{{elNotepad, `C:\Users\Admin\x\notepad.exe \system32\cleanmgr.exe /autoclean /d C:`, false}, {elSvchost, "", false}}, all, nil, nil,
			config.TierCritical, "the SilentCleanup task", "SilentCleanup"},
		{"a rule made for tricks covers it", []elNode{{elPython, "", false}, {elFod, "", true}}, all, nil, []config.IgnoreRule{{Path: elPython, Tricks: true}},
			config.TierInfo, "", "ignore rule"},

		// Not a trick.
		{"a rule not made for tricks doesn't cover it", []elNode{{elPython, "", false}, {elFod, "", true}}, all, nil, []config.IgnoreRule{{Path: elPython}},
			config.TierCritical, "fodhelper.exe", "fodhelper.exe"},
		{"Event Viewer's own console", []elNode{{elMmc, "", false}, {elEventvwr, "", false}, {elExplorer, "", false}}, all, nil, nil, config.TierWarn, "", "part of Windows"},
		{"Backup and Restore's own panel", []elNode{{elControl, "", false}, {elSdclt, "", false}}, all, nil, nil, config.TierWarn, "", "part of Windows"},
		{"Backup and Restore's panel opening a Windows tool", []elNode{{elNotepad, "", false}, {elControl, "", false}, {elSdclt, "", false}}, all, nil, nil, config.TierWarn, "", "part of Windows"},
		{"Disk Cleanup itself", []elNode{{elCleanmgr, `C:\Windows\system32\cleanmgr.exe /autoclean /d C:`, false}, {elSvchost, "", false}}, all, nil, nil, config.TierWarn, "", "part of Windows"},
		{"not running as administrator", []elNode{{elNotepad, "", false}, {elFod, "", true}}, map[int]bool{}, nil, nil, config.TierWarn, "", "part of Windows"},
		{"a fodhelper.exe that isn't Windows'", []elNode{{elNotepad, "", false}, {elFakeFod, "", true}}, all, nil, nil, config.TierWarn, "", "part of Windows"},
		{"not signed by Microsoft", []elNode{{elNotepad, "", false}, {elFod, "", true}}, all, map[string]provenance.Result{elFod: {Signed: true, Valid: true, Signer: "Contoso"}}, nil, config.TierWarn, "", "part of Windows"},
		{"an administrator's own program", []elNode{{elSevenZip, "", false}, {elExplorer, "", false}}, all, nil, nil, config.TierInfo, "", "installed program"},
	}
	for _, tc := range cases {
		c := elClassifier(tc.chain, tc.elevated, tc.sigs)
		c.Ignore = tc.rules
		reader := tc.chain[0].image
		v := c.Final(reader, 1000, Bait{ID: "chrome"}, c.Verify(reader))
		if v.Tier != tc.tier || v.Elevation != tc.route || len(v.Reasons) == 0 || !strings.Contains(v.Reasons[0], tc.why) {
			t.Errorf("%s: got %s %q %q; want %s %q with %q", tc.name, v.Tier, v.Elevation, v.Reasons, tc.tier, tc.route, tc.why)
		}
		if tc.route != "" && !v.Evasion {
			t.Errorf("%s: a trick isn't marked as one", tc.name)
		}
		// (A rule made for tricks lets it read; it's still a trick.)
		want := tc.route != "" || (len(tc.rules) > 0 && tc.rules[0].Tricks)
		tr, ok := c.ElevatedByTrick(1000, reader)
		if ok != want || (tc.route != "" && tr.Route != tc.route) {
			t.Errorf("%s: ElevatedByTrick = %q %v", tc.name, tr.Route, ok)
		}
	}
}

// Where it can't be told, no trick is concluded: what an auto-elevating
// program started couldn't be read (eventvwr.exe and its console), or is
// Windows' own from the Windows folder (Backup and Restore's panel opening
// a folder in Explorer).
func TestNoTrickWhereItCantBeTold(t *testing.T) {
	c := elClassifier([]elNode{{elNotepad, "", false}}, nil, nil)
	if tr, ok := c.trickIn("", 1, []procinfo.Ancestor{{PID: 2, Image: elEventvwr}}); ok {
		t.Errorf("unknown program started by eventvwr.exe: a trick through %s", tr.Route)
	}
	if _, ok := c.trickIn(elFakeMmc, 1, []procinfo.Ancestor{{PID: 2, Image: elEventvwr}}); !ok {
		t.Error("a fake mmc.exe started by eventvwr.exe: not a trick")
	}
	if tr, ok := c.trickIn(elExplorer, 1, []procinfo.Ancestor{{PID: 2, Image: elControl}, {PID: 3, Image: elSdclt}}); ok {
		t.Errorf("Explorer opened by Backup and Restore's panel: a trick through %s", tr.Route)
	}
	if _, ok := c.trickIn(elLauncher, 1, []procinfo.Ancestor{{PID: 2, Image: elControl}, {PID: 3, Image: elSdclt}}); !ok {
		t.Error("an unsigned program run by Backup and Restore's panel: not a trick")
	}
}

// Who wrote the hijack point it went through is named, when ABA saw it.
func TestElevatedByATrickNamesWhoSetItUp(t *testing.T) {
	c := elClassifier([]elNode{{elJavaw, "", false}, {elFod, "", true}}, map[int]bool{0: true}, nil)
	c.Armed = func(id string) string {
		if id == "ms-settings" {
			return "reg.exe (started by BigoApp.exe)"
		}
		return ""
	}
	v := c.Final(elJavaw, 1000, Bait{ID: "chrome"}, c.Verify(elJavaw))
	if !strings.Contains(v.Reasons[0], `its command was put in HKCU\Software\Classes\ms-settings\Shell\Open\command by reg.exe (started by BigoApp.exe)`) {
		t.Fatalf("%q", v.Reasons)
	}
	c = elClassifier([]elNode{{elPython, "", false}, {elCmd, elCleanLine, false}, {elSvchost, "", false}}, map[int]bool{0: true}, nil)
	c.Armed = func(id string) string { return map[string]string{"windir": "powershell.exe"}[id] }
	if v := c.Final(elPython, 1000, Bait{}, c.Verify(elPython)); !strings.Contains(v.Reasons[0], "%windir% was set by powershell.exe") {
		t.Fatalf("%q", v.Reasons)
	}
}

// Without its probes the classifier assumes nothing: as before.
func TestElevatedByATrickNeedsItsProbes(t *testing.T) {
	c := elClassifier([]elNode{{elNotepad, "", false}, {elFod, "", true}}, map[int]bool{0: true}, nil)
	c.Elevated = nil
	if v := c.Final(elNotepad, 1000, Bait{}, ms); v.Tier != config.TierWarn {
		t.Fatalf("%+v", v)
	}
	if _, ok := c.ElevatedByTrick(1000, elNotepad); ok {
		t.Fatal("no elevation probe: tricked")
	}
}

// After a restart, what a stealer's scheduled task starts is judged by who
// made the task (BigoApp's App_<user>, issue #101); any other task's
// program as before.
func TestStartedByAStealersTask(t *testing.T) {
	const line = `"C:\Users\Admin\AppData\Local\java\java\bin\javaw.exe" -jar C:\Users\Admin\AppData\Local\java\app.jar`
	born := func(img, cmd string) (string, bool) {
		if strings.EqualFold(img, elJavaw) && cmd == line {
			return "BigoApp.exe made", true
		}
		if strings.EqualFold(img, elCmd) && strings.Contains(cmd, "run.bat") {
			return "loader.exe made", true
		}
		return "", false
	}
	cases := []struct {
		name  string
		chain []elNode
		tier  config.Tier
		why   string
	}{
		{"its task's Java", []elNode{{elJavaw, line, false}, {elSvchost, "", false}}, config.TierCritical, "javaw.exe was started by a scheduled task that BigoApp.exe made"},
		{"through a console", []elNode{{elPython, "", false}, {elCmd, `cmd /c C:\x\run.bat`, false}, {elSvchost, "", false}}, config.TierCritical, "loader.exe made"},
		{"a signed program it runs", []elNode{{elJavaw, line, false}, {elSvchost, "", false}}, config.TierCritical, "scheduled task"},
		{"another task", []elNode{{elJavaw, `"` + elJavaw + `" -jar C:\tools\backup.jar`, false}, {elSvchost, "", false}}, config.TierWarn, "scripting runtime"},
		{"not from Task Scheduler", []elNode{{elJavaw, line, false}, {elExplorer, "", false}}, config.TierWarn, "scripting runtime"},
	}
	for _, tc := range cases {
		c := elClassifier(tc.chain, map[int]bool{}, nil)
		c.TaskBorn = born
		v := c.Final(tc.chain[0].image, 1000, Bait{ID: "chrome"}, c.Verify(tc.chain[0].image))
		if v.Tier != tc.tier || !strings.Contains(v.Reasons[0], tc.why) {
			t.Errorf("%s: %s %q", tc.name, v.Tier, v.Reasons)
		}
	}
}

// Who made a scheduled task: a stealer at work, or anyone else.
func TestTaskCreator(t *testing.T) {
	const setup = `C:\Users\Admin\Downloads\AppSetup.exe` // unsigned
	cases := []struct {
		name     string
		chain    []elNode // the creator first
		elevated map[int]bool
		highest  bool
		bad      bool
		why      string
	}{
		{"BigoApp's elevated Java through schtasks", []elNode{{elSchtasks, "", false}, {elJavaw, "", false}, {elDllhost, elCMSTPLUA, true}, {elSvchost, "", false}},
			map[int]bool{0: true, 1: true}, true, true, "while it ran as administrator without the prompt (through CMSTPLUA)"},
		{"a stealer that went through fodhelper and has exited", []elNode{{elSchtasks, "", true}, {elLauncher, "", true}, {elFod, "", true}}, nil, true, true,
			"while it ran as administrator without the prompt (through fodhelper.exe)"},
		{"an unsigned program in AppData that has exited", []elNode{{elSchtasks, "", true}, {elLauncher, "", true}}, nil, false, true, "was made by BigoApp.exe (unsigned program running from a user-writable folder"},
		{"Java started by an unsigned launcher", []elNode{{elSchtasks, "", false}, {elJavaw, "", false}, {elLauncher, "", true}}, nil, false, true, "was made by javaw.exe (javaw.exe was started by BigoApp.exe"},
		{"an unsigned program in Downloads, not as administrator", []elNode{{elSchtasks, "", true}, {setup, "", false}}, nil, false, true, "was made by AppSetup.exe"},

		// Not a stealer at work.
		{"an unsigned installer from Downloads, administrator through the prompt", []elNode{{elSchtasks, "", true}, {setup, "", false}}, map[int]bool{1: true}, true, false, ""},
		{"an exited program making a task with the highest rights (an installer)", []elNode{{elSchtasks, "", true}, {setup, "", true}}, nil, true, false, ""},
		{"you, in PowerShell", []elNode{{elPS, "", false}, {elExplorer, "", false}}, nil, false, false, ""},
		{"you, schtasks in a console", []elNode{{elSchtasks, "", false}, {elCmd, "", false}, {elExplorer, "", false}}, nil, false, false, ""},
		{"an installer in Program Files", []elNode{{elSevenZip, "", false}}, nil, false, false, ""},
		{"not known", []elNode{{elSchtasks, "", false}, {"", "", false}}, nil, false, false, ""},
	}
	for _, tc := range cases {
		c := elClassifier(tc.chain, tc.elevated, map[string]provenance.Result{setup: unsigned})
		var chain []procinfo.Ancestor
		for i, n := range tc.chain {
			chain = append(chain, procinfo.Ancestor{PID: uint32(1000 + 10*i), Image: n.image, CreateTime: int64(100 - i), Exited: n.exited, CmdLine: n.cmd})
		}
		why, bad := c.TaskCreator(chain, tc.highest)
		if bad != tc.bad || !strings.Contains(why, tc.why) {
			t.Errorf("%s: %v %q", tc.name, bad, why)
		}
	}
}

// The engine looks past them, as past a console.
func TestAutoElevatingProgramsPassTheStartOn(t *testing.T) {
	c := &Classifier{Env: env, Verify: func(string) provenance.Result { return ms }}
	for img, want := range map[string]bool{elFod: true, elCD: true, elSdclt: true, elFakeFod: false, elNotepad: false} {
		if c.PassesOn(img) != want {
			t.Errorf("PassesOn(%s) = %v", img, !want)
		}
	}
}
