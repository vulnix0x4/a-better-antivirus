package engine

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/trust"
)

const (
	elFod      = `C:\Windows\System32\fodhelper.exe`
	elPS       = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	elCmd      = `C:\Windows\System32\cmd.exe`
	elExplorer = `C:\Windows\explorer.exe`
	elSvchost  = `C:\Windows\System32\svchost.exe`
	elStealer  = `C:\Users\bob\AppData\Local\Temp\x\stealer.exe`
	elJavaw    = `C:\Users\bob\AppData\Local\java\java\bin\javaw.exe`
	elPython   = `C:\Users\bob\AppData\Local\Programs\Python\Python312\python.exe`
)

func elSetup(preset string) (*Engine, *fakeOps) {
	e, f := setup(preset)
	for _, img := range []string{elFod, elPS, elCmd, elExplorer, elSvchost} {
		signed(f, img, "Microsoft Windows")
	}
	signed(f, elJavaw, "Eclipse.org Foundation, Inc.")
	signed(f, elPython, "Python Software Foundation")
	return e, f
}

// A stealer has fodhelper.exe start Windows' own PowerShell as
// administrator, without the prompt (ms-settings), and it reads a bait.
// Before, an administrator's Microsoft-signed program was left to the event
// log, and there judged leniently; now it's caught the moment it opens the
// bait, with the stealer behind it.
func TestElevatedThroughFodhelperLosesAdminLeniency(t *testing.T) {
	for _, instant := range []bool{true, false} {
		e, f := elSetup("balanced")
		f.images[3100] = elPS
		f.elevated[3100] = true
		f.elevated[3000] = true
		f.parents[3100] = []procinfo.Ancestor{{PID: 3000, Image: elFod, CreateTime: 1}, {PID: 2900, Image: elStealer, CreateTime: 1}, {PID: 100, Image: elExplorer, CreateTime: 1}}
		f.images[2900] = elStealer
		e.Armed = func(id string) string {
			if id == "ms-settings" {
				return "stealer.exe (through reg.exe)"
			}
			return ""
		}
		e.Configure(e.cfg, stateWithAll())
		if instant {
			e.cfg.InstantFreeze = true
			ok, why := e.DecideInstantWhy(3100, chromeBait)
			if !ok {
				t.Fatalf("must be frozen mid-open: %s", why)
			}
			e.HandleOpen(3100, chromeBait, time.Now(), []uint32{3100})
		} else {
			e.HandleAccess(ev(3100, elPS, chromeBait, 1))
		}
		a := lastAlert(f)
		if a == nil || a.Tier != config.TierCritical || !a.Did(config.ActionFreeze) || !a.Verdict.Evasion || a.Verdict.Elevation == "" {
			t.Fatalf("instant %v: %+v", instant, a)
		}
		why := strings.Join(a.Verdict.Reasons, " | ")
		for _, want := range []string{"fodhelper.exe", "without the prompt", "stealer.exe (through reg.exe)"} {
			if !strings.Contains(why, want) {
				t.Errorf("instant %v: should say %q: %s", instant, want, why)
			}
		}
		// The stealer behind it is frozen too; fodhelper.exe passed it on.
		if !hasPID(f.suspended, 2900) || hasPID(f.suspended, 100) {
			t.Errorf("instant %v: suspended %v", instant, f.suspended)
		}
	}
}

// Windows' PowerShell you ran as administrator yourself (through the
// prompt: Explorer started it) keeps the leniency it had.
func TestAdminToolRunThroughThePromptKeepsItsLeniency(t *testing.T) {
	e, f := elSetup("balanced")
	e.cfg.InstantFreeze = true
	f.images[3100] = elPS
	f.elevated[3100] = true
	f.parents[3100] = []procinfo.Ancestor{{PID: 100, Image: elExplorer, CreateTime: 1}}
	e.Configure(e.cfg, stateWithAll())
	if ok, why := e.DecideInstantWhy(3100, chromeBait); ok {
		t.Fatalf("an administrator's own PowerShell frozen mid-open: %s", why)
	}
}

// Windows' SilentCleanup task, run with %windir% changed under it, starts
// the stealer's command as administrator: a signed Python reading a bait
// is caught for it, whatever started it.
func TestSilentCleanupPayloadIsCaught(t *testing.T) {
	e, f := elSetup("balanced")
	f.images[4100] = elPython
	f.elevated[4100] = true
	f.lineage[4100] = []procinfo.Ancestor{
		{PID: 4000, Image: elCmd, CreateTime: 9, Exited: true, CmdLine: `cmd /c C:\Users\bob\AppData\Local\Programs\Python\Python312\python.exe C:\Users\bob\AppData\Local\Temp\s.py &REM \system32\cleanmgr.exe /autoclean /d C:`},
		{PID: 900, Image: elSvchost, CreateTime: 1},
	}
	f.gone[4000] = true
	e.Configure(e.cfg, stateWithAll())
	e.HandleAccess(ev(4100, elPython, chromeBait, 1))
	a := only(f)
	if a == nil || a.Tier != config.TierCritical || !a.Did(config.ActionFreeze) || !strings.Contains(strings.Join(a.Verdict.Reasons, " "), "Disk Cleanup") {
		t.Fatalf("%+v", a)
	}
	if hasPID(f.suspended, 900) {
		t.Errorf("the service host frozen: %v", f.suspended)
	}
}

// BigoApp's Java, started at sign-in by the task BigoApp made while it ran
// as administrator through a trick: after a restart, with the app long
// gone, the Java is judged like it (issue #101).
func TestProgramStartedByAStealersTaskIsCaught(t *testing.T) {
	e, f := elSetup("balanced")
	f.images[5100] = elJavaw
	f.elevated[5100] = true
	f.cmdlines[5100] = `"` + elJavaw + `" -jar C:\Users\bob\AppData\Local\java\app.jar`
	f.parents[5100] = []procinfo.Ancestor{{PID: 900, Image: elSvchost, CreateTime: 1}}
	e.TaskBorn = func(image, cmdline string) (string, bool) {
		if strings.EqualFold(image, elJavaw) && strings.Contains(cmdline, "app.jar") {
			return "was made by BigoApp.exe while it ran as administrator without the prompt (through CMSTPLUA)", true
		}
		return "", false
	}
	e.Configure(e.cfg, stateWithAll())
	e.HandleAccess(ev(5100, elJavaw, chromeBait, 1))
	a := only(f)
	if a == nil || a.Tier != config.TierCritical || !a.Did(config.ActionFreeze) {
		t.Fatalf("%+v", a)
	}
	if why := strings.Join(a.Verdict.Reasons, " | "); !strings.Contains(why, "scheduled task") || !strings.Contains(why, "BigoApp.exe") {
		t.Errorf("reasons: %s", why)
	}
	if hasPID(f.suspended, 900) {
		t.Errorf("the Task Scheduler frozen: %v", f.suspended)
	}

	// A task nobody bad made: the same Java is judged as before.
	e2, f2 := elSetup("balanced")
	f2.images[5100] = elJavaw
	f2.cmdlines[5100] = f.cmdlines[5100]
	f2.parents[5100] = f.parents[5100]
	e2.TaskBorn = func(string, string) (string, bool) { return "", false }
	e2.Configure(e2.cfg, stateWithAll())
	e2.HandleAccess(ev(5100, elJavaw, chromeBait, 1))
	if a := only(f2); a == nil || a.Tier == config.TierCritical {
		t.Fatalf("a task nobody bad made: %+v", a)
	}
}

func elevate(pid uint32, image string, el *detect.Elevate) *detect.Access {
	return &detect.Access{PID: pid, Image: image, Op: detect.OpElevate, Time: time.Now(), Path: el.Where, Elevate: el}
}

// Writing a command at fodhelper.exe's hijack point: caught at once,
// whoever wrote it and whatever rule trusts it.
func TestHijackWriterIsCaught(t *testing.T) {
	e, f := elSetup("balanced")
	signed(f, elStealer, "Some Publisher")
	e.cfg.Ignore = []config.IgnoreRule{{Path: elStealer}, {Signer: "Some Publisher"}}
	e.Configure(e.cfg, stateWithAll())
	f.images[2900] = elStealer
	e.HandleAccess(elevate(2900, elStealer, &detect.Elevate{Point: "ms-settings", Where: `HKCU\Software\Classes\ms-settings\Shell\Open\command`,
		Data: `C:\Users\bob\AppData\Local\Temp\x\stealer.exe --admin`, Writer: "reg.exe", Removed: true}))
	a := only(f)
	if a == nil || a.Tier != config.TierCritical || !a.Did(config.ActionFreeze) || !a.Verdict.Evasion {
		t.Fatalf("%+v", a)
	}
	if a.Title != "Admin prompt trick caught: stealer.exe went to run a program as administrator without asking you" {
		t.Errorf("title %q", a.Title)
	}
	if len(a.Baits) != 1 || a.Baits[0].ID != ElevationTrap || a.Baits[0].Access != "elevate" || !strings.Contains(a.Baits[0].Path, "ms-settings") {
		t.Errorf("hit %+v", a.Baits)
	}
	why := strings.Join(a.Verdict.Reasons, " | ")
	for _, want := range []string{"fodhelper.exe and ComputerDefaults.exe", "stealer.exe --admin", "through reg.exe", "ABA took it out again"} {
		if !strings.Contains(why, want) {
			t.Errorf("should say %q: %s", want, why)
		}
	}
	// Kill or let go; never "trust it".
	if ans := strings.Join(alerts.Answers(a, f.state), " "); a.Kind != alerts.KindElevate || !strings.Contains(ans, "kill") || strings.Contains(ans, "trust") {
		t.Errorf("kind %s answers %v", a.Kind, ans)
	}
	if steps := strings.Join(alerts.Checklist(a), " "); !strings.Contains(steps, "Task Scheduler") {
		t.Errorf("checklist %s", steps)
	}
	// Never trusted from the alert (a trick).
	if r, why := trust.Rule(a); why == "" || r.Path != "" || r.Signer != "" {
		t.Errorf("trust from the alert: %+v %q", r, why)
	}
}

// Blank Grabber: its writer has fodhelper's twin (ComputerDefaults.exe) start
// its own program again as administrator, and exits, all within half a
// second, before Windows' report of the write arrives. The copy the trick
// started is frozen and cut off with the alert; a copy running as
// administrator from before the write isn't the trick's.
func TestWhatTheTrickStartedIsFrozen(t *testing.T) {
	e, f := elSetup("balanced")
	now := time.Now()
	ft := func(t time.Time) int64 { return t.UnixNano()/100 + 116444736000000000 }
	// 2910, started by the trick, started 2911 (the fake's SuspendTree
	// freezes a process and pid+1, its child): 2911 isn't frozen twice.
	f.created = map[uint32]int64{2910: ft(now.Add(300 * time.Millisecond)), 2911: ft(now.Add(400 * time.Millisecond)), 2920: ft(now.Add(-time.Hour))}
	f.gone[2900] = true // the writer, gone
	for _, p := range []uint32{2910, 2911, 2920} {
		f.images[p] = elStealer
		f.elevated[p] = true
	}
	f.running[elStealer] = []uint32{2911, 2920, 2910}
	a := &detect.Access{PID: 2900, Image: elStealer, Op: detect.OpElevate, Time: now, Path: `HKCU\Software\Classes\ms-settings\Shell\Open\command`,
		Elevate: &detect.Elevate{Point: "ms-settings", Where: `HKCU\Software\Classes\ms-settings\Shell\Open\command`, Data: elStealer, Writer: "reg.exe"}}
	e.HandleAccess(a)
	al := only(f)
	if al == nil || al.Tier != config.TierCritical {
		t.Fatalf("%+v", al)
	}
	if !hasPID(f.suspended, 2910) || hasPID(f.suspended, 2911) || hasPID(f.suspended, 2920) {
		t.Fatalf("suspended %v: want the trick's copy (2910, with 2911 in its tree) only", f.suspended)
	}
	if !al.Did(config.ActionFreeze) {
		t.Errorf("no freeze reported: %+v", al.Actions)
	}
	var detail string
	for _, ac := range al.Actions {
		if ac.Action == config.ActionFreeze {
			detail = ac.Detail
		}
	}
	if !strings.Contains(detail, "started as administrator by the trick") {
		t.Errorf("freeze detail %q", detail)
	}

	// A script host the command runs (cmd, PowerShell): which one is the
	// trick's can't be told from the file; left to the bait (see above).
	e, f = elSetup("balanced")
	f.created = map[uint32]int64{2960: ft(now.Add(300 * time.Millisecond))}
	f.gone[2950] = true
	f.images[2960] = elPS
	f.elevated[2960] = true
	f.running[elPS] = []uint32{2960}
	e.HandleAccess(&detect.Access{PID: 2950, Image: elStealer, Op: detect.OpElevate, Time: now, Path: `HKCU\Software\Classes\ms-settings\Shell\Open\command`,
		Elevate: &detect.Elevate{Point: "ms-settings", Where: `HKCU\Software\Classes\ms-settings\Shell\Open\command`, Data: elPS + " -enc AAAA"}})
	if hasPID(f.suspended, 2960) {
		t.Errorf("froze a PowerShell by its file: %v", f.suspended)
	}
}

// A file manager making itself the program folders open in: told, nothing
// stopped.
func TestFileManagerAtTheFolderPointIsOnlyTold(t *testing.T) {
	e, f := elSetup("balanced")
	opus := `C:\Program Files\GPSoftware\Directory Opus\dopus.exe`
	signed(f, opus, "GPSoftware")
	f.images[2950] = opus
	e.HandleAccess(elevate(2950, opus, &detect.Elevate{Point: "folder", Where: `HKCU\Software\Classes\Folder\shell\open\command`, Data: `"` + opus + `" "%1"`, Warn: true}))
	a := only(f)
	if a == nil || a.Tier != config.TierWarn || a.Did(config.ActionFreeze) || len(f.suspended) != 0 {
		t.Fatalf("%+v suspended %v", a, f.suspended)
	}
	if !strings.HasPrefix(a.Title, "dopus.exe made itself the program your folders open in") {
		t.Errorf("title %q", a.Title)
	}
}

// What a folder command runs decides whether it's a file manager.
func TestFolderCommandBad(t *testing.T) {
	e, f := elSetup("balanced")
	opus := `C:\Program Files\GPSoftware\Directory Opus\dopus.exe`
	sevenZip := `C:\Program Files\7-Zip\7zFM.exe` // (7-Zip isn't signed)
	signed(f, opus, "GPSoftware")
	vars := map[string]string{"ProgramFiles": `C:\Program Files`, "SystemRoot": `C:\Windows`}
	defer func(s func(string) (os.FileInfo, error)) { statProgram = s }(statProgram)
	statProgram = func(p string) (os.FileInfo, error) {
		if p == opus || p == sevenZip {
			return nil, nil
		}
		return nil, os.ErrNotExist
	}
	for cmd, want := range map[string]bool{
		`"` + opus + `" "%1"`:                     false,
		`"` + sevenZip + `" "%1"`:                 false, // told it isn't signed, not stopped
		`explorer.exe`:                            false,
		`cmd.exe /c start C:\u\p.exe`:             true,
		`powershell -w hidden -enc AAAA`:          true,
		`C:\Users\bob\AppData\Local\Temp\x\p.exe`: true, // isn't there
		`mshta.exe http://example.invalid/x.hta`:  true,
		`p.exe`:                                   true,
		``:                                        true,
		`C:\Windows\System32\rundll32.exe x.dll,Main`: true,
		// Saved as Windows fills it in (REG_EXPAND_SZ): a program on disk.
		`"%ProgramFiles%\GPSoftware\Directory Opus\dopus.exe" "%1"`: false,
		`%NOTWINDOWS%\x\p.exe`: true, // a variable Windows doesn't fill in
	} {
		if bad, why := e.FolderCommandBad(cmd, vars); bad != want || (bad && why == "") {
			t.Errorf("FolderCommandBad(%q) = %v %q", cmd, bad, why)
		}
	}
	if _, why := e.FolderCommandBad(`"`+sevenZip+`" "%1"`, vars); !strings.Contains(why, "isn't signed") {
		t.Errorf("an unsigned file manager should be said: %q", why)
	}
}

// Trying to write in the look-alike Windows folder.
func TestMockFolderAttemptIsCaught(t *testing.T) {
	e, f := elSetup("balanced")
	f.images[2900] = elStealer
	e.HandleAccess(elevate(2900, elStealer, &detect.Elevate{Point: detect.MockFolder, Where: `C:\Windows `, Data: `C:\Windows \System32\WinSAT.exe`, Refused: true}))
	a := only(f)
	if a == nil || a.Tier != config.TierCritical || !a.Did(config.ActionFreeze) {
		t.Fatalf("%+v", a)
	}
	if a.Baits[0].ID != MockFolderTrap || !strings.Contains(a.Title, "look-alike Windows folder") {
		t.Errorf("%q %+v", a.Title, a.Baits)
	}
	why := strings.Join(a.Verdict.Reasons, " | ")
	if !strings.Contains(why, "WinSAT.exe") || !strings.Contains(why, "Windows refused it") {
		t.Errorf("reasons %s", why)
	}
}

// A task's maker, judged from what it was and what started it.
func TestTaskMadeBy(t *testing.T) {
	e, f := elSetup("balanced")
	schtasks := `C:\Windows\System32\schtasks.exe`
	signed(f, schtasks, "Microsoft Windows")
	f.images[2900] = elStealer
	f.images[6000] = schtasks
	f.parents[6000] = []procinfo.Ancestor{{PID: 2900, Image: elStealer, CreateTime: 1}, {PID: 100, Image: elExplorer, CreateTime: 1}}
	e.Configure(e.cfg, stateWithAll())
	why, bad := e.TaskMadeBy(6000, 1, schtasks, false)
	if !bad || !strings.Contains(why, "stealer.exe") {
		t.Fatalf("a stealer's task: %v %q", bad, why)
	}
	// Chrome's updater making its task: nothing.
	upd := `C:\Program Files (x86)\Google\GoogleUpdater\updater.exe`
	signed(f, upd, "Google LLC")
	f.images[6100] = upd
	f.elevated[6100] = true
	f.parents[6100] = []procinfo.Ancestor{{PID: 900, Image: elSvchost, CreateTime: 1}}
	if why, bad := e.TaskMadeBy(6100, 1, upd, false); bad {
		t.Fatalf("Chrome's updater: %q", why)
	}
	// ABA's own setup making its "check" task, run from Downloads (seen in
	// the lab: an unsigned program in a user folder, but ABA itself).
	own := `C:\Users\bob\Downloads\aba.exe`
	f.images[6200] = own
	f.elevated[6200] = true
	f.images[6300] = schtasks
	f.parents[6300] = []procinfo.Ancestor{{PID: 6200, Image: own, CreateTime: 1}, {PID: 100, Image: elExplorer, CreateTime: 1}}
	if why, bad := e.TaskMadeBy(6300, 1, schtasks, false); bad {
		t.Fatalf("ABA's own task: %q", why)
	}
	// An unsigned installer from Downloads, run as administrator through
	// the prompt, making its app's updater task: not on record (its app's
	// updater would be judged like malware).
	setup := `C:\Users\bob\Downloads\AppSetup.exe`
	f.images[6400] = setup
	f.elevated[6400] = true
	f.images[6500] = schtasks
	f.parents[6500] = []procinfo.Ancestor{{PID: 6400, Image: setup, CreateTime: 1}, {PID: 100, Image: elExplorer, CreateTime: 1}}
	if why, bad := e.TaskMadeBy(6500, 1, schtasks, true); bad {
		t.Fatalf("an installer's task: %q", why)
	}
}

// The program that went around the prompt had exited before Windows'
// report came, and its PID is the browser's now: the alert is about it,
// and nothing is done to the browser. What the trick started is frozen
// still.
func TestExitedWriterNeverFrozenByItsPID(t *testing.T) {
	e, f := elSetup("balanced")
	chrome := `C:\Program Files\Google\Chrome\Application\chrome.exe`
	signed(f, chrome, "Google LLC")
	now := time.Now()
	ft := func(t time.Time) int64 { return t.UnixNano()/100 + 116444736000000000 }
	f.images[2900] = chrome // the PID, someone else's now
	f.created = map[uint32]int64{2900: ft(now.Add(time.Second)), 2910: ft(now.Add(300 * time.Millisecond))}
	f.images[2910] = elStealer
	f.elevated[2910] = true
	f.running[elStealer] = []uint32{2910}
	a := &detect.Access{PID: 2900, Created: ft(now.Add(-time.Minute)), Image: elStealer, Op: detect.OpElevate, Time: now,
		Path:    `HKCU\Software\Classes\ms-settings\Shell\Open\command`,
		Elevate: &detect.Elevate{Point: "ms-settings", Where: `HKCU\Software\Classes\ms-settings\Shell\Open\command`, Data: elStealer}}
	e.HandleAccess(a)
	al := only(f)
	if al == nil || al.Tier != config.TierCritical {
		t.Fatalf("%+v", al)
	}
	if hasPID(f.suspended, 2900) || len(f.killed) != 0 {
		t.Fatalf("touched the browser that has its PID now: suspended %v killed %v", f.suspended, f.killed)
	}
	if !hasPID(f.suspended, 2910) {
		t.Errorf("the copy the trick started isn't frozen: %v", f.suspended)
	}
	if al.Process == nil || !strings.EqualFold(al.Process.Image, elStealer) || !al.Process.Exited {
		t.Errorf("process %+v: want the stealer, exited", al.Process)
	}
	why := strings.Join(al.Verdict.Reasons, " | ")
	for _, want := range []string{"it wrote a command into", "the command it put there: " + elStealer} {
		if !strings.Contains(why, want) {
			t.Errorf("should say %q: %s", want, why)
		}
	}

	// Known only to have exited (no start time): the same.
	e, f = elSetup("balanced")
	f.images[2900] = chrome
	e.HandleAccess(&detect.Access{PID: 2900, Exited: true, Image: elStealer, Op: detect.OpElevate, Time: now,
		Path:    `HKCU\Software\Classes\ms-settings\Shell\Open\command`,
		Elevate: &detect.Elevate{Point: "ms-settings", Where: `HKCU\Software\Classes\ms-settings\Shell\Open\command`, Data: elStealer}})
	if al := only(f); al == nil || al.Tier != config.TierCritical || hasPID(f.suspended, 2900) {
		t.Fatalf("%+v suspended %v", al, f.suspended)
	}
}
