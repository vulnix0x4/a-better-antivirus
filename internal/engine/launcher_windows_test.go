package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// Issue #101: a fake movie app installed in AppData (HappnMovie.exe,
// unsigned, three copies running) had a bundled, validly signed javaw.exe
// run its jar, and that read the browser and wallet baits. At the default
// level ABA only told: a signed runtime running a script from AppData was a
// warning. Now what started it decides: frozen the moment it opens the bait,
// with the app that started it and the app's other copies.
func TestRuntimeStartedByAnUnsignedAppIsFrozen(t *testing.T) {
	const (
		javaw  = `C:\Users\bob\AppData\Local\java\java\bin\javaw.exe`
		happn  = `C:\Users\bob\AppData\Local\Programs\lmyo1jy\HappnMovie.exe`
		chrome = `C:\Program Files\Google\Chrome\Application\chrome.exe`
	)
	e, f := setup("balanced")
	signed(f, javaw, "Oracle America, Inc.")
	signed(f, chrome, "Google LLC")
	f.images[2400] = javaw
	f.cmdlines[2400] = javaw + ` -jar C:\Users\bob\AppData\Local\java\app.jar`
	f.parents[2400] = []procinfo.Ancestor{{PID: 5820, Image: happn, CreateTime: 1}, {PID: 4196, Image: chrome, CreateTime: 1}}
	f.parents[5820] = []procinfo.Ancestor{{PID: 4196, Image: chrome, CreateTime: 1}}
	f.running[happn] = []uint32{5820, 4632, 1716}
	e.cfg.InstantFreeze = true
	ok, why := e.DecideInstantWhy(2400, chromeBait)
	if !ok {
		t.Fatalf("must be frozen mid-open at the default level: %s", why)
	}
	e.HandleOpen(2400, chromeBait, time.Now(), []uint32{2400})
	a := lastAlert(f)
	if a == nil || a.Tier != config.TierCritical || !a.Did(config.ActionFreeze) {
		t.Fatalf("%+v", a)
	}
	if !strings.Contains(a.Verdict.Reasons[0], "javaw.exe was started by HappnMovie.exe, an unsigned program in your AppData folder") {
		t.Fatalf("reason: %q", a.Verdict.Reasons)
	}
	for _, pid := range []uint32{5820, 4632, 1716} {
		if !hasPID(f.suspended, pid) {
			t.Errorf("HappnMovie.exe (pid %d) must be frozen with it: %v", pid, f.suspended)
		}
	}
	if hasPID(f.suspended, 4196) {
		t.Fatalf("the browser that downloaded it isn't part of it: %v", f.suspended)
	}
	blocked := strings.Join(f.blocked, "|")
	if !strings.Contains(blocked, javaw) || !strings.Contains(blocked, happn) {
		t.Fatalf("both cut off from the internet: %v", f.blocked)
	}
}

// The same Java, its starter gone (or its PID now someone else's): what
// started it can't be told, so it's the warning it was.
func TestRuntimeWhoseLauncherIsGoneStaysAWarning(t *testing.T) {
	const (
		javaw = `C:\Users\bob\AppData\Local\java\java\bin\javaw.exe`
		happn = `C:\Users\bob\AppData\Local\Programs\lmyo1jy\HappnMovie.exe`
	)
	for name, gone := range map[string]bool{"exited": false, "pid reused": true} {
		e, f := setup("balanced")
		signed(f, javaw, "Oracle America, Inc.")
		if gone {
			// Listed, but the process with that PID now was started at another time.
			f.parents[300] = []procinfo.Ancestor{{PID: 290, Image: happn, CreateTime: 7}}
		}
		e.HandleAccess(ev(300, javaw, chromeBait, 1))
		a := only(f)
		// (Held while its signature was checked, then let go.)
		if a == nil || a.Tier != config.TierWarn || a.Did(config.ActionFreeze) || hasPID(f.suspended, 290) {
			t.Errorf("%s: %+v suspended=%v", name, a, f.suspended)
		}
	}
}

// Issue #101 again (BigoApp, v0.11.2): the fake app starts javaw.exe
// detached and closes, so when Java reads the bait nothing running says who
// started it, and ABA only warned. ABA's record of what started what still
// knows: the Java is frozen the moment it opens the bait, the app's file is
// cut off from the internet, and its other copies still running are frozen.
// The app itself, gone, is never touched by its old PID.
func TestRuntimeWhoseLauncherHasExitedIsFrozen(t *testing.T) {
	const (
		javaw = `C:\Users\bob\AppData\Local\java\java\bin\javaw.exe`
		bigo  = `C:\Users\bob\AppData\Local\Programs\m14i33\BigoApp.exe`
		expl  = `C:\Windows\explorer.exe`
	)
	e, f := setup("balanced")
	signed(f, javaw, "Eclipse Foundation")
	signed(f, expl, "Microsoft Windows")
	f.images[2400] = javaw
	f.cmdlines[2400] = javaw + ` -jar C:\Users\bob\AppData\Local\java\app.jar`
	// (No running parent: Ancestors says nothing.)
	f.lineage[2400] = []procinfo.Ancestor{{PID: 5820, Image: bigo, CreateTime: 5, Exited: true}, {PID: 4196, Image: expl, CreateTime: 1}}
	f.running[bigo] = []uint32{4632} // started again since
	e.cfg.InstantFreeze = true
	ok, why := e.DecideInstantWhy(2400, chromeBait)
	if !ok {
		t.Fatalf("must be frozen mid-open at the default level: %s", why)
	}
	e.HandleOpen(2400, chromeBait, time.Now(), []uint32{2400})
	a := lastAlert(f)
	if a == nil || a.Tier != config.TierCritical || !a.Did(config.ActionFreeze) {
		t.Fatalf("%+v", a)
	}
	if !strings.Contains(a.Verdict.Reasons[0], "javaw.exe was started by BigoApp.exe, which has exited, an unsigned program in your AppData folder") {
		t.Fatalf("reason: %q", a.Verdict.Reasons)
	}
	if !hasPID(f.suspended, 4632) {
		t.Errorf("BigoApp.exe's other copy must be frozen with it: %v", f.suspended)
	}
	if hasPID(f.suspended, 5820) || hasPID(f.suspended, 4196) {
		t.Errorf("the exited app's old PID, or Explorer, frozen: %v", f.suspended)
	}
	blocked := strings.Join(f.blocked, "|")
	if !strings.Contains(blocked, javaw) || !strings.Contains(blocked, bigo) {
		t.Fatalf("both cut off from the internet: %v", f.blocked)
	}
}

// The jar restarts Java as administrator and the first Java leaves:
// Windows names the Java that asked as the new one's parent, and it has
// exited too. The chain goes through it (a signed runtime handing on) to
// the app. Caught the moment it opens the bait and from the event log.
func TestElevatedRestartOfARuntimeIsJudgedByTheApp(t *testing.T) {
	const (
		javaw = `C:\Users\bob\AppData\Local\java\java\bin\javaw.exe`
		bigo  = `C:\Users\bob\AppData\Local\Programs\m14i33\BigoApp.exe`
	)
	for _, instant := range []bool{true, false} {
		e, f := setup("balanced")
		signed(f, javaw, "Eclipse Foundation")
		f.images[2500] = javaw
		f.elevated[2500] = true
		f.lineage[2500] = []procinfo.Ancestor{{PID: 2400, Image: javaw, CreateTime: 7, Exited: true}, {PID: 5820, Image: bigo, CreateTime: 5, Exited: true}}
		f.running[bigo] = []uint32{4632}
		if instant {
			e.cfg.InstantFreeze = true
			if ok, why := e.DecideInstantWhy(2500, chromeBait); !ok {
				t.Fatalf("must be frozen mid-open: %s", why)
			}
			e.HandleOpen(2500, chromeBait, time.Now(), []uint32{2500})
		} else {
			e.HandleAccess(ev(2500, javaw, chromeBait, 1))
		}
		a := lastAlert(f)
		// (On the instant path the reader was frozen before HandleOpen.)
		if a == nil || a.Tier != config.TierCritical || !a.Did(config.ActionFreeze) || (!instant && !hasPID(f.suspended, 2500)) {
			t.Fatalf("instant %v: %+v suspended=%v", instant, a, f.suspended)
		}
		if !strings.Contains(a.Verdict.Reasons[0], "started by BigoApp.exe (through javaw.exe), which has exited") {
			t.Fatalf("instant %v: reason %q", instant, a.Verdict.Reasons)
		}
		if !hasPID(f.suspended, 4632) || hasPID(f.suspended, 2400) || hasPID(f.suspended, 5820) {
			t.Errorf("instant %v: suspended %v", instant, f.suspended)
		}
		if !strings.Contains(strings.Join(f.blocked, "|"), bigo) {
			t.Errorf("instant %v: blocked %v", instant, f.blocked)
		}
	}
}

// The real BigoApp (issue #101) restarts its Java as administrator through
// CMSTPLUA, a part of Windows that skips the admin prompt: the elevated
// Java's parent is Windows' COM surrogate (dllhost.exe), started by
// DcomLaunch, with nothing leading back to the app. The surrogate's command
// line says what it hosted: read while it runs, or kept by the record once
// it has exited. The Java is frozen and cut off; nothing of Windows is.
func TestRuntimeStartedThroughCMSTPLUAIsFrozen(t *testing.T) {
	const (
		javaw    = `C:\Users\bob\AppData\Local\java\java\bin\javaw.exe`
		dllhost  = `C:\Windows\System32\dllhost.exe`
		svchost  = `C:\Windows\System32\svchost.exe`
		cmstplua = `C:\WINDOWS\system32\DllHost.exe /Processid:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}`
	)
	for _, surrogateExited := range []bool{false, true} {
		for _, instant := range []bool{true, false} {
			e, f := setup("balanced")
			signed(f, javaw, "Eclipse Foundation")
			signed(f, dllhost, "Microsoft Windows")
			signed(f, svchost, "Microsoft Windows")
			f.images[7216] = javaw
			f.elevated[7216] = true
			if surrogateExited {
				f.lineage[7216] = []procinfo.Ancestor{{PID: 6684, Image: dllhost, CreateTime: 9, Exited: true, CmdLine: cmstplua}, {PID: 984, Image: svchost, CreateTime: 1}}
				f.cmdlines[6684] = `C:\Program Files\Something\else.exe` // (its PID someone else's now: never read)
			} else {
				f.parents[7216] = []procinfo.Ancestor{{PID: 6684, Image: dllhost, CreateTime: 1}, {PID: 984, Image: svchost, CreateTime: 1}}
				f.elevated[6684] = true
				f.cmdlines[6684] = cmstplua
			}
			f.running[javaw] = []uint32{3372} // (a Java of the same file not started that way: left alone)
			name := map[bool]string{false: "surrogate running", true: "surrogate exited"}[surrogateExited] + map[bool]string{false: ", event log", true: ", instant"}[instant]
			if instant {
				e.cfg.InstantFreeze = true
				if ok, why := e.DecideInstantWhy(7216, chromeBait); !ok {
					t.Fatalf("%s: must be frozen mid-open: %s", name, why)
				}
				e.HandleOpen(7216, chromeBait, time.Now(), []uint32{7216})
			} else {
				e.HandleAccess(ev(7216, javaw, chromeBait, 1))
			}
			a := lastAlert(f)
			if a == nil || a.Tier != config.TierCritical || !a.Did(config.ActionFreeze) || (!instant && !hasPID(f.suspended, 7216)) {
				t.Fatalf("%s: %+v suspended=%v", name, a, f.suspended)
			}
			if !strings.Contains(a.Verdict.Reasons[0], "started through CMSTPLUA, a part of Windows that malware uses to get administrator rights without the prompt") {
				t.Fatalf("%s: reason %q", name, a.Verdict.Reasons)
			}
			if hasPID(f.suspended, 6684) || hasPID(f.suspended, 984) || hasPID(f.suspended, 3372) {
				t.Errorf("%s: suspended %v", name, f.suspended)
			}
			blocked := strings.Join(f.blocked, "|")
			if !strings.Contains(blocked, javaw) || strings.Contains(strings.ToLower(blocked), `\system32\`) {
				t.Errorf("%s: blocked %v", name, f.blocked)
			}
		}
	}
}

// Any other component in a COM surrogate (plenty run elevated and start
// programs for good reasons), or one whose command line couldn't be read
// while it ran: judged as before.
func TestRuntimeFromAnotherCOMSurrogateStaysAWarning(t *testing.T) {
	const (
		javaw   = `C:\Users\bob\AppData\Local\java\java\bin\javaw.exe`
		dllhost = `C:\Windows\System32\dllhost.exe`
		svchost = `C:\Windows\System32\svchost.exe`
	)
	for name, chain := range map[string][]procinfo.Ancestor{
		"another component":     {{PID: 6684, Image: dllhost, CreateTime: 9, Exited: true, CmdLine: `C:\WINDOWS\system32\DllHost.exe /Processid:{AB8902B4-09CA-4BB6-B78D-A8F59079A8D5}`}, {PID: 984, Image: svchost, CreateTime: 1}},
		"command line not kept": {{PID: 6684, Image: dllhost, CreateTime: 9, Exited: true}, {PID: 984, Image: svchost, CreateTime: 1}},
		"running, not readable": nil,
	} {
		e, f := setup("balanced")
		signed(f, javaw, "Eclipse Foundation")
		signed(f, dllhost, "Microsoft Windows")
		signed(f, svchost, "Microsoft Windows")
		f.images[7216] = javaw
		f.elevated[7216] = true
		if chain == nil {
			f.parents[7216] = []procinfo.Ancestor{{PID: 6684, Image: dllhost, CreateTime: 1}, {PID: 984, Image: svchost, CreateTime: 1}}
		} else {
			f.lineage[7216] = chain
			f.cmdlines[6684] = `C:\WINDOWS\system32\DllHost.exe /Processid:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}` // (someone else's now: never read)
		}
		e.HandleAccess(ev(7216, javaw, chromeBait, 1))
		if a := only(f); a == nil || a.Tier != config.TierWarn || a.Did(config.ActionFreeze) {
			t.Fatalf("%s: %+v suspended=%v", name, a, f.suspended)
		}
	}
}

// The running part of the chain first, then the record from where it ends:
// a Java still running, started by an app that has exited.
func TestRecordTakesOverWhereTheRunningChainEnds(t *testing.T) {
	const (
		java  = `C:\Users\bob\AppData\Local\java\java\bin\java.exe`
		javaw = `C:\Users\bob\AppData\Local\java\java\bin\javaw.exe`
		bigo  = `C:\Users\bob\AppData\Local\Programs\m14i33\BigoApp.exe`
	)
	e, f := setup("balanced")
	signed(f, javaw, "Eclipse Foundation")
	signed(f, java, "Eclipse Foundation")
	f.images[2400] = javaw
	f.parents[2400] = []procinfo.Ancestor{{PID: 2300, Image: java, CreateTime: 1}}
	f.lineage[2300] = []procinfo.Ancestor{{PID: 5820, Image: bigo, CreateTime: 5, Exited: true}}
	// (Never asked about the reader itself: the running chain didn't end there.)
	f.lineage[2400] = []procinfo.Ancestor{{PID: 9999, Image: `C:\Users\bob\AppData\Local\Temp\wrong.exe`, CreateTime: 3}}
	e.HandleAccess(ev(2400, javaw, chromeBait, 1))
	a := only(f)
	if a == nil || a.Tier != config.TierCritical || !strings.Contains(a.Verdict.Reasons[0], "started by BigoApp.exe (through java.exe), which has exited") {
		t.Fatalf("%+v", a)
	}
	if !hasPID(f.lineageAsked, 2300) || hasPID(f.lineageAsked, 2400) {
		t.Fatalf("asked the record about %v", f.lineageAsked)
	}
	if hasPID(f.suspended, 5820) {
		t.Fatalf("suspended %v", f.suspended)
	}

	// A record entry that's running by its PID and creation time is
	// treated as running; one whose PID is someone else's now, as exited.
	e, f = setup("balanced")
	f.lineage[50] = []procinfo.Ancestor{{PID: 60, Image: bigo, CreateTime: 1}, {PID: 70, Image: bigo, CreateTime: 3}}
	got := e.ancestors(50)
	if len(got) != 2 || got[0].Exited || !got[1].Exited {
		t.Fatalf("%+v", got)
	}
}

// An exited launcher that's signed (Minecraft's) leaves it a warning.
func TestRuntimeWhoseSignedLauncherHasExitedStaysAWarning(t *testing.T) {
	const (
		javaw = `C:\Users\bob\AppData\Roaming\.minecraft\runtime\java-runtime-delta\windows-x64\java-runtime-delta\bin\javaw.exe`
		mc    = `C:\Users\bob\AppData\Local\Programs\Minecraft Launcher\MinecraftLauncher.exe`
	)
	e, f := setup("balanced")
	signed(f, javaw, "Oracle America, Inc.")
	signed(f, mc, "Mojang AB")
	f.lineage[300] = []procinfo.Ancestor{{PID: 290, Image: mc, CreateTime: 5, Exited: true}}
	e.HandleAccess(ev(300, javaw, chromeBait, 1))
	if a := only(f); a == nil || a.Tier != config.TierWarn || a.Did(config.ActionFreeze) {
		t.Fatalf("%+v suspended=%v", a, f.suspended)
	}
}

// Python you run yourself, from a terminal, reading a bait: a warning, as
// before (Balanced doesn't freeze for it).
func TestPythonFromATerminalStaysAWarning(t *testing.T) {
	const (
		python = `C:\Users\bob\AppData\Local\Programs\Python\Python312\python.exe`
		cmd    = `C:\Windows\System32\cmd.exe`
		wt     = `C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.21.3231.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe`
	)
	e, f := setup("balanced")
	signed(f, python, "Python Software Foundation")
	signed(f, cmd, "Microsoft Windows")
	signed(f, wt, "Microsoft Corporation")
	f.images[400] = python
	f.parents[400] = []procinfo.Ancestor{{PID: 390, Image: cmd, CreateTime: 1}, {PID: 380, Image: wt, CreateTime: 1}}
	e.cfg.InstantFreeze = true
	if ok, why := e.DecideInstantWhy(400, chromeBait); ok {
		t.Fatalf("frozen: %s", why)
	}
	e.HandleAccess(ev(400, python, chromeBait, 1))
	if a := only(f); a == nil || a.Tier != config.TierWarn || a.Did(config.ActionFreeze) || hasPID(f.suspended, 390) || hasPID(f.suspended, 380) {
		t.Fatalf("%+v suspended=%v", a, f.suspended)
	}
}
