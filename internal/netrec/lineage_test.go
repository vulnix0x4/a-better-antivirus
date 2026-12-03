package netrec

import (
	"testing"
	"time"
)

const (
	bigo     = `C:\Users\Admin\AppData\Local\Programs\m14i33\BigoApp.exe`
	javaw    = `C:\Users\Admin\AppData\Local\java\java\bin\javaw.exe`
	explorer = `C:\Windows\explorer.exe`
)

func at(s float64) time.Time { return t0.Add(time.Duration(s * float64(time.Second))) }

func images(l []Forebear) []string {
	var out []string
	for _, f := range l {
		out = append(out, f.Image)
	}
	return out
}

// Issue #101, BigoApp: a fake app (unsigned, in AppData) starts a signed
// javaw.exe on its jar and closes. What started the Java is still known.
func TestLineageThroughAnExitedLauncher(t *testing.T) {
	r := New()
	r.now = func() time.Time { return at(0) }
	r.Started(100, 90, t0.Add(-time.Hour), explorer) // running when the record began
	r.Began(at(0), nil)
	r.now = func() time.Time { return at(30) }
	r.StartedSeq(500, 100, at(10), bigo, 41, 0)
	r.StartedSeq(600, 500, at(12), javaw, 42, 41)
	r.Exited(500, at(10), at(12.5))
	got := r.Lineage(600, at(12), 6)
	if len(got) != 2 || got[0].Image != bigo || got[0].Exit.IsZero() || got[1].Image != explorer || !got[1].Exit.IsZero() {
		t.Fatalf("lineage = %+v", got)
	}
	if got[0].PID != 500 || !got[0].Start.Equal(at(10)) {
		t.Fatalf("launcher = %+v", got[0])
	}
	// Its PID taken by another program since changes nothing.
	r.StartedSeq(500, 100, at(20), `C:\Windows\System32\notepad.exe`, 43, 0)
	if got := r.Lineage(600, at(12), 6); len(got) != 2 || got[0].Image != bigo {
		t.Fatalf("after the PID was reused: %+v", images(got))
	}
	if got := r.Lineage(600, at(12), 1); len(got) != 1 {
		t.Fatalf("depth: %+v", images(got))
	}
}

// Java that restarts itself as administrator (ShellExecute "runas") and
// leaves: Windows names the Java that asked as the new one's parent. The
// chain goes through it to the app that started it all.
func TestLineageThroughAnElevatedRestart(t *testing.T) {
	r := New()
	r.Began(at(0), nil)
	r.now = func() time.Time { return at(60) }
	r.StartedSeq(500, 100, at(10), bigo, 41, 7)
	r.StartedSeq(600, 500, at(11), javaw, 42, 41)
	r.Exited(500, at(10), at(11.2))
	r.StartedSeq(700, 600, at(14), javaw, 43, 42)
	r.Exited(600, at(11), at(14.5))
	got := r.Lineage(700, at(14), 6)
	if len(got) != 2 || got[0].PID != 600 || got[0].Image != javaw || got[1].PID != 500 || got[1].Image != bigo {
		t.Fatalf("lineage = %+v", got)
	}
}

// Where the record can't be sure who the parent was, the list ends: it
// never names someone else's program.
func TestLineageNeverGuesses(t *testing.T) {
	cases := map[string]func(r *Record){
		// The parent isn't in the record; a younger process has its PID.
		"pid reused by a younger process": func(r *Record) {
			r.StartedSeq(500, 100, at(20), `C:\Windows\System32\notepad.exe`, 0, 0)
		},
		// The one with its PID had exited before the child started.
		"pid's holder gone before": func(r *Record) {
			r.Started(500, 100, at(1), bigo)
			r.Exited(500, at(1), at(5))
		},
		// No exit on record, but the record lost reports in between.
		"its exit may have been missed": func(r *Record) {
			r.Started(500, 100, at(1), bigo)
			r.Lost(at(4), at(6), "Windows dropped 3 of its reports")
		},
		// No exit on record, and the record restarted in between.
		"the record restarted": func(r *Record) {
			r.Started(500, 100, at(1), bigo)
			r.Stopped(at(5), "the service stopped")
			r.Began(at(6), nil)
		},
		// Two with that PID, either could be it.
		"two candidates": func(r *Record) {
			r.Started(500, 100, at(1), bigo)
			r.Started(500, 100, at(2), `C:\Users\Admin\AppData\Local\Temp\x.exe`)
		},
		// Windows' numbers say it's another process.
		"sequence numbers differ": func(r *Record) {
			r.StartedSeq(500, 100, at(1), bigo, 40, 0)
		},
	}
	for name, setup := range cases {
		r := New()
		r.Began(at(0), nil)
		r.now = func() time.Time { return at(60) }
		setup(r)
		r.StartedSeq(600, 500, at(10), javaw, 42, 41)
		if got := r.Lineage(600, at(10), 6); len(got) != 0 {
			t.Errorf("%s: %+v", name, images(got))
		}
	}

	// Never heard to start (it was a moment ago: the record waits once for
	// Windows' reports, and they still don't have it).
	r := New()
	r.Began(at(0), nil)
	r.now = func() time.Time { return at(60) }
	r.Started(500, 100, at(1), bigo)
	if got := r.Lineage(600, at(10), 6); got != nil {
		t.Errorf("child never heard: %+v", got)
	}
	if got := r.Lineage(500, time.Time{}, 6); got != nil {
		t.Errorf("no start time: %+v", got)
	}
	// Not running (never began), the parent's exit unknown: nothing.
	r = New()
	r.Started(500, 100, at(1), bigo)
	r.Started(600, 500, at(10), javaw)
	if got := r.Lineage(600, at(10), 6); len(got) != 0 {
		t.Errorf("record not running: %+v", got)
	}
}

// A parent that was already running when the record began, and still is,
// counts (the record would have heard it exit); one known only from before
// the record last began doesn't.
func TestLineageParentFromTheFirstLook(t *testing.T) {
	r := New()
	r.now = func() time.Time { return at(0) }
	r.Started(500, 100, at(-100), bigo)
	r.Began(at(0), nil)
	r.now = func() time.Time { return at(30) }
	r.Started(600, 500, at(10), javaw)
	if got := r.Lineage(600, at(10), 6); len(got) != 1 || got[0].Image != bigo {
		t.Fatalf("lineage = %+v", got)
	}
	// Only the name, not the path, known: named, never taken for a path.
	r.Started(700, 600, at(11), "cmd.exe")
	r.Started(800, 700, at(12), javaw)
	if got := r.Lineage(800, at(12), 6); len(got) != 3 || got[0].Image != "cmd.exe" {
		t.Fatalf("lineage = %+v", images(got))
	}
}

// A process that started a moment ago may not have reached the record yet:
// Lineage waits for Windows' reports once.
func TestLineageWaitsForLateReports(t *testing.T) {
	r := New()
	r.now = func() time.Time { return at(13) }
	waited := 0
	r.Began(at(0), func(time.Duration) bool {
		waited++
		r.StartedSeq(600, 500, at(12), javaw, 42, 41)
		return true
	})
	r.StartedSeq(500, 100, at(10), bigo, 41, 0)
	r.Exited(500, at(10), at(12.2))
	if got := r.Lineage(600, at(12), 6); len(got) != 1 || got[0].Image != bigo || waited != 1 {
		t.Fatalf("lineage = %+v, waited %d", got, waited)
	}
	// Long ago: no wait.
	r.now = func() time.Time { return at(120) }
	r.Lineage(900, at(12), 6)
	if waited != 1 {
		t.Fatalf("waited for a process that started long ago")
	}
}

// The real BigoApp's Java restarts itself through CMSTPLUA: Windows' COM
// surrogate (dllhost.exe /Processid:{…}) starts the elevated Java and soon
// exits. Its command line, read as it started, is kept with it, so what it
// hosted is still known; only for the process it was read from.
func TestLineageKeepsASurrogatesCommandLine(t *testing.T) {
	const (
		dllhost  = `C:\Windows\System32\dllhost.exe`
		svchost  = `C:\Windows\System32\svchost.exe`
		cmstplua = `C:\WINDOWS\system32\DllHost.exe /Processid:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}`
	)
	r := New()
	r.now = func() time.Time { return at(0) }
	r.Started(984, 700, t0.Add(-time.Hour), svchost)
	r.Began(at(0), nil)
	r.now = func() time.Time { return at(60) }
	r.StartedSeq(6684, 984, at(11), dllhost, 50, 0)
	r.SawCommandLine(6684, at(11), cmstplua)
	r.StartedSeq(7216, 6684, at(14), javaw, 51, 50)
	r.Exited(6684, at(11), at(20))
	got := r.Lineage(7216, at(14), 6)
	if len(got) != 2 || got[0].Image != dllhost || got[0].CmdLine != cmstplua || got[0].Exit.IsZero() || got[1].CmdLine != "" {
		t.Fatalf("lineage = %+v", got)
	}
	// Its PID taken since: the new process's line isn't the old one's, and
	// a line for a process the record doesn't have goes nowhere.
	r.StartedSeq(6684, 984, at(30), dllhost, 52, 0)
	r.SawCommandLine(6684, at(30), `C:\WINDOWS\system32\DllHost.exe /Processid:{AB8902B4-09CA-4BB6-B78D-A8F59079A8D5}`)
	r.SawCommandLine(4242, at(30), cmstplua)
	if got := r.Lineage(7216, at(14), 6); len(got) != 2 || got[0].CmdLine != cmstplua {
		t.Fatalf("after the PID was reused: %+v", got)
	}
	if got := r.Lineage(4242, at(30), 6); len(got) != 0 {
		t.Fatalf("a process the record never heard start: %+v", got)
	}
}

// StartOf names the process that had a PID at a moment (reg.exe, which set
// a policy value and left): it waits once for reports still on their way,
// and never names one of two that may both have had the PID then.
func TestStartOf(t *testing.T) {
	const reg = `C:\Windows\System32\reg.exe`
	r := New()
	r.now = func() time.Time { return at(13) }
	waited := 0
	r.Began(at(0), func(time.Duration) bool {
		waited++
		// (reg.exe's start and exit arrive while StartOf waits)
		r.StartedSeq(700, 500, at(12), reg, 50, 41)
		r.Exited(700, at(12), at(12.05))
		return true
	})
	start, img, ok := r.StartOf(700, at(12.02))
	if !ok || img != reg || !start.Equal(at(12)) || waited != 1 {
		t.Fatalf("StartOf = %v %q %v (waited %d)", start, img, ok, waited)
	}
	// Known at once: no wait.
	if _, _, ok := r.StartOf(700, at(12.02)); !ok || waited != 1 {
		t.Fatalf("second ask: ok %v, waited %d", ok, waited)
	}
	// Long ago: never waited for.
	r.now = func() time.Time { return at(60) }
	if _, _, ok := r.StartOf(999, at(12)); ok || waited != 1 {
		t.Fatalf("unknown pid: ok %v, waited %d", ok, waited)
	}
	// Running, but the record may have missed its exit and a newer one's
	// start: not sure.
	r.Started(500, 100, at(1), bigo)
	if _, img, ok := r.StartOf(500, at(15)); !ok || img != bigo {
		t.Fatalf("running launcher: %q %v", img, ok)
	}
	r.Lost(at(20), at(30), "Windows dropped 3 of its reports")
	if _, _, ok := r.StartOf(500, at(40)); ok {
		t.Fatal("named a process the record can't be sure of")
	}
}

// What the Task Scheduler (in a service host) starts is told apart from
// what a program started, for the command lines kept (see keepCommandLine).
func TestServiceHostOf(t *testing.T) {
	r := New()
	r.now = func() time.Time { return at(0) }
	r.Started(800, 600, t0.Add(-time.Hour), `C:\Windows\System32\svchost.exe`)
	r.Started(100, 90, t0.Add(-time.Hour), explorer)
	r.Began(at(0), nil)
	r.now = func() time.Time { return at(30) }
	r.StartedSeq(900, 800, at(5), `C:\Windows\System32\cmd.exe`, 51, 0)
	r.StartedSeq(901, 100, at(6), `C:\Windows\System32\cmd.exe`, 52, 0)
	if host, hs, cl, ok := r.ServiceHostOf(900, at(5)); !ok || host != 800 || !hs.Equal(t0.Add(-time.Hour)) || cl != "" {
		t.Errorf("a task's program: %d %v %q %v", host, hs, cl, ok)
	}
	r.SawCommandLine(800, t0.Add(-time.Hour), `C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule`)
	if _, _, cl, _ := r.ServiceHostOf(900, at(5)); !TaskScheduler(cl) {
		t.Errorf("the service host's command line kept: %q", cl)
	}
	if _, _, _, ok := r.ServiceHostOf(901, at(6)); ok {
		t.Error("a program Explorer started: taken for a service's")
	}
	if _, _, _, ok := r.ServiceHostOf(900, at(9)); ok {
		t.Error("another process with that PID: taken for it")
	}
	// Who had a PID at a moment, after it has exited.
	r.Exited(900, at(5), at(7))
	r.StartedSeq(900, 100, at(20), `C:\Windows\System32\notepad.exe`, 53, 0)
	if st, img := r.RunningAt(900, at(6)); !st.Equal(at(5)) || img != `C:\Windows\System32\cmd.exe` {
		t.Errorf("RunningAt(900, 6s) = %v %q", st, img)
	}
	if st, img := r.RunningAt(900, at(21)); !st.Equal(at(20)) || img != `C:\Windows\System32\notepad.exe` {
		t.Errorf("RunningAt(900, 21s) = %v %q", st, img)
	}
	if st, _ := r.RunningAt(4242, at(6)); !st.IsZero() {
		t.Error("a PID never heard of: known")
	}
}

// Only the Task Scheduler's service host's children have their command
// lines kept, not every service's.
func TestTaskScheduler(t *testing.T) {
	for cl, want := range map[string]bool{
		`C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule`:                     true,
		`C:\Windows\system32\svchost.exe -k netsvcs -p`:                                 true, // services grouped (little memory)
		`C:\Windows\system32\svchost.exe -k netsvcs -p -s Winmgmt`:                      false,
		`C:\Windows\system32\svchost.exe -k DcomLaunch -p`:                              false,
		`C:\Windows\System32\svchost.exe -k LocalSystemNetworkRestricted -p -s SysMain`: false,
		``: false,
	} {
		if got := TaskScheduler(cl); got != want {
			t.Errorf("TaskScheduler(%q) = %v", cl, got)
		}
	}
}
