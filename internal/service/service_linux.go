package service

// The service on Linux: run by systemd, and hearing about bait opens from the
// kernel through fanotify (package fanwatch). The kernel stops whoever opens
// a bait inside the open and names it, so the service decides right there,
// with the opener held: package detect's first case, and the only watcher
// Linux needs.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/fanwatch"
	"github.com/vulnix0x4/a-better-antivirus/internal/netguard"
	"github.com/vulnix0x4/a-better-antivirus/internal/offwatch"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/recorder"
	"github.com/vulnix0x4/a-better-antivirus/internal/selinux"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
)

// Run runs the service: under systemd, or in the foreground when console is
// true. The CLI talks to it with signals (see svcctl.Send).
func Run(console bool) error {
	if os.Geteuid() != 0 {
		return errors.New("the service needs root: it's started by systemd, or with sudo for debugging")
	}
	if !console {
		// Under systemd a crash would otherwise leave its trace only in the
		// journal, which `aba doctor` doesn't point at.
		os.MkdirAll(paths.DataDir(), 0o711)
		if f, err := os.OpenFile(filepath.Join(paths.DataDir(), "crash.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
			fmt.Fprintf(f, "--- service %s started %s (pid %d)\n", Version, time.Now().Format(time.RFC3339), os.Getpid())
			debug.SetCrashOutput(f, debug.CrashOptions{})
		}
	}
	sigs := make(chan os.Signal, 8)
	signal.Notify(sigs, unix.SIGTERM, unix.SIGINT, unix.SIGHUP, unix.SIGUSR1, unix.SIGUSR2)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := newServer(console)
	if !console && relabelled(s.log.Printf) {
		// Started from a file SELinux didn't know as a program, systemd kept
		// the service in its own domain, which may not watch home folders.
		// Labelled now: the program starts itself again, in the same process
		// (systemd still waits for it to say it's ready), and the system
		// policy moves it into the domain of an ordinary service on the way.
		if exe, err := os.Executable(); err == nil {
			err = unix.Exec(exe, os.Args, os.Environ())
			s.log.Printf("SELinux: starting again under the new label failed: %v", err)
		}
	}
	keepNotifySocket()
	ctl := make(chan svcctl.Signal, 4)
	done := make(chan error, 1)
	go func() { done <- s.run(ctx, ctl) }()
	// Tell systemd "started" only once baits are being watched, so that
	// `aba install` returns when protection is live, not before.
	ready := s.ready
	for {
		select {
		case <-ready:
			ready = nil
			sdNotify("READY=1")
			go pollNow(ctx, watchdogEvery, func() {
				if !s.live.alive(time.Now(), offwatch.HangLimit) && offwatch.HangRestartAllowed(offwatch.HangFile(), time.Now()) {
					s.log.Printf("a loop of the service is stuck: not telling systemd it's alive")
				} else {
					sdNotify("WATCHDOG=1")
				}
			})
		case sig := <-sigs:
			switch sig {
			case unix.SIGHUP, unix.SIGUSR1:
				what := svcctl.Reload
				if sig == unix.SIGUSR1 {
					what = svcctl.CheckNow
				}
				select {
				case ctl <- what:
				default:
				}
			case unix.SIGUSR2:
				// Right away, not when the main loop gets to it.
				go s.afterRelease()
				if s.net != nil {
					s.net.Kick() // a program may just have been let back on the network
				}
			default:
				sdNotify("STOPPING=1")
				cancel()
				select {
				case <-done:
				case <-time.After(15 * time.Second):
				}
				return nil
			}
		case err := <-done:
			if err != nil {
				s.log.Printf("service stopped with error: %v", err)
			}
			return err // not nil: systemd restarts it
		}
	}
}

// relabelled gives the program files the label SELinux starts an ordinary
// service from, if they lost it (an install from before ABA labelled them, a
// full relabel of the system without ABA's rule), and reports whether the
// service should start again to run under it.
func relabelled(logf func(string, ...any)) bool {
	bad := selinux.Mislabelled(paths.InstallDir())
	if len(bad) == 0 {
		return false
	}
	dom := selinux.ProcessType(os.Getpid())
	how, err := selinux.LabelProgramDir(paths.InstallDir())
	if err != nil {
		logf("SELinux: %s isn't labelled %s, and labelling it failed: %v (the service runs as %s)", bad[0], selinux.ProgramType, err, dom)
		return false
	}
	logf("SELinux: the program files weren't labelled %s (the service runs as %s); %s", selinux.ProgramType, dom, how)
	return dom == "init_t"
}

// policyHint explains a "permission denied" from the kernel, when SELinux is
// the likely cause.
func policyHint() string {
	if !selinux.Enabled() {
		return ""
	}
	dom := selinux.ProcessType(os.Getpid())
	if len(selinux.Mislabelled(paths.InstallDir())) > 0 || dom == "init_t" {
		return fmt.Sprintf("SELinux runs the service as %s, not as an ordinary service, because its program files aren't labelled %s: run `sudo aba doctor --fix`", dom, selinux.ProgramType)
	}
	return "SELinux (the service runs as " + dom + ") or another security policy refused it: `sudo ausearch -m avc -ts recent` shows what"
}

// notifySocket is systemd's socket for the service's state (Type=notify),
// taken out of the environment at start (keepNotifySocket).
var notifySocket = ""

// keepNotifySocket keeps systemd's socket for sdNotify and takes it out of
// the environment, so the programs the service runs don't inherit it: the
// systemctl it runs every half minute to find a desktop told systemd
// things too, and the journal filled with "reception only permitted for
// main PID".
func keepNotifySocket() {
	notifySocket = os.Getenv("NOTIFY_SOCKET")
	os.Unsetenv("NOTIFY_SOCKET")
}

// sdNotify tells systemd about the service's state (Type=notify).
func sdNotify(state string) {
	name := notifySocket
	if name == "" {
		return
	}
	if name[0] == '@' {
		name = "\x00" + name[1:]
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: name, Net: "unixgram"})
	if err != nil {
		return
	}
	defer c.Close()
	c.Write([]byte(state))
}

// watchers is what the service keeps for noticing bait opens on Linux.
type watchers struct {
	fan       *fanwatch.Watcher
	fanErr    error
	net       *netguard.Guard  // keeps network cut-offs in force
	dirs      *fanwatch.Dirs   // the folders baits are in
	stores    *fanwatch.Stores // the folders of the real stores, for the flight recorder
	storeDirs map[string]bool

	repairMu sync.Mutex
	repairT  *time.Timer

	watchMu  sync.Mutex
	watchErr error // why the last bait that couldn't be marked wasn't
}

func (s *server) initWatchers() {}

// prepare gets the process ready to protect, before anything else runs.
func (s *server) prepare() {
	// Whatever the service writes (its log, the alerts) is root's alone.
	unix.Umask(0o077)
	if self, err := os.Executable(); err == nil && paths.Same(self, paths.InstalledService()) {
		if changed, err := svcctl.RefreshUnit(paths.InstalledService()); err != nil {
			s.log.Printf("couldn't refresh the service unit: %v", err)
		} else if changed {
			s.log.Printf("service unit brought up to date")
		}
	}
	// Network cut-offs and isolation on record come back first: after a
	// reboot nothing is in place, and the service's own control group (which
	// isolation lets through) is new after every start.
	s.net = netguard.StartGuard(s.log.Printf)
	// Who owns which program is asked while an opener is held: have the
	// answers ready.
	provenance.Warm()
	w, err := fanwatch.New()
	if err != nil {
		s.fanErr = err
		s.log.Printf("watching baits: %v", err)
	} else {
		w.OnOpen, w.TimedOut, w.Logf = s.onOpen, s.timedOut, s.log.Printf
		w.OnLost = func(at time.Time) {
			s.blindPulse(at.Add(-5*time.Second), "the kernel dropped file events (too many at once)", nil)
		}
		s.fan = w
		// The marks live in this process: planting and checking baits go
		// through it (see baits.SetTripwire).
		baits.Watch, baits.Watched = w.Watch, w.Watched
		if !w.Held() {
			if fanwatch.Denied(w.HoldErr()) {
				s.log.Printf("the system refused ABA fanotify permission events (%v), so bait opens are reported after the fact, not held. %s", w.HoldErr(), policyHint())
			} else {
				s.log.Printf("this kernel has no fanotify permission events (%v): bait opens are reported after the fact, not held", w.HoldErr())
			}
		}
	}
	if st, err := fanwatch.NewStores(); err != nil {
		s.recWhy = "the kernel wouldn't let ABA watch the folders your real data is in (" + err.Error() + ")"
		s.log.Printf("flight recorder: %v", err)
	} else {
		st.OnOpen, st.Logf = s.onStoreOpen, s.log.Printf
		st.OnLost = func(at time.Time) { s.rec.Lost(at, at, "the kernel dropped some file events (too many at once)") }
		s.stores = st
	}
	if d, err := fanwatch.NewDirs(); err != nil {
		s.log.Printf("watching bait folders: %v; a deleted bait is noticed at the next check instead", err)
	} else {
		d.OnChange, d.Logf = s.onBaitGone, s.log.Printf
		s.dirs = d
	}
	// Why a command trusted by its exact words wasn't taken as the trusted one.
	classify.StartLog = s.log.Printf
	classify.SetToolboxPrints(config.LoadToolboxPrints, config.SaveToolboxPrints)
	if err := procinfo.FreezerStatus(); err != nil {
		s.log.Printf("freezer: %v; frozen programs will only be stopped (SIGSTOP), which another program of the same user can undo", err)
	}
}

// guard is what switches instant freeze's oplocks on and off on Windows. On
// Linux every bait is watched the same way whether or not openers get frozen
// on the spot (that's decided per open), and a watched file can be deleted
// like any other: nothing to do. baitsChanged keeps the marks.
func (s *server) guard(files []string) {}

// guardCounts reports how many bait files are watched right now, and how
// many should be.
func (s *server) guardCounts() (armed, want int) {
	if s.fan == nil {
		return 0, 0
	}
	return s.fan.Counts()
}

// baitsChanged is told whenever the set of bait files may have changed (and
// after every check of the baits): mark what's there now.
func (s *server) baitsChanged(st *config.State) {
	var files, all []string
	for _, bs := range st.Baits {
		if bs.Status == "retired" {
			continue
		}
		for _, f := range bs.Files {
			all = append(all, f.Path)
			if f.Audit {
				files = append(files, f.Path)
			}
		}
	}
	if s.dirs != nil {
		s.mu.Lock()
		home := ""
		if s.cfg != nil {
			home = s.cfg.User.Profile
		}
		s.mu.Unlock()
		for _, err := range s.dirs.Sync(all, home) {
			s.log.Printf("watching bait folders: %v", err)
		}
	}
	if s.fan == nil {
		return
	}
	s.armTrip(files) // (the baits' last-read times as a second tripwire: atimetrip.go)
	errs := s.fan.Sync(files)
	for _, err := range errs {
		s.log.Printf("watching baits: %v", err)
	}
	s.watchMu.Lock()
	s.watchErr = nil
	if len(errs) > 0 {
		s.watchErr = errs[0]
	}
	s.watchMu.Unlock()
}

// onBaitGone hears from the kernel that a bait was deleted, renamed away or
// replaced, or a folder holding baits was. Whoever did it is reported the way
// a deletion is everywhere (an alert, no response: deleting isn't stealing),
// and the baits are put back at once instead of at the next check.
func (s *server) onBaitGone(c fanwatch.Change) {
	img := ""
	if c.PID != 0 {
		classify.Remember(c.PID)
		img, _ = procinfo.ImagePath(c.PID)
	}
	if c.PID != 0 && c.PID == s.eng.SelfPID {
		return // the service's own upkeep (aba bait remove asks it: install.Upkeep)
	}
	s.log.Printf("bait %s: %s by pid %d (%s)", c.Path, c.What, c.PID, img)
	if c.PID != 0 {
		var uid, uname string
		if id, err := procinfo.UserID(c.PID); err == nil {
			uid, uname = id, id // (a directory service's account: its number)
			if u, err := user.LookupId(id); err == nil {
				uname = u.Username
			}
		}
		created, exited := readerStart(c.PID)
		for _, b := range c.Baits {
			a := &detect.Access{Time: c.At, Op: detect.OpDelete, Path: b, PID: c.PID, Image: img, UserID: uid, User: uname, Created: created, Exited: exited}
			select {
			case s.accesses <- a:
			default:
			}
		}
	}
	s.repairSoon()
}

// repairSoon runs a check of the baits in a moment, once for a burst of
// changes (rm -r of a folder of them).
func (s *server) repairSoon() {
	s.repairMu.Lock()
	defer s.repairMu.Unlock()
	if s.repairT != nil {
		return
	}
	s.repairT = time.AfterFunc(700*time.Millisecond, func() {
		s.repairMu.Lock()
		s.repairT = nil
		s.repairMu.Unlock()
		unix.Kill(os.Getpid(), unix.SIGUSR1) // the same as `aba doctor --fix` asking
	})
}

// saveProgress: there's no log position to keep on Linux, only the sign of
// life the dashboard looks for.
func (s *server) saveProgress() {
	config.UpdateState(func(st *config.State) error { st.Heartbeat = time.Now(); return nil })
}

// resolve: every access the watcher reports names its bait.
func (s *server) resolve(oa *detect.Access) bool { return false }

func (s *server) startWatching(ctx context.Context) {
	if s.fan != nil {
		go s.fan.Run()
		s.log.Printf("watching baits with fanotify (openers held: %v)", s.fan.Held())
	}
	if s.dirs != nil {
		go s.dirs.Run()
		s.log.Printf("watching the folders baits are in")
	}
	if s.stores != nil {
		go s.stores.Run()
	}
	go s.watchEscapes(ctx)
	s.once1.Do(func() { close(s.listening) })
}

func (s *server) stopWatching() {
	if s.fan != nil {
		s.fan.Close()
	}
	if s.net != nil {
		s.net.Close() // what's cut off stays cut off; the next start watches again
	}
	if s.dirs != nil {
		s.dirs.Close()
	}
	if s.stores != nil {
		s.stores.Close()
	}
}

// settle is how long the background check waits for the kernel's reports of the
// moments before the freeze: they're queued at once.
const settle = 300 * time.Millisecond

// watchStores makes the flight recorder's real stores watched: a mark on
// every folder their files are in (see fanwatch.Stores), so that a file
// replaced by a new one is still covered. A folder that appears later (a new
// browser profile) is marked at the next check, within 5 minutes; until then
// its store doesn't count as watched.
func (s *server) watchStores(stores []baits.Store) (why, gap map[string]string) {
	why, gap = map[string]string{}, map[string]string{}
	if s.stores == nil {
		return why, gap
	}
	var dirs, files []string
	for _, st := range stores {
		dirs = append(dirs, st.Dirs()...)
		for _, f := range st.Resolve() {
			if _, bait := s.eng.IsBait(f); !bait {
				files = append(files, f)
			}
		}
	}
	failed := s.stores.Sync(dirs, files)
	prev := s.storeDirs
	s.storeDirs = map[string]bool{}
	for _, st := range stores {
		for _, d := range st.Dirs() {
			if err := failed[d]; err != nil {
				if why[st.ID] == "" {
					why[st.ID] = "ABA couldn't watch " + d + " (" + err.Error() + ")"
				}
				continue
			}
			s.storeDirs[d] = true
			if prev != nil && !prev[d] && gap[st.ID] == "" {
				gap[st.ID] = "a new folder of it appeared (" + d + "), which ABA only watches from its next check"
			}
		}
	}
	return why, gap
}

// openOf is o for the flight recorder.
func openOf(o fanwatch.StoreOpen) recorder.Open {
	return recorder.Open{At: o.At, Path: o.Path, PID: o.PID, Alias: o.Alias, Dev: o.Dev, Ino: o.Ino}
}

// onStoreOpen gets every open of a file in a real store's folder (the
// recorder picks out which are the store's), for the flight recorder.
func (s *server) onStoreOpen(o fanwatch.StoreOpen) {
	store, ok := s.rec.Match(o.Path)
	if !ok {
		return // another file in the same folder (a browser's history, its cache index…)
	}
	op := openOf(o)
	defer func() {
		if o.Alias != "" && o.Alias != o.Path {
			s.log.Printf("flight recorder: %s (pid %d) opened %s by another name: %s", op.Image, o.PID, o.Path, o.Alias)
		}
	}()
	if o.PID != 0 {
		if st, err := procinfo.ReadStat(o.PID); err == nil {
			op.PPID, op.Start = st.PPID, procinfo.StartFromTicks(st.StartTime)
		}
		op.Image, _ = procinfo.ImagePath(o.PID)
	}
	s.rec.NoteStore(store.ID, op)
	s.realRead(store, op)
}

// detectionHealth reports what Linux needs for bait opens to be noticed, and
// for a freeze to hold.
func (s *server) detectionHealth(startup bool, add func(name string, ok bool, detail string, lasting ...string)) {
	if s.fan == nil {
		why := fmt.Sprintf("this kernel won't let ABA watch files (%v)", s.fanErr)
		if fanwatch.Denied(s.fanErr) {
			why = fmt.Sprintf("the system refused ABA a watch on files (%v)", s.fanErr)
			if h := policyHint(); h != "" {
				why += ": " + h
			}
		}
		add("Watching baits", false, why)
	}
	// (Otherwise watchHealth says, once the baits have been checked and marked.)
	if s.othersLimited {
		add("Looking into programs", false, "ABA runs without the power to look into other programs here, so it can't always tell whether another program has been set up to steer one: it goes by their other signs")
	}
	if err := procinfo.FreezerStatus(); err != nil {
		if s.once("freezer|"+err.Error(), 24*time.Hour) {
			s.log.Printf("freezer: %v", err)
		}
		add("Freezer", false, "frozen programs are only stopped, which a program of yours could undo (this system doesn't offer ABA its freezer)", "freezer", "stop-only")
	} else {
		add("Freezer", true, "on, nothing running as you can thaw what ABA freezes")
	}
}

// watchHealth reports whether every bait file is watched, after the check of
// the baits marked what's there now.
func (s *server) watchHealth(add func(name string, ok bool, detail string, lasting ...string)) {
	if s.fan == nil {
		return
	}
	armed, want := s.fan.Counts()
	s.watchMu.Lock()
	werr := s.watchErr
	s.watchMu.Unlock()
	how := "the kernel stops whoever opens one until ABA has looked"
	if !s.fan.Held() {
		how = "this kernel can't stop a program inside its open, so readers are frozen a moment after"
		if fanwatch.Denied(s.fan.HoldErr()) {
			how = "the system refused to let ABA stop a program inside its open, so readers are frozen a moment after"
			if h := policyHint(); h != "" {
				how += " (" + h + ")"
			}
		}
	}
	switch {
	case want == 0:
		add("Watching baits", false, "there are no bait files to watch")
	case armed < want:
		why := ""
		if werr != nil {
			why = " (" + werr.Error() + ")"
			if fanwatch.Denied(werr) {
				if h := policyHint(); h != "" {
					why += ": " + h
				}
			}
		}
		if armed == 0 {
			add("Watching baits", false, fmt.Sprintf("none of the %d bait files could be watched%s", want, why))
		} else {
			add("Watching baits", false, fmt.Sprintf("only %d of %d bait files are watched%s", armed, want, why))
		}
	default:
		detail := fmt.Sprintf("on, all %d bait files; %s", want, how)
		words, bad := s.blindWords()
		if words != "" {
			detail += "; " + words
		}
		add("Watching baits", !bad, detail)
	}
}

const aliasWhy = "it opened this through a second name the file was given (%s: a hard link, or the bait renamed): a trick to read a file without appearing to"

// onOpen gets every open of a bait, from the kernel. While the opener is
// held: freeze it if it deserves it, then let the open go ahead (a frozen
// process never gets to use it). What isn't frozen here is reported to the
// engine as an access, which judges it in full.
func (s *server) onOpen(ev fanwatch.Event) (deny bool) {
	// Who started it can only be seen while it's alive, and a short-lived
	// reader is gone before the engine gets to it. (Not one the kernel says
	// had quit already: its number may be another program's.)
	if !ev.Quit {
		classify.Remember(ev.PID)
		s.eng.NoteReader(ev.PID) // (a copy tool, while it's held: see the engine's backup.go)
	}
	if ev.Alias != "" {
		s.log.Printf("bait %s was opened under another name: %s", ev.Path, ev.Alias)
		s.eng.NoteEvasion(ev.PID, fmt.Sprintf(aliasWhy, ev.Alias))
	}
	if ev.Flood {
		s.eng.NoteFlood(ev.PID, fmt.Sprintf(floodWhy, ev.Opens))
	}
	s.trip.saw(ev.Path, ev.At, ev.PID)
	if ev.Crowded {
		// Every hold was taken by other programs' opens: this one went
		// ahead unheld. Judged strictly (see blind_unix.go), and said.
		s.eng.NoteGuardsDegraded(ev.At.Add(-time.Second), ev.At.Add(time.Second), "every hold on bait opens was taken by other programs' opens")
		if s.once("crowded", time.Minute) {
			s.log.Printf("watch: pid %d's bait open went ahead unheld, every hold being taken by other programs' opens: judged after the fact, strictly", ev.PID)
		}
	}
	if ev.Opens > 0 {
		img, _ := procinfo.ImagePath(ev.PID)
		s.openLine(filepath.Base(img), fmt.Sprintf("pid %d (%s) opened %d baits past the ones decided at once; judging them now (a flood: %v)", ev.PID, img, ev.Opens, ev.Flood))
		for _, b := range ev.Baits[1:] {
			s.queueOpen(ev, b)
		}
	}
	if ev.Held {
		frozen, refuse := s.decideOpenFull(ev.Path, detect.OpRead, ev.At, ev.PID)
		if frozen {
			if s.firstNotice(holdKeyOf(ev.PID)) { // once per program, not per thread it held
				go s.safe("terminal notice", func() { tellTerminal(ev.PID) })
			}
			return false
		}
		if refuse {
			// A coding agent's search outside a project: the open is
			// refused (the tool sees "permission denied"), nothing of the
			// trap file is read, and the agent runs on. Still reported.
			s.eng.NoteRefused(ev.PID)
			s.queueOpen(ev, ev.Path)
			return true
		}
	}
	s.queueOpen(ev, ev.Path)
	return false
}

// floodWhy is the reason given for a program with more bait opens under way
// at the same moment than its share (fanwatch: the gate).
const floodWhy = "it opened %d fake secrets at the same moment, more than any program needs at once: going through them all as fast as it can is what a stealer does"

// queueOpen hands the engine an open of bait by ev's process, to judge in
// full.
func (s *server) queueOpen(ev fanwatch.Event, bait string) {
	a := &detect.Access{Time: ev.At, Op: detect.OpRead, Path: bait, Alias: ev.Alias, PID: ev.PID}
	if bait != ev.Path {
		a.Alias = ""
	}
	a.Image, _ = procinfo.ImagePath(ev.PID)
	a.Created, a.Exited = readerStart(ev.PID)
	if id, err := procinfo.UserID(ev.PID); err == nil {
		a.UserID = id
		a.User = id // (an account only a directory service knows, LDAP, SSSD, homed: its number, as on macOS)
		if u, err := user.LookupId(id); err == nil {
			a.User = u.Username
		}
	}
	// What was just read off its number is the reader's only if the reader
	// was still there after: a hold on it says (fanwatch.Handle). One that
	// had quit (an open that wasn't held, or let go already) may have given
	// its number to another program: that one's file, start and user are
	// never taken for the reader's. It's judged by ABA's record of process
	// starts as of the open, as one that had exited.
	switch {
	case ev.Proc != nil && ev.Proc.Alive():
		readerIDs.keep(ev.PID, a.Created, ev.Proc)
	case ev.Proc != nil || ev.Quit:
		a.Image, a.Created, a.Exited, a.UserID, a.User = "", 0, true, "", ""
		if ct, img := s.StartOf(ev.PID, ev.At); ct != 0 && img != "" {
			a.Image, a.Created = img, ct
		}
	}
	select {
	case s.accesses <- a:
	default:
		s.openLine(filepath.Base(a.Image), fmt.Sprintf("too many bait opens at once: dropped one by pid %d (%s)", ev.PID, a.Image))
	}
}

// readerStart is when pid started (procinfo.CreateTime), read while the
// kernel still holds it or moments after: the engine goes by that, so a
// reader that exits meanwhile and whose number goes to another program
// never gets that one frozen. exited: it had already exited (no start
// known: its number is never touched).
func readerStart(pid uint32) (created int64, exited bool) {
	if ct, err := procinfo.CreateTime(pid); err == nil && ct != 0 {
		return ct, false
	}
	return 0, pid != 0
}

// timedOut answers for a verdict that took too long (see fanwatch). An
// ordinary program of a user is refused the bait: it loses nothing it needs,
// and a stealer can't buy time by making itself slow to judge. Anything of
// the system's is let through.
func (s *server) timedOut(ev fanwatch.Event) (deny bool) {
	return procinfo.UserSession(ev.PID) && !procinfo.Elevated(ev.PID)
}

// watchEscapes puts a frozen process that got out of the frozen group back,
// and says so (see procinfo.Escaped).
//
// It can happen without ill will: a desktop that starts an app asks systemd
// to give the new process a group of its own, and that request can arrive
// just after ABA froze it. Put back, it stays put. A helper of a stealer
// would ask again and again, and every time the frozen program runs until
// ABA looks next. So ABA looks often while it holds anything, and a process
// that gets out a third time within a minute is ended: nothing asks three
// times by accident.
func (s *server) watchEscapes(ctx context.Context) {
	const often, idle = 20 * time.Millisecond, 500 * time.Millisecond
	seen := map[uint32][]time.Time{}
	for {
		wait := idle
		if procinfo.Held() > 0 {
			wait = often
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if procinfo.Held() == 0 {
			continue
		}
		for _, pid := range procinfo.Escaped() {
			img, _ := procinfo.ImagePath(pid)
			var recent []time.Time
			for _, t := range seen[pid] {
				if time.Since(t) < time.Minute {
					recent = append(recent, t)
				}
			}
			recent = append(recent, time.Now())
			seen[pid] = recent
			if len(recent) >= 3 {
				err := procinfo.Kill(pid)
				delete(seen, pid)
				s.log.Printf("pid %d (%s) was moved out of the frozen group a third time within a minute; ended it (%v)", pid, img, err)
				pid, img := pid, img
				go s.safe("escape alert", func() {
					s.eng.SystemAlert(alerts.KindTamper, config.TierCritical, "Ended a frozen program that something kept un-freezing",
						fmt.Sprintf("%s (pid %d), which ABA froze, was moved out of the frozen group three times within a minute by another program, and ran for a moment each time. ABA ended it. Something running as you is helping it: look at what else is frozen with `aba alerts`.", img, pid), nil)
				})
				continue
			}
			s.log.Printf("pid %d (%s) was moved out of the frozen group by something other than ABA; frozen again", pid, img)
			if len(recent) == 1 {
				pid, img := pid, img
				go s.safe("escape alert", func() {
					s.eng.SystemAlert(alerts.KindTamper, config.TierWarn, "A frozen program was briefly un-frozen",
						fmt.Sprintf("%s (pid %d), which ABA froze, was moved out of the frozen group by another program, through the system's service manager. ABA froze it again within moments. A desktop does this to a program it has just started; a stealer's helper does it on purpose, and if it happens again ABA ends the program.", img, pid), nil)
				})
			}
		}
	}
}

var ttyName = regexp.MustCompile(`^/dev/(pts/\d+|tty\d+)$`)

// tellTerminal writes a line to the terminal a just-frozen program runs in.
// A server has no desktop to show an alert on, and a command that silently
// stops in the middle of someone's terminal explains nothing. (It doesn't say
// which file: that's for `aba alerts`, as root.)
func tellTerminal(pid uint32) {
	for fd := 0; fd <= 2; fd++ {
		p, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%d", pid, fd))
		if err != nil || !ttyName.MatchString(p) {
			continue
		}
		t, err := unix.Open(p, unix.O_WRONLY|unix.O_NOCTTY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			continue
		}
		var st unix.Stat_t
		if unix.Fstat(t, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFCHR {
			img, _ := procinfo.ImagePath(pid)
			msg := fmt.Sprintf("\r\n[A Better Antivirus] %s (pid %d) was frozen: it opened a decoy file that only a password stealer has a reason to open.\r\n"+
				"  What happened:  sudo aba alerts\r\n"+
				"  It was you:     sudo aba trust <id>     Not sure: sudo aba resume <id>     End it: sudo aba kill <id>\r\n",
				filepath.Base(img), pid)
			unix.Write(t, []byte(msg))
		}
		unix.Close(t)
		return
	}
}

// detach lets a program this service starts outlive it. systemd ends
// everything in a service's control group when the service stops, so the
// program is started as a unit of its own.
func detach(cmd *exec.Cmd) {
	for _, run := range []string{"/usr/bin/systemd-run", "/bin/systemd-run"} {
		if _, err := os.Stat(run); err == nil {
			cmd.Args = append([]string{run, "--quiet", "--collect", "--"}, cmd.Args...)
			cmd.Path = run
			return
		}
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

// formerCopies: only Windows follows a moved bait file by its identity.
func (s *server) formerCopies(path string) []formerCopy { return nil }

// holdOtherOpens is how long a program's other bait open waits, paused by
// fanotify, for the decision about its first one: below fanwatch's Timeout
// (3 s), after which an open without a verdict is refused, which would stall
// an innocent program reading with many threads.
const holdOtherOpens = 2 * time.Second

// openHeld: every open decided here is a fanotify permission event, held
// until it gets its verdict.
func (s *server) openHeld(holdKey) bool { return true }

// firstNotice reports whether k hasn't been told it was frozen yet (a
// program reading with eight threads would otherwise get eight notices).
func (s *server) firstNotice(k holdKey) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.noticed == nil {
		s.noticed = map[holdKey]time.Time{}
	}
	for old, at := range s.noticed {
		if time.Since(at) > time.Hour {
			delete(s.noticed, old)
		}
	}
	if _, done := s.noticed[k]; done {
		return false
	}
	s.noticed[k] = time.Now()
	return true
}

func (s *server) isolate() error { return netguard.Isolate(s.selfExe) }

// baitPathID: safefile has no safe open here yet.
func (s *server) baitPathID(path string) (string, bool) { return "", false }

// mayPlantWaiting: nothing waits here (baits.Refused is macOS's and
// Windows').
func (s *server) mayPlantWaiting() bool { return true }

func waitingState(bool) string { return "" }

// waitingHealth: nothing waits here (see mayPlantWaiting).
func (s *server) waitingHealth(*config.Config, *config.State) (bool, string) {
	return true, "ABA tries again every 5 minutes"
}

// watchProcessedTo: fanotify's events about baits come as they happen (no
// lag to wait for).
func (s *server) watchProcessedTo() func() time.Time { return nil }

// The user unit owns a single icon across restarts.
var adoptIcon func(uint32) iconRun
