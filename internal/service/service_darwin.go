package service

// The service on macOS: run by launchd, and hearing about bait opens from
// Apple's Endpoint Security through eslogger (package eswatch). eslogger
// reports an open just after it happened, so every one is package detect's
// second case: an access after the fact, which the engine judges and, if it
// deserves it, freezes.
//
// The program that opens a bait is often not the one behind it, so before an
// access is handed on, two things are put right:
//
//   - A copy Finder makes for a script is opened by Finder's helper, not by
//     the script. Finder's log says who has been driving it (see eswatch),
//     and the access goes to that program instead, with the helper as its
//     helper: frozen with it if it's judged a stealer, so the copy stops.
//   - A short-lived reader (cat, a shell running one line) is often gone by
//     the time eslogger's report arrives, and so the engine couldn't freeze
//     what started it. Then the access goes to the nearest program in its
//     chain that's still running: that's what the stealer is.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/engine"
	"github.com/vulnix0x4/a-better-antivirus/internal/eswatch"
	"github.com/vulnix0x4/a-better-antivirus/internal/netguard"
	"github.com/vulnix0x4/a-better-antivirus/internal/netrec"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/recorder"
	"github.com/vulnix0x4/a-better-antivirus/internal/session"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
)

// Run runs the service: under launchd, or in the foreground when console is
// true. The CLI talks to it with signals (see svcctl.Send).
func Run(console bool) error {
	if os.Geteuid() != 0 {
		return errors.New("the service needs root: it's started by launchd, or with sudo for debugging")
	}
	os.MkdirAll(paths.DataDir(), 0o711)
	if !console {
		// Under launchd a crash would otherwise leave no trace at all.
		if f, err := os.OpenFile(filepath.Join(paths.DataDir(), "crash.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
			fmt.Fprintf(f, "--- service %s started %s (pid %d)\n", Version, time.Now().Format(time.RFC3339), os.Getpid())
			debug.SetCrashOutput(f, debug.CrashOptions{})
		}
	}
	os.Remove(svcctl.ReadyFile())
	os.Remove(svcctl.WatchingFile())
	sigs := make(chan os.Signal, 8)
	signal.Notify(sigs, unix.SIGTERM, unix.SIGINT, unix.SIGHUP, unix.SIGUSR1, unix.SIGUSR2)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := newServer(console)
	ctl := make(chan svcctl.Signal, 4)
	done := make(chan error, 1)
	go func() { done <- s.run(ctx, ctl) }()
	// Say "started" (for svcctl.Start, and so `aba install`) once baits are
	// being watched, or once it's clear they can't be yet (no Full Disk
	// Access: the install then asks for it).
	ready := s.ready
	for {
		select {
		case <-ready:
			ready = nil
			if err := os.WriteFile(svcctl.ReadyFile(), []byte(strconv.Itoa(os.Getpid())), 0o644); err != nil {
				s.log.Printf("writing service readiness: %v", err)
			}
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
				go s.afterRelease()
			default:
				cancel()
				select {
				case <-done:
				case <-time.After(15 * time.Second):
				}
				os.Remove(svcctl.ReadyFile())
				os.Remove(svcctl.WatchingFile())
				return nil
			}
		case err := <-done:
			if err != nil {
				s.log.Printf("service stopped with error: %v", err)
			}
			os.Remove(svcctl.ReadyFile())
			os.Remove(svcctl.WatchingFile())
			return err // not nil: launchd starts it again
		}
	}
}

// watchers is what the service keeps for noticing bait opens on macOS.
type watchers struct {
	gapAt  atomic.Int64 // when a drop was last handed on (onGap)
	es     *eswatch.Watcher
	finder *eswatch.FinderLog
	users  sync.Map // uid -> name
}

func (s *server) initWatchers() {}

// prepare gets the process ready to protect, before anything else runs.
func (s *server) prepare() {
	// Whatever the service writes (its log, the alerts) is root's alone.
	unix.Umask(0o077)
	w := eswatch.New()
	w.OnEvent, w.OnExec, w.OnStoreOpen, w.Logf = s.onEvent, s.onExec, s.onStoreOpen, s.log.Printf
	s.startRec = netrec.New()
	s.startRecordToClassify()
	w.OnFork, w.OnExit, w.OnUp, w.OnGap = s.startsFork, s.startsExit, s.startsUp, s.onGap
	s.es = w
	if f, err := eswatch.FollowFinder(); err != nil {
		s.log.Printf("following Finder's log: %v; copies Finder makes for a script are put down to Finder's helper", err)
	} else {
		s.finder = f
	}
}

// guard: eslogger reports every open, so there's nothing to switch on or off
// per bait. baitsChanged keeps the list.
func (s *server) guard(files []string) {}

func (s *server) guardCounts() (armed, want int) {
	if s.es == nil {
		return 0, 0
	}
	return s.es.Counts()
}

// baitsChanged is told whenever the set of bait files may have changed.
func (s *server) baitsChanged(st *config.State) {
	if s.es == nil {
		return
	}
	var files []string
	for _, bs := range st.Baits {
		if bs.Status == "retired" {
			continue
		}
		for _, f := range bs.Files {
			if f.Audit {
				files = append(files, f.Path)
			}
		}
	}
	s.armTrip(files) // (the baits' last-read times as a second tripwire: atimetrip.go)
	s.es.Sync(files)
}

// onGap: macOS dropped events (or a swap of eslogger missed some): what
// started then is looked at again (startsGap), and the watch is partly
// blind meanwhile (blindPulse). Called with eslogger's reader waiting: the
// rest runs on its own, at most once a second.
func (s *server) onGap(dropped uint64, since time.Time) {
	s.startsGap(dropped, since)
	now := time.Now().UnixNano()
	if last := s.gapAt.Load(); now-last < int64(time.Second) || !s.gapAt.CompareAndSwap(last, now) {
		return
	}
	go s.safe("dropped events", func() {
		why := fmt.Sprintf("macOS dropped file events (%d at once) because too many came at once", dropped)
		if dropped == 0 {
			why = "eslogger fell too far behind and missed file events"
		}
		s.blindPulse(since, why, floodProducers(s.es.Producers()))
	})
}

// saveProgress: there's no log position to keep, only the sign of life the
// dashboard looks for.
func (s *server) saveProgress() {
	config.UpdateState(func(st *config.State) error { st.Heartbeat = time.Now(); return nil })
}

// resolve: every access the watcher reports names its bait.
func (s *server) resolve(oa *detect.Access) bool { return false }

func (s *server) startWatching(ctx context.Context) {
	// Isolation is put in place by the service each time it starts: pf's
	// rules don't outlive a restart of the Mac by themselves.
	if st, _ := config.LoadState(); st != nil && st.Isolation != nil {
		if err := netguard.Isolate(s.selfExe); err != nil {
			s.log.Printf("putting the isolation back in place: %v", err)
		} else {
			s.log.Printf("the Mac is isolated (since %s): put back in place", st.Isolation.Since.Format(time.RFC3339))
		}
	}
	go s.es.Run()
	// What was seen of each process stays known while it runs (procinfo
	// keeps it only a couple of minutes otherwise).
	go func() {
		t := time.NewTicker(keepSeenEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if snap, err := procinfo.Snapshot(); err == nil {
					procinfo.KeepSeen(snap)
				}
			}
		}
	}()
	go func() {
		was, told := false, false
		var blind, down time.Time
		for i := 0; ; i++ {
			running, since, err := s.es.Status()
			now := running && time.Since(since) > time.Second
			if now != was {
				if now {
					s.log.Printf("watching baits with eslogger")
					os.WriteFile(svcctl.WatchingFile(), []byte(strconv.Itoa(os.Getpid())), 0o644)
					s.once1.Do(func() { close(s.listening) })
					// Full Disk Access (just switched on, or there from the
					// start): what setup couldn't plant can be now.
					go s.safe("waiting baits", func() { s.plantWaiting() })
					if !down.IsZero() {
						// The flight recorder was blind meanwhile.
						s.rec.Lost(down, time.Now(), "eslogger had stopped, and was started again")
						// A bait read while it was down: its last-read time says.
						// (A copy: down is cleared just below, before the
						// goroutine may run; it once got the zero time, and
						// the blind spell then counted from year 1.)
						from := down
						go s.safe("watch was down", func() { s.blindPulse(from, "eslogger had stopped for a moment", nil) })
						down = time.Time{}
					}
				} else {
					os.Remove(svcctl.WatchingFile())
					down = time.Now()
					if err != nil {
						s.log.Printf("the bait watch is down: %v", err)
					}
				}
				// Home and `aba status` say at once that the watch is down
				// (or back), not at the next scheduled check.
				s.checkSoon(0)
				was = now
			}
			if errors.Is(err, eswatch.ErrNoAccess) {
				if i%100 == 20 {
					s.log.Printf("waiting for Full Disk Access (System Settings > Privacy & Security > Full Disk Access: %s)", paths.ServiceDisplayName)
				}
				if blind.IsZero() {
					blind = time.Now()
				}
				if !told && time.Since(blind) > 2*time.Minute {
					told = true
					go s.safe("access alert", func() {
						s.eng.SystemAlert(alerts.KindAuditDisabled, config.TierCritical, "ABA can't see the baits: Full Disk Access is off",
							"macOS isn't letting ABA watch files, so nothing that opens a bait is noticed. It happens after an update while ABA isn't signed by a registered developer yet (macOS takes the new version for another program), or when the switch was turned off. Open System Settings > Privacy & Security > Full Disk Access and switch on \""+paths.ServiceDisplayName+"\" (if it's on already, switch it off and on again). `sudo aba doctor --fix` opens the page.", nil)
					})
				}
			} else if now {
				blind, told = time.Time{}, false
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
	}()
}

// watchStuckSince: since when the bait watch has been stuck inside the
// handling of one of eslogger's reports (zero: it isn't). See hangCheck.
func (s *server) watchStuckSince() time.Time {
	if s.es == nil {
		return time.Time{}
	}
	return s.es.StuckSince()
}

// keepSeenEvery: how often what was seen of running processes is kept
// (well within procinfo's recentFor).
const keepSeenEvery = 30 * time.Second

func (s *server) stopWatching() {
	if s.es != nil {
		s.es.Close()
	}
	if s.finder != nil {
		s.finder.Close()
	}
}

// detectionHealth reports what macOS needs for bait opens to be noticed.
func (s *server) detectionHealth(startup bool, add func(name string, ok bool, detail string, lasting ...string)) {
	running, since, err := s.es.Status()
	switch {
	case running && time.Since(since) > time.Second:
		detail := "on, through Apple's eslogger: whoever opens a bait is frozen a moment later"
		if n, last := s.es.DroppedSince(); n > 0 {
			// (Under a heavy load macOS drops events rather than wait: aba doctor says so.)
			detail += fmt.Sprintf("; macOS dropped %d event(s) since ABA started, the last at %s: what ran in those moments may be unseen", n, last.Format("Jan 2 15:04"))
		}
		if n, lost, last := s.es.MissedSince(); n > 0 {
			// (eslogger fell so far behind that ABA swapped it before it caught up.)
			detail += fmt.Sprintf("; eslogger missed about %s of events in %d swap(s) since ABA started, the last at %s: what ran in those moments may be unseen", lost.Round(time.Second), n, last.Format("Jan 2 15:04"))
		}
		words, bad := s.blindWords()
		if words != "" {
			detail += "; " + words
		}
		add("Watching baits", !bad, detail)
	case errors.Is(err, eswatch.ErrNoAccess) || !eswatch.HasFullDiskAccess():
		s.es.Retry()
		add("Watching baits", false, "macOS hasn't given ABA Full Disk Access: switch on \""+paths.ServiceDisplayName+"\" in System Settings > Privacy & Security > Full Disk Access")
	case errors.As(err, new(*eswatch.StuckError)):
		// (Mac look 3 on 4i: the watch was dead for 15 minutes while this
		// said "on".)
		add("Watching baits", false, "the bait watch is down: "+err.Error()+", so a program that opens a bait isn't noticed. If it doesn't recover, ABA's service restarts itself")
	case err != nil:
		add("Watching baits", false, "the bait watch is down: Apple's eslogger stopped ("+err.Error()+"), and ABA is starting it again. Until it's back, a program that opens a bait isn't noticed")
	default:
		add("Watching baits", false, "the bait watch is starting (Apple's eslogger): a bait opened this moment isn't noticed yet")
	}
	if s.finder == nil {
		add("Finder copies", false, "Finder's log can't be followed, so a copy Finder makes for a script is put down to Finder", "finder-copies", "no-log")
	}
}

func (s *server) userName(uid uint32) string {
	if v, ok := s.users.Load(uid); ok {
		return v.(string)
	}
	name := strconv.FormatUint(uint64(uid), 10)
	if u, err := user.LookupId(name); err == nil {
		name = u.Username
	}
	s.users.Store(uid, name)
	return name
}

// remember keeps what the kernel said about a process, for when it's gone.
func remember(p eswatch.Process, x *eswatch.Exec) {
	r := procinfo.RecentProcess{PID: p.PID, PPID: p.PPID, Image: p.Image, Platform: p.Platform,
		TeamID: p.TeamID, SignID: p.SigningID, CSFlags: p.CSFlags, CDHash: p.CDHash, Signing: true}
	if !p.Started.IsZero() {
		r.Start = p.Started.UnixMicro() // (CreateTime's unit: see startOnRecord)
	}
	if x != nil {
		r.Args, r.Cwd, r.Stdin = x.Args, x.Cwd, x.Stdin
	}
	procinfo.Remember(r)
	provenance.Note(p.Image, p.CSFlags, p.Platform)
}

// settle is how long the background check waits for eslogger's reports of the
// moments before the freeze: they come in within milliseconds.
const settle = 300 * time.Millisecond

// watchStores makes the flight recorder's real stores watched: eslogger
// reports every open anyway, so it's only a matter of telling the watcher
// which paths to pick out. A store's new profile folder is covered from the
// moment it exists.
func (s *server) watchStores(stores []baits.Store) (why, gap map[string]string) {
	why = map[string]string{}
	var prefixes []string
	for _, st := range stores {
		prefixes = append(prefixes, st.Prefixes()...)
	}
	s.es.SyncStores(prefixes)
	// (and their files and folders by identity: one read by another name, a
	// hard link, renamed first, is still the store's; eswatch.SyncStoreFiles)
	var files, dirs []string
	for _, st := range stores {
		files, dirs = append(files, st.Resolve()...), append(dirs, st.Dirs()...)
	}
	s.es.SyncStoreFiles(files, dirs)
	// At the service's start this runs while eslogger is still starting:
	// give it a few seconds rather than call every store unwatched until the
	// next health check, 5 minutes on (the app said "Needs a look" for the
	// first minutes after every install and update; 0.11 release test).
	waitUp(s.es.Status, esStartWait, time.Sleep)
	if running, since, err := s.es.Status(); !running || time.Since(since) < time.Second {
		w := "eslogger isn't running"
		if err != nil {
			w += ": " + err.Error()
		}
		for _, st := range stores {
			why[st.ID] = w
		}
	}
	return why, nil
}

// onStoreOpen gets every read of a real store's file (or of a file next to
// one: the recorder picks out which), for the flight recorder.
func (s *server) onStoreOpen(ev eswatch.Event) {
	if ev.Alias != "" {
		s.log.Printf("flight recorder: %s (pid %d) opened %s by another name: %s", ev.Proc.Image, ev.Proc.PID, ev.Path, ev.Alias)
	}
	s.noteStore(recorder.Open{At: ev.At, Path: ev.Path, PID: ev.Proc.PID, PPID: ev.Proc.PPID, Start: ev.Proc.Started, Image: ev.Proc.Image,
		Alias: ev.Alias, Dev: ev.Dev, Ino: ev.Ino})
}

// onExec gets every program started.
func (s *server) onExec(x eswatch.Exec) {
	remember(x.Proc, &x)
	// (A process posix_spawn started is heard here, maybe without a fork:
	// and the record learns its program, also after a fork; a script host's
	// command line too.)
	s.startsExec(x)
	s.startsPrune()
	s.commandSeen(x) // (its command, kept: keepcmd_darwin.go)
	if len(x.Args) > 1 {
		created, _ := readerStart(x.Proc)
		s.honeyStarted(x.Proc.PID, created, x.Proc.Image, procinfo.JoinArgs(x.Args)) // (honeystart.go)
	}
	if mayBePassword(&x) {
		go s.safe("password trap", func() { s.onPassword(x) })
	}
}

const aliasWhy = "it gave this file a second name (%s, a hard link): a trick to read a file without appearing to"

// onEvent gets every touch of a bait, from eslogger, a few milliseconds
// after it happened.
func (s *server) onEvent(ev eswatch.Event) {
	remember(ev.Proc, nil)
	pid, image, uid := ev.Proc.PID, ev.Proc.Image, ev.Proc.UID
	if ev.Op == eswatch.Link {
		s.log.Printf("bait %s was given another name: %s", ev.Path, ev.Alias)
		s.es.AddAlias(ev.Alias, ev.Path)
		s.eng.NoteEvasion(pid, fmt.Sprintf(aliasWhy, ev.Alias))
	}
	var helpers []uint32
	opener, openerPID, openerCT := "", uint32(0), int64(0)
	// The reader by when it started, not by its number alone: one that has
	// exited may have its number given to another program by the time the
	// engine looks, and that one must never be frozen in its place.
	created, exited := readerStart(ev.Proc)
	if !exited {
		s.eng.NoteReader(pid) // (a copy tool, while it runs: see the engine's backup.go)
	}
	if eswatch.IsFinderCopier(ev.Proc) {
		if p, img, why := s.finderSender(); p != 0 {
			s.log.Printf("bait %s was copied by Finder's helper (pid %d) for %s (pid %d), %s", ev.Path, pid, img, p, why)
			// The helper is frozen with the program that asked for the copy,
			// if that one is judged a stealer: then the copy stops where it
			// is. Copies you make yourself are never touched.
			helpers = []uint32{pid}
			pid, image = p, img
			created, exited = startOf(p), false
		}
	} else if known, why := s.lateKnown(pid, created, exited, image, ev.Path); known {
		// (Ended before its word came, and known for what it is: its read is
		// its own, judged by what ABA saw of it while it ran: never put down
		// to what started it. latereader.go.)
		s.log.Printf("bait %s was opened by %s (pid %d), which had already exited: judged as itself (%s)", ev.Path, image, pid, why)
	} else if p, img, ct := scriptBehindGone(pid); p != 0 {
		// (A script's run, never a command typed in the terminal that
		// started the script: putdown_darwin.go.)
		if p != pid {
			s.log.Printf("bait %s was opened by %s (pid %d), which had already exited; put down to %s (pid %d), the script host that ran it, which had exited too", ev.Path, image, pid, img, p)
			opener = image
		}
		pid, image = p, img
		created, exited = ct, true
	} else if !procinfo.Alive(pid, 0) {
		// (Its number free, or a zombie's: never another program's.)
		if p, img := liveAncestor(pid); p != 0 && s.eng != nil && s.eng.JoinsOwnCatch(pid, created, p, img) {
			// (Its run's alert is on record or being made, and above it is
			// the window it was typed into: the read joins that alert; the
			// window is left running either way. latereader.go.)
			s.log.Printf("bait %s was opened by %s (pid %d), which had already exited: joins its alert for that run (%s, pid %d, is the window it was typed into)", ev.Path, image, pid, img, p)
			exited = true
		} else if p != 0 {
			if pp, pimg := recipeHost(p, img); pp != 0 {
				p, img = pp, pimg // (one line of its script's run: recipe.go)
			}
			s.log.Printf("bait %s was opened by %s (pid %d), which had already exited; put down to %s (pid %d), which started it", ev.Path, image, pid, img, p)
			opener, openerPID, openerCT = image, pid, created
			pid, image = p, img
			created, exited = startOf(p), false
		}
	}
	// Who started it is worked out now, while as much of the chain as
	// possible is still running.
	go s.safe("origin", func() { classify.Remember(pid) })
	op := detect.OpRead
	switch ev.Op {
	case eswatch.Delete:
		op = detect.OpDelete
	case eswatch.Write:
		op = detect.OpWrite
	}
	a := &detect.Access{Time: ev.At, Op: op, Path: ev.Path, Alias: ev.Alias, PID: pid, Image: image, Helpers: helpers, Opener: opener, OpenerPID: openerPID, OpenerCreated: openerCT, Created: created, Exited: exited}
	if ev.Op == eswatch.Link {
		a.Alias = ev.Alias
	}
	if u, err := procinfo.UserID(pid); err == nil && !exited {
		a.UserID = u
		if n, err := strconv.ParseUint(u, 10, 32); err == nil {
			a.User = s.userName(uint32(n))
		}
	} else {
		a.UserID = strconv.FormatUint(uint64(uid), 10)
		a.User = s.userName(uid)
	}
	select {
	case s.accesses <- a:
		s.trip.saw(ev.Path, ev.At, ev.Proc.PID)
	default:
		// Dropped: not seen (the tripwire may still notice it), and the
		// watch is partly blind meanwhile.
		s.openLine(filepath.Base(image), fmt.Sprintf("too many bait opens at once: dropped one by pid %d (%s)", pid, image))
		go s.safe("dropped bait opens", func() {
			s.blindPulse(ev.At, "too many bait opens at once for ABA to judge", floodProducers(s.es.Producers()))
		})
	}
}

// lateKnown: the reader pid had ended by the time its event came (exited:
// readerStart), and ABA knows it for what it is (engine.KnownReader).
func (s *server) lateKnown(pid uint32, created int64, exited bool, image, path string) (bool, string) {
	if !exited || created == 0 || s.eng == nil {
		return false, ""
	}
	return s.eng.KnownReader(pid, created, image, path)
}

// finderSender is who asked Finder for the copy its helper is making: the
// program behind the most recent process that sent Finder Apple events (the
// nearest one up its chain that isn't Apple's, if it's still running).
func (s *server) finderSender() (pid uint32, image, how string) {
	var senders []eswatch.Sender
	how = "according to Finder's log"
	if s.finder != nil {
		for i := 0; i < 10 && len(senders) == 0; i++ {
			if senders = s.finder.Suspects(); len(senders) == 0 {
				time.Sleep(10 * time.Millisecond)
			}
		}
	}
	if len(senders) == 0 {
		senders, how = eswatch.RunningScriptHosts(), "the only AppleScript running"
		if len(senders) != 1 {
			return 0, "", ""
		}
	}
	snd := senders[0]
	// Up from the sender (osascript, usually) to the program in its own
	// right: that's what the stealer is.
	cur, img := snd.PID, snd.Image
	for depth := 0; depth < 8; depth++ {
		parent := procinfo.ParentPID(cur)
		if cur == snd.PID && snd.PPID != 0 {
			parent = snd.PPID
		}
		if !classify.ScriptHost(filepath.Base(img)) || parent <= 1 {
			break
		}
		pimg, err := procinfo.ImagePath(parent)
		if err != nil || pimg == "" {
			break
		}
		cur, img = parent, pimg
	}
	if !procinfo.Alive(cur, 0) {
		return snd.PID, snd.Image, how
	}
	return cur, img, how
}

// readerStart is when the process eslogger names started, in
// procinfo.CreateTime's unit, and whether it has exited: then its number
// may be someone else's by now. The running process with its number is it
// only when it started at the very same microsecond: eslogger's start_time
// and procinfo.CreateTime both read the kernel's own p_start (a timeval:
// es_process_t.start_time, kinfo_proc's p_starttime), so the one process
// always gives the same value, and a number used again (macOS hands them
// out in turn, so only after tens of thousands of others) never does.
// Otherwise it has exited, and created is eslogger's (0 if eslogger didn't
// say: then a number nobody has now is exited, one somebody has is taken
// for it, as before).
func readerStart(p eswatch.Process) (created int64, exited bool) {
	now := startOf(p.PID)
	if p.Started.IsZero() {
		return now, now == 0 && !procinfo.Alive(p.PID, 0)
	}
	was := p.Started.UnixMicro()
	if now != 0 && now == was {
		return now, false
	}
	return was, true
}

// startOf is procinfo.CreateTime, 0 for a process that isn't running.
func startOf(pid uint32) int64 {
	ct, err := procinfo.CreateTime(pid)
	if err != nil {
		return 0
	}
	return ct
}

// liveAncestor is the nearest process up pid's chain that is still running,
// other than launchd (0 if there's none).
func liveAncestor(pid uint32) (uint32, string) {
	cur := pid
	for depth := 0; depth < 8; depth++ {
		parent := procinfo.ParentPID(cur)
		if parent <= 1 {
			return 0, ""
		}
		if procinfo.Alive(parent, 0) {
			img, err := procinfo.ImagePath(parent)
			if err != nil {
				return 0, ""
			}
			return parent, img
		}
		cur = parent
	}
	return 0, ""
}

// recipeHost is the code host still running whose script's line the shell
// p (running img) is (recipeShell), 0 none.
func recipeHost(p uint32, img string) (uint32, string) {
	args, err := procinfo.Args(p)
	if err != nil {
		return 0, ""
	}
	pp := procinfo.ParentPID(p)
	if pp <= 1 || !procinfo.Alive(pp, 0) {
		return 0, ""
	}
	pimg, err := procinfo.ImagePath(pp)
	if err != nil {
		return 0, ""
	}
	pargs, err := procinfo.Args(pp)
	if err != nil || !recipeShell(img, args, pimg, pargs, procinfo.Cwd(pp)) {
		return 0, ""
	}
	return pp, pimg
}

// detach lets a program this service starts outlive it: launchd ends the
// whole process group of a daemon that stops.
func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

// watchHealth: detectionHealth already said whether the baits are watched.
func (s *server) watchHealth(add func(name string, ok bool, detail string, lasting ...string)) {}

// formerCopies: only Windows follows a moved bait file by its identity.
func (s *server) formerCopies(path string) []formerCopy { return nil }

// holdOtherOpens: no bait open is held while it's decided on macOS.
const holdOtherOpens = 0

// openHeld: nothing on macOS reports an open while it's still paused.
func (s *server) openHeld(holdKey) bool { return false }

func (s *server) isolate() error { return netguard.Isolate(s.selfExe) }

// baitPathID: safefile has no safe open here yet.
func (s *server) baitPathID(path string) (string, bool) { return "", false }

// mayPlantWaiting: the baits macOS refused at setup are tried again once
// the service has Full Disk Access. Without it, it would be refused too
// (and asking again and again is no use).
func (s *server) mayPlantWaiting() bool { return eswatch.HasFullDiskAccess() }

// waitingHealth is the "Baits waiting" check's verdict and why: not OK while
// the service hasn't got Full Disk Access (the person can switch it on).
// waitingState: what's behind it here is a permission ABA can't work
// without (Full Disk Access), not a choice: nothing to say "I know" about.
func waitingState(bool) string { return "" }

func (s *server) waitingHealth(*config.Config, *config.State) (bool, string) {
	if s.mayPlantWaiting() {
		return true, "macOS still doesn't let ABA make their folders, even with Full Disk Access. ABA tries again every 5 minutes"
	}
	return false, "macOS didn't let setup make their folders. ABA plants them by itself once it has Full Disk Access"
}

// floodProducers hands eslogger's producers to the engine.
func floodProducers(ps []eswatch.Producer) []engine.FloodProducer {
	var out []engine.FloodProducer
	for _, p := range ps {
		out = append(out, engine.FloodProducer{PID: p.PID, PPID: p.PPID, Image: p.Image, Events: p.Events})
	}
	return out
}

// watchProcessedTo: how far eslogger has got (the backup tripwire waits for
// it before calling a read unseen).
func (s *server) watchProcessedTo() func() time.Time { return s.es.ProcessedTo }

func adoptIcon(uid uint32) iconRun {
	if r := session.RunningIcon(uid, paths.InstalledApp()); r != nil {
		return r
	}
	return nil
}
