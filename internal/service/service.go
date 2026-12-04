// Package service is the always-on SYSTEM service: it hears about bait
// accesses, runs the response engine, and keeps baits healthy.
//
// This file, health.go and updater.go are the same on every operating system:
// loading the configuration, running the engine and giving it its Ops, the
// health check, phone alerts, updates. service_<os>.go has what isn't: how the
// program runs as a service there, and how it notices a bait being opened
// (which it reports through s.accesses, or s.decideOpen while the opener is
// held: see package detect).
package service

import (
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/activity"
	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/engine"
	"github.com/vulnix0x4/a-better-antivirus/internal/hosted"
	"github.com/vulnix0x4/a-better-antivirus/internal/logx"
	"github.com/vulnix0x4/a-better-antivirus/internal/netguard"
	"github.com/vulnix0x4/a-better-antivirus/internal/netrec"
	"github.com/vulnix0x4/a-better-antivirus/internal/notify"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/recorder"
	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
	"github.com/vulnix0x4/a-better-antivirus/internal/session"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
	"github.com/vulnix0x4/a-better-antivirus/internal/undo"
	"github.com/vulnix0x4/a-better-antivirus/internal/watchdog"
)

var Version = "dev"

type server struct {
	log       *logx.Logger
	eng       *engine.Engine
	mu        sync.Mutex
	cfg       *config.Config
	secrets   *config.Secrets
	dial      *notify.DialCache
	cliExe    string
	selfExe   string
	accesses  chan *detect.Access // bait accesses the watchers report after the fact (see package detect)
	listening chan struct{}       // closed once bait accesses are being heard (on Windows, the event-log subscription is live)
	ready     chan struct{}       // closed when the service is protecting (reported to the operating system)
	once1     sync.Once
	once2     sync.Once

	// admit (optional) says whether an access from s.accesses is about a bait,
	// for a watcher that hears about other files too. The main loop calls it,
	// so it runs after any reload that came first: an access to a bait added a
	// moment ago waits for the reload that makes it known, instead of being
	// judged against the old list and dropped.
	admit func(*detect.Access) bool

	said  map[string]time.Time // warnings raised lately, so each is raised once
	pubMu sync.Mutex
	// pubQueued: a publishSoon is waiting for its turn (it reads the state
	// once it has it, so it covers every change before then).
	pubQueued atomic.Bool
	// retireLater: decoys to retire once their genuine app has closed (bait
	// ID -> why). Their files are the app's open profile meanwhile.
	retireLater map[string]string
	// holds: bait opens held while the same program's first one is decided
	// (see decideOpenOp).
	holds openHolds
	// noticed: programs already told in their terminal that they were frozen
	// (Linux).
	noticed map[holdKey]time.Time

	// act is the day-by-day counts (package activity).
	act *activity.Recorder

	watchers // this operating system's way of noticing bait opens: service_<os>.go
	recorderState
	undoState
}

func newServer(echo bool) *server {
	os.MkdirAll(paths.DataDir(), 0o755)
	exe, _ := os.Executable()
	s := &server{log: logx.New(paths.LogFile(), echo), selfExe: exe, cliExe: filepath.Join(filepath.Dir(exe), paths.CLIExe),
		accesses: make(chan *detect.Access, 1024), listening: make(chan struct{}), ready: make(chan struct{}),
		said: map[string]time.Time{}, retireLater: map[string]string{}}
	if _, err := os.Stat(s.cliExe); err != nil {
		s.cliExe = exe // dev builds: one binary
	}
	s.undoKick = make(chan struct{}, 1)
	s.eng = engine.New(s, uint32(os.Getpid()))
	s.rec = recorder.New()
	s.netRec = netrec.New()
	s.initWatchers()
	config.SlowLock = func(d time.Duration, caller string) {
		s.log.Printf("state lock held %v by %s", d.Round(time.Millisecond), caller)
	}
	config.StateRecovered = func(why string) {
		s.log.Printf("ABA's state file was damaged and has been recovered (%s); the damaged file is kept next to it", why)
	}
	return s
}

func (s *server) reload() error {
	cfg, err := config.LoadConfig()
	if err != nil {
		return err
	}
	sec, err := config.LoadSecrets()
	if err != nil {
		s.log.Printf("secrets: %v", err)
		sec = &config.Secrets{}
	}
	st, err := config.LoadState()
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.cfg, s.secrets = cfg, sec
	if s.dial == nil {
		s.dial = notify.NewDialCache(st.DialCache)
	}
	s.mu.Unlock()
	s.eng.Configure(cfg, st)
	var guarded []string
	if cfg.InstantFreeze {
		for _, bs := range st.Baits {
			if bs.Status == "retired" {
				continue
			}
			for _, f := range bs.Files {
				if f.Audit {
					guarded = append(guarded, f.Path)
				}
			}
		}
	}
	s.guard(guarded)
	s.clipboardBait(cfg.ClipboardBait)
	s.minerTrap(cfg.MinerTrap)
	s.netShield(cfg)
	if list, err := alerts.List(500); err == nil {
		if closed := closeTrusted(cfg, st, list); len(closed) > 0 {
			s.log.Printf("closed %d open alert(s) about programs you've trusted since: %v", len(closed), closed)
			s.publishSoon()
		}
	}
	s.baitsChanged(st)
	s.syncRecorder(st)
	if undo.Sys().Supported() == nil {
		s.undoNoticeOff(cfg) // (at once: also before the first look after a start)
	}
	select { // ransomware undo looks again (settings changed)
	case s.undoKick <- struct{}{}:
	default:
	}
	return nil
}

// run is the service itself, until ctx is done. ctl carries what the CLI
// tells it (see svcctl.Signal); nil when run in the foreground.
func (s *server) run(ctx context.Context, ctl <-chan svcctl.Signal) error {
	s.log.Printf("ABA service %s starting (pid %d)", Version, os.Getpid())
	s.prepare()
	if err := config.LockDataDir(); err != nil {
		s.log.Printf("restricting the data folder: %v", err)
	}
	if err := s.reload(); err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	config.UpdateState(func(st *config.State) error {
		st.ServiceVersion = Version
		st.Heartbeat = time.Now()
		return nil
	})
	s.resumePending()
	s.rehold()
	s.startActivity()
	safefile.SetLog(s.log.Printf)
	// Start listening for bait access BEFORE anything slow (the startup health
	// check takes seconds): otherwise reads right after a restart or reconfigure
	// were missed. The service only reports "running" once this is live.
	subCtx, subCancel := context.WithCancel(ctx)
	defer subCancel()
	s.startWatching(subCtx)
	select {
	case <-s.listening:
	case <-time.After(10 * time.Second):
		s.log.Printf("event log subscription not ready after 10 s; continuing")
	}
	s.markReady()
	// The desktop app's socket, on macOS and Linux (docs/app-unix.md).
	s.startAppHelper(subCtx)
	s.safe("startup health check", func() { s.healthCheck(true) })
	// ABA's icon in the taskbar's corner, in each session (tray.go), once
	// the status it shows is fresh.
	go s.trayLoop(subCtx)
	// The "ABA isn't running" warning, for installs from before it (or with
	// it taken away): see package watchdog.
	go s.safe("watchdog", func() {
		if changed, err := watchdog.Ensure(); err != nil {
			s.log.Printf("the \"ABA isn't running\" warning: %v", err)
		} else if changed {
			s.log.Printf("the \"ABA isn't running\" warning is in place")
		}
	})

	// Per-PID workers: events from one process are handled in order (so they
	// aggregate into one alert) while different processes don't wait on each other.
	// (The queues never make the loop below wait: see queue.go.)
	const workers = 8
	queues := make([]*eventQueue, workers)
	for i := range queues {
		queues[i] = newEventQueue()
		go func(q *eventQueue) {
			for oa := q.pop(ctx.Done()); oa != nil; oa = q.pop(ctx.Done()) {
				func() {
					defer func() {
						if r := recover(); r != nil {
							s.log.Printf("PANIC handling event: %v\n%s", r, debug.Stack())
						}
					}()
					if oa.Path == "" && !s.resolve(oa) {
						return
					}
					s.eng.HandleAccess(oa)
				}()
			}
		}(queues[i])
	}

	health := time.NewTicker(5 * time.Minute)
	beat := time.NewTicker(time.Minute)
	dialRefresh := time.NewTicker(30 * time.Minute)
	defer health.Stop()
	defer beat.Stop()
	defer dialRefresh.Stop()
	s.refreshDial(ctx)
	go s.updateLoop(ctx)
	go s.undoLoop(ctx)

	for {
		select {
		case <-ctx.Done():
			s.saveProgress()
			s.saveActivity()
			s.stopWatching()
			s.clipboardBait(false) // the guards put the clipboard back as they go
			s.minerTrapStop()
			s.netShieldStop() // lookups go straight to the PC's DNS servers before the listener closes
			s.dnsListen(false)
			s.netOff("the service stopped")
			// Let go of every hold properly (what's frozen stays suspended): a
			// hold that's simply dropped kills its process.
			procinfo.DropHolds(time.Now().Add(time.Hour), func(string) bool { return false })
			s.log.Printf("service stopping")
			return nil
		case oa := <-s.accesses:
			if s.admit != nil && !s.admit(oa) {
				continue
			}
			h := fnv.New32a()
			fmt.Fprint(h, oa.PID)
			queues[h.Sum32()%workers].push(oa, func(n int) {
				s.log.Printf("dropped %d bait events: too many waiting for one worker", n)
			})
		case c := <-ctl:
			// `aba clipboard test` asks for a bait now, the same way. That's
			// all it asks for: the health check opens every bait to look at it,
			// which takes instant freeze off each for a moment.
			if tr := s.PendingTest(); tr != nil && tr.Clipboard && c == svcctl.CheckNow {
				s.safe("clipboard test", s.clipboardBaitNow)
				continue
			}
			if c == svcctl.Reload {
				if err := s.reload(); err != nil {
					s.log.Printf("reload: %v", err)
				} else {
					s.log.Printf("configuration reloaded")
					// At once, not after the health check (seconds of
					// looking at every bait): the icon by the clock reads
					// whether it's switched off from the public status.
					s.publishSoon()
				}
			}
			s.safe("health check", func() { s.healthCheck(false) })
		case <-health.C:
			s.safe("health check", func() { s.healthCheck(false) })
			s.safe("learning check", s.learningCheck)
			s.safe("app news", s.appNewsCheck)
			s.safe("weekly summary", s.weeklyCheck)
		case <-beat.C:
			s.saveProgress()
			s.safe("activity", s.saveActivity)
			s.safe("holds", s.reconcileHolds)
			s.safe("clipboard bait", func() { // people log on and off
				s.mu.Lock()
				on := s.cfg != nil && s.cfg.ClipboardBait
				s.mu.Unlock()
				s.clipboardBait(on)
			})
			s.safe("miner trap", func() { // repairs the redirect if something removed it
				s.mu.Lock()
				on := s.cfg != nil && s.cfg.MinerTrap
				s.mu.Unlock()
				s.minerTrap(on)
			})
			s.safe("netshield", func() { // repairs the switch, follows the lists
				s.mu.Lock()
				cfg := s.cfg
				s.mu.Unlock()
				if cfg != nil {
					s.netShield(cfg)
				}
				s.saveShieldStats()
			})
			s.publish()
		case <-dialRefresh.C:
			s.refreshDial(ctx)
		}
	}
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

func (s *server) refreshDial(ctx context.Context) {
	s.mu.Lock()
	sec := s.secrets
	dial := s.dial
	s.mu.Unlock()
	if sec == nil || !sec.Phone.Enabled() || dial == nil {
		return
	}
	if st, _ := config.LoadState(); st != nil && st.Isolation != nil {
		return // DNS is blocked; keep the cache we have
	}
	dial.Refresh(ctx, notify.NewSender(sec.Phone, dial).Hosts())
	snap := dial.Snapshot()
	config.UpdateState(func(st *config.State) error { st.DialCache = snap; return nil })
}

// publish refreshes the status file anyone may read (see config.Public).
func (s *server) publish() {
	s.pubMu.Lock()
	defer s.pubMu.Unlock()
	s.publishLocked()
}

// publishSoon is publish in the background: any number of calls while one
// waits make that one (each reads up to alerts.Window alerts).
func (s *server) publishSoon() {
	if !s.pubQueued.CompareAndSwap(false, true) {
		return
	}
	go func() {
		s.pubMu.Lock()
		defer s.pubMu.Unlock()
		s.pubQueued.Store(false) // changes from now on queue another
		s.publishLocked()
	}()
}

func (s *server) publishLocked() {
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	if cfg == nil {
		return
	}
	st, _ := config.LoadState()
	total, open, waiting, cut, latest := alerts.Summary(st)
	p := config.MakePublic(cfg, st, Version, total, open)
	p.Waiting, p.CutOff = &waiting, &cut
	if latest != nil {
		p.Latest = &config.PublicAlert{Time: latest.Time, Test: latest.Test, Open: latest.Status == "open"}
	}
	if err := config.SavePublic(p); err != nil {
		s.log.Printf("status file: %v", err)
	}
}

// afterRelease: the CLI took frozen programs off the record (resumed,
// killed, released): let go of the holds on them, and say so in the status
// anyone may read right away (the locked view reads only that).
func (s *server) afterRelease() {
	s.safe("holds", s.reconcileHolds)
	s.publish()
}

// once reports whether the warning named key is due: true at most once per every.
func (s *server) once(key string, every time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.said[key]; ok && time.Since(t) < every {
		return false
	}
	s.said[key] = time.Now()
	return true
}

// ---- holds (see procinfo.Hold) ----

// rehold puts the processes on record as frozen back under a hold after a
// service restart (the old holds were let go when the service stopped).
func (s *server) rehold() {
	st, err := config.LoadState()
	if err != nil {
		return
	}
	for _, f := range st.Frozen {
		if procinfo.Alive(f.PID, f.CreateTime) {
			if err := procinfo.Hold(f.PID, f.CreateTime); err != nil {
				s.log.Printf("hold pid %d: %v", f.PID, err)
			}
		}
	}
}

// resumePending lets go of what a service that stopped mid-decision left
// frozen without a verdict (config.State.Pending): nothing holds it there,
// and nobody would know to. Only the very process (its creation time: a
// pid used again is left alone), and not one on record as frozen by an
// alert (that one is held: see rehold).
func (s *server) resumePending() {
	config.UpdateState(func(st *config.State) error {
		for _, f := range letGo(st.Pending, st.Frozen, procinfo.Alive) {
			procinfo.Resume(f.PID)
			s.log.Printf("let go of %s (pid %d): frozen while ABA was deciding about it when the service stopped", f.Image, f.PID)
		}
		st.Pending = nil
		return nil
	})
}

// letGo is what resumePending lets go of: each pending process still alive
// (the same one: alive checks its creation time) that no alert holds.
func letGo(pending, frozen []config.FrozenProcess, alive func(pid uint32, createTime int64) bool) []config.FrozenProcess {
	alerted := map[[2]int64]bool{}
	for _, f := range frozen {
		alerted[[2]int64{int64(f.PID), f.CreateTime}] = true
	}
	var out []config.FrozenProcess
	for _, f := range pending {
		if !alerted[[2]int64{int64(f.PID), f.CreateTime}] && alive(f.PID, f.CreateTime) {
			out = append(out, f)
		}
	}
	return out
}

// reconcileHolds lets go of holds on processes that are no longer on record
// as frozen: resumed or killed by you through the CLI, or gone.
func (s *server) reconcileHolds() {
	if procinfo.Held() == 0 {
		return
	}
	asOf := time.Now()
	st, err := config.LoadState()
	if err != nil {
		return
	}
	keep := map[string]bool{}
	for _, f := range st.Frozen {
		keep[procinfo.HoldName(f.PID, f.CreateTime)] = true
	}
	before := procinfo.Held()
	procinfo.DropHolds(asOf, func(name string) bool { return keep[name] })
	if n := before - procinfo.Held(); n > 0 {
		s.log.Printf("let go of %d hold(s) no longer on record", n)
	}
}

// ---- engine.Ops ----

func (s *server) ImagePath(pid uint32) (string, error) { return procinfo.ImagePath(pid) }
func (s *server) UserSession(pid uint32) bool          { return procinfo.UserSession(pid) }
func (s *server) Elevated(pid uint32) bool             { return procinfo.Elevated(pid) }
func (s *server) CreateTime(pid uint32) int64          { t, _ := procinfo.CreateTime(pid); return t }
func (s *server) Verify(p string) provenance.Result    { return s.verifyFile(p) }
func (s *server) VerifyWithin(p string, d time.Duration) provenance.Result {
	return s.verifyLong(p, d)
}
func (s *server) SuspendTree(pid uint32) ([]uint32, error) { return s.suspendTree(pid) }
func (s *server) KillTree(pid uint32) error                { return procinfo.KillTree(pid) }
func (s *server) Forensics(pid uint32, p *alerts.Process)  { engine.ProcessDetails(pid, p) }
func (s *server) CommandLine(pid uint32) string            { c, _ := procinfo.CommandLine(pid); return c }
func (s *server) InjectedCode(pid uint32) (string, bool)   { return procinfo.InjectedCode(pid) }
func (s *server) BlockProgram(path string) error           { return netguard.BlockProgram(path) }
func (s *server) Isolate() error                           { return s.isolate() }
func (s *server) DisableAdapters() ([]string, error)       { return netguard.DisableAdapters() }
func (s *server) Ancestors(pid uint32) []procinfo.Ancestor { return procinfo.Ancestors(pid, 8) }
func (s *server) Siblings(pid uint32) []procinfo.Ancestor {
	return procinfo.Siblings(pid, time.Minute)
}
func (s *server) RunningImage(path string) []uint32 { return procinfo.RunningImage(path) }
func (s *server) Browser(pid uint32, image string) (*procinfo.BrowserInstance, error) {
	return procinfo.Browser(pid, image)
}

// suspendTree freezes pid and what it started, and says in the log why it
// couldn't, if it couldn't.
func (s *server) suspendTree(pid uint32) ([]uint32, error) {
	frozen, err := procinfo.SuspendTree(pid)
	if err != nil {
		s.log.Printf("freezing pid %d: %v (%d frozen)", pid, err, len(frozen))
	}
	return frozen, err
}

func (s *server) UpdateState(fn func(*config.State) error) error {
	err := config.UpdateState(fn)
	// What anyone may see follows at once (a frozen program let go, a test
	// reader taken off the frozen list), not at the next heartbeat.
	s.publishSoon()
	return err
}
func (s *server) Logf(f string, a ...any) { s.log.Printf(f, a...) }

func (s *server) SaveAlert(a *alerts.Alert) error {
	// Saved again later (the autopsy, more of what it did): keep what you
	// answered through the CLI meanwhile (see alerts.Merge).
	err := alerts.SaveFromService(a)
	s.publishSoon()
	s.undoOnAlert(a)
	return err
}

func (s *server) SideLoaded(pid uint32, image string, d time.Duration) (dll, why, unsure string) {
	return s.sideLoaded(pid, image, d)
}

func (s *server) Hold(pids []uint32) {
	for _, p := range pids {
		ct, err := procinfo.CreateTime(p)
		if err != nil {
			continue
		}
		if err := procinfo.Hold(p, ct); err != nil {
			// The plain suspension still stands; it just isn't tamper-proof.
			s.log.Printf("hold pid %d: %v", p, err)
		}
	}
	// A frozen program that owns the clipboard makes every copy wait for it.
	go s.safe("clipboard", func() { s.freeClipboard(pids) })
}

func (s *server) SuspendMore(root uint32, already []uint32) []uint32 {
	skip := map[uint32]bool{}
	for _, p := range already {
		skip[p] = true
	}
	return procinfo.SuspendTreeExcept(root, skip, func(pid uint32) bool {
		img, err := procinfo.ImagePath(pid)
		return err == nil && !s.IsSelf(img) && !s.Elevated(pid)
	})
}

func (s *server) Resume(pids []uint32) {
	for _, p := range pids {
		procinfo.Resume(p)
	}
}

func (s *server) NotifyDesktop(a *alerts.Alert) {
	// A harmless touch gets a toast at most (the notify command decides);
	// anything else opens the desktop app, where it's installed, with a
	// toast that names no file. Without the app: today's popup.
	// The alert goes to the popup over a pipe: alert files are admin-only now.
	b, err := json.Marshal(notify.Envelope{Alert: a})
	if err != nil {
		s.log.Printf("desktop notify: %v", err)
		return
	}
	popupIn := func(sess uint32) {
		if err := session.LaunchWithInputIn(sess, s.cliExe, b, "notify"); err != nil {
			s.log.Printf("desktop notify (session %d): %v", sess, err)
		}
	}
	if !(!a.Test && a.Tier == config.TierInfo) && s.openApp(a, popupIn) {
		s.toast(a)
		return
	}
	n, err := session.LaunchWithInput(s.cliExe, b, "notify")
	if err != nil {
		s.log.Printf("desktop notify: %v", err)
	} else if n == 0 {
		s.log.Printf("desktop notify: nobody logged in; alert %s kept in history", a.ID)
	}
}

// toast shows only a notification about a, from an envelope that carries no
// paths or program details (the app shows those, to administrators).
func (s *server) toast(a *alerts.Alert) {
	ta := notify.ToastAlert(a)
	ta.Title = "ABA: " + a.Title
	b, err := json.Marshal(notify.Envelope{Alert: ta, ToastOnly: true})
	if err == nil {
		_, err = session.LaunchWithInput(s.cliExe, b, "notify")
	}
	if err != nil {
		s.log.Printf("desktop notify (toast): %v", err)
	}
}

func (s *server) NotifyPhone(a *alerts.Alert) {
	s.mu.Lock()
	sec, dial := s.secrets, s.dial
	s.mu.Unlock()
	if sec == nil || !sec.Phone.Enabled() {
		return
	}
	msg := notify.FromAlert(a)
	go func() {
		snd := notify.NewSender(sec.Phone, dial)
		var err error
		for i := 0; i < 3; i++ {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			err = snd.Send(ctx, msg)
			cancel()
			if err == nil {
				s.log.Printf("phone alert sent for %s", a.ID)
				return
			}
			time.Sleep(time.Duration(2<<i) * time.Second)
		}
		s.log.Printf("phone alert failed for %s: %v", a.ID, err)
	}()
}

func (s *server) PendingTest() *engine.TestRequest {
	b, err := os.ReadFile(paths.TestFile())
	if err != nil {
		return nil
	}
	var tr engine.TestRequest
	if json.Unmarshal(b, &tr) != nil || time.Since(tr.Since) > 2*time.Minute {
		return nil
	}
	return &tr
}

func (s *server) ClearTest() { os.Remove(paths.TestFile()) }

// retireLimit: more than one decoy "turning out to be installed" within a day
// isn't someone setting up their PC, it's something clearing ABA's baits out
// of its way (running the genuine apps is enough to make that happen).
const retireLimit = 24 * time.Hour

// mayRetire reports whether a decoy may be retired now, given how many were
// retired within retireLimit already; if not, it says so loudly.
func (s *server) mayRetire(recent int, id, name string) bool {
	if recent == 0 {
		return true
	}
	if s.once("retire|"+id, retireLimit) {
		s.eng.SystemAlert(alerts.KindTamper, config.TierCritical, "Kept a decoy that something tried to get retired: "+name,
			"A second app in one day looks installed, which would make ABA remove its fake "+name+" data. That's how you'd clear baits out of the way before stealing, so ABA kept this one. If you really installed it, remove the decoy yourself with `aba configure`.", nil)
	}
	return false
}

func (s *server) RetireDecoy(id, why string) {
	st, err := config.LoadState()
	if err != nil {
		return
	}
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	if cfg != nil && st.Baits[id] != nil {
		if spec, ok := baits.SpecByID(cfg, id); ok && spec.Inside != nil {
			// A fake profile the real browser took for one you added: it gets
			// a new folder, it isn't retired.
			s.moveCrowdedProfiles(cfg)
			return
		}
	}
	if spec, ok := specOf(cfg, id); ok && st.Baits[id] != nil && appRunning(spec) {
		// The real app moved into the decoy and has its files open: taking
		// them away now leaves it with a broken profile (Brave said "Profile
		// error occurred"). Retired once it has closed (see healthCheck).
		s.mu.Lock()
		first := s.retireLater[id] == ""
		s.retireLater[id] = why
		s.mu.Unlock()
		if first {
			s.log.Printf("decoy %s: its real app is running with it open; retiring it once the app has closed", id)
		}
		return
	}
	s.mu.Lock()
	delete(s.retireLater, id)
	s.mu.Unlock()
	if bs := st.Baits[id]; bs == nil || !s.mayRetire(baits.RecentlyRetired(st, retireLimit), id, bs.Name) {
		return
	}
	s.guard(nil) // let go of every bait while files are removed; reload re-arms the rest
	err = config.UpdateState(func(st *config.State) error {
		s.mu.Lock()
		u := s.cfg.User
		s.mu.Unlock()
		baits.Retire(st, st.OwnerOf(st.Baits[id], u), id, why)
		return nil
	})
	if err != nil {
		s.log.Printf("retire %s: %v", id, err)
	}
	s.reload()
}

// decideOpen is for a watcher that has pid held inside its open of the bait
// at path (or has just identified it there): freeze it if it deserves it. It
// reports whether it did; the alert is then raised asynchronously.
func (s *server) decideOpen(path string, at time.Time, pid uint32) bool {
	return s.decideOpenOp(path, detect.OpRead, at, pid)
}

// decideOpenOp is decideOpen for a watcher that knows what the open asked
// for: to read the bait (OpRead), only to change it (OpWrite), or only to
// delete it (OpDelete).
func (s *server) decideOpenOp(path string, op detect.Op, at time.Time, pid uint32) bool {
	// A stealer reads with several threads at once: while its first bait
	// open is being decided (hashing it, checking its signature: up to
	// seconds on a slow PC), its other threads open more baits. Letting those
	// through meanwhile handed a real one (the doxbin.cy stub, lab
	// 2026-11-30) eight more baits, wallets and seed phrases among them,
	// before it was frozen. So an open that's still held (paused inside the
	// open: see openHeld) waits for that decision, and the freeze that may
	// follow it: frozen by then, the thread never gets the file. An open
	// that has already gone through can't be held back: it's decided at once,
	// as before.
	k := holdKeyOf(pid)
	first, wait, done := s.holds.begin(k)
	if !first {
		if !s.openHeld(k) {
			return s.decideOpenAlone(path, op, at, pid)
		}
		select {
		case <-wait.done:
		case <-time.After(holdOtherOpens):
		}
		if s.holds.frozen(wait) {
			s.log.Printf("instant: pid %d opened %s while its first bait open was being decided: held until it was frozen", pid, path)
			return true
		}
		// Not frozen (or still undecided): judged on its own now, alongside
		// any others, not queued behind them.
		return s.decideOpenAlone(path, op, at, pid)
	}
	s.holds.takeHeld(k) // it's the first after all: its mark, if any, isn't needed
	frozen := false
	defer func() { done(frozen) }()
	frozen = s.decideOpenAlone(path, op, at, pid)
	return frozen
}

// holdKey is a process: its number and when it started (a number can be
// reused once it has ended).
type holdKey struct {
	pid uint32
	ct  int64
}

func holdKeyOf(pid uint32) holdKey {
	ct, _ := procinfo.CreateTime(pid)
	return holdKey{pid, ct}
}

// openHolds tracks, per process, the bait open being decided right now, and
// the other opens by it that are still held (paused inside the open) and may
// wait for it.
type openHolds struct {
	mu   sync.Mutex
	m    map[holdKey]*openHold
	held map[holdKey]int
}

// openHold is one decision in progress: done is closed when it ends, and
// frozen then says whether the process was frozen.
type openHold struct {
	done   chan struct{}
	frozen bool
}

// begin starts deciding about k's open. The first caller gets first=true
// and must call end with the outcome; while that's pending, others get
// first=false and the hold to wait on.
func (h *openHolds) begin(k holdKey) (first bool, wait *openHold, end func(frozen bool)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.m == nil {
		h.m = map[holdKey]*openHold{}
	}
	if w := h.m[k]; w != nil {
		return false, w, nil
	}
	w := &openHold{done: make(chan struct{})}
	h.m[k] = w
	return true, w, func(frozen bool) {
		h.mu.Lock()
		w.frozen = frozen
		delete(h.m, k)
		h.mu.Unlock()
		close(w.done)
	}
}

// frozen reports how w ended (false while it's still pending).
func (h *openHolds) frozen(w *openHold) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return w.frozen
}

// pending reports whether a decision about k is in progress.
func (h *openHolds) pending(k holdKey) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.m[k] != nil
}

// markHeld notes that k's next reported open is still held by its watcher
// (Windows: reported from the oplock break, before letting go).
func (h *openHolds) markHeld(k holdKey) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.held == nil {
		h.held = map[holdKey]int{}
	}
	h.held[k]++
}

// takeHeld uses up one markHeld for k.
func (h *openHolds) takeHeld(k holdKey) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.held[k] == 0 {
		return false
	}
	if h.held[k]--; h.held[k] == 0 {
		delete(h.held, k)
	}
	return true
}

// decideOpenAlone decides one bait open by pid (see decideOpenOp).
func (s *server) decideOpenAlone(path string, op detect.Op, at time.Time, pid uint32) bool {
	ok, why := s.eng.DecideInstantOpWhy(pid, path, op)
	if !ok {
		s.log.Printf("instant: pid %d let through: %s", pid, why)
		return false
	}
	// Usually the opener and what it started; for a browser a stealer
	// started, that whole browser and the stealer (see engine's host.go).
	roots, instance := s.eng.InstantRoots(pid)
	frozen, err := procinfo.SuspendTree(roots[0])
	for _, r := range roots[1:] {
		frozen = append(frozen, s.SuspendMore(r, frozen)...)
	}
	if err != nil && len(frozen) == 0 {
		s.eng.Unclaim(pid)
		s.log.Printf("instant freeze of pid %d failed: %v", pid, err)
		return false
	}
	if instance {
		s.eng.ClaimAll(frozen)
		s.log.Printf("instant: %s", why)
	}
	img, _ := procinfo.ImagePath(pid)
	how := ""
	switch op {
	case detect.OpWrite:
		how = " to change it"
	case detect.OpDelete:
		how = " to delete it"
	}
	s.log.Printf("instant freeze: %s (pid %d) opened %s%s; frozen %d ms after the open", img, pid, path, how, time.Since(at).Milliseconds())
	go s.safe("instant-freeze alert", func() { s.eng.HandleOpenOp(pid, path, op, at, frozen) })
	return true
}

// IsSelf reports whether image is a copy of ABA's own executable (see
// isSelf in filesafety_<os>.go). (A path check isn't enough: the CLI may run
// from Downloads or a build folder.)
func (s *server) IsSelf(image string) bool { return image != "" && s.isSelf(image) }

// Hash returns a file's SHA-256 ("" when it couldn't be read safely in
// time: see hashFile).
func (s *server) Hash(image string) string {
	if image == "" {
		return ""
	}
	return s.hashFile(image)
}

func (s *server) markReady() { s.once2.Do(func() { close(s.ready) }) }

// safe runs fn and, if it panics, logs the panic with its stack instead of
// crashing the service (which would drop the alert or response in progress).
func (s *server) safe(name string, fn func()) {
	defer func() {
		if r := recover(); r != nil {
			s.log.Printf("PANIC in %s: %v\n%s", name, r, debug.Stack())
		}
	}()
	fn()
}

// formerCopy is a file that was a bait, moved away (see formerCopies).
type formerCopy struct {
	id     string
	where  string // its path now ("" if it's gone)
	exists bool   // false: deleted for good
}

func (s *server) Resolve(image, cmdline, cwd, sid string) *hosted.Target {
	return hosted.Machine(image, cmdline, cwd, sid, true)
}

func (s *server) Examine(p string, o safefile.Options) safefile.Facts {
	f := safefile.Look(p, o)
	rememberHash(f) // (a fingerprint read after the alert makes matching a rule pinned to it cheap)
	return f
}

func (s *server) Modules(pid uint32) ([]string, bool) { return procinfo.Modules(pid) }

func (s *server) FileID(p string) (string, bool) { return s.baitPathID(p) }
