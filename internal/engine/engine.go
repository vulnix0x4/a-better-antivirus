// Package engine turns bait access events into verdicts, responses and alerts.
//
// Order of operations for a new reader (speed matters: many stealers collect
// everything first and upload once at the end):
//
//  1. instant verdict from path/name alone, assuming the binary is unsigned
//  2. freeze immediately if that verdict's response includes freezing
//  3. verify the signature, compute the final verdict
//  4. unfreeze if the final verdict doesn't warrant it (e.g. a signed app)
//  5. collect forensics while the process is frozen
//  6. block / kill / isolate as configured, then alert
//
// The engine is the same on every operating system. It hears about bait
// accesses from the OS's watchers (see package detect for the two ways they
// report) and acts through Ops, which the service fills in with that OS's
// way of freezing, blocking and notifying.
package engine

import (
	"fmt"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/autopsy"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/hosted"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
)

// Ops are the side effects the engine needs; the service provides real ones.
type Ops interface {
	ImagePath(pid uint32) (string, error)
	CreateTime(pid uint32) int64
	Verify(path string) provenance.Result
	SuspendTree(pid uint32) ([]uint32, error)
	Resume(pids []uint32)
	KillTree(pid uint32) error
	Forensics(pid uint32, p *alerts.Process)
	BlockProgram(path string) error
	Isolate() error
	DisableAdapters() ([]string, error)
	SaveAlert(a *alerts.Alert) error
	UpdateState(fn func(*config.State) error) error
	NotifyDesktop(a *alerts.Alert)
	NotifyPhone(a *alerts.Alert)
	RetireDecoy(baitID string, why string)
	PendingTest() *TestRequest
	UserSession(pid uint32) bool // runs in an interactive user session (not session 0)
	IsSelf(image string) bool    // the executable is ABA itself (same file hash as the service)
	Elevated(pid uint32) bool    // runs with an elevated (admin) token
	Hash(image string) string    // SHA-256 of a file (cached)
	CommandLine(pid uint32) string
	// InjectedCode looks inside a process for running code that isn't from any
	// file on disk (a stealer injected into a legitimate program). detail
	// with found false is only a note (the look ran out of time).
	InjectedCode(pid uint32) (string, bool)
	// VerifyWithin is Verify with up to d for the check (see ownerCheck).
	VerifyWithin(image string, d time.Duration) provenance.Result
	// SideLoaded looks for a DLL loaded from the program's own folder that
	// nothing vouches for (a stealer riding inside a signed program): dll is
	// its path, why says why (not signed, or the program kept ABA from
	// checking it: held, a link, padded too big to check in time). unsure
	// says what couldn't be told for reasons the program had no hand in (a
	// slow check, ABA too busy, a list it couldn't finish): that's only
	// said, never held against it.
	// d bounds checking the DLLs (see sideLoadLong).
	SideLoaded(pid uint32, image string, d time.Duration) (dll, why, unsure string)
	// Modules lists the files mapped into pid as its program and DLLs, as
	// the system names them (nil where it doesn't say); complete is false
	// when the list couldn't be finished (procinfo.Modules).
	Modules(pid uint32) (files []string, complete bool)
	// FileID is the file ID of the bait at path: through links to other
	// local folders on the way, never a link in the bait's place
	// (safefile.BaitID).
	FileID(path string) (string, bool)
	// Resolve works out, now looking for files (safely: package safefile),
	// what host program image was told to run (see hosted.Machine).
	Resolve(image, cmdline, cwd, userSID string) *hosted.Target
	// Examine fingerprints a file and checks its signature without
	// following links, waiting on another program or leaving this computer
	// (safefile.Look). It may still take long: callers bound it.
	Examine(path string, o safefile.Options) safefile.Facts
	// Hold locks frozen processes so no other program can un-freeze them.
	Hold(pids []uint32)
	// Ancestors are the processes that started pid: parent first.
	Ancestors(pid uint32) []procinfo.Ancestor
	// Lineage is what started the process pid created at createTime, as
	// ABA's record of process starts saw it (netrec.Record.Lineage):
	// parent first, those that have exited since too (Exited set). Nil
	// where the record can't say for sure.
	Lineage(pid uint32, createTime int64) []procinfo.Ancestor
	// Siblings are the running processes pid's parent started around the
	// same time as pid, when that parent has exited (procinfo.Siblings).
	Siblings(pid uint32) []procinfo.Ancestor
	// SuspendMore freezes root and what it started, leaving out already.
	SuspendMore(root uint32, already []uint32) []uint32
	// RunningImage lists the processes running the executable at path.
	RunningImage(path string) []uint32
	ClearTest()
	Logf(format string, args ...any)
	// Autopsy looks into a caught program while it's frozen (see package
	// autopsy): what real data it opened, what it staged, where it was
	// sending. It takes a while, so the engine asks only once the alert is out.
	Autopsy(c autopsy.Case) *alerts.Autopsy
	// NotifyAutopsy tells the person what the autopsy found, when it found
	// that the program read real data.
	NotifyAutopsy(a *alerts.Alert)
	// Browser gathers the facts about the browser instance pid (running
	// image) belongs to: see procinfo.Browser. procinfo.ErrGone when it has
	// exited, procinfo.ErrUnsupported where the system doesn't say.
	Browser(pid uint32, image string) (*procinfo.BrowserInstance, error)
	// VisibleWindow reports whether any of pids has a window on the screen of
	// the person using it. known is false when that couldn't be found out
	// (which never means "hidden").
	VisibleWindow(pids []uint32) (visible, known bool)
	// HandleHolders lists the other processes holding a handle that could
	// put code into any of pids: write its memory, map into it, or start a
	// thread in it (see procinfo.HandleHolders). None where the system
	// doesn't say.
	HandleHolders(pids []uint32) []procinfo.Holder
	// SuspendTreeSparing freezes root and what it started, elevated or not
	// (never ABA itself), leaving out every process spare says to: the
	// program that put its code into the browser you're using is frozen,
	// the browser never, even when that program started it.
	SuspendTreeSparing(root uint32, spare func(pid uint32, image string) bool) []uint32
}

// TestRequest marks a reader process started by `aba test`.
type TestRequest struct {
	PID   uint32    `json:"pid"`
	Nonce string    `json:"nonce"`
	Since time.Time `json:"since"`
	// Clipboard: `aba clipboard test`. The reader is a fake clipper, and the
	// clipboard guards put a bait out now instead of waiting for a quiet moment.
	Clipboard bool `json:"clipboard,omitempty"`
	// Miner: `aba miners test`. The reader is a fake miner that logs in at
	// the miner trap's fake pool.
	Miner bool `json:"miner,omitempty"`
}

// Engine is safe for concurrent use.
type Engine struct {
	Ops     Ops
	SelfPID uint32
	// Touched, when set, counts every bait touch that isn't a test or ABA
	// itself: quiet (a program ABA trusts or that looked legitimate,
	// nothing done) or one that made an alert or added to one. Package
	// activity keeps the counts (the app's 30-day chart).
	Touched   func(at time.Time, quiet bool)
	touchSeen map[string]bool // (touchCount; under mu)
	// Armed and TaskBorn are what the service knows about ways around the
	// administrator prompt (see classify.Classifier's fields of the same
	// names): who wrote to a hijack point lately, and which scheduled
	// tasks a stealer made. Set before Configure; nil: not known.
	Armed    func(id string) string
	TaskBorn func(image, cmdline string) (string, bool)

	longHolds atomic.Int32 // long checks while held frozen (longHold)

	mu          sync.Mutex
	cfg         *config.Config
	classifier  *classify.Classifier
	index       map[string]string // lower path -> bait id
	baitNames   map[string]string
	incidents   map[uint32]*incident
	claimed     map[uint32]pidMark          // PIDs the instant path is handling
	seen        map[string]time.Time        // program|bait -> last notification, for alerts with no action
	touched     map[uint32]*sweep           // baits each process opened recently
	wrecked     map[uint32]*sweep           // folders each process rewrote document baits in recently
	sids        map[uint32]string           // account a process read baits as (detect.Access.UserID), as the watcher reported it
	pending     map[uint32]chan struct{}    // instant decisions in progress
	later       map[uint32][]alerts.BaitHit // what a program caught in its open went on to do, until its alert is on record
	eventFrozen map[uint32]pidMark          // processes the event-log path froze
	marks       map[uint32]mark             // processes seen using a trick to dodge detection
	team        []teamRead                  // recent bait reads by anyone, for sweeps split over several processes
	ownDeletes  map[string]ownDel           // bait ID -> when its person deleted it themselves (see ownDelete)
	baitOwners  map[string]string           // bait ID -> whose it is (config.BaitState.Owner; "" for the protected person)

	hosts     map[uint32]hostSeen  // browser facts gathered per opener, before anything was frozen (see host.go)
	hostLocks map[string]*hostLock // one decision at a time per browser instance
	roots     map[uint32][]uint32  // what the instant path is to freeze for an opener it decided on (see InstantRoots)
	adoptWait time.Duration        // how long to give a browser that may be taking a fake profile as its own (see host.go)
	// detailsWait bounds looking at what a caught program ran and loaded
	// (afterAlert), stepWait each file looked at: a file it holds can
	// only cost that much, never the autopsy or the kill after it.
	detailsWait, stepWait time.Duration
	takeWait              time.Duration        // the same, when it went to delete or overwrite the fake's files
	snapWait              time.Duration        // how long to wait for a browser's update-snapshot copy (see snapshot.go)
	snapUsed              map[string]time.Time // update-snapshot copies that have explained a read, and when (under mu)

	blindSeen  map[string]time.Time  // changes the Defender watch reported lately, by key (see blind.go; under mu)
	blindCases map[string]*blindCase // its alerts that a program's next changes join (under mu)
}

// mark notes that a process did something only evasion explains.
type mark struct {
	why        string
	createTime int64
	at         time.Time
}

// teamRead is one program reading one app's bait.
type teamRead struct {
	pid        uint32
	createTime int64
	unit       string
	image      string
	at         time.Time
}

// sweep is what one process has opened lately. Stealers grab everything they
// know (browsers, Discord, wallets…) in seconds; a real app only ever touches
// its own data. So a process that reads several different apps' baits is a
// stealer, whatever it is or claims to be: a trusted app with code injected
// into it, a signed program, a Windows component.
type sweep struct {
	createTime int64
	baits      map[string]time.Time
}

// sweepApps distinct baits within window make a sweep.
const sweepApps = 3

type incident struct {
	alert      *alerts.Alert
	createTime int64
	last       time.Time
	// wrecked: it had already gone to overwrite documents in several
	// folders when this alert was made, so that's been judged.
	wrecked bool
	// quiet: the alert was noted quietly (see quietly); if what the program
	// goes on to do changes that, you're told then.
	quiet bool
	// own: it's about the person deleting or renaming their own baits in
	// the file manager (see ownDelete); more of that stays quiet.
	own bool
}

// quietly reports whether alert a (verdict v) is only noted, with no popup
// and no phone alert: a read by a program ABA rates as looking legitimate
// (info), about which nothing was done. Never a test, a decoy being retired,
// a browser going through its fake profile, a sweep, or a trick; and never
// anything that read, wrote or deleted more than that. It's still saved, in
// the history and counted by the sweep rules, but waits for no answer.
func quietly(a *alerts.Alert, v classify.Verdict) bool {
	return !a.Test && a.Kind == alerts.KindRead && v.Tier == config.TierInfo && len(a.Actions) == 0 &&
		!v.DecoyOwner && !v.Host && !v.Evasion && len(v.Swept) == 0 && !v.Ignored
}

// tell notifies you about a: on this computer, and on your phone from the
// minimum tier you chose on. It's the only way an alert reaches the phone, so
// the phone never hears of something the computer kept quiet about (a read
// noted quietly, a repeat within repeatWindow), and everything the computer
// tells you about from that tier on reaches the phone too.
func (e *Engine) tell(a *alerts.Alert) {
	e.Ops.NotifyDesktop(a)
	e.mu.Lock()
	min := config.TierWarn
	if e.cfg != nil {
		min = e.cfg.PhoneMinTier
	}
	e.mu.Unlock()
	if PhoneToo(a, min) {
		e.Ops.NotifyPhone(a)
	}
}

// PhoneToo reports whether an alert this computer tells you about goes to
// your phone as well, given the phone's minimum tier: a test always does
// (it's how you see phone alerts work), anything else from that tier on.
func PhoneToo(a *alerts.Alert, min config.Tier) bool {
	if min == "" {
		min = config.TierWarn
	}
	return a.Test || a.Tier.Rank() >= min.Rank()
}

// aggregation window: further bait hits by the same process join one alert.
const window = 2 * time.Minute

func New(ops Ops, selfPID uint32) *Engine {
	return &Engine{Ops: ops, SelfPID: selfPID, incidents: map[uint32]*incident{}, claimed: map[uint32]pidMark{},
		seen: map[string]time.Time{}, touched: map[uint32]*sweep{}, wrecked: map[uint32]*sweep{}, sids: map[uint32]string{},
		pending: map[uint32]chan struct{}{}, later: map[uint32][]alerts.BaitHit{}, eventFrozen: map[uint32]pidMark{}, marks: map[uint32]mark{},
		hosts: map[uint32]hostSeen{}, hostLocks: map[string]*hostLock{}, roots: map[uint32][]uint32{}, adoptWait: adoptWait, takeWait: takeWait,
		detailsWait: detailsWait, stepWait: stepWait, snapWait: snapshotWait,
		ownDeletes: map[string]ownDel{}}
}

// Configure (re)loads config and the bait index.
func (e *Engine) Configure(cfg *config.Config, st *config.State) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cfg = cfg
	e.classifier = &classify.Classifier{Env: classify.DefaultEnv(), Ignore: cfg.Ignore,
		Hash: e.Ops.Hash, CommandLine: e.Ops.CommandLine, UserSession: e.userSession,
		Ancestors: e.ancestors, Verify: e.Ops.Verify, Environ: procinfo.Environ, Product: provenance.ProductName,
		Elevated: e.elevatedNow, Armed: e.Armed, TaskBorn: e.TaskBorn}
	e.index = baits.Index(st)
	e.baitNames = map[string]string{}
	e.baitOwners = map[string]string{}
	for id, b := range st.Baits {
		e.baitNames[id] = b.Name
		e.baitOwners[id] = b.Owner
	}
}

// IsBait reports whether path is a watched bait file.
func (e *Engine) IsBait(path string) (string, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	id, ok := e.index[paths.Key(path)]
	return id, ok
}

// touchable: ABA never suspends or kills itself or the Windows processes that
// would take the desktop down with them (see classify.ProtectedProcess, which
// goes by the real file, not by the name).
func (e *Engine) touchable(pid uint32, image string) bool {
	if pid == 0 || pid == 4 || pid == e.SelfPID {
		return false
	}
	e.mu.Lock()
	cls := e.classifier
	e.mu.Unlock()
	return cls == nil || !cls.ProtectedProcess(image)
}

// NoteEvasion records that pid did something only an attempt to dodge
// detection explains (e.g. opened a bait in a way that avoids being paused).
// Whatever it is or is signed by, its bait reads are critical from then on.
func (e *Engine) NoteEvasion(pid uint32, why string) {
	ct := e.Ops.CreateTime(pid)
	e.mu.Lock()
	for p, m := range e.marks {
		if time.Since(m.at) > markFor {
			delete(e.marks, p)
		}
	}
	e.marks[pid] = mark{why: why, createTime: ct, at: time.Now()}
	e.mu.Unlock()
}

// markFor is how long an evasion mark sticks to a process.
const markFor = 30 * time.Minute

func (e *Engine) evasion(pid uint32) string {
	e.mu.Lock()
	m, ok := e.marks[pid]
	e.mu.Unlock()
	if !ok || time.Since(m.at) > markFor {
		return ""
	}
	if ct := e.Ops.CreateTime(pid); ct != 0 && m.createTime != 0 && ct != m.createTime {
		return "" // the PID was reused by another process
	}
	return m.why
}

// ownCopy: the reader is a copy of ABA's own program. Running as
// administrator that's ABA's own tooling. Not elevated, it's something else
// using ABA's program as a disguise (started it and injected code into it):
// nothing in ABA reads a bait without admin rights.
func (e *Engine) ownCopy(pid uint32, image string) (self, disguise bool) {
	if !e.Ops.IsSelf(image) {
		return false, false
	}
	if e.Ops.CreateTime(pid) != 0 && e.Ops.Elevated(pid) {
		return true, false
	}
	return false, true
}

// evasive turns v into a critical verdict because of why.
func evasive(v classify.Verdict, why string) classify.Verdict {
	return classify.Verdict{Tier: config.TierCritical, Evasion: true, Elevation: v.Elevation, Swept: v.Swept, Reasons: append([]string{why}, v.Reasons...)}
}

// DecideInstant runs while a bait opener is paused inside Windows (see package
// instant). It reports whether pid should be frozen right now, before it can
// read. It's deliberately conservative: only ordinary programs in a user
// session whose verdict calls for freezing. Everything else is let through
// and handled by the normal audit-log path if it actually reads.
func (e *Engine) DecideInstant(pid uint32, path string) bool {
	ok, _ := e.DecideInstantWhy(pid, path)
	return ok
}

// DecideInstantWhy is DecideInstant plus the reason, for the service log.
func (e *Engine) DecideInstantWhy(pid uint32, path string) (bool, string) {
	return e.DecideInstantOpWhy(pid, path, detect.OpRead)
}

// DecideInstantOpWhy is DecideInstantWhy for a watcher that knows what the
// open asked for: to read the bait, only to change it (OpWrite) or only to
// delete it (OpDelete).
func (e *Engine) DecideInstantOpWhy(pid uint32, path string, op detect.Op) (bool, string) {
	e.mu.Lock()
	cfg, cls := e.cfg, e.classifier
	baitID, isBait := e.index[paths.Key(path)]
	e.mu.Unlock()
	if cfg == nil || !isBait || pid == e.SelfPID {
		return false, "not a bait / ABA itself"
	}
	image, err := e.Ops.ImagePath(pid)
	if err != nil || image == "" {
		return false, "can't see its executable"
	}
	if !e.touchable(pid, image) {
		return false, image + " is a protected system process"
	}
	if tr := e.Ops.PendingTest(); tr != nil && tr.PID == pid {
		e.claim(pid)
		return true, image + " is the `aba test` reader"
	}
	if !cfg.InstantFreeze {
		return false, "instant freeze is off"
	}
	// From here on this pid is being decided: the event-log path waits for
	// the decision instead of freezing it too (hashing and the signature check
	// below can take longer than Windows takes to log the read).
	done := e.beginDecision(pid)
	if done == nil {
		return false, image + " is already being handled (another bait or the event log got there first)"
	}
	// Instant freeze only touches programs in a user session: services go
	// through the event-log path. Except a "service" that is an unsigned
	// program in a folder anyone can write to: that's a stealer that
	// installed a copy of itself as a service (Salat does, from AppData,
	// and its copy read the wallet baits for 15 s before the event log
	// froze it). It's judged here like any administrator's program.
	if !e.Ops.UserSession(pid) && !e.droppedService(cls, image) {
		done(false)
		return false, image + " runs in session 0 (system/service)"
	}
	// Running as administrator is no pass on Windows: real stealers get there first
	// (Umbral asks for it, Blank Grabber slips past the prompt through
	// ComputerDefaults.exe), and were caught only by the event log, a second
	// later, after their first reads. An elevated program is judged by the
	// same verdict the event log would give its read, so an admin tool (signed,
	// or trusted) isn't frozen here either. ABA's own tooling (doctor, bait
	// adoption) runs as administrator and is never frozen; and as in the event
	// log, an admin tool's reads don't count towards a sweep, a team or
	// wrecking (see sweepable).
	elevated := e.Ops.Elevated(pid)
	if elevated && !instantJudgesAdmins {
		done(false)
		return false, image + asAdmin
	}
	if elevated {
		if self, _ := e.ownCopy(pid, image); self {
			done(false)
			return false, image + " is ABA's own tool" + asAdmin
		}
	}
	sig := e.Ops.Verify(image)
	// Administrator by a way around the prompt (see classify's
	// ElevatedByTrick): none of an administrator's passes below.
	if elevated {
		if t, ok := cls.ElevatedByTrick(pid, image); ok {
			elevated = false
			e.Ops.Logf("%s (pid %d) runs as administrator through %s: judged as any other program", image, pid, t.Route)
		}
	}
	if elevated && sig.Unchecked == provenance.UncheckedSlow && !cls.UserWritable(image) {
		// An administrator's program from a folder only administrators can
		// write to whose signature couldn't be checked in time: not a
		// reason to freeze it on the spot. The event log judges its read.
		// (Only a slow check: one the program kept from happening, holding
		// its file or behind a link, counts as no signature; and ABA being
		// too busy to look is no reason to let anything go.)
		done(false)
		return false, image + "'s signature couldn't be checked in time" + asAdmin
	}
	if elevated && classify.OSVendorSigned(sig) {
		// A part of Windows running as administrator is an admin console
		// (PowerShell, cmd) or a system tool: Windows often doesn't say what
		// an open asked for, so a cleanup deleting a bait would look like a
		// read here. The event log sees what it actually did, a moment later.
		done(false)
		return false, image + " is part of " + platform.OSName() + asAdmin + ": left to the event log"
	}
	if ownerSlow(cls, image, e.baitRef(baitID), sig) {
		// Where the genuine app installs, its signature not checked in time:
		// held while it's checked, with more time (handle). A fake padded
		// to be slow there gets no pass for it.
		if !config.Has(cfg.ActionsFor(config.TierCritical, time.Now()), config.ActionFreeze) {
			done(false)
			return false, image + " is where the genuine app installs, its signature not checked yet; critical readers aren't frozen right now"
		}
		done(true)
		return true, image + " is where the genuine app installs, but its signature couldn't be checked in time: held while ABA checks it"
	}
	v := cls.Final(image, pid, e.baitRef(baitID), sig)
	exempt := cls.SweepExempt(image, pid, &sig)
	// Deleting several apps' data isn't going through it: uninstallers and
	// cleaners do that. Reading or rewriting it is.
	// (Never the genuine browser going through its fake profile: see host.go,
	// and hostRead. Nor the genuine app at home in its decoy, or a genuine
	// browser's import probe: see probe.go.)
	home := e.atHome(image, baitID, path, sig)
	if home && !v.DecoyOwner && !v.Host {
		// A bait inside the decoy it moved into (see handle).
		done(false)
		return false, image + " is the genuine app, at home in the decoy it moved into"
	}
	quietRead := v.DecoyOwner || home || e.importProbe(image, baitID, path, sig)
	if op != detect.OpDelete && !v.Host && !quietRead {
		if swept := e.touch(pid, baitID, time.Now()); len(swept) >= sweepApps && !exempt && !elevated {
			v = e.sweepVerdict(v, swept)
		}
	}
	// Going to overwrite your documents in a second folder: held here, in
	// the open, whatever it is (see wreck), a coding agent too: it may read
	// everything, not rewrite your documents folder after folder.
	if op == detect.OpWrite && (!exempt || v.NoStop) && !elevated && !classify.OSVendorSigned(sig) {
		if wrecked := e.wreck(pid, baitID, path, time.Now()); len(wrecked) >= wreckFolders {
			v = e.wreckVerdict(v, wrecked, "write")
		}
	}
	if !v.Builtin && !v.DecoyOwner {
		// (Elevated copies of ABA were let through above; one that isn't
		// elevated is something using ABA's program as a disguise.)
		if _, disguise := e.ownCopy(pid, image); disguise {
			v = evasive(v, disguiseWhy)
		} else if why := e.evasion(pid); why != "" && !cls.TricksAllowed(image, pid, baitID, &sig) {
			v = evasive(v, why)
		}
	}
	if v.Host && elevated {
		// A genuine browser running as administrator going through a fake
		// profile: the event log, which looks at its windows, decides.
		done(false)
		return false, image + " (a browser going through a fake profile)" + asAdmin + ": left to the event log"
	}
	if v.Host {
		// The genuine browser going through a fake profile: frozen here only
		// when the quick facts show it isn't the browser you're using (see
		// host.go). Everything else waits for the event log, which can look
		// at its windows first.
		p := e.hostPlanFor(cls, pid, image, false)
		switch {
		case p.unsupported:
		case p.gone:
			done(false)
			return false, image + " (a browser going through a fake profile) has already exited"
		case !p.stop:
			done(false)
			return false, image + " went through a fake profile, but may be the browser you're using: left to the event log, which checks its windows"
		default:
			if !config.Has(cfg.ActionsFor(config.TierCritical, time.Now()), config.ActionFreeze) {
				done(false)
				return false, image + " is a browser started by a stealer, but critical readers aren't frozen right now"
			}
			roots := []uint32{p.inst.Main}
			if e.starterFreezable(cls, p, p.inst.Starter, p.inst.StarterImage) {
				roots = append(roots, p.inst.Starter)
			}
			e.setRoots(pid, roots)
			done(true)
			return true, fmt.Sprintf("%s is a browser that isn't the one you're using (%s): freezing it from its main process %d, with %v", image, p.stopVerdict(v).Reasons[0], p.inst.Main, roots[1:])
		}
	}
	if v.Ignored || v.DecoyOwner {
		done(false)
		return false, image + " is ignored or the real app"
	}
	if !exempt && !quietRead && !elevated && v.Tier != config.TierCritical && op == detect.OpRead {
		if units, _ := e.joinTeam(pid, baitID, image, time.Now()); units != nil {
			v = e.teamVerdict(v, units, 0)
		}
	}
	if op == detect.OpDelete && (v.Tier != config.TierCritical || classify.ScriptHost(image)) {
		// A program that looks legitimate removing a file, or a script host
		// removing one: reported (the event log names it), not frozen here.
		// See actionsFor in handle, which also counts a script's deletes.
		done(false)
		return false, fmt.Sprintf("%s is %s; deleting a bait isn't stopped inside the open for it", image, v.Tier)
	}
	if v.NoStop {
		done(false)
		return false, fmt.Sprintf("%s is %s, a coding agent at work (%s): never frozen", image, v.Tier, v.Agent)
	}
	if !config.Has(cfg.ActionsFor(v.Tier, time.Now()), config.ActionFreeze) {
		done(false)
		return false, fmt.Sprintf("%s is %s; that tier doesn't freeze right now", image, v.Tier)
	}
	done(true)
	return true, fmt.Sprintf("%s is %s", image, v.Tier)
}

// droppedService reports whether image, a program running as a service, is
// one no real service is: outside the folders only administrators can write
// to and not signed by anyone the system vouches for. (A signature that
// couldn't be checked in time counts as none: a service there gets no pass
// for being slow to check.)
func (e *Engine) droppedService(cls *classify.Classifier, image string) bool {
	if cls == nil || !cls.UserWritable(image) || e.Ops.IsSelf(image) {
		return false
	}
	return !e.Ops.Verify(image).Valid
}

// claimDedupe: several bait guards can fire in the same instant (e.g. while
// the service re-arms them) and all point at the same opener. Only the first
// may freeze it: Windows stacks suspensions, so a second freeze would leave it
// suspended after the user unfreezes it once.
const claimDedupe = 2 * time.Second

// beginDecision starts an instant decision about pid, or returns nil if pid
// is already being decided, was just claimed, or was frozen by the event-log
// path. The returned func ends the decision; claimed=true claims pid.
//
// Exactly one of the two paths may freeze a process: Windows stacks
// suspensions, so a double freeze leaves it suspended after one unfreeze.
func (e *Engine) beginDecision(pid uint32) func(claimed bool) {
	ct := e.Ops.CreateTime(pid)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pending[pid] != nil {
		return nil
	}
	if e.claimed[pid].of(ct, claimDedupe) {
		return nil
	}
	if e.eventFrozen[pid].of(ct, window) {
		return nil
	}
	ch := make(chan struct{})
	e.pending[pid] = ch
	return func(claimed bool) {
		e.mu.Lock()
		if claimed {
			e.claimed[pid] = pidMark{time.Now(), ct}
		}
		if e.pending[pid] == ch {
			delete(e.pending, pid)
		}
		e.mu.Unlock()
		close(ch)
	}
}

// waitDecision waits (briefly) for an instant decision about pid in progress.
func (e *Engine) waitDecision(pid uint32) {
	e.mu.Lock()
	ch := e.pending[pid]
	e.mu.Unlock()
	if ch != nil {
		select {
		case <-ch:
		case <-time.After(2 * time.Second):
		}
	}
}

// ownFreeze is the event-log path asking to freeze pid itself: false if the
// instant path is deciding about it or has claimed it.
func (e *Engine) ownFreeze(pid uint32) bool {
	ct := e.Ops.CreateTime(pid)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pending[pid] != nil {
		return false
	}
	if e.claimed[pid].of(ct, window) {
		return false
	}
	for p, m := range e.eventFrozen {
		if time.Since(m.at) > window {
			delete(e.eventFrozen, p)
		}
	}
	e.eventFrozen[pid] = pidMark{time.Now(), ct}
	return true
}

// pidMark is a mark on a process: when it was made, and when the process
// started (0: not known). Windows hands an ended process's number to the
// next one within seconds: a mark is only that process's.
type pidMark struct {
	at time.Time
	ct int64
}

// of reports whether m is a mark made within d on the process that started
// at ct (a number reused by another process since doesn't carry it).
func (m pidMark) of(ct int64, d time.Duration) bool {
	return !m.at.IsZero() && time.Since(m.at) < d && (m.ct == 0 || ct == 0 || m.ct == ct)
}

// instantOwns reports whether the instant path is deciding about pid or
// has claimed it (frozen it, and is reporting it).
func (e *Engine) instantOwns(pid uint32) bool {
	ct := e.Ops.CreateTime(pid)
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.pending[pid] != nil || e.claimed[pid].of(ct, window)
}

// claim marks pid as handled by the instant path, so the event-log path (which
// fires a moment later for the same read) doesn't freeze it a second time:
// Windows stacks suspensions, so a double freeze would need two unfreezes.
func (e *Engine) claim(pid uint32) {
	ct := e.Ops.CreateTime(pid)
	e.mu.Lock()
	now := time.Now()
	for p, m := range e.claimed {
		if now.Sub(m.at) > window {
			delete(e.claimed, p) // expired claims
		}
	}
	e.claimed[pid] = pidMark{now, ct}
	e.mu.Unlock()
}

// Unclaim releases a claim (e.g. the instant freeze itself failed).
func (e *Engine) Unclaim(pid uint32) {
	e.mu.Lock()
	delete(e.claimed, pid)
	e.mu.Unlock()
}

// HandleOpen raises the alert (and runs the remaining responses) for a reader
// that DecideInstant froze mid-open. frozen is what was suspended.
func (e *Engine) HandleOpen(pid uint32, path string, at time.Time, frozen []uint32) {
	e.HandleOpenOp(pid, path, detect.OpRead, at, frozen)
}

// HandleOpenOp is HandleOpen for a watcher that knows what the open asked
// for: to read the bait, only to change it (OpWrite) or only to delete it.
func (e *Engine) HandleOpenOp(pid uint32, path string, op detect.Op, at time.Time, frozen []uint32) {
	e.handle(&detect.Access{PID: pid, Path: path, Op: op, Time: at}, frozen)
}

func (e *Engine) baitRef(id string) classify.Bait {
	b := classify.Bait{ID: id}
	if s, ok := baits.ByID(id); ok {
		b.OwnerExes, b.OwnerSigner, b.SharedSDK = s.OwnerExes, s.Signer, s.SharedSDK
		e.mu.Lock()
		cfg := e.cfg
		e.mu.Unlock()
		if cfg != nil {
			b.OwnerDirs = baits.OwnerDirs(s, cfg.User)
			b.Unadopted = s.Inside != nil && !e.adopted(s, cfg.User)
		}
	}
	return b
}

// adopted is baits.Adopted, without ever opening one of ABA's own baits to
// find out. Where the browser isn't installed, the file it would list its
// profiles in belongs to ABA's fake browser (a decoy) and is itself a bait,
// so nothing real has taken an embedded profile through it. And reading it
// can hang: an instant decision runs while the bait's oplock is held with a
// program paused inside its open (see package instant), and ABA's own open
// of that file would wait for the very oplock the decision is holding. That
// froze find.exe in CI for good, mid-sweep, as it went from Discord's data to
// the fake Brave's Local State: deciding about it asked whether a real Brave
// had adopted ABA's fake profile inside it (see probe.go's browserCandidates).
func (e *Engine) adopted(s baits.Spec, u config.UserInfo) bool {
	if idx := baits.ProfilesIndex(s, u); idx != "" {
		if _, bait := e.IsBait(idx); bait {
			return false
		}
	}
	return baits.Adopted(s, u)
}

// touchCount counts a bait touch (see Touched): once per program, bait and
// second (Windows logs several events for one read: an open for reading,
// the read itself).
func (e *Engine) touchCount(oa *detect.Access, quiet bool) {
	if e.Touched == nil {
		return
	}
	at := oa.Time
	if at.IsZero() {
		at = time.Now()
	}
	key := fmt.Sprintf("%d|%s|%d", oa.PID, strings.ToLower(oa.Path), at.Unix())
	e.mu.Lock()
	if e.touchSeen == nil || len(e.touchSeen) > 4096 {
		e.touchSeen = map[string]bool{}
	}
	seen := e.touchSeen[key]
	e.touchSeen[key] = true
	e.mu.Unlock()
	if !seen {
		e.Touched(at, quiet)
	}
}

// HandleAccess processes one bait access that a watcher reports after the
// fact (on Windows, a Security 4663 event): the program isn't held.
func (e *Engine) HandleAccess(oa *detect.Access) {
	if oa.Op == detect.OpBlind {
		if oa.Blind != nil {
			e.handleBlind(oa)
		}
		return
	}
	e.handle(oa, nil)
}

// handle processes a bait access. preFrozen is non-nil when the reader was
// already frozen by the instant path, the moment it opened the bait.
func (e *Engine) handle(oa *detect.Access, preFrozen []uint32) {
	instant := preFrozen != nil
	// (A claim on an earlier process the watcher's PID belonged to, ended
	// since, isn't this one's: see pidMark.)
	claimedNow := func() bool {
		ct := oa.Created
		if ct == 0 {
			ct = e.Ops.CreateTime(oa.PID)
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.claimed[oa.PID].of(ct, window)
	}
	// tryFreeze: the event-log path may freeze only what the instant path
	// isn't freezing (a decision in progress is waited for).
	tryFreeze := func() bool {
		if e.ownFreeze(oa.PID) {
			return true
		}
		e.waitDecision(oa.PID)
		return e.ownFreeze(oa.PID)
	}
	// The watcher said when the process started, and the one with its PID
	// now isn't it: it has exited, and its PID may be someone else's by now
	// (the browser's). Judged by what the watcher named; nothing is done to
	// that PID.
	gone := !instant && (oa.Exited || (oa.Created != 0 && e.Ops.CreateTime(oa.PID) != oa.Created))
	if !instant && !gone {
		e.waitDecision(oa.PID)
		if claimedNow() {
			e.mu.Lock()
			inc := e.incidents[oa.PID]
			e.mu.Unlock()
			if inc != nil && !oldNews(oa.Time, inc.alert) && e.undone(inc.alert) {
				// Caught, then resumed by you: this is something new it did.
				// (Not when it did it before it was caught and the word only
				// comes now: that's the same case.)
				e.Unclaim(oa.PID)
				e.closeIncident(inc.alert)
			} else {
				// The instant path already caught and is reporting this process.
				// What it went on to do to the bait still belongs in that alert.
				e.noteAfter(oa)
				return
			}
		}
	}
	received := time.Now()
	baitID, ok := e.IsBait(oa.Path)
	if oa.Op == detect.OpSwap && oa.Swap != nil {
		baitID, ok = ClipboardBait, true
	}
	if oa.Op == detect.OpMine && oa.Mine != nil {
		baitID, ok = MinerTrap, true
	}
	if oa.Op == detect.OpPassword && oa.Password != nil {
		baitID, ok = PromptTrap, true
	}
	if oa.Op == detect.OpInject && oa.Inject != nil {
		baitID, ok = ClientTrap, true
	}
	if oa.Op == detect.OpElevate && oa.Elevate != nil {
		baitID, _ = elevateBait(oa.Elevate)
		ok = true
	}
	if !ok || oa.PID == e.SelfPID {
		return
	}
	access := "read"
	switch oa.Op {
	case detect.OpRead:
	case detect.OpDelete:
		access = "delete"
	case detect.OpWrite:
		access = "write"
	case detect.OpSwap:
		access = "swap"
	case detect.OpMine:
		access = "mine"
	case detect.OpPassword:
		access = "password"
	case detect.OpInject:
		access = "inject"
	case detect.OpElevate:
		access = "elevate"
	default:
		return
	}
	// A trap rather than a file: the clipboard bait, the miner trap, the
	// fake password window, the watch on Discord's startup file, the admin
	// prompt's shortcuts. What the program did there is the whole verdict,
	// whatever it is.
	trap := access == "swap" || access == "mine" || access == "password" || access == "inject" || access == "elevate"

	if oa.UserID != "" {
		e.mu.Lock()
		if len(e.sids) > 4096 {
			e.sids = map[uint32]string{}
		}
		e.sids[oa.PID] = oa.UserID
		e.mu.Unlock()
	}
	var swept []string
	hostOpen := e.hostRead(oa, baitID)
	// (Nor the genuine app at home in its decoy, or a genuine browser's import
	// probe: see probe.go.)
	unswept, home := e.quietAccess(oa.Image, oa.PID, baitID, oa.Path)
	if home != "" && home != baitID && !trap {
		// The genuine app using a bait that lives inside its decoy (the
		// MetaMask wallet inside the fake browser it moved into). Its reads of
		// the decoy itself retire that decoy, with what's inside it (see
		// classify's DecoyOwner).
		e.Ops.Logf("ignored %s of %s by %s: the genuine app, at home in its decoy %s", access, oa.Path, oa.Image, home)
		e.touchCount(oa, true)
		return
	}
	if (access == "read" || access == "write") && !hostOpen && !unswept {
		swept = e.touch(oa.PID, baitID, time.Now())
		if len(swept) >= sweepApps && !e.sweepable(oa.PID) {
			swept = nil
		}
	}
	// Rewriting your documents in folder after folder: ransomware, or a wiper.
	// So is a script deleting them in folder after folder. (A script host
	// deleting one bait is you, at a prompt or in a script of your own; an
	// ordinary program's deletes aren't counted at all, see wreck.)
	scripted := false
	if access == "delete" {
		img := oa.Image
		if live, err := e.Ops.ImagePath(oa.PID); err == nil && live != "" {
			img = live
		}
		scripted = classify.ScriptHost(img)
	}
	var wrecked []string
	if access == "write" || scripted {
		wrecked = e.wreck(oa.PID, baitID, oa.Path, time.Now())
		if len(wrecked) >= wreckFolders && !e.sweepable(oa.PID) {
			wrecked = nil
		}
	}

	// An earlier alert about it whose response has been undone since (you
	// resumed it, gave it its internet back, released it) is a closed case:
	// what it does now is a new alert, not a line in that one.
	e.mu.Lock()
	inc0 := e.incidents[oa.PID]
	e.mu.Unlock()
	if inc0 != nil && !instant && !oldNews(oa.Time, inc0.alert) && e.undone(inc0.alert) {
		e.closeIncident(inc0.alert)
	}

	e.mu.Lock()
	cfg, cls, name := e.cfg, e.classifier, e.baitNames[baitID]
	hit := alerts.BaitHit{ID: baitID, Name: name, Path: oa.Path, Access: access, Time: oa.Time}
	if access == "swap" {
		hit.Name, hit.Path = clipboardBaitName, "the clipboard"
	}
	if access == "mine" {
		hit.Name, hit.Path = MinerTrapName, MinePlace(oa.Mine)
	}
	if access == "password" {
		hit.Name, hit.Path = PasswordTrapName(oa.Password), oa.Password.Did
	}
	if access == "inject" {
		hit.Name, hit.Access = clientTrapName(oa.Inject), InjectAccess(oa.Inject)
	}
	if access == "elevate" {
		_, hit.Name = elevateBait(oa.Elevate)
		hit.Path = oa.Elevate.Where
	}
	if inc := e.incidents[oa.PID]; !instant && inc != nil && len(swept) >= sweepApps && !inc.alert.Verdict.NoStop &&
		(inc.alert.Tier != config.TierCritical || inc.alert.Verdict.KeepRunning) {
		// It started out looking harmless (or as the browser you're using,
		// left running) and has now read several apps' data: handle it again
		// as a sweep, with the full response. (Not a coding agent at work:
		// going through your files is its job, see classify's agents.go.)
		delete(e.incidents, oa.PID)
	}
	if inc := e.incidents[oa.PID]; !instant && inc != nil && len(wrecked) >= wreckFolders && !inc.wrecked &&
		(inc.alert.Tier != config.TierCritical || !inc.alert.Did(config.ActionFreeze)) {
		// Same: now it's rewriting folder after folder. (Judged once: a
		// program that's exempt, like OneDrive, isn't alerted about anew for
		// every file after that. A script host's first delete made a critical
		// alert that did nothing: that one is handled again too.)
		delete(e.incidents, oa.PID)
	}
	if inc := e.incidents[oa.PID]; trap && inc != nil && inc.alert.Tier != config.TierCritical {
		delete(e.incidents, oa.PID) // same: now it's a caught clipper or miner
	}
	if oa.Alias != "" && access != "delete" {
		// A bait read (or changed) under another name: a copy of one moved
		// away (see OwnDeleted) is being used. Not put back quietly.
		if d, ok := e.ownDeletes[baitID]; ok {
			d.used = true // (still counts for ownDeleteAlone)
			e.ownDeletes[baitID] = d
		}
	}
	if inc := e.incidents[oa.PID]; !instant && inc != nil && ((inc.quiet && access != "read") || (inc.alert.Tier != config.TierCritical && hostOpen && !inc.alert.Verdict.Host)) {
		// Same: noted quietly as a read, and now it goes to change or delete
		// a bait; or now it's the genuine browser going through its fake
		// profile, which the host policy judges (see host.go). Neither is a
		// line to add to a quiet or harmless-looking alert.
		delete(e.incidents, oa.PID)
	}
	// Aggregate repeat hits into the open alert, except for instant catches: a
	// new freeze always gets its own alert and its own record in state (the
	// earlier alert may already be resolved, e.g. the user resumed the process).
	if inc := e.incidents[oa.PID]; !instant && inc != nil && time.Since(inc.last) < window &&
		(inc.createTime == 0 || inc.createTime == e.Ops.CreateTime(oa.PID)) {
		inc.last = time.Now()
		a := inc.alert
		dup := false
		for _, h := range a.Baits {
			dup = dup || (strings.EqualFold(h.Path, hit.Path) && h.Access == hit.Access)
		}
		if !dup {
			a.Baits = append(a.Baits, hit)
			cp := *a // the autopsy may be filling the alert in meanwhile (see autopsy)
			cp.Baits = append([]alerts.BaitHit(nil), a.Baits...)
			quiet := inc.quiet
			e.mu.Unlock()
			e.Ops.SaveAlert(&cp)
			if !cp.Test {
				e.touchCount(oa, quiet)
			}
			return
		}
		e.mu.Unlock()
		return
	}
	e.mu.Unlock()

	now := time.Now()
	// The event names the file the program was started from. A running
	// program can rename its own file and put something else (signed, innocent)
	// at the old path, so that checking "its" signature checks the wrong file.
	// While it's alive, Windows says which file is really running: go by that.
	image, startedAs := oa.Image, ""
	if live, err := e.Ops.ImagePath(oa.PID); !gone && err == nil && live != "" {
		if strings.Contains(image, `\`) && !paths.Same(paths.Long(live), paths.Long(image)) {
			startedAs = image
		}
		image = live
	}
	test := false
	if tr := e.Ops.PendingTest(); tr != nil && tr.PID == oa.PID {
		test = true
	}
	disguise := false
	if !test {
		self, d := e.ownCopy(oa.PID, image)
		if self {
			return // ABA's own tooling, running as administrator (doctor, bait adoption…)
		}
		disguise = d
	}
	createTime := e.Ops.CreateTime(oa.PID)
	if gone {
		createTime = oa.Created
	}
	ref := e.baitRef(baitID)
	learning := cfg.Learning(now) && !test
	actionsFor := func(t config.Tier) []config.Action {
		if test {
			return []config.Action{config.ActionFreeze} // a test never cuts the network
		}
		if access == "delete" && (t != config.TierCritical || (scripted && len(wrecked) < wreckFolders)) {
			// A program that looks legitimate removing a file (you, in
			// Explorer; a cleaner; a sync client moving your folders), or a
			// script host removing one (you again, at a prompt): the bait is
			// put back and you're told. A program that would be stopped for
			// reading a bait is stopped for destroying it too: that's a wiper,
			// or ransomware that deletes what it has encrypted a copy of.
			return nil
		}
		return cfg.ActionsFor(t, now)
	}

	isSweep := len(swept) >= sweepApps
	isWreck := len(wrecked) >= wreckFolders

	// 1-2. Instant verdict, freeze first.
	pre := cls.Prelim(image, oa.PID, ref)
	if isSweep && !cls.SweepExempt(image, oa.PID, nil) {
		pre = e.sweepVerdict(pre, swept)
	}
	if access == "swap" {
		pre = swapVerdict(oa.Swap) // whatever it is: nothing legitimate does that
	}
	if access == "mine" {
		pre = mineVerdict(oa.Mine, image, cls.SystemBinary(image)) // whatever it is, whoever signed it
	}
	if access == "password" {
		pre = passwordVerdict(oa.Password) // judged by who is behind it, already (see classify's prompt_darwin.go)
	}
	if access == "inject" {
		pre = injectVerdict(oa.Inject, image, oa.Path) // the same
	}
	if access == "elevate" {
		pre = elevateVerdict(oa.Elevate) // whatever it is, whoever signed it
	}
	// One of your rules covers it: done, unless it used a trick to dodge
	// detection (decided further down). Only a rule an administrator made for
	// exactly that covers a trick (`aba ignore add --allow-tricks`), and none
	// covers a copy of ABA.
	tricky := oa.Alias != "" || e.evasion(oa.PID) != ""
	tricksOK := false
	if tricky && !disguise && image != "" && cls.HasTricksRule() {
		s := e.Ops.Verify(image)
		tricksOK = cls.TricksAllowed(image, oa.PID, baitID, &s)
	}
	evading := disguise || (tricky && !tricksOK)
	// (Nor if it's rewriting folder after folder: that's judged below, once
	// its signature is known, whatever rule covers it.)
	if pre.Ignored && !instant && (pre.Builtin || (!evading && !isWreck)) {
		e.Ops.Logf("ignored %s of %s by %s (%s)", access, oa.Path, image, strings.Join(pre.Reasons, "; "))
		if !test {
			e.touchCount(oa, true)
		}
		return
	}
	if evading && !pre.Builtin && pre.Tier != config.TierCritical {
		pre = classify.Verdict{Tier: config.TierCritical, Reasons: pre.Reasons} // freeze first, like any critical reader
	}
	frozen := preFrozen
	var latency time.Duration
	canTouch := !gone && e.touchable(oa.PID, image)
	// What looks like the genuine browser going through a fake profile isn't
	// frozen before its signature is known: a browser installed in your own
	// folders looks like any unsigned program there until then, and if it's
	// the one you're using, it's never frozen at all (see host.go).
	ownerWait := ref.Unadopted && !isSweep && !evading && !trap && cls.OwnerCandidate(image, ref)
	if instant {
		latency = time.Since(oa.Time)
	} else if canTouch && !ownerWait && config.Has(keepGoing(actionsFor(pre.Tier), pre), config.ActionFreeze) {
		if !tryFreeze() {
			if claimedNow() {
				return // the instant path froze it and reports it
			}
		} else {
			frozen, _ = e.Ops.SuspendTree(oa.PID)
			latency = time.Since(oa.Time)
		}
	}

	// 3-4. Signature and final verdict.
	sig := provenance.Result{}
	if image != "" {
		sig = e.Ops.Verify(image)
	}
	ownerHeld := false
	// What's frozen before its verdict, while ABA takes long to decide, is on
	// record as pending (a service that stops meanwhile lets it go when it
	// starts again); off the record once handle is done with it.
	var pendingDone func()
	defer func() {
		if pendingDone != nil {
			pendingDone()
		}
	}()
	pending := func() {
		if pendingDone == nil && len(frozen) > 0 && !test {
			pendingDone = e.pendingHold(frozen, image)
		}
	}
	// Long checks while a program is held frozen are capped (longHolds): one
	// takes a worker for up to a minute.
	var longDone func()
	defer func() {
		if longDone != nil {
			longDone()
		}
	}()
	if ownerSlow(cls, image, ref, sig) {
		// Where the genuine app installs (its decoy's owner), but its
		// signature couldn't be checked in time (right after you sign in, on
		// a slow disk; or a fake there padded to be slow): held frozen while
		// it's checked with up to ownerCheck, then judged on what that finds.
		// (Not frozen where critical readers aren't, as in learning mode.)
		if len(frozen) == 0 && canTouch && config.Has(actionsFor(config.TierCritical), config.ActionFreeze) && (instant || tryFreeze()) {
			frozen, _ = e.Ops.SuspendTree(oa.PID)
			latency = time.Since(oa.Time)
		}
		if done, ok := e.longHold(); ok {
			longDone = done
			pending()
			sig = e.Ops.VerifyWithin(image, ownerCheck)
		} else {
			e.Ops.Logf("%s: %d long checks under way already; not checked longer", image, maxLongHolds)
		}
		ownerHeld = sig.Unknown
	}
	v := cls.Final(image, oa.PID, ref, sig)
	if ownerHeld {
		v = classify.Verdict{Tier: config.TierCritical, Reasons: []string{
			filepath.Base(image) + " is where the genuine app installs, but ABA couldn't check its signature even in " + ownerCheck.String() + ": it isn't let go on its place alone", sig.String()}}
	}
	if isSweep && !cls.SweepExempt(image, oa.PID, &sig) {
		v = e.sweepVerdict(v, swept)
	}
	// Decided only now that the signature is known, and never for the
	// system's own programs: OneDrive and iCloud put your Desktop and
	// Documents back file by file, which looks the same from here.
	// (A script host's signature says nothing about the script: Windows'
	// own PowerShell deleting folder after folder is judged like any other.)
	// (A coding agent may go through everything, not rewrite it: see above.)
	if isWreck && (v.NoStop || !cls.SweepExempt(image, oa.PID, &sig)) && (scripted || !classify.OSVendorSigned(sig)) {
		v = e.wreckVerdict(v, wrecked, access)
	}
	if access == "swap" {
		v = swapVerdict(oa.Swap)
	}
	if access == "mine" {
		// Trust rules and signatures don't change this: a miner hides in
		// signed Windows programs (conhost.exe), and its connection to the
		// fake pool is the evidence.
		v = mineVerdict(oa.Mine, image, cls.SystemBinary(image))
	}
	if access == "password" {
		v = passwordVerdict(oa.Password)
	}
	if access == "elevate" {
		// The same: nothing legitimate goes around the prompt.
		v = elevateVerdict(oa.Elevate)
	}
	if access == "inject" {
		v = injectVerdict(oa.Inject, image, oa.Path)
	}
	if oa.Shadow != "" {
		v.Reasons = append(append([]string(nil), v.Reasons...), shadowReason(oa.Shadow))
	}
	// A Windows program reading app data is how injected stealers look: check
	// whether it's running code that isn't from any file on disk. (Trust rules
	// don't skip this; Defender and Windows Search do.)
	if !test && !v.Builtin && !v.DecoyOwner && v.Tier != config.TierCritical && access == "read" &&
		cls.SystemBinary(image) && e.Ops.UserSession(oa.PID) && !e.Ops.Elevated(oa.PID) {
		switch detail, found := e.Ops.InjectedCode(oa.PID); {
		case found:
			v = classify.Verdict{Tier: config.TierCritical,
				Reasons: append([]string{filepath.Base(image) + " is part of " + platform.OSName() + ", but " + detail}, v.Reasons...)}
		case detail != "":
			v.Reasons = append(v.Reasons, detail) // (only said: see InjectedCode)
		}
	}
	// Tricks that only evasion explains make it critical whatever it is, trusted
	// from an alert or not. (Never Defender or Windows Search.)
	if !test && !v.Builtin && access == "read" {
		switch why := e.evasion(oa.PID); {
		case disguise:
			v = evasive(v, disguiseWhy)
		case tricksOK || (image != "" && cls.TricksAllowed(image, oa.PID, baitID, &sig)):
			// an administrator allowed this program to read baits that way
		case oa.Alias != "":
			v = evasive(v, "it read this through a second name it gave the file ("+oa.Alias+", a hard link): a trick to read a file without appearing to")
		case why != "":
			v = evasive(v, why)
		}
		// A signed program in a folder anyone can write to, running a DLL
		// from that same folder that nothing vouches for: the stealer is the
		// DLL (sideloading). That also means it isn't "the real app reading
		// its own data".
		if !v.Evasion && !v.ByRule && sig.Valid && cls.UserWritable(image) && (v.DecoyOwner || (!v.Ignored && v.Tier != config.TierCritical)) {
			budget := sideLoadQuick
			if longDone != nil {
				budget = sideLoadLong
			} else if done, ok := e.longHold(); ok {
				longDone, budget = done, sideLoadLong
			}
			if budget == sideLoadLong {
				pending()
			}
			switch dll, why, unsure := e.Ops.SideLoaded(oa.PID, image, budget); {
			case dll != "":
				v = classify.Verdict{Tier: config.TierCritical, Swept: v.Swept, Reasons: append([]string{
					filepath.Base(image) + " is signed, but it's running a DLL from its own folder that nothing vouches for (" + filepath.Base(dll) + ": " + why + "): that's how stealers ride inside legitimate programs", "the DLL: " + dll}, v.Reasons...)}
			case unsure != "":
				// Not judged on what couldn't be checked (a slow laptop, a cold
				// cache: a genuine app reading its own decoy mustn't be frozen
				// for that); only said.
				v.Reasons = append(v.Reasons, "ABA couldn't check everything it loaded from its own folder: "+unsure)
			}
		}
	}
	if v.Ignored {
		e.Ops.Resume(frozen)
		e.Ops.Logf("ignored %s of %s by %s (%s)", access, oa.Path, image, strings.Join(v.Reasons, "; "))
		if !test {
			e.touchCount(oa, true)
		}
		return
	}
	// A sweep split over several programs, each reading too little to look
	// like one: together they went through several apps' data.
	// (Not the genuine browser going through its fake profile: that's settled
	// by the host policy, about that browser alone. A stealer's copy of it is
	// frozen with what started it, a closed case; the browser you use is cut
	// off. Either way, its read mustn't make a stranger that reads a bait
	// later on the "last member" of a team it has nothing to do with.)
	var teammates []teamRead
	if !test && access == "read" && !v.DecoyOwner && !v.Builtin && !v.Host && !unswept &&
		e.sweepable(oa.PID) && !cls.SweepExempt(image, oa.PID, &sig) {
		if units, members := e.joinTeam(oa.PID, baitID, image, now); units != nil && len(v.Swept) < sweepApps {
			v = e.teamVerdict(v, units, len(members))
			for _, m := range members {
				if m.pid != oa.PID {
					teammates = append(teammates, m)
				}
			}
		}
	}
	// The genuine browser went through a fake profile: which browser is it?
	// (See host.go.) Its other processes' reads join the one alert.
	var host *hostPlan
	var hostInst *procinfo.BrowserInstance // the browser instance, whatever came of it
	if v.Host && !test {
		inst, err := e.hostFacts(oa.PID, image)
		if inst != nil && err == nil {
			hostInst = inst
			unlock := e.lockHost(inst)
			defer unlock()
			if !instant && e.joinHost(inst, oa.PID, hit) {
				e.Ops.Resume(frozen)
				e.Ops.Logf("%s of %s by %s (pid %d) joins the alert about its browser", access, oa.Path, image, oa.PID)
				return
			}
		}
		if p := e.hostPlanFor(cls, oa.PID, image, !instant); !p.unsupported {
			host = &p
		}
		// The browser backing up its profile folders after an update (see
		// snapshot.go): a copy of the bait, nothing running inside it.
		if access == "read" && !instant && e.snapshotReader(oa, host) {
			if c := e.snapshotCopy(baitID, oa.Path, oa.Time); c != "" {
				e.Ops.Resume(frozen)
				e.Ops.Logf("%s (pid %d): %s", image, oa.PID, snapshotWhy(image, oa.Path, c))
				e.touchCount(oa, true)
				return
			}
		}
	}
	if host != nil {
		switch {
		case host.gone:
			v = goneVerdict(v, image)
		case host.stop:
			v = host.stopVerdict(v)
		case e.stillUnadopted(baitID, access == "delete" || access == "write"):
			v = host.keepVerdict(v)
		default:
			// It took the folder as a profile of its own meanwhile (you added
			// one): the genuine app at work on its own data.
			v = e.tookVerdict(image, baitID)
			host = nil
		}
	}
	if v.DecoyOwner && !v.Host && embedded(baitID) {
		v = e.tookVerdict(image, baitID) // listed as its own before ABA even looked
	}
	if startedAs != "" {
		v.Reasons = append(v.Reasons, "its file was renamed after it started (it was started as "+startedAs+")")
	}
	acts := keepGoing(actionsFor(v.Tier), v)
	if v.DecoyOwner {
		acts = nil
	}
	// The browser you're using is never frozen or killed; one that has
	// exited can't be, and cutting its program's internet would only cut
	// your own windows.
	wouldStop, goneFreeze := false, false
	if host != nil && v.KeepRunning {
		wouldStop = config.Has(acts, config.ActionFreeze) || config.Has(acts, config.ActionKill)
		acts = without(acts, config.ActionFreeze, config.ActionKill)
	}
	if host != nil && host.gone {
		goneFreeze = config.Has(acts, config.ActionFreeze)
		acts = without(acts, config.ActionFreeze, config.ActionKill, config.ActionBlockProgram)
	}
	if gone {
		// Nothing to end. (Freezing stays: what a way around the prompt
		// started is frozen below. Its program is still blocked, by the
		// path the watcher named.)
		acts = without(acts, config.ActionKill)
	}
	// A browser that isn't the one you're using is frozen from its main
	// process: all of it, whichever of its processes opened the bait.
	freezeRoot := oa.PID
	stopHost := host != nil && host.stop
	if stopHost {
		freezeRoot = host.inst.Main
	}
	if len(frozen) > 0 && !config.Has(acts, config.ActionFreeze) {
		e.Ops.Resume(frozen)
		frozen = nil
	} else if len(frozen) == 0 && canTouch && config.Has(acts, config.ActionFreeze) {
		if instant || tryFreeze() {
			frozen, _ = e.Ops.SuspendTree(freezeRoot)
			latency = time.Since(oa.Time)
		} else if claimedNow() {
			return // the instant path froze it and reports it
		}
	}

	// Freeze the rest of it. A stealer is rarely one process: a loader starts
	// it, it runs copies of itself, it has helpers. Freezing only the process
	// that touched the bait leaves the others free to upload, or to un-freeze it.
	var also []string
	blockToo := map[string]bool{}
	// Going around the prompt: what the trick started (the program its
	// command names, running as administrator since then) is frozen too,
	// and cut off. The writer may have handed over to it and exited before
	// Windows' report of the write arrived (Blank Grabber does, within half
	// a second).
	if access == "elevate" && v.Tier == config.TierCritical && !test && config.Has(acts, config.ActionFreeze) {
		prog, started := e.trickStarted(oa)
		for _, p := range started {
			if hasPID(frozen, p) {
				continue
			}
			// (Oldest first, and a copy frozen already with the copy that
			// started it is left out: one unfreeze wouldn't undo two
			// freezes. Not SuspendMore: it leaves administrators' alone.)
			if more, _ := e.Ops.SuspendTree(p); len(more) > 0 {
				frozen = append(frozen, more...)
				also = append(also, fmt.Sprintf("%s (pid %d), started as administrator by the trick", filepath.Base(prog), p))
			}
		}
		if len(started) > 0 && !sameImage(prog, image) {
			blockToo[prog] = true
		}
	}
	if len(frozen) > 0 && v.Tier == config.TierCritical && !test && !gone {
		grow := func(root uint32, img string) {
			if stopHost && hasPID(frozen, root) {
				// The instant path froze it already, with the browser.
				also = append(also, fmt.Sprintf("%s (pid %d)", filepath.Base(img), root))
				return
			}
			if more := e.Ops.SuspendMore(root, frozen); len(more) > 0 {
				frozen = append(frozen, more...)
				also = append(also, fmt.Sprintf("%s (pid %d)", filepath.Base(img), root))
			}
		}
		// Up from the browser's main process, past the browser itself (it
		// restarts itself to update): its starter by the host policy's rule,
		// then on by the usual one.
		var launchers []string
		chain := e.Ops.Ancestors(freezeRoot)
		if !stopHost {
			// (Those that have exited too, from the record: see ancestors.)
			chain = e.ancestors(freezeRoot)
		}
		for _, anc := range chain {
			if anc.Exited {
				// Gone, its PID perhaps someone else's by now: nothing to
				// freeze, but its file is still what it was. An unsigned
				// program in your folders that started it (a fake app that
				// started Java and closed) is cut off from the internet the
				// next time it runs, and its copies still running are frozen
				// below; a signed runtime or console it went through is
				// looked past, as the launcher rule does.
				if e.goneButPartOfIt(cls, anc.Image) {
					if cls.UserWritable(anc.Image) && !e.Ops.Verify(anc.Image).Valid {
						blockToo[anc.Image] = true
						launchers = append(launchers, anc.Image)
					}
					continue
				}
				if cls.PassesOn(anc.Image) {
					continue
				}
				break
			}
			if stopHost && anc.PID != host.inst.Starter && sameImage(anc.Image, host.inst.Image) {
				continue
			}
			if stopHost && anc.PID == host.inst.Starter {
				if !e.starterFreezable(cls, *host, anc.PID, anc.Image) {
					break
				}
				grow(anc.PID, anc.Image)
				if cls.UserWritable(anc.Image) && !e.Ops.Verify(anc.Image).Valid {
					blockToo[anc.Image] = true
				}
				continue
			}
			if !e.partOfIt(cls, anc.PID, anc.Image) {
				if v.Elevation != "" && cls.PassesOn(anc.Image) {
					// The part of Windows it was started through to skip
					// the prompt (fodhelper.exe…), still running: what
					// started that is what's behind it.
					continue
				}
				break
			}
			grow(anc.PID, anc.Image)
			if cls.UserWritable(anc.Image) && !e.Ops.Verify(anc.Image).Valid {
				blockToo[anc.Image] = true
				launchers = append(launchers, anc.Image)
			}
		}
		// Other running copies of an unsigned program in your folders that
		// started it, as for the reader's own copies below: a fake app that
		// runs several copies of itself, each with its own Java or Python
		// doing the stealing (issue #101), would start over from the next.
		for _, img := range launchers {
			for _, p := range e.Ops.RunningImage(img) {
				// (Not one already frozen for an alert of its own: a second
				// freeze would outlast one unfreeze.)
				if !hasPID(frozen, p) && !e.isFrozen(p, e.Ops.CreateTime(p)) && e.partOfIt(cls, p, img) {
					grow(p, img)
				}
			}
		}
		if !sig.Valid && cls.UserWritable(image) {
			for _, p := range e.Ops.RunningImage(image) { // other running copies of the same unsigned file
				if p != oa.PID && !hasPID(frozen, p) && e.partOfIt(cls, p, image) {
					grow(p, image)
				}
			}
		}
		// A loader that hollowed out Windows programs and exited (a miner and
		// the watchdog that restarts it) leaves them running side by side with
		// nothing else in common: freezing only the one caught lets the other
		// bring it back after a kill. So when the caught one is a Windows
		// program running code that isn't from its file (or mining), the
		// Windows programs its exited parent started around it that do the
		// same are frozen with it.
		if cls.SystemBinary(image) && (access == "mine" || injectedNow(e.Ops, oa.PID)) {
			for _, s := range e.Ops.Siblings(oa.PID) {
				if hasPID(frozen, s.PID) || !cls.SystemBinary(s.Image) || !e.touchable(s.PID, s.Image) || e.isFrozen(s.PID, s.CreateTime) {
					continue
				}
				// (Memory in too many pieces is a sign for the reader, not
				// for the programs around it.)
				if d, found := e.Ops.InjectedCode(s.PID); found && !strings.HasPrefix(d, procinfo.ManyPieces) {
					grow(s.PID, s.Image)
				}
			}
		}
		for _, h := range oa.Helpers { // doing its work for it (Finder copying for a script), or behind its password window
			if hasPID(frozen, h) {
				continue
			}
			if img, err := e.Ops.ImagePath(h); err == nil && e.touchable(h, img) {
				grow(h, img)
				if access == "password" && cls.UserWritable(img) && !e.Ops.Verify(img).Valid {
					blockToo[img] = true // the stealer's own program, behind the system's osascript
				}
			}
		}
		for _, m := range teammates { // the others in a split-up sweep
			// (Not one the instant path is deciding about or has frozen:
			// several stealers reading at once are each caught in their own
			// open, and a second freeze would outlast one unfreeze.)
			if hasPID(frozen, m.pid) || e.Ops.CreateTime(m.pid) != m.createTime || !e.touchable(m.pid, m.image) || e.isFrozen(m.pid, m.createTime) || e.instantOwns(m.pid) {
				continue
			}
			grow(m.pid, m.image)
			blockToo[m.image] = true
		}
		delete(blockToo, image)
	}
	a := &alerts.Alert{
		ID: alerts.NewID(now), Time: now, Kind: alerts.KindRead, Tier: v.Tier, Verdict: v,
		Learning: learning && v.Tier != config.TierCritical && len(cfg.Responses[v.Tier]) > 0, Test: test, Status: "open",
		Baits:   []alerts.BaitHit{hit},
		Process: &alerts.Process{PID: oa.PID, Image: image, User: oa.User, Signature: sig},
	}
	a.Instant = instant && len(frozen) > 0
	if access == "delete" {
		a.Kind = alerts.KindDelete
	}
	if access == "write" {
		a.Kind = alerts.KindWrite
	}
	if access == "swap" {
		a.Kind = alerts.KindClipper
	}
	if access == "mine" {
		a.Kind = alerts.KindMiner
		if m := oa.Mine; m != nil {
			a.Mine = &alerts.Mine{Pool: m.Pool, Wallet: m.Wallet, Agent: m.Agent}
		}
	}
	if access == "password" {
		a.Kind = alerts.KindPassword
	}
	if access == "elevate" {
		a.Kind = alerts.KindElevate
	}
	if test {
		a.Kind = alerts.KindTest
	}
	if config.Has(acts, config.ActionFreeze) {
		if len(frozen) > 0 {
			detail := fmt.Sprintf("%d process(es) frozen", len(frozen))
			switch {
			case stopHost:
				// (config.Action.Done reads "frozen: …" as what was frozen.)
				detail += fmt.Sprintf(": that whole %s (from its main process, pid %d)", alerts.BrowserName(image), freezeRoot)
				if len(also) > 0 {
					detail += " and what started it: " + strings.Join(also, ", ")
				}
				if instant {
					detail += ", the moment it opened the bait"
				}
			case gone:
				detail += ": " + strings.Join(also, ", ") + " (it had exited itself)"
			default:
				if instant {
					detail += " the moment it opened the bait"
				}
				if len(also) > 0 {
					detail += "; with it: " + strings.Join(also, ", ")
				}
			}
			a.AddAction(config.ActionFreeze, nil, detail)
		} else if gone {
			a.AddAction(config.ActionFreeze, fmt.Errorf("it had already exited"), "")
		} else if !canTouch {
			a.AddAction(config.ActionFreeze, fmt.Errorf("refused"), "protected system process")
		} else {
			a.AddAction(config.ActionFreeze, fmt.Errorf("could not suspend"), "")
		}
	}
	if goneFreeze {
		a.AddAction(config.ActionFreeze, fmt.Errorf("it had already exited"), "")
	}
	if latency > 0 {
		a.LatencyMS = latency.Milliseconds()
	}
	a.DeliveryMS = received.Sub(oa.Time).Milliseconds()

	// 5. Forensics while frozen.
	if gone {
		a.Process.Exited = true // (and not someone else's process looked into)
	} else {
		e.Ops.Forensics(oa.PID, a.Process)
	}
	if host != nil && host.gone {
		a.Process.Exited = true
	}

	// 6. Remaining responses.
	var blocked, isolated, killAfter bool
	var adapters, alsoBlocked []string
	for _, act := range acts {
		switch act {
		case config.ActionBlockProgram:
			if stopHost {
				// Not the browser's program: that would cut your own windows
				// of it, and the stealer's copy is frozen. What started it is.
				var did []string
				for img := range blockToo {
					if e.Ops.BlockProgram(img) == nil {
						alsoBlocked = append(alsoBlocked, img)
						did = append(did, img)
					}
				}
				if len(did) > 0 {
					sort.Strings(did)
					a.AddAction(act, nil, config.StarterBlocked+strings.Join(did, ", "))
				}
				continue
			}
			if image == "" {
				a.AddAction(act, fmt.Errorf("unknown executable"), "")
				continue
			}
			err := e.Ops.BlockProgram(image)
			a.AddAction(act, err, image)
			blocked = err == nil
			var did []string
			for img := range blockToo {
				if e.Ops.BlockProgram(img) == nil {
					alsoBlocked = append(alsoBlocked, img)
					did = append(did, img)
				}
			}
			if len(did) > 0 {
				sort.Strings(did)
				a.AddAction(act, nil, config.AlsoBlocked+strings.Join(did, ", "))
			}
		case config.ActionKill:
			if !canTouch {
				a.AddAction(act, fmt.Errorf("refused"), "protected system process")
				continue
			}
			if len(frozen) > 0 && wantsAutopsy(a, v, frozen) {
				// Ended once the autopsy has saved the evidence: killing it
				// now would destroy what it collected and where it was sending.
				killAfter = true
				a.AddAction(act, nil, "once the evidence was saved")
				continue
			}
			err := e.Ops.KillTree(freezeRoot)
			if stopHost && host.freezeStarter && hasPID(frozen, host.inst.Starter) {
				if err2 := e.Ops.KillTree(host.inst.Starter); err == nil {
					err = err2
				}
			}
			a.AddAction(act, err, "")
			if err == nil {
				frozen = nil
			}
		case config.ActionIsolate:
			err := e.Ops.Isolate()
			a.AddAction(act, err, "")
			isolated = err == nil
		case config.ActionDisableAdapters:
			names, err := e.Ops.DisableAdapters()
			a.AddAction(act, err, strings.Join(names, ", "))
			adapters = names
		}
	}

	// The browser you're using is left running, its internet cut by now; the
	// program that put its code into it isn't left free (see injectors).
	var injFrozen []uint32 // its processes, frozen
	var injectedBy, injStarters []string
	var injRoot injector
	if host != nil && v.KeepRunning && !test && canTouch {
		var cutOff []string
		spare := e.spareForInjector(*host, oa.PID, &frozen)
		for _, in := range e.injectors(cls, *host, oa.PID) {
			name := fmt.Sprintf("%s (pid %d)", filepath.Base(in.image), in.pid)
			switch {
			case !in.stop:
				why := ""
				if in.why != "" {
					why = ", " + in.why
				}
				a.Verdict.Reasons = append(a.Verdict.Reasons, "also has access to this "+alerts.BrowserName(image)+": "+name+why+" (usually normal: left alone)")
				continue
			case !wouldStop:
				a.Verdict.Reasons = append(a.Verdict.Reasons, in.image+" holds a handle that can write into this "+alerts.BrowserName(image)+"'s memory and start threads in it, so it's most likely what put its code there (your settings don't freeze programs: it's still running)")
				continue
			case e.Ops.CreateTime(in.pid) != in.ct:
				continue // exited since, or its PID was reused
			}
			if id := e.frozenBy(in.pid, in.ct); id != "" {
				a.Verdict.Reasons = append(a.Verdict.Reasons, in.image+" holds a handle that can write into this "+alerts.BrowserName(image)+"'s memory and start threads in it, so it's what put its code there: already frozen by alert "+alerts.ShortID(id))
				continue
			}
			root, also := in.pid, ""
			if c := in.copy; c != nil && c.inst != nil && c.inst.Main != host.inst.Main && !e.inInstance(*host, c.inst.Main) {
				// A second copy of the browser a stealer runs its code in:
				// all of that copy, and what started it unless that's one of
				// Windows' own, ABA, or beyond reach.
				root = c.inst.Main
				if c.starter == starterUntrusted || c.starter == starterWarn {
					if e.Ops.CreateTime(c.inst.Starter) == c.inst.StarterCreate && e.touchable(c.inst.Starter, c.inst.StarterImage) && !e.Ops.IsSelf(c.inst.StarterImage) && e.frozenBy(c.inst.Starter, c.inst.StarterCreate) == "" {
						root, also = c.inst.Starter, c.inst.StarterImage
					}
				}
			}
			// (What was chosen to freeze isn't spared for looking like the
			// browser: a copy with a forged parent does.)
			chosen := func(r uint32) func(pid uint32, image string) bool {
				return func(pid uint32, image string) bool {
					if pid == r && pid != oa.PID && pid != host.inst.Main {
						return false
					}
					return spare(pid, image)
				}
			}
			more := e.Ops.SuspendTreeSparing(root, chosen(root))
			if !hasPID(more, in.pid) && !hasPID(frozen, in.pid) && root != in.pid {
				more = append(more, e.Ops.SuspendTreeSparing(in.pid, chosen(in.pid))...)
			}
			if len(injFrozen) == 0 {
				injRoot = in
			}
			frozen = append(frozen, more...)
			injFrozen = append(injFrozen, more...)
			injectedBy = append(injectedBy, name)
			why := ""
			if in.why != "" {
				why = ": " + in.why
			}
			a.Verdict.Reasons = append(a.Verdict.Reasons, in.image+" holds a handle that can write into this "+alerts.BrowserName(image)+"'s memory and start threads in it, so it's what put its code there"+why)
			if also != "" {
				injStarters = append(injStarters, fmt.Sprintf("%s (pid %d)", filepath.Base(also), in.copy.inst.Starter))
				if sg := e.Ops.Verify(also); config.Has(acts, config.ActionBlockProgram) && cls.UserWritable(also) && !sg.Valid && !sg.NotItsDoing() && e.Ops.BlockProgram(also) == nil {
					alsoBlocked = append(alsoBlocked, also)
					cutOff = append(cutOff, also)
				}
			}
			// Its file loses its internet only where a program like it could
			// have been put by the stealer (unsigned, in your folders): never
			// cmd.exe, PowerShell or anything else of Windows' or signed, for
			// everyone, for one process's doing (it's frozen; kill ends it).
			if sg := e.Ops.Verify(in.image); config.Has(acts, config.ActionBlockProgram) && cls.UserWritable(in.image) && !sg.Valid && !sg.NotItsDoing() && e.Ops.BlockProgram(in.image) == nil {
				alsoBlocked = append(alsoBlocked, in.image)
				cutOff = append(cutOff, in.image)
			}
		}
		if len(injectedBy) > 0 {
			started := ""
			if len(injStarters) > 0 {
				started = "; " + config.InjectorStarters + strings.Join(injStarters, ", ")
			}
			a.AddAction(config.ActionFreeze, nil, config.InjectorFrozen+strings.Join(injectedBy, ", ")+started+fmt.Sprintf("; %d process(es) frozen, the %s itself keeps running", len(injFrozen), alerts.BrowserName(image)))
		}
		if len(cutOff) > 0 {
			a.AddAction(config.ActionBlockProgram, nil, config.AlsoBlocked+strings.Join(cutOff, ", "))
		}
		v = a.Verdict
	}

	if v.KeepRunning {
		name := alerts.BrowserName(image)
		detail := "it's the " + name + " you're using"
		if blocked {
			detail += "; the internet of every " + name + " window is cut instead"
		}
		if wouldStop {
			a.AddAction(config.ActionLeftRunning, nil, detail)
		}
	}
	e.describe(a, v)
	if stopHost {
		// "Possible stealer: a Chrome started suspended by ghost.exe opened your bait"
		a.Title = strings.Replace(a.Title, " inside "+alerts.BrowserName(image)+": a copy of it", ": "+host.which(), 1)
		// Frozen only because of what started it, and it had a window on
		// your screen: maybe your own window (a shortcut to a script), so
		// say plainly why it froze and how to get it back.
		if len(frozen) > 0 && !test && host.starter == starterUntrusted && !host.inst.CreatedSuspended && len(host.inst.Hidden) == 0 {
			if vis, known := e.Ops.VisibleWindow(host.inst.PIDs); known && vis {
				words, name, where := e.starterWords(host)
				line := "Your " + alerts.BrowserName(image) + " window froze because " + words + " started it, and then it opened ABA's fake profile. Resume gives it back."
				a.Verdict.OnScreen, a.Verdict.StartedBy, a.Verdict.StartedWhere = true, name, where
				a.Verdict.Reasons = append([]string{line}, a.Verdict.Reasons...)
				a.Summary = line + " " + a.Summary
			}
		}
	}
	if v.DecoyOwner {
		a.Kind = alerts.KindDecoyRetired
	}
	if v.KeepRunning {
		name := alerts.BrowserName(image)
		if blocked {
			a.Summary += ". ABA left it running, since it's the browser you're using, and cut the internet of every " + name + " window instead"
		} else {
			a.Summary += ". ABA left it running: it's the browser you're using"
		}
		if len(injectedBy) > 0 {
			a.Summary += ". It froze " + strings.Join(injectedBy, ", ") + ", the program that put its code in"
			if len(injStarters) > 0 {
				a.Summary += ", and " + strings.Join(injStarters, ", ") + ", which started it"
			}
		}
	}

	quiet := quietly(a, v)
	own := !test && access == "delete" && len(a.Actions) == 0 && !isWreck && e.ownDelete(cfg, cls, oa, baitID, image, sig, v)
	if own {
		// The person tidying their own folders: noted in the history, and
		// the bait put back quietly if nothing else turns up (OwnDeleted).
		quiet = true
		e.noteOwnDelete(baitID)
		e.Ops.Logf("alert %s: %s deleted %s as the person whose bait it is: noted quietly; put back without an alert if it was deleted for good or to the Recycle Bin", a.ID, image, baitID)
	}
	if quiet {
		a.Status = alerts.StatusNoted
	}
	e.Ops.UpdateState(func(st *config.State) error {
		for _, p := range frozen {
			ct := e.Ops.CreateTime(p)
			img, _ := e.Ops.ImagePath(p)
			st.Frozen = append(st.Frozen, config.FrozenProcess{PID: p, CreateTime: ct, Image: img, AlertID: a.ID, Since: now})
		}
		if blocked && !st.IsBlocked(image) {
			st.Blocked = append(st.Blocked, config.BlockedProgram{Path: image, AlertID: a.ID, Since: now})
		}
		for _, img := range alsoBlocked {
			if !st.IsBlocked(img) {
				st.Blocked = append(st.Blocked, config.BlockedProgram{Path: img, AlertID: a.ID, Since: now})
			}
		}
		if isolated && st.Isolation == nil {
			st.Isolation = &config.Isolation{Since: now, AlertID: a.ID, Method: "wfp"}
		}
		if len(adapters) > 0 {
			st.DisabledAdapters = appendUnique(st.DisabledAdapters, adapters...)
			if st.Isolation == nil {
				st.Isolation = &config.Isolation{Since: now, AlertID: a.ID, Method: "adapters"}
			}
		}
		return nil
	})
	// Once handle is done with a (the alert saved, held, told, or noted
	// quietly), its program's details that need its files are looked up
	// in the background, unless the autopsy does it (it lists what's
	// loaded while the program is frozen): see Engine.afterAlert. A
	// warning or a note gets the cheap part only (a program of up to
	// cheapProgram fingerprinted), not seconds of reading for every alert.
	autopsied := false
	defer func() {
		if test || autopsied || a.Process == nil {
			return
		}
		full := a.Tier == config.TierCritical || len(frozen) > 0
		go func() {
			defer func() {
				if r := recover(); r != nil {
					e.Ops.Logf("PANIC looking at what %s ran: %v", a.ID, r)
				}
			}()
			if e.afterAlert(a, autopsy.Case{AlertID: a.ID, PID: oa.PID, Image: image}, full) {
				e.saveCopy(a, "with its program's details")
			}
		}()
	}()
	if err := e.Ops.SaveAlert(a); err != nil {
		e.Ops.Logf("save alert: %v", err)
	}
	if !test {
		e.touchCount(oa, quiet)
	}
	// Lock them frozen (after they're on record, so the hold is never orphaned).
	if len(frozen) > 0 && !test {
		e.Ops.Hold(frozen)
	}

	// The alert is the whole browser instance's, and its starter's: what
	// any of them does next joins it (see joinHost, noteAfter).
	members := map[uint32]int64{}
	if !gone {
		// (One that had exited: its PID may be someone else's, whose next
		// bait read is its own alert.)
		members[oa.PID] = createTime
	}
	if hostInst != nil {
		for _, p := range hostInst.PIDs {
			if _, ok := members[p]; !ok {
				members[p] = e.Ops.CreateTime(p)
			}
		}
		members[hostInst.Main] = hostInst.MainCreate
		for _, p := range frozen {
			if _, ok := members[p]; !ok {
				members[p] = e.Ops.CreateTime(p)
			}
		}
	}
	e.mu.Lock()
	for p, ct := range members {
		e.incidents[p] = &incident{alert: a, createTime: ct, last: time.Now(), wrecked: isWreck, quiet: quiet, own: own}
	}
	for pid, inc := range e.incidents {
		if time.Since(inc.last) > window {
			delete(e.incidents, pid)
		}
	}
	// What the event log said it did to the bait while this alert was being made.
	var after *alerts.Alert
	for p := range members {
		for _, h := range e.later[p] {
			if cp, ok := e.did(a, h); ok {
				after = cp
			}
		}
		delete(e.later, p)
	}
	loud := false // a quiet read that turned out to be more meanwhile
	if quiet && after != nil && after.Kind != alerts.KindRead {
		loud, a.Status, after.Status = true, "open", "open"
		for _, inc := range e.incidents {
			if inc.alert == a {
				inc.quiet = false
			}
		}
	}
	e.mu.Unlock()
	if after != nil {
		e.Ops.SaveAlert(after)
	}
	if loud {
		e.tell(after)
		return
	}
	if own {
		return // (not even to a phone set to "Everything": it's not news)
	}
	if quiet {
		// It's in the history (`aba alerts`), where it can be trusted from;
		// nobody is interrupted for a program that looks legitimate, on this
		// computer or on the phone, whatever the phone is set to: Copilot
		// reading the password list it sees on your Desktop after every start
		// once made "Everything" phones buzz all day while the computer, rightly,
		// said nothing.
		e.Ops.Logf("alert %s: %s read %s, which looks legitimate: noted quietly, no popup, no phone alert", a.ID, image, baitID)
		return
	}

	if v.DecoyOwner && !test && e.repeat(image, baitID, now) {
		// You've been told the decoy goes. It waits for the app to close (see
		// the service's RetireDecoy), and the app reads it again meanwhile:
		// asked once more, not told again.
		e.Ops.Logf("alert %s: repeat of %s reading its own decoy %s, not notified again", a.ID, image, baitID)
		e.Ops.RetireDecoy(baitID, a.Summary)
		return
	}
	// Script hosts and runtimes are never quieted: the next script could be a
	// different one. Neither are critical alerts.
	if !test && len(a.Actions) == 0 && !v.DecoyOwner && v.Tier != config.TierCritical &&
		!classify.ScriptHost(image) && e.repeat(image, baitID, now) {
		// Same program, same bait, nothing done about it: it's in the history,
		// but don't pop up on every launch of an app you haven't marked yet.
		e.Ops.Logf("alert %s: repeat of %s reading %s, not notified again", a.ID, image, baitID)
		return
	}
	if !test {
		e.quickOrigin(a, image)
	}
	e.tell(a)
	if v.DecoyOwner {
		e.Ops.RetireDecoy(baitID, a.Summary)
	}
	if test {
		// Now, not after the autopsy, which takes a second or two: `aba test`
		// has its alert already, and the next test's request may arrive
		// meanwhile. Clearing later would wipe that one.
		e.Ops.ClearTest()
	}
	// 7. The autopsy, now that the alert is out: what had it already taken?
	if wantsAutopsy(a, v, frozen) {
		c := autopsy.Case{AlertID: a.ID, Test: test, PID: oa.PID, Image: image, Tree: append([]uint32(nil), a.Process.TreePIDs...),
			Frozen: append([]uint32(nil), frozen...), BaitAt: oa.Time, Conns: append([]procinfo.Conn(nil), a.Process.Connections...),
			Blocked: a.Did(config.ActionBlockProgram)}
		if oa.Swap != nil {
			c.Wallet = oa.Swap.Replacement
		}
		if oa.Mine != nil {
			c.Wallet, c.WalletNote = oa.Mine.Wallet, "the wallet it mines for"
		}
		procs := append(append([]uint32{oa.PID}, frozen...), a.Process.TreePIDs...)
		switch {
		case host == nil && !test:
			// A genuine browser frozen for something else (a sweep): its
			// opens of its own data are the browser at work.
			c.Own = e.ownApps(cls, procs)
		case stopHost && !host.inst.CreatedSuspended:
			// A browser that had been running as one when something in it
			// went through the fake profile: its opens of its own data can't
			// be told apart from that code's. ("Can't tell", not "read".)
			// One created suspended never ran as a browser: everything it
			// opened, it opened for the stealer.
			c.Running = e.ownApps(cls, procs)
		}
		var kill []uint32
		if killAfter {
			kill = append(kill, freezeRoot)
			if stopHost && host.freezeStarter && hasPID(frozen, host.inst.Starter) {
				kill = append(kill, host.inst.Starter)
			}
		}
		if test {
			e.autopsy(a, c) // before the test reader is ended below
		} else {
			go e.autopsy(a, c, kill...)
		}
		autopsied = true
	} else if len(injFrozen) > 0 {
		// The browser you're using gets none (it reads your real data all
		// day); the program that put its code into it does, while it's
		// frozen: where it was sending, what it staged, its memory. What its
		// code read inside the browser can't be told from the browser's own
		// opens: that store is "can't tell" (Case.Hijacked).
		c := autopsy.Case{AlertID: a.ID, PID: injRoot.pid, Image: injRoot.image, Frozen: append([]uint32(nil), injFrozen...),
			BaitAt: oa.Time, Blocked: hasString(alsoBlocked, injRoot.image), Hijacked: baitID, HijackedName: alerts.BrowserName(image)}
		// The browser's own processes (in its tree when it started the
		// browser) open your real data and send all day: "can't tell".
		c.Running = e.ownApps(cls, append(append([]uint32{oa.PID}, host.inst.PIDs...), host.inst.Main))
		go e.autopsy(a, c)
		autopsied = true
	}

	if test {
		e.Ops.KillTree(oa.PID)
		// The test reader is gone: don't leave it on the frozen list.
		e.Ops.UpdateState(func(st *config.State) error {
			var keep []config.FrozenProcess
			for _, f := range st.Frozen {
				if f.AlertID != a.ID {
					keep = append(keep, f)
				}
			}
			st.Frozen = keep
			return nil
		})
	}
	e.Ops.Logf("alert %s: %s [%s] actions=%d latency=%dms (delivery %dms)", a.ID, a.Title, a.Tier, len(a.Actions), a.LatencyMS, a.DeliveryMS)
}

// noteAfter records what a program already caught inside its open of a bait
// went on to do to it. Windows doesn't always say what an open asked for, so
// a program caught there is reported as having opened the bait. The event
// log, a moment later, says when it overwrote or deleted it: then the alert
// says so, because that's ransomware or a wiper, not a stealer.
func (e *Engine) noteAfter(oa *detect.Access) {
	access := ""
	switch oa.Op {
	case detect.OpRead:
		// Another bait it (or another process of the browser instance it's
		// part of) read: listed in the same alert.
		access = "read"
	case detect.OpWrite:
		access = "write"
	case detect.OpDelete:
		access = "delete"
	default:
		return
	}
	baitID, ok := e.IsBait(oa.Path)
	if !ok {
		return
	}
	if _, home := e.quietAccess(oa.Image, oa.PID, baitID, oa.Path); home != "" {
		// The genuine app writing its own folder, the decoy it moved into:
		// not ransomware (see probe.go).
		return
	}
	e.mu.Lock()
	hit := alerts.BaitHit{ID: baitID, Name: e.baitNames[baitID], Path: oa.Path, Access: access, Time: oa.Time}
	inc := e.incidents[oa.PID]
	if inc == nil {
		// Its alert isn't on record yet: kept for when it is (see handle).
		if len(e.later) > 256 {
			e.later = map[uint32][]alerts.BaitHit{}
		}
		if len(e.later[oa.PID]) < 16 {
			e.later[oa.PID] = append(e.later[oa.PID], hit)
		}
		e.mu.Unlock()
		return
	}
	was := inc.alert.Kind
	cp, changed := e.did(inc.alert, hit)
	loud := false
	if changed && inc.own && hit.Access == "delete" {
		e.forgetOwnDeletes() // several baits: none of them is put back quietly (e.mu is held)
	}
	if changed && inc.quiet && cp.Kind != alerts.KindRead {
		// Noted quietly as a read; it went on to overwrite or delete the
		// bait: that you hear about.
		loud, inc.alert.Status, cp.Status = true, "open", "open"
		for _, x := range e.incidents {
			if x.alert == inc.alert {
				x.quiet = false
			}
		}
	}
	// You were told about a stealer, and it's ransomware or a wiper: what to
	// do about it differs, so you're told again (the popup you saw and the
	// alert on record say the same thing).
	loud = loud || (changed && cp.Kind != was)
	e.mu.Unlock()
	if changed {
		e.Ops.SaveAlert(cp)
	}
	if loud {
		e.tell(cp)
	}
}

// did adds to alert a what its program went on to do to a bait (hit: a write
// or a delete), and returns a copy to save. An alert about a read becomes one
// about what was done to the file. Called with e.mu held.
func (e *Engine) did(a *alerts.Alert, hit alerts.BaitHit) (*alerts.Alert, bool) {
	if hit.Access == "read" {
		return e.addHit(a, hit)
	}
	for _, h := range a.Baits {
		if strings.EqualFold(h.Path, hit.Path) && h.Access == hit.Access {
			return nil, false
		}
	}
	a.Baits = append(a.Baits, hit)
	if a.Kind == alerts.KindRead && !a.Test {
		what, to, threat := "overwrote", "overwrite", "Possible ransomware"
		a.Kind = alerts.KindWrite
		if hit.Access == "delete" {
			what, to, threat, a.Kind = "deleted", "delete", "Possible wiper or ransomware", alerts.KindDelete
		}
		if a.Instant {
			// Frozen inside that open: the event log says what it asked for,
			// it never got to do it (the same words as describe's).
			what = "went to " + to
		}
		if a.Tier == config.TierCritical {
			a.Title = threat + ": " + a.ExeName() + " " + what + " your bait"
		} else {
			a.Title = a.ExeName() + " " + what + " a bait"
		}
		a.Verdict.Reasons = append(a.Verdict.Reasons[:len(a.Verdict.Reasons):len(a.Verdict.Reasons)],
			"it went on to "+to+" the bait: that's what ransomware and wipers do to a file, not what a stealer does")
	}
	cp := *a
	cp.Baits = append([]alerts.BaitHit(nil), a.Baits...)
	return &cp, true
}

// wantsAutopsy: a program caught as a stealer or clipper (or `aba test`'s),
// or anything frozen, gets looked into. A warning about a program that's
// still running free doesn't: it's no verdict that it stole anything.
//
// Nor does the browser you're using that was left running (classify.Verdict
// KeepRunning): it reads your real cookies and passwords all day, so the
// autopsy would announce a theft that is only your browser at work.
func wantsAutopsy(a *alerts.Alert, v classify.Verdict, frozen []uint32) bool {
	if a.Process == nil || v.DecoyOwner || v.Ignored || v.KeepRunning {
		return false
	}
	switch a.Kind {
	case alerts.KindRead, alerts.KindWrite, alerts.KindDelete, alerts.KindClipper, alerts.KindMiner, alerts.KindPassword, alerts.KindElevate, alerts.KindTest:
	default:
		return false
	}
	return v.Tier == config.TierCritical || len(frozen) > 0 || a.Test
}

// autopsy runs the autopsy of a's program and adds what it found to a. kill
// are processes to end (with what they started) once it's done: the
// configured response waited for the evidence.
func (e *Engine) autopsy(a *alerts.Alert, c autopsy.Case, kill ...uint32) {
	defer func() {
		if r := recover(); r != nil {
			e.Ops.Logf("PANIC in the autopsy of %s: %v", c.AlertID, r)
		}
		for _, k := range kill {
			if err := e.Ops.KillTree(k); err != nil {
				e.Ops.Logf("alert %s: ending pid %d after the autopsy: %v", c.AlertID, k, err)
			}
		}
	}()
	// What it ran, what it had loaded and who started it, while it's still
	// frozen (the list can't change then): after the alert is out, never
	// before.
	// Bounded (Engine.detailsWait, 10 s, plus a second's grace): a file the
	// program holds can't hold this up, or the kill. So a kill that waits
	// for the autopsy comes at most about 11 s later than it used to;
	// meanwhile the program stays frozen and held (Hold came before the
	// alert went out).
	more := !c.Test && e.afterAlert(a, c, true)
	if more {
		// Saved now, not after the autopsy (seconds later): "It's mine" on
		// an unsigned program trusts its fingerprint, and you may well say
		// so before the autopsy is done.
		e.saveCopy(a, "with what it ran and loaded")
	}
	res := e.Ops.Autopsy(c)
	if res == nil {
		return
	}
	e.mu.Lock()
	a.Autopsy = res
	cp := *a
	cp.Baits = append([]alerts.BaitHit(nil), a.Baits...)
	e.mu.Unlock()
	if err := e.Ops.SaveAlert(&cp); err != nil {
		e.Ops.Logf("save alert %s with its autopsy: %v", a.ID, err)
	}
	if res.Answer == alerts.AnswerRead && !c.Test {
		e.Ops.NotifyAutopsy(&cp)
	}
}

func hasString(list []string, x string) bool {
	for _, s := range list {
		if s == x {
			return true
		}
	}
	return false
}

func hasPID(pids []uint32, pid uint32) bool {
	for _, p := range pids {
		if p == pid {
			return true
		}
	}
	return false
}

// Checks that may take long while a program is held frozen (the genuine
// app's signature, the DLLs from a signed program's folder) take a worker
// for up to a minute: at most maxLongHolds at once; past that, the quick
// budget (sideLoadQuick) and no longer owner check. sideLoadLong is how
// long the DLLs may take otherwise.
const (
	maxLongHolds  = 4
	sideLoadQuick = 3 * time.Second
	sideLoadLong  = 30 * time.Second
)

// longHold takes one of the maxLongHolds (ok false: none free).
func (e *Engine) longHold() (done func(), ok bool) {
	if e.longHolds.Add(1) > maxLongHolds {
		e.longHolds.Add(-1)
		return nil, false
	}
	return func() { e.longHolds.Add(-1) }, true
}

// pendingHold records pids, frozen before their verdict (see
// config.State.Pending); the func it returns takes them off the record.
func (e *Engine) pendingHold(pids []uint32, image string) func() {
	recs := make([]config.FrozenProcess, 0, len(pids))
	for _, p := range pids {
		recs = append(recs, config.FrozenProcess{PID: p, CreateTime: e.Ops.CreateTime(p), Image: image, Since: time.Now()})
	}
	e.Ops.UpdateState(func(st *config.State) error {
		st.Pending = append(st.Pending, recs...)
		return nil
	})
	return func() {
		e.Ops.UpdateState(func(st *config.State) error {
			keep := st.Pending[:0]
			for _, f := range st.Pending {
				mine := false
				for _, r := range recs {
					mine = mine || (f.PID == r.PID && f.CreateTime == r.CreateTime)
				}
				if !mine {
					keep = append(keep, f)
				}
			}
			st.Pending = keep
			return nil
		})
	}
}

// ownerCheck is how long the signature of what may be the genuine app at
// home (its decoy's owner) is checked, while it's held frozen, when the
// usual check was too slow.
const ownerCheck = 30 * time.Second

// ownerSlow: image is where the genuine app the bait imitates installs, in
// a folder anyone can write to, and its signature couldn't be checked for
// reasons that say nothing about it (slow, busy): its place alone doesn't
// make it genuine.
func ownerSlow(cls *classify.Classifier, image string, ref classify.Bait, sig provenance.Result) bool {
	return image != "" && sig.NotItsDoing() && cls.UserWritable(image) && cls.OwnerCandidate(image, ref)
}

// partOfIt reports whether a process related to a critical reader (the
// program that started it, another copy of it) should be frozen with it: it
// would be critical itself if it had read the bait. A terminal you typed the
// command into is; Explorer, a signed launcher or anything elevated isn't.
func (e *Engine) partOfIt(cls *classify.Classifier, pid uint32, image string) bool {
	if image == "" || !e.touchable(pid, image) || !e.Ops.UserSession(pid) || e.Ops.IsSelf(image) {
		return false
	}
	// (An administrator's program isn't, unless it got its rights by a
	// way around the prompt: see tricked.)
	if e.Ops.Elevated(pid) && !e.trickedImage(cls, pid, image) {
		return false
	}
	sig := e.Ops.Verify(image)
	if sig.Unchecked == provenance.UncheckedSlow && !cls.UserWritable(image) {
		return false // (couldn't be checked in time, but where only administrators write: not frozen with it)
	}
	v := cls.Final(image, pid, classify.Bait{}, sig)
	return !v.Ignored && v.Tier == config.TierCritical
}

// goneButPartOfIt is partOfIt for a program up a critical reader's chain
// that has exited: judged by its file alone (by path: its PID may be
// someone else's by now), as it would be reading the bait itself. Your
// rules and Windows' own processes still count.
func (e *Engine) goneButPartOfIt(cls *classify.Classifier, image string) bool {
	if image == "" || !strings.ContainsAny(image, `\/`) || cls.ProtectedProcess(image) || e.Ops.IsSelf(image) {
		return false
	}
	sig := e.Ops.Verify(image)
	if sig.Unchecked == provenance.UncheckedSlow && !cls.UserWritable(image) {
		return false
	}
	v := cls.Final(image, 0, classify.Bait{}, sig)
	return !v.Ignored && v.Tier == config.TierCritical
}

// frozenBy is the alert a process is on record as frozen for ("" if none).
func (e *Engine) frozenBy(pid uint32, createTime int64) string {
	id := ""
	e.Ops.UpdateState(func(st *config.State) error {
		for _, f := range st.Frozen {
			if f.PID == pid && f.CreateTime == createTime {
				id = f.AlertID
			}
		}
		return errReadOnly
	})
	return id
}

// isFrozen reports whether pid is already on record as frozen (freezing it
// again would stack a second suspension).
func (e *Engine) isFrozen(pid uint32, createTime int64) bool {
	found := false
	e.Ops.UpdateState(func(st *config.State) error {
		for _, f := range st.Frozen {
			found = found || (f.PID == pid && f.CreateTime == createTime)
		}
		return nil
	})
	return found
}

// joinTeam records that pid read baitID and, when the programs that read
// baits lately went through sweepApps different apps' data between them (and
// there's more than one of them), returns those apps and programs. One program
// doing that alone is an ordinary sweep (see touch).
func (e *Engine) joinTeam(pid uint32, baitID, image string, now time.Time) (units []string, members []teamRead) {
	ct := e.Ops.CreateTime(pid)
	unit := sweepUnit(baitID)
	e.mu.Lock()
	defer e.mu.Unlock()
	keep := e.team[:0]
	known := false
	for _, r := range e.team {
		if now.Sub(r.at) < window {
			keep = append(keep, r)
			known = known || (r.pid == pid && r.unit == unit && (r.createTime == ct || ct == 0 || r.createTime == 0))
		}
	}
	e.team = keep
	if !known {
		e.team = append(e.team, teamRead{pid: pid, createTime: ct, unit: unit, image: image, at: now})
	}
	seenUnit, seenPID := map[string]bool{}, map[uint32]bool{}
	for _, r := range e.team {
		if !seenUnit[r.unit] {
			seenUnit[r.unit] = true
			units = append(units, r.unit)
		}
		if !seenPID[r.pid] {
			seenPID[r.pid] = true
			members = append(members, r)
		}
	}
	if len(units) < sweepApps || len(members) < 2 {
		return nil, nil
	}
	sort.Strings(units)
	return units, members
}

// teamVerdict is the critical verdict for a reader that's part of a sweep
// split over several programs.
func (e *Engine) teamVerdict(v classify.Verdict, units []string, programs int) classify.Verdict {
	names := e.unitNames(units)
	who := "Several programs"
	if programs > 1 {
		who = fmt.Sprintf("%d programs", programs)
	}
	why := fmt.Sprintf("%s together read the data of %d different apps within %d minutes (%s), this one among them: a stealer splitting its work up so that no single program looks like one",
		who, len(units), int(window.Minutes()), strings.Join(names, ", "))
	return classify.Verdict{Tier: config.TierCritical, Swept: units, Evasion: v.Evasion, Elevation: v.Elevation, Reasons: append([]string{why}, v.Reasons...)}
}

// filesUnit stands for all the plain-file baits together (passwords.txt on
// the Desktop, in Documents…).
const filesUnit = "files"

// sweepUnit is what a bait counts as in a sweep. Plain files in your folders
// all count as one: OneDrive, a backup or zipping up Documents legitimately
// reads them all. Each app's data (a browser, Discord, a wallet) counts on its
// own: nothing but a backup of AppData or a stealer goes through those.
func sweepUnit(baitID string) string {
	if s, ok := baits.ByID(baitID); ok && s.Kind == baits.KindFile {
		return filesUnit
	}
	return baitID
}

// touch records that pid opened baitID and returns every sweep unit (see
// sweepUnit) it opened within the window, this one included.
func (e *Engine) touch(pid uint32, baitID string, now time.Time) []string {
	ct := e.Ops.CreateTime(pid)
	e.mu.Lock()
	defer e.mu.Unlock()
	for p, sw := range e.touched {
		fresh := false
		for _, t := range sw.baits {
			fresh = fresh || now.Sub(t) < window
		}
		if !fresh {
			delete(e.touched, p)
		}
	}
	sw := e.touched[pid]
	// A different process that reuses the PID starts afresh. (ct is 0 once the
	// process has exited: its late audit events still count.)
	if sw == nil || (ct != 0 && sw.createTime != 0 && sw.createTime != ct) {
		sw = &sweep{createTime: ct, baits: map[string]time.Time{}}
		e.touched[pid] = sw
	}
	if sw.createTime == 0 {
		sw.createTime = ct
	}
	sw.baits[sweepUnit(baitID)] = now
	var ids []string
	for id, t := range sw.baits {
		if now.Sub(t) < window {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

// SweepSuspect returns which of pids (programs paused inside an open of path)
// would complete a sweep by opening it: the one that already read two other
// apps' data within the window. Instant freeze normally identifies the opener
// by letting the open go through and seeing who wakes, so a quick sweeper got
// the third app's data (and could even exit) before it was frozen. With a
// suspect known, it's decided while the open is still paused. 0 if none, or
// more than one.
func (e *Engine) SweepSuspect(path string, pids []uint32) uint32 {
	now := time.Now()
	e.mu.Lock()
	baitID, ok := e.index[paths.Key(path)]
	if !ok {
		e.mu.Unlock()
		return 0
	}
	unit := sweepUnit(baitID)
	var hit uint32
	var hitCT int64
	n := 0
	for _, pid := range pids {
		sw := e.touched[pid]
		if pid == e.SelfPID || sw == nil {
			continue
		}
		others := 0
		for u, t := range sw.baits {
			if u != unit && now.Sub(t) < window {
				others++
			}
		}
		if others+1 >= sweepApps {
			hit, hitCT = pid, sw.createTime
			n++
		}
	}
	e.mu.Unlock()
	if n != 1 {
		return 0
	}
	if ct := e.Ops.CreateTime(hit); ct != 0 && hitCT != 0 && ct != hitCT {
		return 0 // the PID was reused by another process
	}
	if !e.sweepable(hit) {
		return 0 // an admin tool or a service: its reads aren't a sweep
	}
	return hit
}

// sweepable: a sweep only counts for ordinary programs in a user session.
// Services and admin tools (backup, antivirus) are out of reach of a
// user-level stealer, and `aba test` is a test.
func (e *Engine) sweepable(pid uint32) bool {
	if tr := e.Ops.PendingTest(); tr != nil && tr.PID == pid {
		return false
	}
	if !e.userSession(pid) {
		return false
	}
	// Once it has exited its elevation can't be checked; it's judged by what it read.
	// (Administrator by a way around the prompt: no admin tool, see tricked.)
	return e.Ops.CreateTime(pid) == 0 || !e.Ops.Elevated(pid) || e.tricked(pid)
}

// liveAncestors are the processes that started pid, parent first, as long
// as each is still the process it was when the list was made: one that has
// exited since, its PID perhaps someone else's by now, ends the list (the
// classifier then knows less, never something about the wrong program).
func (e *Engine) liveAncestors(pid uint32) []procinfo.Ancestor {
	var out []procinfo.Ancestor
	for _, a := range e.Ops.Ancestors(pid) {
		if a.CreateTime != 0 && e.Ops.CreateTime(a.PID) != a.CreateTime {
			break
		}
		out = append(out, a)
	}
	return out
}

// ancestorDepth is how far up ancestors goes.
const ancestorDepth = 8 // as deep as Ops.Ancestors goes: a coding agent's chain (agents.go) can be that long

// ancestors are the processes that started pid, parent first: the running
// ones (liveAncestors), and where that list ends because one of them is
// gone, on from ABA's record of what started what (Ops.Lineage), those that
// have exited marked so. A fake app that starts a signed Java on its jar and
// closes (issue #101) is still named as the Java's launcher. The record is as
// careful as liveAncestors: where it can't be sure, the list ends.
func (e *Engine) ancestors(pid uint32) []procinfo.Ancestor {
	if pid == 0 {
		return nil // (a program judged by its file alone)
	}
	out := e.liveAncestors(pid)
	if len(out) > ancestorDepth {
		out = out[:ancestorDepth]
	}
	if len(out) == ancestorDepth {
		return e.withCommandLines(out)
	}
	from, ct := pid, e.Ops.CreateTime(pid)
	if n := len(out); n > 0 {
		from, ct = out[n-1].PID, out[n-1].CreateTime
	}
	if ct == 0 {
		return e.withCommandLines(out) // (not known which process it was)
	}
	for _, a := range e.Ops.Lineage(from, ct) {
		if len(out) == ancestorDepth {
			break
		}
		// Running still only if it's still the process the record saw
		// (its exit may not have reached the record yet).
		a.Exited = a.Exited || a.CreateTime == 0 || e.Ops.CreateTime(a.PID) != a.CreateTime
		out = append(out, a)
	}
	return e.withCommandLines(out)
}

// userSession reports whether pid is an ordinary user's program rather than
// a Windows service. While it runs, its session says so. A fast reader (or a
// stealer that grabs everything and quits) may be gone by the time the audit
// event arrives; then the account it read as, from that event, says so.
func (e *Engine) userSession(pid uint32) bool {
	if e.Ops.UserSession(pid) {
		return true
	}
	if e.Ops.CreateTime(pid) != 0 {
		return false // running, in session 0
	}
	e.mu.Lock()
	sid := e.sids[pid]
	e.mu.Unlock()
	return sid != "" && !procinfo.ServiceAccount(sid)
}

// sweepVerdict turns a verdict into a critical one: the reader went through
// several apps' data.
func (e *Engine) unitNames(units []string) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var names []string
	for _, id := range units {
		n := e.baitNames[id]
		switch {
		case id == filesUnit:
			n = "your password/recovery files"
		case n == "":
			n = id
		}
		names = append(names, n)
	}
	return names
}

// wreckFolders is how many different folders a program must rewrite baits in,
// within the window, to be stopped as ransomware whatever it is.
const wreckFolders = 2

// wreck records that pid opened the document bait at path to change it, and
// returns the folders it has done that in within the window. Only your
// documents count (the files in your Desktop, Documents and home folder):
// that's where ransomware goes, and nothing legitimate rewrites files it
// didn't make in one folder after another. An app's own data doesn't count:
// the app, a cleaner or a sync client rewrites that all the time. Deletes
// are only counted for a script host (see handle): you delete files in
// several folders in Explorer, and a sync client moves them, all the time.
func (e *Engine) wreck(pid uint32, baitID, path string, now time.Time) []string {
	if sweepUnit(baitID) != filesUnit {
		return nil
	}
	ct := e.Ops.CreateTime(pid)
	dir := strings.ToLower(filepath.Dir(path))
	e.mu.Lock()
	defer e.mu.Unlock()
	for p, sw := range e.wrecked {
		fresh := false
		for _, t := range sw.baits {
			fresh = fresh || now.Sub(t) < window
		}
		if !fresh {
			delete(e.wrecked, p)
		}
	}
	sw := e.wrecked[pid]
	if sw == nil || (ct != 0 && sw.createTime != 0 && sw.createTime != ct) {
		sw = &sweep{createTime: ct, baits: map[string]time.Time{}}
		e.wrecked[pid] = sw
	}
	if sw.createTime == 0 {
		sw.createTime = ct
	}
	sw.baits[dir] = now
	var dirs []string
	for d, t := range sw.baits {
		if now.Sub(t) < window {
			dirs = append(dirs, d)
		}
	}
	sort.Strings(dirs)
	return dirs
}

// wreckVerdict turns a verdict into a critical one: the program rewrote
// files of yours in several folders (access "write"), or a script deleted
// them there ("delete").
func (e *Engine) wreckVerdict(v classify.Verdict, dirs []string, access string) classify.Verdict {
	names := make([]string, len(dirs))
	for i, d := range dirs {
		names[i] = filepath.Base(d)
	}
	did, moral := "went to overwrite", "ransomware and wipers rewrite everything they find, real programs only change what you open in them"
	if access == "delete" {
		did, moral = "deleted", "a wiper, or ransomware removing what it has encrypted a copy of, goes through everything it finds"
	}
	why := fmt.Sprintf("it %s files of yours in %d different folders within %d minutes (%s): %s",
		did, len(dirs), int(window.Minutes()), strings.Join(names, ", "), moral)
	return classify.Verdict{Tier: config.TierCritical, Evasion: v.Elevation != "", Elevation: v.Elevation, Reasons: append([]string{why}, v.Reasons...)}
}

func (e *Engine) sweepVerdict(v classify.Verdict, swept []string) classify.Verdict {
	names := e.unitNames(swept)
	why := fmt.Sprintf("it read the data of %d different apps within %d minutes (%s): stealers sweep everything, real apps only touch their own",
		len(swept), int(window.Minutes()), strings.Join(names, ", "))
	return classify.Verdict{Tier: config.TierCritical, Swept: swept, Evasion: v.Elevation != "", Elevation: v.Elevation, Reasons: append([]string{why}, v.Reasons...)}
}

// repeatWindow is how long a no-action alert for the same program and bait
// stays quiet after its first notification.
const repeatWindow = 12 * time.Hour

func (e *Engine) repeat(image, baitID string, now time.Time) bool {
	key := strings.ToLower(image) + "|" + baitID
	e.mu.Lock()
	defer e.mu.Unlock()
	if last, ok := e.seen[key]; ok && now.Sub(last) < repeatWindow {
		return true
	}
	e.seen[key] = now
	return false
}

func (e *Engine) describe(a *alerts.Alert, v classify.Verdict) {
	exe := a.ExeName()
	what, threat := "read", "Possible stealer"
	switch a.Kind {
	case alerts.KindDelete:
		what, threat = "deleted", "Possible wiper or ransomware"
	case alerts.KindWrite:
		what, threat = "changed", "Possible ransomware"
	}
	if a.Instant {
		// Caught inside the open: what it asked to do, not what it did.
		switch a.Kind {
		case alerts.KindDelete:
			what = "went to delete"
		case alerts.KindWrite:
			what = "went to overwrite"
		default:
			what = "opened"
		}
	}
	switch {
	case a.Test && len(a.Baits) > 0 && a.Baits[0].Access == "swap":
		a.Title = "Test detection: " + exe + " was caught swapping a wallet address on the clipboard"
	case a.Kind == alerts.KindClipper:
		a.Title = "Clipper caught: " + exe + " swapped a wallet address on your clipboard"
	case a.Test && len(a.Baits) > 0 && a.Baits[0].Access == "mine":
		a.Title = "Test detection: " + exe + " was caught trying to mine at ABA's fake pool"
	case a.Kind == alerts.KindMiner:
		a.Title = "Crypto miner caught: " + exe + " tried to mine on your " + platform.PC
	case a.Kind == alerts.KindPassword:
		a.Title = passwordTitle(a, v)
	case len(a.Baits) > 0 && a.Baits[0].Access == AccessInjectHide:
		a.Title = "Stealer caught: " + exe + " hid what it wrote into Discord"
	case len(a.Baits) > 0 && a.Baits[0].Access == AccessInject:
		a.Title = "Stealer caught: " + exe + " changed Discord to steal your Discord login"
	case len(a.Baits) > 0 && a.Baits[0].Access == AccessInjectLoad:
		a.Title = exe + " changed Discord to load something ABA doesn't know"
	case len(a.Baits) > 0 && a.Baits[0].Access == "elevate" && v.Tier != config.TierCritical:
		a.Title = exe + " made itself the program your folders open in"
	case len(a.Baits) > 0 && a.Baits[0].Access == "elevate" && a.Baits[0].ID == MockFolderTrap:
		a.Title = "Admin prompt trick caught: " + exe + " tried to make a look-alike Windows folder"
	case len(a.Baits) > 0 && a.Baits[0].Access == "elevate":
		a.Title = "Admin prompt trick caught: " + exe + " went to run a program as administrator without asking you"
	case a.Test && a.Instant:
		a.Title = "Test detection: " + exe + " was frozen the moment it opened a bait"
	case a.Test:
		a.Title = "Test detection: " + exe + " read a bait"
	case v.DecoyOwner && v.Host:
		a.Title = alerts.BrowserName(exe) + " made a fake profile's folder its own: ABA moved the fake profile"
	case v.DecoyOwner:
		a.Title = exe + " is installed: retiring its decoy"
	case v.KeepRunning:
		a.Title = "Something inside your " + alerts.BrowserName(exe) + " " + what + " a bait"
		if a.Did(config.ActionBlockProgram) {
			a.Title += ": its internet is cut"
		}
	case v.Host && v.Tier == config.TierCritical:
		// (The browser itself is named by what gave it away: see handle.)
		a.Title = threat + " inside " + alerts.BrowserName(exe) + ": a copy of it " + what + " your bait"
		if a.Process != nil && a.Process.Exited {
			a.Title = threat + " inside " + alerts.BrowserName(exe) + ": a copy of it that exited at once " + what + " your bait"
		}
	case v.Tier == config.TierCritical:
		a.Title = threat + ": " + exe + " " + what + " your bait"
	case v.Tier == config.TierWarn:
		a.Title = exe + " " + what + " a bait"
	default:
		a.Title = exe + " " + what + " a bait (looks legitimate)"
	}
	if len(v.Reasons) > 0 {
		a.Summary = v.Reasons[0]
	}
	if a.Instant {
		a.Summary = "Caught the moment it opened the bait (instant freeze). " + a.Summary
	}
}

// ClipboardBait is the bait ID of the fake wallet address ABA puts on the
// clipboard (package clipbait). It's not a file, so it's never in the index.
const ClipboardBait = "clipboard"

const clipboardBaitName = "Clipboard (a fake wallet address)"

// swapVerdict: a program replaced ABA's fake wallet address with another
// address. Nothing legitimate does that, whatever it is and whoever signed
// it, so it's critical; no rule makes it otherwise.
func swapVerdict(sw *detect.Swap) classify.Verdict {
	why := "it replaced the wallet address ABA put on the clipboard with a different one: that's a clipper, malware that makes whatever you paste into your wallet send the money to the attacker"
	if sw.Replacement == "" {
		why = "it wiped the wallet address ABA put on the clipboard the moment it appeared, and did it again each time: a clipper that tried to swap in its own address"
	}
	reasons := []string{why}
	if sw.How != "" {
		reasons = append(reasons, "how ABA knows it was this program: "+sw.How)
	}
	if sw.Replacement != "" {
		reasons = append(reasons, "the address it swapped in (the attacker's): "+sw.Replacement)
	}
	if sw.Keyed {
		reasons = append(reasons, "the bait address: "+sw.Bait+" (a real one, whose key ABA holds: anything sent to it isn't lost, see `aba clipboard key`)")
	} else {
		reasons = append(reasons, "the bait address: "+sw.Bait+" (invalid on purpose: no wallet accepts it)")
	}
	return classify.Verdict{Tier: config.TierCritical, Reasons: reasons}
}

// MinerTrap is the bait ID of the miner trap's fake mining pool (package
// minertrap). Like the clipboard bait, it's not a file.
const MinerTrap = "miners"

const MinerTrapName = "Mining pool (ABA's fake one on this " + platform.PC + ")"

// MinePlace is the pool a miner wanted, for the alert: "pool.example.org:443".
func MinePlace(m *detect.Mine) string {
	if m == nil {
		return "a mining pool"
	}
	if m.Pool == "" {
		if m.Port != 0 {
			return "a mining pool (port " + strconv.Itoa(m.Port) + ")"
		}
		return "a mining pool"
	}
	if m.Port != 0 {
		return m.Pool + ":" + strconv.Itoa(m.Port)
	}
	return m.Pool
}

// mineVerdict: a program logged in to mine at the fake pool the miner trap
// runs on this PC. Only a miner does that, so it's critical, whatever the
// program is and whoever signed it; no rule makes it otherwise. (Someone who
// mines on purpose is told how to turn the trap off.)
func mineVerdict(m *detect.Mine, image string, system bool) classify.Verdict {
	if m == nil {
		m = &detect.Mine{}
	}
	pool := "a mining pool"
	if m.Pool != "" {
		pool = "a mining pool (" + m.Pool + ")"
	}
	reasons := []string{"it tried to mine cryptocurrency on this " + platform.PC + ": it connected to " + pool +
		", which ABA's miner trap points at a fake one on this " + platform.PC + ", and logged in to mine. Hidden miners use your " + platform.PC + " to make money for someone else"}
	if system && image != "" {
		name := filepath.Base(image)
		os := platform.OSName()
		own := os + "'s"
		if strings.HasSuffix(os, "s") {
			own = os + "'"
		}
		reasons = append(reasons, name+" is part of "+os+", and "+own+" own programs never mine: something is running a miner inside it (malware does that to hide)")
	}
	if m.Wallet != "" {
		reasons = append(reasons, "the wallet it mines for: "+m.Wallet)
	}
	if m.Agent != "" {
		reasons = append(reasons, "the miner says it is: "+m.Agent)
	}
	if m.Pass != "" && m.Pass != "x" {
		reasons = append(reasons, "the password it gave the pool: "+m.Pass)
	}
	switch {
	case m.Pool != "" && m.PoolSure:
		reasons = append(reasons, fmt.Sprintf("the pool it asked for: %s (port %d%s)", m.Pool, m.Port, map[bool]string{true: ", encrypted"}[m.TLS]))
	case m.Pool != "":
		reasons = append(reasons, fmt.Sprintf("the pool it most likely wanted: %s, looked up just before (port %d)", m.Pool, m.Port))
	}
	reasons = append(reasons, "whatever started it may still be on this "+platform.PC+" and start it again: run a full antivirus scan")
	reasons = append(reasons, "nothing reached the real pool, and ABA sent nothing anywhere: the pool it reached is ABA's fake one, on this "+platform.PC)
	if m.Wallet != "" {
		reasons = append(reasons, "you can report the wallet to the pool: pools block wallets that malware mines for")
	}
	reasons = append(reasons, "mining on purpose? Then this is your own miner, caught by ABA's miner trap: turn the trap off with `aba miners off`, then let the program go (answer this alert \"It's mine\", or `aba resume` with its number)")
	return classify.Verdict{Tier: config.TierCritical, Reasons: reasons}
}

// keepGoing is the response acts for verdict v, less everything that would
// stop the program or cut it off when v says never to (a coding agent at
// work, classify.Verdict NoStop): at any protection level, Strict and your
// own included, it's only noted or told.
func keepGoing(acts []config.Action, v classify.Verdict) []config.Action {
	if !v.NoStop {
		return acts
	}
	return without(acts, config.ActionFreeze, config.ActionKill, config.ActionBlockProgram, config.ActionIsolate, config.ActionDisableAdapters)
}

// without is acts minus drop.
func without(acts []config.Action, drop ...config.Action) []config.Action {
	var out []config.Action
	for _, a := range acts {
		if !config.Has(drop, a) {
			out = append(out, a)
		}
	}
	return out
}

func appendUnique(xs []string, add ...string) []string {
	for _, a := range add {
		found := false
		for _, x := range xs {
			found = found || strings.EqualFold(x, a)
		}
		if !found {
			xs = append(xs, a)
		}
	}
	return xs
}

// ownDeleteKeep is how long a bait deleted by its own person stays on
// record as that (see OwnDeleted): longer than the health check takes to
// come round and put it back. ownDeleteAlone is how long it must be the only
// one: someone deleting several baits is told, whoever it is.
const (
	ownDeleteKeep  = time.Hour
	ownDeleteAlone = 10 * time.Minute
)

// ownDelete reports whether a delete of a bait is the person whose bait it
// is, tidying their own folders: Windows' own Explorer (signed, where only
// administrators can change it), the same process that did it (not a
// program that got its process ID since), running as the bait's owner,
// judged as looking legitimate, with no trick, and the only bait deleted
// that way lately. The owner's choice (2026-11-29): such a bait is put back
// quietly, with no phone alert. Anything else deleting a bait is alerted as
// before.
//
// That isn't the whole of it: a program running as the person can have
// Explorer do things for it (its shell automation), so the health check
// still looks where the file went before it says nothing (see the service's
// movedAway: only gone for good, or in the Recycle Bin, is quiet), a read of
// the moved file still counts as a bait read (the service keeps its file ID),
// and such a read takes the quiet back (see handle).
//
// Windows only: Linux can't tell a file manager doing what its person asked
// from one doing what a program asked it over D-Bus, and macOS reports
// Finder's work as the program's that asked for it.
func (e *Engine) ownDelete(cfg *config.Config, cls *classify.Classifier, oa *detect.Access, baitID, image string, sig provenance.Result, v classify.Verdict) bool {
	if runtime.GOOS != "windows" || cfg == nil || cls == nil || oa.UserID == "" {
		return false
	}
	e.mu.Lock()
	owner := e.baitOwners[baitID]
	e.mu.Unlock()
	if owner == "" {
		owner = cfg.User.SID
	}
	if owner == "" || !strings.EqualFold(oa.UserID, owner) {
		return false
	}
	if v.Tier == config.TierCritical || v.Evasion || len(v.Swept) > 0 || !cls.FileManager(image) || !sig.Valid {
		return false
	}
	// The process now behind that ID started before the delete: the one
	// that did it (else the ID was reused: whoever has it now didn't).
	if ct := e.Ops.CreateTime(oa.PID); ct == 0 || (!oa.Time.IsZero() && fileTime(ct).After(oa.Time.Add(time.Second))) {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for id, d := range e.ownDeletes {
		if id != baitID && time.Since(d.at) < ownDeleteAlone {
			// A second one: none of them is put back quietly.
			e.forgetOwnDeletes()
			return false
		}
	}
	return true
}

// ownDel is a bait deleted by its own person (see ownDelete). used: no
// longer to be put back quietly (taken by the health check, or its moved
// copy was used); it still counts against a second one for a while.
type ownDel struct {
	at   time.Time
	used bool
}

// forgetOwnDeletes takes the quiet back from every recent own delete
// (e.mu is held).
func (e *Engine) forgetOwnDeletes() {
	for id, d := range e.ownDeletes {
		d.used = true
		e.ownDeletes[id] = d
	}
}

// fileTime is a Windows FILETIME (100 ns since 1601) as a time.
func fileTime(ft int64) time.Time {
	const epochDiff = 116444736000000000 // 1601 -> 1970, in 100 ns
	if ft < epochDiff {
		return time.Time{} // (not a FILETIME: tests give 1)
	}
	return time.Unix(0, (ft-epochDiff)*100)
}

func (e *Engine) noteOwnDelete(id string) {
	e.mu.Lock()
	e.ownDeletes[id] = ownDel{at: time.Now()}
	e.mu.Unlock()
}

// OwnDeleted reports (and forgets) whether bait id was deleted by its own
// person in Explorer within the last hour, alone, and nothing has used a
// moved copy of it since (see ownDelete): the health check may then put it
// back without an alert, once it has checked where the file went.
func (e *Engine) OwnDeleted(id string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for k, d := range e.ownDeletes {
		if time.Since(d.at) > ownDeleteKeep {
			delete(e.ownDeletes, k)
		}
	}
	d, ok := e.ownDeletes[id]
	if !ok || d.used {
		return false
	}
	d.used = true
	e.ownDeletes[id] = d
	return true
}

// SystemAlert raises an alert not tied to a reader (tamper, missing bait, retirement).
func (e *Engine) SystemAlert(kind string, tier config.Tier, title, summary string, hits []alerts.BaitHit) *alerts.Alert {
	return e.SystemAlertReport(kind, tier, title, summary, hits, nil)
}

// SystemAlertReport is SystemAlert with a report (ap, nil: none) that's
// part of the alert from the start: saved and told with it.
func (e *Engine) SystemAlertReport(kind string, tier config.Tier, title, summary string, hits []alerts.BaitHit, ap *alerts.Autopsy) *alerts.Alert {
	now := time.Now()
	a := &alerts.Alert{ID: alerts.NewID(now), Time: now, Kind: kind, Tier: tier, Title: title, Summary: summary,
		Baits: hits, Status: "open", Verdict: classify.Verdict{Tier: tier, Reasons: []string{summary}}, Autopsy: ap}
	e.Ops.SaveAlert(a)
	e.tell(a)
	return a
}

// injectedNow reports whether pid runs code that isn't from any file on disk.
func injectedNow(ops Ops, pid uint32) bool {
	_, found := ops.InjectedCode(pid)
	return found
}

// ProcessDetails is the default Forensics implementation.
func ProcessDetails(pid uint32, p *alerts.Process) {
	if !procinfo.Alive(pid, 0) {
		p.Exited = true
	}
	p.CommandLine, _ = procinfo.CommandLine(pid)
	p.Dir = procinfo.WorkingDir(pid)
	if p.CommandLine != "" && hosted.Host(p.Image) {
		sid, _ := procinfo.UserID(pid)
		// From the command line alone: no file is looked at before the alert
		// is out (see Engine.afterAlert).
		cwd := procinfo.CurrentDir(pid)
		if t := hosted.Machine(p.Image, p.CommandLine, cwd, sid, false); t != nil {
			p.Hosted = toHosted(t)
			p.Hosted.Cwd, p.Hosted.UserSID = cwd, sid
		}
	}
	if snap, err := procinfo.Snapshot(); err == nil {
		p.Parents = procinfo.ParentChain(snap, pid, 4)
		p.TreePIDs = procinfo.Tree(snap, pid)
	}
	pids := p.TreePIDs
	if len(pids) == 0 {
		pids = []uint32{pid}
	}
	p.Connections, _ = procinfo.Connections(pids)
	// Its fingerprint and download mark are read once the alert is out
	// (Engine.afterAlert): its file is its own choice, and it could hold
	// it (an oplock), pad it to gigabytes or put a link in its way.
}

// originCandidates are the files whose download mark says where this came
// from, before the alert: the program itself, then what started it (a
// downloaded installer that unpacked the stealer into Temp), files Windows
// named. The script a runtime runs comes from its command line, which the
// program chose: that one's mark is read after the alert, safely (see
// droppedScript and Engine.look).
func originCandidates(p *alerts.Process) []string {
	files := []string{p.Image}
	for _, par := range p.Parents {
		if !par.Exited && par.Image != "" {
			files = append(files, par.Image)
		}
	}
	return files
}

// droppedScript is the script a script host or runtime runs from a folder
// downloads land in ("" none), as its command line names it.
func droppedScript(p *alerts.Process) string {
	if p == nil || !classify.ScriptHost(p.Image) {
		return ""
	}
	s, _ := classify.DroppedScript(p.CommandLine)
	return s
}
