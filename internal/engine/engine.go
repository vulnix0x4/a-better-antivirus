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
	"errors"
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
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/caught"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/hosted"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
	"github.com/vulnix0x4/a-better-antivirus/internal/trusted"
	"github.com/vulnix0x4/a-better-antivirus/internal/untrusted"
)

// RunningCoder, where Ops has it (macOS, Windows), says who made the code a
// running process runs, image being its name: the system's own account of
// it, never only the file now at that name (which can be another one).
// file checks the file at image. Without it, the file at image is all
// there is (Linux: its name already is the running file's, see procinfo).
type RunningCoder interface {
	RunningCode(pid uint32, image string, file func() provenance.Result) provenance.Result
}

// verifyRunning is who made what pid runs (image its name): see
// RunningCoder.
func (e *Engine) verifyRunning(pid uint32, image string) provenance.Result {
	return e.runningSig(pid, image, func() provenance.Result { return e.Ops.Verify(image) })
}

// ancestorSig is who made what a process up a chain runs (by its file, if
// it has exited).
func (e *Engine) ancestorSig(a procinfo.Ancestor) provenance.Result {
	if a.Exited {
		return e.Ops.Verify(a.Image)
	}
	return e.verifyLive(a.PID, a.CreateTime, a.Image)
}

// verifyLive is verifyRunning for pid if it is still the process that
// started at ct (0: not known), else the file at image (it has exited: its
// number may be someone else's).
func (e *Engine) verifyLive(pid uint32, ct int64, image string) provenance.Result {
	if pid == 0 || (ct != 0 && e.Ops.CreateTime(pid) != ct) {
		return e.Ops.Verify(image)
	}
	return e.verifyRunning(pid, image)
}

// runningSig is verifyRunning with file the check of the file at image.
func (e *Engine) runningSig(pid uint32, image string, file func() provenance.Result) provenance.Result {
	if rc, ok := e.Ops.(RunningCoder); ok && pid != 0 && image != "" {
		return rc.RunningCode(pid, image, file)
	}
	return file()
}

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
	// CutProcesses cuts the internet of these processes only, for a catch
	// of a program the whole computer shares (sharedProgram). false: the
	// system has no way to beyond freezing them (see netguard).
	CutProcesses(pids []uint32) (bool, error)
	Isolate() error
	DisableAdapters() ([]string, error)
	SaveAlert(a *alerts.Alert) error
	UpdateState(fn func(*config.State) error) error
	NotifyDesktop(a *alerts.Alert)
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
	// StartOf is when the process pid that was running at at started (a
	// FILETIME), and its program, as ABA's record of process starts saw it
	// (netrec.Record.StartOf): for a reader that has exited before ABA
	// looked. 0 where the record can't say for sure.
	StartOf(pid uint32, at time.Time) (createTime int64, image string)
	// RecordedCommandLine is the command line ABA's record of process
	// starts kept for the process pid created at createTime: a script
	// host's, so one that has exited is still judged by its script. ""
	// where the record has none.
	RecordedCommandLine(pid uint32, createTime int64) string
	// Siblings are the running processes pid's parent started around the
	// same time as pid, when that parent has exited (procinfo.Siblings).
	Siblings(pid uint32) []procinfo.Ancestor
	// SuspendMore freezes root and what it started, leaving out already.
	SuspendMore(root uint32, already []uint32) []uint32
	// RunningImage lists the processes running the executable at path.
	RunningImage(path string) []uint32
	ClearTest()
	Logf(format string, args ...any)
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
	// Offspring lists what the process pid created at createTime started,
	// and what those started, as ABA's record of process starts saw it,
	// whoever their parent is now (netrec.Record.Offspring): parents
	// first, at most DetachedDepth generations and DetachedMax processes.
	// A running one carries its live CreateTime, checked against the
	// record's start (never a PID used again since). Nil where there's no
	// record (Windows: the flight recorder is off).
	Offspring(pid uint32, createTime int64) []Offspring
}

// TestRequest marks a reader process started by `aba test`.
type TestRequest struct {
	Created  int64     `json:"created,omitempty"`
	Target   string    `json:"target,omitempty"`
	Reserved time.Time `json:"reserved,omitzero"`
	// Only the service can supply the automatic result channel or the
	// callback for a manual check that detected the reader without a freeze.
	Result    chan<- string `json:"-"`
	OnFailure func()        `json:"-"`

	PID   uint32    `json:"pid"`
	Nonce string    `json:"nonce"`
	Since time.Time `json:"since"`
}

// Engine is safe for concurrent use.
type Engine struct {
	Ops     Ops
	SelfPID uint32
	own     ownBook   // the programs the service started and registered (own.go)
	trustRd trustBook // macOS: the trust-settings chain the session monitor started (trustread.go)
	// budget: the baits and real stores each lineage read today (budget.go).
	budget budgetBook
	// remote: who's connected from outside now (remotecut.go).
	remote remoteWatch
	// seenR: copy tools seen opening a bait while they ran (backup.go).
	seenR seenReaders
	destV verifiedDests // (backup.go)
	// lookAhead: the ancestry looks an instant decision started ahead of its
	// verdict that may still be running (see decideInstant).
	lookAhead sync.WaitGroup
	// Touched, when set, counts every bait touch that isn't a test or ABA
	// itself: quiet (a program ABA trusts or that looked legitimate,
	// nothing done) or one that made an alert or added to one. Package
	// activity keeps the counts (the app's 30-day chart).
	Touched   func(at time.Time, quiet bool)
	touchSeen map[string]bool // (touchCount; under mu)
	// Trusted, when set, is told about each such quiet touch that never
	// becomes an alert because ABA trusts the program outright (the
	// system's own scanner, your rule, the genuine app in its decoy…): the
	// program, why (a trusted.Why* word), the words behind it and the
	// bait's ID. Package trusted keeps it, so History can say who it was.
	// Called on the path of every bait read: it must not block or write.
	Trusted func(at time.Time, image, why, detail, baitID string)
	// Armed and TaskBorn are what the service knows about ways around the
	// administrator prompt (see classify.Classifier's fields of the same
	// names): who wrote to a hijack point lately, and which scheduled
	// tasks a stealer made. Set before Configure; nil: not known.
	Armed    func(id string) string
	TaskBorn func(image, cmdline string) (string, bool)
	// OnHiddenDesktop, when set (Windows, with the hidden-desktop trap),
	// reports whether pid runs in a person's session on desktop, one of
	// their screen's desktops they can't see (never the one they see).
	// It's what lets the trap freeze a hidden Explorer (see
	// deskTouchable). Set before the watch starts; nil: never.
	OnHiddenDesktop func(pid uint32, desktop string) bool
	// UntrustedMarked, when set, is the service's record of processes
	// something from an untrusted folder started (classify's Marked). Set
	// before Configure.
	UntrustedMarked func(pid uint32) (folder, from string, ok bool)

	longHolds atomic.Int32         // long checks while held frozen (longHold)
	realOn    atomic.Bool          // "Protect my real data" is on, at either level (RealGuardOn)
	realSeen  map[realKey]struct{} // processes whose reads of a real store were looked at (see realread.go; under mu)
	// realBusy: a process's real read being judged now: the next waits
	// its turn (see realTurn; under mu).
	realBusy map[uint32]chan struct{}
	// realSpread: the apps each program nobody vouches for read the real
	// secrets of lately (the standard level's rule; see realread.go; under mu).
	realSpread map[string][]realReadAt
	realArmed  map[string]realArm // (see realSpreads)
	// readers of your data that had ended unnamed, by PID (see nameless)
	namelessReads map[uint32]*namelessReads
	knownBad      knownBad

	mu            sync.Mutex
	cfg           *config.Config
	classifier    *classify.Classifier
	accountRules  map[string]*classify.Classifier
	ownerKeys     map[string]string
	index         map[string]string // lower path -> bait id
	baitNames     map[string]string
	incidents     map[uint32]*incident
	claimed       map[uint32]pidMark               // PIDs the instant path is handling
	seen          map[string]time.Time             // program|bait -> last notification, for alerts with no action
	touched       map[uint32]*sweep                // baits each process opened recently
	wrecked       map[uint32]*sweep                // folders each process rewrote document baits in recently
	sids          map[uint32]string                // account a process read baits as (detect.Access.UserID), as the watcher reported it
	pending       map[uint32]chan struct{}         // instant decisions in progress
	later         map[uint32][]alerts.BaitHit      // what a program caught in its open went on to do, until its alert is on record
	eventFrozen   map[uint32]pidMark               // processes the event-log path froze
	marks         map[uint32]mark                  // processes seen using a trick to dodge detection
	degraded      []degradedSpan                   // when the instant guards let opens go unjudged (NoteGuardsDegraded)
	floods        map[uint32]mark                  // processes seen opening baits by the dozen at once (NoteFlood)
	retiring      map[string]retiringMark          // decoys being retired, and the genuine app they're retired for (retiring.go)
	addOnTold     map[string]time.Time             // an add-on host's look last put in the history, by lineage and secret (addonlook.go)
	team          []teamRead                       // recent bait reads by anyone, for sweeps split over several processes
	agentSearches map[twiceKey]*agentSearchSession // coding agents' own searches that reached a trap file (agentsearch.go)
	agentDone     map[agentReader]agentDone        // what the instant path did about an agent search's open (agentsearch.go)
	ownDeletes    map[string]ownDel                // bait ID -> when its person deleted it themselves (see ownDelete)
	innerDeletes  map[string]time.Time             // inner bait ID -> when the app it lives in deleted it (see inner.go)
	saves         saveOrder                        // copies of an alert saved from several goroutines: never an older one last (see saveorder.go)
	baitUsers     map[string]config.UserInfo       // by owner SID
	byAccount     map[string]config.UserInfo       // for real stores without a bait record
	multi         bool
	baitOwners    map[string]string // bait ID -> whose it is (config.BaitState.Owner; "" for the protected person)

	hosts     map[uint32]hostSeen  // browser facts gathered per opener, before anything was frozen (see host.go)
	hostLocks map[string]*hostLock // one decision at a time per browser instance
	roots     map[uint32][]uint32  // what the instant path is to freeze for an opener it decided on (see InstantRoots)
	adoptWait time.Duration        // how long to give a browser that may be taking a fake profile as its own (see host.go)
	// detailsWait bounds looking at what a caught program ran and loaded
	// (afterAlert), stepWait each file looked at: a file it holds can
	// only cost that much, never the background check or the kill after it.
	detailsWait, stepWait time.Duration
	takeWait              time.Duration        // the same, when it went to delete or overwrite the fake's files
	snapWait              time.Duration        // how long to wait for a browser's update-snapshot copy (see snapshot.go)
	snapUsed              map[string]time.Time // update-snapshot copies that have explained a read, and when (under mu)

	// QuietRead (optional, set once before use): a bait was read by a
	// program ABA ignores (Spotlight, Quick Look, iCloud, Time Machine, a
	// scanner, a rule of yours). The service's backup tripwire then doesn't
	// make that bait sensitive again soon (round 5: a re-arm right after
	// such a read is a free "is this a bait" probe, and an index or sync
	// loop).
	QuietRead func(path string)

	blindSeen   map[string]time.Time     // recent protection changes, by key (see blind.go; under mu)
	blindCases  map[string]*blindCase    // its alerts that a program's next changes join (under mu)
	blindUndone map[string]time.Time     // changes it put back, by key, and when (see blind.go; under mu)
	floodLetOff map[string]letOff        // floods only told about lately, by key (floodblind.go; under mu)
	deskCases   map[string]*deskCase     // hidden-desktop alerts that what's put there next joins (see desk.go; under mu)
	honeyZones  []*honeyZone             // the honey domains and the decoys naming them (see honey.go; under mu)
	honeyPaths  map[string]string        // a file of each of those decoys, by bait ID (under mu)
	honeySeen   map[string]time.Time     // honey lookups weighed lately (under bareMu)
	honeyDoms   atomic.Pointer[[]string] // the honey domains with a decoy naming them planted

	// The second strike (see strike.go): programs only warned about for a
	// bait lately (under mu), whether there are any, and who to tell when
	// that changes (the service's network watch; set before Configure).
	strikes  map[strikeKey]*firstStrike
	striking atomic.Bool
	// scannerLive: a run has read under your scanner's pass (scannerpass.go)
	scannerLive   atomic.Bool
	OnStrikeWatch func(on bool)
	bareMu        sync.Mutex
	bareSeen      map[uint32]time.Time // (see bareOnce)

	// gone: readers that had exited, as read off them while they were
	// still there (see readergone.go; under mu).
	gone map[uint32]goneNote

	// answered: the runs you answered an alert about (It's mine, Let it
	// run), from config.State.LetRun (see answered.go; under mu), and
	// whether they were read yet. LoadAlert reads a saved alert (the
	// service's alerts.Load; nil: only those in memory are known).
	answered     map[strikeKey]*answer
	answerLoaded bool
	// scannerRuns: runs under the pass of your scanner, or whose pass
	// ended (scannerpass.go; under mu).
	scannerRuns map[strikeKey]*scannerRun
	// scannerJudge: runs whose pass ended, their reads still to be judged
	// (judgeScannerRuns; under mu).
	scannerJudge []strikeKey
	LoadAlert    func(id string) (*alerts.Alert, error)
	// A word of a process's reads being handled, per process (see
	// alertmaking.go).
	makingMu sync.Mutex
	making   map[procKey]chan struct{}
	// scanWarm: your scanners' signatures, checked ahead (scannerwarm.go),
	// when WarmScanners is set (the service sets it, before Configure).
	scanWarm     scannerWarm
	WarmScanners bool
	// envLimited: ABA can't read every program's environment here (see
	// SetEnvironLimited).
	envLimited atomic.Bool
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
	// The program it is, and the first process of that program up the
	// chain that started it (itself if none): the processes of one
	// program, a browser's or a chat app's, are weighed together for the
	// sweep of kinds (see kindSweep). Each set the first time it's needed
	// (the program when any sweep of kinds is weighed; the first process
	// only for one of the same program).
	image  string
	imaged bool
	root   uint32
	rooted bool
}

// sweepApps distinct baits within window make a sweep.
const sweepApps = 3

// kindWindow is how close together a program's reads of two unrelated
// kinds of secrets (a browser's passwords, then a wallet, a chat app's
// login) must be to make a sweep of kinds (see kindSweep). Stealers go
// through everything they know in seconds: the real ones in ABA's test took
// well under a second from their first bait to the next, and even on a PC
// several times slower than a normal one that stays a few seconds. A
// minute leaves plenty of room for a slow PC or a stealer that takes its
// time, while a person opening a couple of files by hand, one after the
// other, a few minutes apart, isn't taken for one. (The sweep of apps,
// three of them, keeps its own two minutes.)
const kindWindow = 60 * time.Second

type incident struct {
	alert      *alerts.Alert
	createTime int64
	last       time.Time
	// Silent checks accept only duplicates of the original registered read.
	verification *TestRequest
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

// incidentOf is the incident on record for pid, unless it's another
// process's than the one that started at ct (0: not known), whose number
// pid was before. e.mu is held.
func (e *Engine) incidentOf(pid uint32, ct int64) *incident {
	inc := e.incidents[pid]
	if inc != nil && inc.createTime != 0 && ct != 0 && inc.createTime != ct {
		return nil
	}
	return inc
}

func quietly(a *alerts.Alert, v classify.Verdict) bool {
	devLook := v.Tier == config.TierWarn && v.Budget == nil && v.RealData != nil && (v.RealData.Dev != "" || (v.RealData.Look && v.RealData.AddOn != "")) && len(v.RealData.Also) == 0 // (or the add-on host's one look: addonlook.go)
	return !a.Test && a.Kind == alerts.KindRead && (v.Tier == config.TierInfo || devLook) && len(a.Actions) == 0 &&
		!v.DecoyOwner && !v.Host && !v.Evasion && len(v.Swept) == 0 && !v.Ignored
}

func (e *Engine) tell(a *alerts.Alert) {
	e.Ops.NotifyDesktop(a)
}

// aggregation window: further bait hits by the same process join one alert.
const window = 2 * time.Minute

func New(ops Ops, selfPID uint32) *Engine {
	return &Engine{Ops: ops, SelfPID: selfPID, incidents: map[uint32]*incident{}, claimed: map[uint32]pidMark{},
		seen: map[string]time.Time{}, touched: map[uint32]*sweep{}, wrecked: map[uint32]*sweep{}, sids: map[uint32]string{},
		pending: map[uint32]chan struct{}{}, later: map[uint32][]alerts.BaitHit{}, eventFrozen: map[uint32]pidMark{}, marks: map[uint32]mark{}, floods: map[uint32]mark{},
		hosts: map[uint32]hostSeen{}, hostLocks: map[string]*hostLock{}, roots: map[uint32][]uint32{}, adoptWait: adoptWait, takeWait: takeWait,
		detailsWait: detailsWait, stepWait: stepWait, snapWait: snapshotWait,
		ownDeletes: map[string]ownDel{}, innerDeletes: map[string]time.Time{}}
}

// Configure (re)loads config and the bait index.
func (e *Engine) Configure(cfg *config.Config, st *config.State) {
	e.warmScanners(cfg) // (scannerwarm.go)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cfg = cfg
	e.realOn.Store(cfg.RealDataLevel() != config.RealDataOff)
	if st != nil {
		e.budget.setAlways(st.BudgetAlways) // (Always allow, as on record now: one taken back is gone)
	}
	classify.TrustAgents(!cfg.NoAgentTrust)
	e.classifier = &classify.Classifier{Env: classify.DefaultEnv(), Ignore: cfg.Ignore,
		Hash: e.Ops.Hash, CommandLine: e.Ops.CommandLine, UserSession: e.userSession, StarterOf: e.starterOf,
		StarterCmdOf: e.starterCmdOf, SentHosts: e.sentHosts, DestNow: e.destNow(), StartOf: e.Ops.CreateTime, ScriptOf: e.scriptOf,
		Ancestors: e.ancestors, StartsUnchecked: e.startsUnchecked, Verify: e.Ops.Verify, Environ: func(p uint32) []string { return procEnviron(p) }, CodeFiles: func(p uint32) ([]string, error) { return procCodeFiles(p) }, CodeMaps: func(p uint32) ([]procinfo.Mapped, error) { return procCodeMaps(p) }, Product: provenance.ProductName,
		Elevated: e.elevatedNow, Armed: e.Armed, TaskBorn: e.TaskBorn, Downloaded: e.downloaded, Born: func(p string) time.Time { return bornOf(p) }, Blocklist: cfg.ActiveBlocklist(time.Now())}
	e.classifier.Known, e.classifier.Registered, e.classifier.Siblings = e.installedProbes(cfg)
	if si, ok := e.Ops.(shellInputs); ok {
		e.classifier.ShellInput = si.ShellInput
	}
	if len(cfg.Untrusted) > 0 {
		e.classifier.Untrusted = untrusted.NewMatcher(cfg.Untrusted)
		e.classifier.Marked = func(pid uint32) (string, string, bool) {
			if f := e.UntrustedMarked; f != nil {
				return f(pid)
			}
			return "", "", false
		}
	}
	e.index = baits.Index(st)
	e.configureHoney(cfg, st)
	e.baitUsers = st.BaitOwners
	e.multi = len(st.Accounts) > 1
	e.byAccount = map[string]config.UserInfo{}
	e.ownerKeys = map[string]string{}
	for sid, u := range st.BaitOwners {
		if sid != "" && u.SID == sid {
			key := config.AccountID(sid)
			e.ownerKeys[sid], e.byAccount[key] = key, u
		}
	}
	if sid := cfg.User.SID; sid != "" {
		key := config.AccountID(sid)
		e.ownerKeys[sid], e.byAccount[key] = key, cfg.User
	}
	e.accountRulesLocked(cfg)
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
	return cls == nil || !cls.ProtectedRunning(pid, image)
}

// FileManager reports whether image is the system's own file manager, where
// it's kept (see classify.Classifier.FileManager).
func (e *Engine) FileManager(image string) bool {
	e.mu.Lock()
	cls := e.classifier
	e.mu.Unlock()
	return cls != nil && cls.FileManager(image)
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

// slowSignature: an instant decision whose signature check took longer
// than this says so in the log (normally tens of ms; cached after).
const slowSignature = 500 * time.Millisecond

// sigWords is a signature check's result in a few words, for the log.
func sigWords(r provenance.Result) string {
	switch {
	case r.Unknown:
		return "not checked: " + string(r.Unchecked)
	case r.Valid:
		return "signed by " + r.Signer
	case r.Signed:
		return "broken signature"
	}
	return "unsigned"
}

// NoteFlood records that pid had more bait opens under way at the same
// moment than any program needs (fanwatch: past its share of the slots its
// opens are decided in). For a program nothing vouches for, that is a catch
// of its own (floodHostile): the fake secrets aren't anything a real program
// reads by the dozen at once.
func (e *Engine) NoteFlood(pid uint32, why string) {
	ct := e.Ops.CreateTime(pid)
	e.mu.Lock()
	for p, m := range e.floods {
		if time.Since(m.at) > markFor {
			delete(e.floods, p)
		}
	}
	e.floods[pid] = mark{why: why, createTime: ct, at: time.Now()}
	e.mu.Unlock()
}

// flood is why pid is marked by NoteFlood ("" if it isn't).
func (e *Engine) flood(pid uint32) string {
	e.mu.Lock()
	m, ok := e.floods[pid]
	e.mu.Unlock()
	if !ok || time.Since(m.at) > markFor {
		return ""
	}
	if ct := e.Ops.CreateTime(pid); ct != 0 && m.createTime != 0 && ct != m.createTime {
		return "" // the PID was reused by another process
	}
	return m.why
}

// floodHostile: a flood of bait opens (NoteFlood) makes critical a reader
// that would only have been warned about: one nothing vouches for in the
// role it's in (a program an administrator put in by hand, code that isn't
// in a file ABA can check, a program started in the background that reads
// whatever it's told). Never a command typed at a terminal, a coding agent
// at work, a reader a rule of yours allows, or one the system vouches for in
// its role (an installed program, a backup tool, an indexer: those are
// informational, and judged as before).
func floodHostile(v classify.Verdict) bool {
	return v.Tier == config.TierWarn && !v.Builtin && !v.ByRule && !v.Ignored && !v.NoStop && v.Agent == "" && !v.Typed &&
		!v.Host && !v.KeepRunning
}

// NoteGuardsDegraded records that from from to until the instant guards
// let bait opens go without judging them first (Windows: a PC too slow to
// answer; macOS/Linux: events dropped). A read in that window by a program
// nothing vouches for (floodHostile) is then a catch of its own: the
// trap's hold, which would have judged it before it read, was missing, and
// such a program has no business with the fake secrets anyway. (Security
// review 2026-12-14, U01/U02.)
func (e *Engine) NoteGuardsDegraded(from, until time.Time, why string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	keep := e.degraded[:0]
	for _, d := range e.degraded {
		if time.Since(d.until) < markFor {
			keep = append(keep, d)
		}
	}
	if len(keep) >= 64 {
		keep = keep[1:]
	}
	e.degraded = append(keep, degradedSpan{from: from, until: until, why: why})
}

type degradedSpan struct {
	from, until time.Time
	why         string
}

// degradedAt is why the guards were degraded at t ("" if they weren't).
func (e *Engine) degradedAt(t time.Time) string {
	if t.IsZero() {
		t = time.Now()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, d := range e.degraded {
		if !t.Before(d.from.Add(-time.Second)) && !t.After(d.until) {
			return d.why
		}
	}
	return ""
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

// ownCopy reports whether the reader is a copy of ABA's own program not
// running as administrator: something else using ABA's program as a
// disguise (started it and injected code into it). ABA's own program
// reads a bait only as the service (SelfPID), which does the upkeep the
// command line asks for. One that is elevated is judged like any program
// (round 2, 2026-12-14).
func (e *Engine) ownCopy(pid uint32, image string) (disguise bool) {
	return e.Ops.IsSelf(image) && !(e.Ops.CreateTime(pid) != 0 && e.Ops.Elevated(pid))
}

// evasive turns v into a critical verdict because of why.
func evasive(v classify.Verdict, why string) classify.Verdict {
	return classify.Verdict{Tier: config.TierCritical, Evasion: true, Privilege: v.Privilege, Swept: v.Swept, Reasons: append([]string{why}, v.Reasons...),
		ExitedStarter: carriedStarter(v), Starter: carriedLive(v)}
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
// WhyExited is the instant decision's reason when the opener had exited
// before ABA could look at it: a burst stealer, let go from its open, read
// the bait and left in the moment its turn took (pc-r3: one of ten went
// unreported). The service reports such an open from ABA's record of
// process starts, as the event log's word of it would be.
const WhyExited = "it had exited before ABA could look at it"

// Reasons an open is let through that say the reader is a system or
// trusted program going about its work (a search indexer, an antivirus, a
// backup service, the real app): see PassesWave.
const (
	whyProtected = " is a protected system process"
	whySession0  = " runs in session 0 (system/service)"
	whyIgnored   = " is ignored or the real app"
	whyTemporary = " matches temporary trust for this open"
)

// PassesWave reports whether an open let through for this reason (why,
// from DecideInstantOpWhy) shows a reader whose next bait opens may pass
// the instant guard without the full job for a while (instant's Wave): a
// service or protected system process (Windows Search, Defender, a backup
// service), or a program ignored or trusted. A program in your session
// that's merely not critical isn't one, nor an administrator's console:
// stealers inject themselves into such programs, or elevate, and each of
// their opens is held while it's judged, as before.
func PassesWave(why string) bool {
	for _, end := range []string{whyProtected, whySession0, whyIgnored} {
		if strings.HasSuffix(why, end) {
			return true
		}
	}
	return false
}

func (e *Engine) DecideInstantOpWhy(pid uint32, path string, op detect.Op) (bool, string) {
	return e.decideInstant(pid, path, op, false)
}

// DecideLookWhy is DecideInstantWhy for an open of a bait that only looks
// at it (its permissions, its attributes) by a program that always does
// that right before it opens a file to read it (classify's LooksFirst:
// Git's bash and tools). The read that follows gets past the bait's guard
// (see package instant), so the look is judged as that read would be:
// frozen only when that read's verdict is critical (a stealer having Git's
// cat read your passwords, Git's bash run by something nobody vouches
// for). Never counted towards a sweep: a look reads nothing.
func (e *Engine) DecideLookWhy(pid uint32, path string) (bool, string) {
	return e.decideInstant(pid, path, detect.OpRead, true)
}

func (e *Engine) decideInstant(pid uint32, path string, op detect.Op, look bool) (bool, string) {
	e.mu.Lock()
	baitID, isBait := e.index[paths.Key(path)]
	key := e.accountKeyLocked(baitID, false)
	cfg, cls := e.cfg, e.classifierLocked(key)
	e.mu.Unlock()
	if cfg == nil || !isBait || pid == e.SelfPID {
		return false, "not a bait / ABA itself"
	}
	if e.ownPID(pid) {
		return false, "ABA itself (a program its service started, or its app opened through UAC and that app's WebView2: own.go)"
	}
	image, err := e.Ops.ImagePath(pid)
	if err != nil || image == "" {
		if e.Ops.CreateTime(pid) == 0 {
			// (What's left of it, while it's still there: its starter may
			// close it any moment. See readergone.go.)
			e.goneOf(pid, 0)
			return false, WhyExited
		}
		return false, "can't see its executable"
	}
	if look && (cls == nil || !cls.LooksFirst(image)) {
		return false, image + " only looked at the bait"
	}
	if !e.touchable(pid, image) {
		return false, image + whyProtected
	}
	// (A copy tool: what it is, noted while it runs and is held here, for
	// when it has finished by the time the event log's word of its read is
	// judged. See backup.go.)
	e.noteReader(pid, image)
	if tr := e.Ops.PendingTest(); tr != nil && tr.PID == pid && !look &&
		tr.matchesAccess(&detect.Access{PID: pid, Path: path, Op: op, Time: time.Now()}, e.Ops.CreateTime(pid)) {
		e.claim(pid)
		return true, image + " is the `aba test` reader"
	}
	if op == detect.OpRead && !look {
		// A run you answered (It's mine, Let it run), or a program it
		// started for the same job: its reads are part of that alert, never
		// frozen again (see answered.go). A program it started that ABA
		// hadn't seen is judged as usual.
		if ar := e.answerFor(cls, pid, e.Ops.CreateTime(pid), image, time.Now()); ar != nil && !ar.joined && (ar.account == "" || ar.account == key) {
			return false, fmt.Sprintf("%s is part of the run you answered (alert %s): its reads are added to that alert", image, ar.alert)
		}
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
	// (What started it as far as ABA's record of process starts has got:
	// the freeze never waits for the record to catch up. See instantView.)
	var late atomic.Bool
	cls = decisionView(e.instantView(cls, &late))
	// (A bait read by your scanner, while its run is only scanning: see
	// scannerpass.go.)
	instantAccess := "read"
	switch op {
	case detect.OpRead:
	case detect.OpWrite:
		instantAccess = "write"
	case detect.OpDelete:
		instantAccess = "delete"
	default:
		instantAccess = "other"
	}
	cls, _ = e.scannerView(cls, instantAccess, false, pid, e.Ops.CreateTime(pid), image)
	// A verdict that doesn't freeze, reached while the record hadn't caught
	// up with what started it: held while it does. The event log's
	// decision, with the whole chain, keeps it frozen or lets it go (see
	// handle), as for a signature checked too slowly.
	var ahead chan struct{} // (the look ahead below, when there is one)
	held := func(why string) (bool, string) {
		if ahead != nil {
			<-ahead // (quick: it doesn't wait for the record either)
		}
		if !late.Load() || !config.Has(cfg.ActionsFor(config.TierCritical), config.ActionFreeze) {
			done(false)
			return false, why
		}
		done(true)
		return true, why + "; held while ABA's record of program starts catches up with what started it"
	}
	// From a folder the person marked untrusted, or started by something
	// from one: frozen in the open, whatever it is or runs as (see
	// untrusted.go). Only Alert only leaves it running.
	if m := cls.UntrustedOf(image, pid); m != nil {
		if !config.Has(cfg.ActionsFor(config.TierCritical), config.ActionFreeze) {
			done(false)
			return false, image + " runs from a folder you marked untrusted, but critical readers aren't frozen right now"
		}
		if root := e.untrustedRoot(cls, pid); root != 0 && root != pid {
			e.setRoots(pid, []uint32{pid, root})
		}
		done(true)
		return true, fmt.Sprintf("%s is untrusted: %s", image, cls.Strict(classify.Verdict{}, image, pid).Reasons[0])
	}
	if cls != nil && cls.Ancestors != nil {
		// What started it is asked for by the verdict below, after the
		// signature check: looked up meanwhile, not after it. Nothing waits
		// for this look but a verdict that asks for the chain (it shares the
		// look under way): a verdict that never asks, and the freeze, don't
		// wait for it. It reads only the engine's Ops and this decision's
		// own view (whose cache it alone fills), so finishing after the
		// decision is safe; lookAhead counts it for whoever must know it
		// ended (tests).
		e.lookAhead.Add(1)
		ahead = make(chan struct{})
		go func(view *classify.Classifier) {
			defer close(ahead)
			defer e.lookAhead.Done()
			defer func() { recover() }() // (the verdict asks again, and reports it)
			view.Ancestors(pid)
		}(cls)
		if lookAheadWaits {
			defer func() { <-ahead }()
		}
	}
	// Instant freeze only touches programs in a user session: services go
	// through the event-log path. Except a "service" that is an unsigned
	// program in a folder anyone can write to: that's a stealer that
	// installed a copy of itself as a service (Salat does, from AppData,
	// and its copy read the wallet baits for 15 s before the event log
	// froze it). It's judged here like any administrator's program.
	if !e.Ops.UserSession(pid) && !e.droppedService(cls, pid, image) {
		done(false)
		return false, image + whySession0
	}
	// Running as administrator is no pass on Windows: real stealers get there first
	// (Umbral asks for it, Blank Grabber slips past the prompt through
	// ComputerDefaults.exe), and were caught only by the event log, a second
	// later, after their first reads. An elevated program is judged by the
	// same verdict the event log would give its read, so an admin tool (signed,
	// or trusted) isn't frozen here either; and as in the event log, an
	// admin tool's reads don't count towards a sweep, a team or wrecking (see
	// sweepable). (ABA's own program is let go only as the service itself,
	// SelfPID, above: an `aba` command is judged like any program; the bait
	// upkeep it asks for is done by the service. Round 2, 2026-12-14.)
	elevated := e.Ops.Elevated(pid)
	if elevated && !instantJudgesAdmins {
		done(false)
		return false, image + asAdmin
	}
	sigAt := time.Now()
	sig := e.verifyRunning(pid, image)
	if d := time.Since(sigAt); d >= slowSignature {
		// (The round-3 PC night saw occasional 2.3-2.8 s freezes, a different
		// bait each time: this check, made before the freeze, is the likeliest
		// place. Said so the next night can tell.)
		e.Ops.Logf("instant: checking %s's signature took %d ms before it could be frozen (pid %d, %s)", image, d.Milliseconds(), pid, sigWords(sig))
	}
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
		if !config.Has(cfg.ActionsFor(config.TierCritical), config.ActionFreeze) {
			done(false)
			return false, image + " is where the genuine app installs, its signature not checked yet; critical readers aren't frozen right now"
		}
		done(true)
		return true, image + " is where the genuine app installs, but its signature couldn't be checked in time: held while ABA checks it"
	}
	ref := e.baitRef(baitID)
	ref.Path = path
	v := cls.Final(image, pid, ref, sig)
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
	disguise := false
	if !v.Builtin && !v.DecoyOwner {
		disguise = e.ownCopy(pid, image)
	}
	if op != detect.OpDelete && !v.Host && !quietRead && !look {
		if swept := e.touch(pid, baitID, time.Now()); len(swept) >= sweepApps && !exempt && !elevated && !cls.SweepVouched(image, pid, &sig, swept) {
			v = e.sweepVerdict(v, swept)
		} else if !exempt && (!elevated || !e.adminTool(cls, image, sig)) {
			// Two unrelated kinds of secrets within a minute, whoever it
			// is: an administrator's program too, unless it's one an
			// administrator really runs (see admins.go).
			if kinds := e.kindSweep(cls, pid, image, &sig, time.Now()); kinds != nil && !cls.SweepVouched(image, pid, &sig, kinds) {
				v = e.kindSweepVerdict(v, kinds, cls.ReaderName(image, pid, &sig))
			}
		}
		if op == detect.OpRead && !elevated && v.AgentSearch != nil {
			// A coding agent's own search: see agentsearch.go.
			v = e.agentSearchCount(v, pid, e.Ops.CreateTime(pid), baitID, time.Now())
		}
		// One look, then the same rules for everyone: see budget.go.
		// (As for a sweep: a person's programs, not a service's or an
		// administrator's tools: see sweepable.)
		if op == detect.OpRead && !elevated && e.sweepable(pid) {
			user, _ := budgetUser(pid)
			before := v
			v = e.budgetBait(cls, v, pid, e.Ops.CreateTime(pid), image, sig, user, baitID, path, time.Now())
			markHeldFrom(&v, before) // (scanneroffer.go)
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
		// (A copy of ABA that isn't elevated is something using ABA's
		// program as a disguise; one that is is judged like any program.)
		if disguise {
			v = evasive(v, disguiseWhy)
		} else if why := e.evasion(pid); why != "" && !cls.TricksAllowed(image, pid, baitID, &sig) {
			v = evasive(v, why)
		} else if why := e.flood(pid); why != "" && floodHostile(v) {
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
			if !config.Has(cfg.ActionsFor(config.TierCritical), config.ActionFreeze) {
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
		if v.Temporary {
			// A wave would authorize later opens without checking scope or expiry.
			return false, image + whyTemporary
		}
		return false, image + whyIgnored
	}
	if !exempt && !quietRead && !elevated && v.Tier != config.TierCritical && op == detect.OpRead && !look {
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
	if op == detect.OpRead && !look && !elevated && v.AgentSearch != nil {
		// A coding agent's own search reaching a trap file outside a
		// project: never a freeze, but not read either where the watcher
		// can refuse the open (see agentsearch.go).
		done(false)
		return false, e.refuseAgentSearch(v, pid, image)
	}
	if v.NoStop {
		done(false)
		return false, fmt.Sprintf("%s is %s, a coding agent at work (%s): never frozen", image, v.Tier, v.Agent)
	}
	if look && v.Tier != config.TierCritical {
		return held(fmt.Sprintf("%s is %s; only looking at a bait is stopped for a critical one", image, v.Tier))
	}
	if !config.Has(keepGoing(cfg.ActionsFor(v.Tier), v), config.ActionFreeze) {
		return held(fmt.Sprintf("%s is %s; that tier doesn't freeze right now", image, v.Tier))
	}
	done(true)
	return true, fmt.Sprintf("%s is %s", image, v.Tier)
}

// decisionView is cls for one instant decision: what started a process is
// looked up once in it, however many of its rules ask (an agent behind
// it, in the verdict and again for the sweep; a trick). Each look goes
// through every running process, and for a program whose launcher has
// exited, ABA's record of process starts too: done over and over for
// each of many readers at once, before their freezes, it made them late.
// (Only for the moment of one decision: what's running changes.)
// lookAheadWaits makes each instant decision wait for its look ahead before
// it returns. Only tests set it: their fake Ops are plain maps the test
// changes between decisions, which a look still running would read.
var lookAheadWaits = false

func decisionView(cls *classify.Classifier) *classify.Classifier {
	if cls == nil || cls.Ancestors == nil {
		return cls
	}
	v := *cls
	anc := cls.Ancestors
	type look struct {
		done chan struct{}
		a    []procinfo.Ancestor
	}
	var mu sync.Mutex
	seen := map[uint32]*look{}
	v.Ancestors = func(p uint32) []procinfo.Ancestor {
		// (One look per process: a second asker waits for the one under
		// way, e.g. the verdict for the look started ahead of it.)
		mu.Lock()
		l, ok := seen[p]
		if !ok {
			l = &look{done: make(chan struct{})}
			seen[p] = l
		}
		mu.Unlock()
		if !ok {
			// (Closed even when the look panics: the others then get
			// nothing, and don't wait for good.)
			func() {
				defer close(l.done)
				l.a = anc(p)
			}()
		}
		<-l.done
		return append([]procinfo.Ancestor(nil), l.a...)
	}
	return &v
}

// droppedService reports whether image, a program running as a service, is
// one no real service is: outside the folders only administrators can write
// to and not signed by anyone the system vouches for. (A signature that
// couldn't be checked in time counts as none: a service there gets no pass
// for being slow to check.)
func (e *Engine) droppedService(cls *classify.Classifier, pid uint32, image string) bool {
	if cls == nil || e.ownPID(pid) {
		return false
	}
	if !cls.UserWritable(image) {
		// An unsigned program where installed software goes that nothing
		// shows was installed normally (see classify's installed.go): a
		// stealer that copied itself into Program Files and set itself up
		// as a service or a task running in the background.
		return cls.UntrustedInstall(image, pid)
	}
	return !e.verifyRunning(pid, image).Valid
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
	if m := e.claimed[pid]; m.of(ct, claimDedupe) && !m.released {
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
			e.claimed[pid] = pidMark{at: time.Now(), ct: ct}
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
	e.eventFrozen[pid] = pidMark{at: time.Now(), ct: ct}
	return true
}

// pidMark is a mark on a process: when it was made, and when the process
// started (0: not known). Windows hands an ended process's number to the
// next one within seconds: a mark is only that process's.
type pidMark struct {
	at time.Time
	ct int64
	// released: (a claim) the hold it was made for has been let go since,
	// its verdict being one that doesn't freeze (see releaseClaim).
	released bool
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
	e.claimed[pid] = pidMark{at: now, ct: ct}
	e.mu.Unlock()
}

// releaseClaim notes that the instant hold claimed on pid (started at ct)
// was let go: its verdict doesn't freeze. The claim stays, so the event
// log's word of the same read still joins that alert; but the next bait
// it opens is decided again, never let through as "already being
// handled": nothing holds it any more (PC test 2026-12-14, AgentTesla in
// nslookup.exe: held at its first bait, let go as a warning, then five
// more baits went through unjudged within the claim's two seconds).
// Deciding again counts those opens, and a second app's data is a sweep.
func (e *Engine) releaseClaim(pid uint32, ct int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if m, ok := e.claimed[pid]; ok && (m.ct == 0 || ct == 0 || m.ct == ct) {
		m.released = true
		e.claimed[pid] = m
	}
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

// HandleFrozenOpen is HandleOpenOp with when the freeze was done
// (oa.FrozeAt): the latency the alert says. True means this provisional
// hold was already released and must not be settled a second time.
func (e *Engine) HandleFrozenOpen(oa *detect.Access, frozen []uint32) bool {
	return e.handle(oa, frozen)
}

// baitUser returns a snapshot of the recorded owner, including their
// per-profile names. Older entries without an owner belong to the first user.
func (e *Engine) baitUser(id string) config.UserInfo {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.baitUserLocked(id)
}

func (e *Engine) baitUserLocked(id string) config.UserInfo {
	if u, ok := e.baitUsers[e.baitOwners[id]]; ok && u.SID != "" {
		return u
	}
	if key := config.BaitAccountKey(id); key != "" {
		return e.byAccount[key]
	}
	if e.cfg != nil {
		return e.cfg.User
	}
	return config.UserInfo{}
}

func (e *Engine) baitRef(id string) classify.Bait {
	b := classify.Bait{ID: id}
	if s, ok := baits.ByStateID(id); ok {
		b.OwnerExes, b.OwnerSigner, b.SharedSDK = s.OwnerExes, s.Signer, s.SharedSDK
		b.Secret = classify.SecretOf(s.Category, s.ID)
		e.mu.Lock()
		cfg := e.cfg
		e.mu.Unlock()
		if cfg != nil {
			u := e.baitUser(id)
			b.OwnerDirs = baits.OwnerDirs(s, u)
			b.Unadopted = s.Inside != nil && !e.adopted(s, u)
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
	e.countTouch(oa, quiet, nil)
}

// trustedTouch counts a quiet touch by a program ABA trusts outright (no
// alert) and, counted once like that, tells Trusted who it was and why.
func (e *Engine) trustedTouch(oa *detect.Access, image, why, detail, baitID string) {
	e.countTouch(oa, true, func(at time.Time) {
		if image == "" {
			image = oa.Image
		}
		e.Trusted(at, image, why, detail, baitID)
	})
}

func (e *Engine) countTouch(oa *detect.Access, quiet bool, trusted func(at time.Time)) {
	if e.Trusted == nil {
		trusted = nil
	}
	if (e.Touched == nil && trusted == nil) || oa.Op == detect.OpStrike || oa.Op == detect.OpHoney { // (a second strike's bait was counted at its read; a honey host isn't a bait opened)
		return
	}
	if oa.Real != nil { // (your real data isn't a bait)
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
	if seen {
		return
	}
	if e.Touched != nil {
		e.Touched(at, quiet)
	}
	if trusted != nil {
		trusted(at)
	}
}

// trustedWhy is why a verdict let a program's touch pass (a trusted.Why*
// word), and the words behind it.
func trustedWhy(v classify.Verdict) (string, string) {
	detail := strings.Join(v.Reasons, "; ")
	switch {
	case v.ByScanner:
		return trusted.WhyScanner, detail
	case v.ByRule:
		return trusted.WhyRule, detail
	case v.Builtin:
		return trusted.WhySystem, detail
	}
	return trusted.WhyOther, detail
}

// HandleAccess processes one bait access that a watcher reports after the
// fact (on Windows, a Security 4663 event): the program isn't held.
func (e *Engine) HandleAccess(oa *detect.Access) {
	if oa.Op == detect.OpElevate && e.IsVerifiedFolderRegistration(oa) {
		return
	}
	if oa.Op == detect.OpBlind {
		if oa.Blind != nil {
			e.handleBlind(oa)
		}
		return
	}
	if oa.Op == detect.OpDesktop {
		if oa.Desk != nil {
			e.handleDesk(oa)
		}
		return
	}
	e.handle(oa, nil)
	e.judgeScannerRuns() // (a pass that access ended: scannerpass.go)
}

// stillReader reports whether the process with oa's number is still the one
// that opened the bait: the start time the watcher read while the open was
// held (Linux, macOS) or Windows reported. A reader that quits may hand its
// number to another program within milliseconds (test 2026-12-10: a sleep
// given cat's number 4.7 ms after cat quit was named as the reader, frozen
// and cut off). Asked again before anything is read off, or done to, that
// number. No start time known: nothing to check it against (as before).
// (Linux keeps a handle on each reader while it's judged, so this is exact
// even within the 10 ms its start times are counted in: see the service's
// readerIDs.)
func (e *Engine) stillReader(oa *detect.Access) bool {
	return oa.Created == 0 || e.Ops.CreateTime(oa.PID) == oa.Created
}

// freezeReader freezes the reader (root: it, or the browser it's part of)
// and what it started, and then makes sure that was the reader: if its
// number had gone to another program before the freeze took, all of what
// was frozen is let go at once. ok is false then: the reader had quit, and
// is judged as one that had (nothing more is done to its number).
func (e *Engine) freezeReader(oa *detect.Access, root uint32) (frozen []uint32, ok bool) {
	frozen, _ = e.Ops.SuspendTree(root)
	if root != oa.PID || e.stillReader(oa) {
		return frozen, true
	}
	if len(frozen) > 0 {
		e.Ops.Resume(frozen)
	}
	e.Ops.Logf("pid %d had exited and its number was another program's when ABA froze it: let go of %d process(es) at once; judged as a reader that had exited", oa.PID, len(frozen))
	return nil, false
}

// handle processes a bait access. preFrozen is non-nil when the reader was
// already frozen by the instant path, the moment it opened the bait.
func (e *Engine) handle(oa *detect.Access, preFrozen []uint32) (releasedProvisional bool) {
	// (A mistake in any step below never loses the catch: fallback.go.)
	fb := &handled{image: oa.Image}
	defer e.fallbackAlert(oa, fb)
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
	// Windows' event log names the process by its number only. One that
	// has exited by now (a command that lasted milliseconds) may still be
	// known to ABA's record of process starts: then it's the process it
	// was, judged by what started it (see exitedView).
	if live := e.Ops.CreateTime(oa.PID); !instant && oa.Created == 0 && !oa.Exited && live != 0 {
		// Its number belongs to a running process now, but the event comes
		// seconds late, with no start time. Which process had the number
		// when it read the bait: ABA's record of process starts says,
		// exactly (Windows' own start time, to the 100 ns, as GetProcessTimes
		// gives it). Another one: the reader has exited and its number is
		// someone else's, who is never judged, frozen or named for it. Not
		// on record (it started before ABA did): the one running now, pinned
		// by its start time, so every later look-up and freeze re-checks it
		// is still that one (stillReader).
		cp := *oa
		if ct := e.recordStart(oa); ct != 0 {
			cp.Created = ct
		} else {
			cp.Created = live
		}
		oa = &cp
	}
	if !instant && oa.Created == 0 && !oa.Exited && e.Ops.CreateTime(oa.PID) == 0 {
		if ct := e.recordStart(oa); ct != 0 {
			cp := *oa
			cp.Created = ct
			if cp.Image == "" {
				_, cp.Image = e.Ops.StartOf(oa.PID, oa.Time)
			}
			oa = &cp
		} else if n, ok := e.goneOf(oa.PID, 0); ok && (oa.Image == "" || n.image == "" || strings.EqualFold(baseName(n.image), baseName(oa.Image))) {
			// (Exited, but still on the system's books: its starter holds
			// it. See readergone.go.)
			cp := *oa
			cp.Created, cp.Exited = n.ct, true
			if cp.Image == "" {
				cp.Image = n.image
			}
			oa = &cp
		} else if r, ok := e.seenAround(oa.PID, oa.Image, oa.Time); ok {
			// (A copy tool seen opening a bait moments before, while it ran:
			// that's the one, by when it started. See backup.go.)
			cp := *oa
			cp.Created = r.ct
			if cp.Image == "" {
				cp.Image = r.image
			}
			oa = &cp
		}
	}
	// The watcher said when the process started, and the one with its PID
	// now isn't it: it has exited, and its PID may be someone else's by now
	// (the browser's). Judged by what the watcher named; nothing is done to
	// that PID.
	gone := !instant && (oa.Exited || (oa.Created != 0 && e.Ops.CreateTime(oa.PID) != oa.Created))
	// The process this is about, by when it started (0: not known). An
	// incident on record under its number that's another process's (one
	// that ended, its number reused since) isn't this one's: taken for it,
	// a burst stealer given an ended test program's number got a second
	// alert, and a second freeze (B14).
	procCT := oa.Created
	if procCT == 0 && !gone {
		procCT = e.Ops.CreateTime(oa.PID)
	}
	// Another word of the same process's reads being handled right now
	// (its alert in the making): waited for, so this one joins that alert
	// (one open by one program is one alert: see alertmaking.go).
	if !instant && procCT != 0 {
		made := e.startMaking(oa.PID, procCT)
		defer made()
		fb.made = made
	}
	if !instant && !gone {
		e.waitDecision(oa.PID)
		if claimedNow() {
			e.mu.Lock()
			inc := e.incidentOf(oa.PID, procCT)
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
	if oa.Op == detect.OpDNSBlock {
		if gone || oa.Created == 0 || oa.Domain == "" {
			return
		}
		baitID, ok = DomainBlockID, true
	}
	if oa.Op == detect.OpSwap && oa.Swap != nil {
		baitID, ok = AddressDecoy, true
	}
	if oa.Op == detect.OpMine && oa.Mine != nil {
		baitID, ok = PoolLogin, true
	}
	if oa.Op == detect.OpPassword && oa.Password != nil {
		baitID, ok = PromptTrap, true
	}
	// A read of your real data, with "Protect my real data" on (see
	// realread.go): judged like a bait read, one store at a time. None of
	// the rules about going through several baits apply.
	real := oa.Real != nil && oa.Op == detect.OpRead
	if real {
		baitID, ok = RealData, true
	}
	if oa.Op == detect.OpInject && oa.Inject != nil {
		baitID, ok = ClientTrap, true
		if oa.Inject.Plugin != "" {
			baitID = PluginTrap
		}
	}
	if oa.Op == detect.OpElevate && oa.Elevate != nil {
		baitID, _ = elevateBait(oa.Elevate)
		ok = true
	}
	if oa.Op == detect.OpStrike && oa.Strike != nil {
		baitID, ok = oa.Strike.Bait, true // (see strike.go)
	}
	if oa.Op == detect.OpHoney && oa.Honey != nil {
		baitID, ok = oa.Honey.Bait, true // (see honey.go)
	}
	if oa.Op == detect.OpOnline && oa.Online != nil {
		baitID, ok = UntrustedOnline, true
	}
	if oa.Op == detect.OpAutostart && oa.Autostart != nil {
		baitID, ok = UntrustedStartup, true
	}
	if !ok || oa.PID == e.SelfPID || e.isOwn(oa.PID, readerCT(e.Ops, oa)) {
		return // (ABA itself: the service, or what it started and registered, own.go; never a copy of its file)
	}
	fb.baitID = baitID
	access := "read"
	switch oa.Op {
	case detect.OpRead:
	case detect.OpDelete:
		access = "delete"
	case detect.OpWrite:
		access = "write"
	case detect.OpSwap:
		access = "swap"
	case detect.OpDNSBlock:
		access = DomainBlockID
	case detect.OpMine:
		access = "mine"
	case detect.OpPassword:
		access = "password"
	case detect.OpInject:
		access = "inject"
	case detect.OpElevate:
		access = "elevate"
	case detect.OpStrike:
		access = "strike"
	case detect.OpHoney:
		access = "honey"
	case detect.OpOnline:
		access = "online"
	case detect.OpAutostart:
		access = "autostart"
	default:
		return
	}
	trap := access == DomainBlockID || access == "swap" || access == "mine" || access == "password" || access == "inject" || access == "elevate" || access == "autostart" || access == "online"
	// The app an inner bait lives in, at work in its own folder (see
	// inner.go): housekeeping, never an alert, and let go at once.
	if !real && !trap && e.innerHousekeeping(oa, baitID, access) {
		if instant {
			e.Ops.Resume(preFrozen)
		}
		return
	}

	if oa.UserID != "" {
		e.mu.Lock()
		if len(e.sids) > 4096 {
			e.sids = map[uint32]string{}
		}
		e.sids[oa.PID] = oa.UserID
		e.mu.Unlock()
	}
	tr := e.Ops.PendingTest()
	test := tr.matchesAccess(oa, procCT)
	var swept []string
	hostOpen := !real && e.hostRead(oa, baitID)
	// (Nor the genuine app at home in its decoy, or a genuine browser's import
	// probe: see probe.go.)
	unswept, home := false, ""
	if !real {
		unswept, home = e.quietAccess(oa.Image, oa.PID, baitID, oa.Path)
	}
	if home != "" && home != baitID && !trap {
		// The genuine app using a bait that lives inside its decoy (the
		// MetaMask wallet inside the fake browser it moved into). Its reads of
		// the decoy itself retire that decoy, with what's inside it (see
		// classify's DecoyOwner).
		e.Ops.Logf("ignored %s of %s by %s: the genuine app, at home in its decoy %s", access, oa.Path, oa.Image, home)
		e.trustedTouch(oa, oa.Image, trusted.WhyHome, "the genuine app, at home in its decoy "+home, baitID)
		return
	}
	// Two unrelated kinds of secrets within a minute (see kindSweep), when
	// it isn't a sweep of apps already.
	var kindSwept []string
	kindReader := ""
	if (access == "read" || access == "write") && !hostOpen && !unswept && !real {
		swept = e.touch(oa.PID, baitID, time.Now())
		if len(swept) >= sweepApps && !e.sweepable(oa.PID) {
			swept = nil
		}
		if len(swept) < sweepApps && !trap {
			kindSwept, kindReader = e.kindSweepOf(oa, gone, access == "read" && !gone, procCT)
		}
	}
	// Rewriting your documents in folder after folder: ransomware, or a wiper.
	// So is a script deleting them in folder after folder. (A script host
	// deleting one bait is you, at a prompt or in a script of your own; an
	// ordinary program's deletes aren't counted at all, see wreck.)
	scripted := false
	if access == "delete" {
		img := oa.Image
		if live, err := e.Ops.ImagePath(oa.PID); !gone && err == nil && live != "" && e.stillReader(oa) {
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

	// A run you answered (It's mine, Let it run: see answered.go): a bait
	// read is part of the alert you answered, added to it quietly; anything
	// of another kind is new, and its alert says so (letRun), once.
	var letRun *classify.LetRunMark
	if baitID != "" && !test {
		e.mu.Lock()
		key := e.accountKeyLocked(baitID, false)
		if real {
			key = e.accountKeyLocked(oa.Real.ID, true)
		}
		acls := e.classifierLocked(key)
		e.mu.Unlock()
		img := oa.Image
		if img == "" && !gone {
			img, _ = e.Ops.ImagePath(oa.PID)
		}
		if ar := e.answerFor(acls, oa.PID, procCT, img, oa.Time); ar != nil && (ar.account == "" || ar.account == key || access != "read" || real) {
			kind, what := letRunKind(ar, access, oa)
			if kind == "" && !instant {
				e.foldAnswered(ar, oa, procCT, baitID)
				return
			}
			if kind != "" {
				letRun = &classify.LetRunMark{Alert: ar.alert, Kind: kind, What: what}
				// A new alert, not a line in the one you answered: that
				// one's a closed case for what this run does next.
				e.mu.Lock()
				inc := e.incidentOf(oa.PID, procCT)
				e.mu.Unlock()
				if inc != nil && inc.alert.ID == ar.alert {
					e.closeIncident(inc.alert)
				}
			}
		}
	}

	// An alert you answered is a closed case for what came after your
	// answer: what the answer covers was added to it above (answerFor);
	// anything else is judged on its own, never a quiet line in it (a
	// later command typed into the window a catch was put down to:
	// answered.go's windowOnly).
	if baitID != "" && !test && !instant {
		e.mu.Lock()
		inc := e.incidentOf(oa.PID, procCT)
		e.mu.Unlock()
		if inc != nil && e.answeredBefore(inc.alert.ID, oa.Time) {
			e.closeIncident(inc.alert)
		}
	}

	// An earlier alert about it whose response has been undone since (you
	// resumed it, gave it its internet back, released it) is a closed case:
	// what it does now is a new alert, not a line in that one.
	e.mu.Lock()
	inc0 := e.incidentOf(oa.PID, procCT)
	if inc0 != nil && inc0.verification != nil {
		if !instant && time.Since(inc0.last) < window && inc0.verification.matchesAccess(oa, procCT) {
			e.mu.Unlock()
			return
		}
		// A different event needs its own alert, even after the CLI has
		// cleared the pending request and a duplicate read arrived late.
		delete(e.incidents, oa.PID)
		inc0 = nil
	}
	e.mu.Unlock()
	if inc0 != nil && !instant && !oldNews(oa.Time, inc0.alert) && e.undone(inc0.alert) {
		e.closeIncident(inc0.alert)
	}

	e.mu.Lock()
	account := e.accountKeyLocked(baitID, false)
	if real {
		account = e.accountKeyLocked(oa.Real.ID, true)
	}
	cfg, cls, name := e.cfg, e.classifierLocked(account), e.baitNames[baitID]
	var upgrade *alerts.Alert // (an earlier alert about this same run that this one replaces)
	hit := alerts.BaitHit{ID: baitID, Name: name, Path: oa.Path, Access: access, Time: oa.Time}
	e.identifyLocked(&hit, account)
	fb.accountID, fb.account = hit.AccountID, hit.Account
	if access == "swap" {
		hit.Name, hit.Path = addressDecoyName, "the clipboard"
	}
	if access == DomainBlockID {
		hit.Name, hit.Path = oa.Domain, oa.Domain
	}
	if access == "mine" {
		hit.Name, hit.Path = PoolLoginName, MinePlace(oa.Mine)
	}
	if access == "password" {
		hit.Name, hit.Path = PromptName(oa.Password), oa.Password.Did
	}
	if real {
		hit.Name = oa.Real.Name
		if oa.Real.In != "" {
			hit.Name += " (in " + oa.Real.In + ")" // ("your Phantom wallet (in Chrome)")
		}
	}
	if access == "inject" {
		hit.Name, hit.Access = clientTrapName(oa.Inject), InjectAccess(oa.Inject)
		if oa.Inject != nil && oa.Inject.Wallet {
			hit.ID, hit.Name = WalletTrap, WalletTrapName(oa.Inject.Client)
		}
	}
	if access == "elevate" {
		_, hit.Name = elevateBait(oa.Elevate)
		hit.Path = oa.Elevate.Where
	}
	if access == "strike" {
		// The bait it opened, when it did: the contact after is the
		// verdict's (see strike.go). Its warning is a closed case: this is
		// an alert of its own, and one caught already is left as it is.
		hit.Access, hit.Time = "read", oa.Strike.ReadAt
		if inc := e.incidentOf(oa.PID, procCT); inc != nil {
			if inc.alert.Tier == config.TierCritical {
				e.mu.Unlock()
				return
			}
			delete(e.incidents, oa.PID)
		}
	}
	if access == "online" {
		hit.Name, hit.Path = onlineName(oa.Online), oa.Online.Remote
	}
	if access == "honey" {
		hit.Path = oa.Honey.Host // (the decoy that names it is the line's bait)
	}
	if access == "autostart" {
		hit.Name, hit.Path = autostartName(oa.Autostart), oa.Autostart.Where
	}
	if inc := e.incidentOf(oa.PID, procCT); !instant && inc != nil && (len(swept) >= sweepApps || kindSwept != nil) && !inc.alert.Verdict.NoStop &&
		!typedWarning(inc.alert) && (inc.alert.Tier != config.TierCritical || inc.alert.Verdict.KeepRunning) {
		// It started out looking harmless (or as the browser you're using,
		// left running) and has now read several apps' data: handle it again
		// as a sweep, with the full response. (Not a coding agent at work:
		// going through your files is its job, see classify's agents.go. Nor
		// a command typed at a terminal: a sweep is never held against one,
		// so that only made a new warning for each bait (robocopy of
		// Documents: four), and whether it's still a warning is
		// the budget's, below: see budget.go.)
		// One that had finished: nothing more to stop, and one run is one
		// alert, so the new verdict takes the earlier alert's place.
		if gone {
			upgrade = &alerts.Alert{ID: inc.alert.ID, Baits: append([]alerts.BaitHit(nil), inc.alert.Baits...)}
			e.saves.retire(inc.alert) // (its look in the background saves nothing now: saveorder.go)
		}
		delete(e.incidents, oa.PID)
	}
	if inc := e.incidentOf(oa.PID, procCT); !instant && inc != nil && len(wrecked) >= wreckFolders && !inc.wrecked &&
		(inc.alert.Tier != config.TierCritical || !inc.alert.Did(config.ActionFreeze)) {
		// Same: now it's rewriting folder after folder. (Judged once: a
		// program that's exempt, like OneDrive, isn't alerted about anew for
		// every file after that. A script host's first delete made a critical
		// alert that did nothing: that one is handled again too.)
		delete(e.incidents, oa.PID)
	}
	if inc := e.incidentOf(oa.PID, procCT); !instant && inc != nil && access == "read" && !hostOpen && !unswept &&
		inc.alert.Tier != config.TierCritical && ((real && oa.Real.Budget != "" && oa.Real.Budget != "look") ||
		(!real && e.budget.held(inc.alert.Verdict.Lineage, e.progID(oa.PID, alertImage(inc.alert)), budgetBaitUnit(baitID, budgetPath(inc.alert.Verdict, oa.Path)), time.Now()))) {
		// Same: told about mildly for its one look, and now it reads past
		// it: judged again (see budget.go). One that had finished: one run
		// is one alert, as for a sweep above.
		if gone {
			upgrade = &alerts.Alert{ID: inc.alert.ID, Baits: append([]alerts.BaitHit(nil), inc.alert.Baits...)}
			e.saves.retire(inc.alert)
		}
		delete(e.incidents, oa.PID)
	}
	if inc := e.incidentOf(oa.PID, procCT); trap && inc != nil && inc.alert.Tier != config.TierCritical {
		delete(e.incidents, oa.PID) // same: now it's a caught clipper or miner
	}
	if inc := e.incidentOf(oa.PID, procCT); !instant && inc != nil && inc.quiet && !trap && !real && newKind(inc.alert, baitID) {
		// Same: noted quietly for a kind of secret it has a reason to read
		// (Notepad and your password list), and now it reads another kind
		// (a wallet), which may be one it never has (see classify's
		// readers.go). Judged on its own, not a quiet line.
		delete(e.incidents, oa.PID)
	}
	if oa.Alias != "" && access != "delete" {
		// A bait read (or changed) under another name: a copy of one moved
		// away (see OwnDeleted) is being used. Not put back quietly.
		if d, ok := e.ownDeletes[baitID]; ok {
			d.used = true // (still counts for ownDeleteAlone)
			e.ownDeletes[baitID] = d
		}
	}
	if inc := e.incidentOf(oa.PID, procCT); !instant && inc != nil && ((inc.quiet && access != "read") || (inc.alert.Tier != config.TierCritical && hostOpen && !inc.alert.Verdict.Host)) {
		// Same: noted quietly as a read, and now it goes to change or delete
		// a bait; or now it's the genuine browser going through its fake
		// profile, which the host policy judges (see host.go). Neither is a
		// line to add to a quiet or harmless-looking alert.
		delete(e.incidents, oa.PID)
	}
	// Aggregate repeat hits into the open alert, except for instant catches: a
	// new freeze always gets its own alert and its own record in state (the
	// earlier alert may already be resolved, e.g. the user resumed the process).
	// (A process that has exited is matched by when it started as the watcher
	// or ABA's record of process starts says, procCT: the number's owner now
	// is nobody, or someone else. B14: a caught stealer, killed, got a second
	// alert when the event log's late word of its read came in.)
	if inc := e.incidentOf(oa.PID, procCT); !instant && inc != nil && time.Since(inc.last) < window &&
		(inc.createTime == 0 || inc.createTime == e.Ops.CreateTime(oa.PID) || gone && procCT != 0 && inc.createTime == procCT) {
		inc.last = time.Now()
		a := inc.alert
		dup := false
		for _, h := range a.Baits {
			dup = dup || (strings.EqualFold(h.Path, hit.Path) && h.Access == hit.Access)
		}
		if !dup {
			a.Baits = append(a.Baits, hit)
			cp := *a // the background check may be filling the alert in meanwhile (see collectDetails)
			cp.Baits = append([]alerts.BaitHit(nil), a.Baits...)
			seq := e.saves.stamp(a)
			quiet := inc.quiet
			e.mu.Unlock()
			fb.saved = true
			e.saves.save(e.Ops, &cp, seq)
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
		if !instant && !e.stillReader(oa) {
			// (Looked at after it had quit: the number is another
			// program's now. Judged by what the watcher saw.)
			gone = true
		} else {
			if strings.Contains(image, `\`) && !paths.Same(paths.Long(live), paths.Long(image)) {
				startedAs = image
			}
			image = live
		}
	}
	disguise := false
	if !test {
		disguise = e.ownCopy(oa.PID, image) // (an elevated copy is judged like any program: see ownCopy)
	}
	createTime := e.Ops.CreateTime(oa.PID)
	if gone {
		createTime = oa.Created
		if createTime != 0 {
			cls = e.exitedView(cls, oa.PID, createTime)
		}
	}
	// markGone: found ended later on (its freeze found it gone): judged from
	// then on like one that had ended from the start, by what was seen of it
	// while it ran (exitedView), nothing more read off its number. (Before,
	// a trusted backup that ended between two of its reads lost its rule.)
	markGone := func() {
		if !gone && oa.Created != 0 && cls != nil && cls.Exited != oa.PID {
			cls = e.exitedView(cls, oa.PID, oa.Created)
		}
		gone = true
	}
	ref := e.baitRef(baitID)
	if real {
		ref = e.realRef(oa.Real, oa.Path)
	}
	var evading bool
	actionsFor := func(t config.Tier) []config.Action {
		if test {
			return []config.Action{config.ActionFreeze} // a test never cuts the network
		}
		if real && t != config.TierCritical {
			// Signed software you installed, reading another app's data:
			// importing, backing up, syncing. Told, never stopped, at any
			// protection level (see realread.go).
			return nil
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
		if !real && !trap && !evading && len(swept) < sweepApps && len(wrecked) < wreckFolders && kindSwept == nil && (access == "read" || access == "write" || access == "delete") {
			return baitActionsFor(cfg, baitID, t)
		}
		return cfg.ActionsFor(t)
	}

	isSweep := len(swept) >= sweepApps
	isWreck := len(wrecked) >= wreckFolders

	// Your scanner: its bait reads while its run is only scanning; any
	// other access ends that (scannerpass.go).
	var scannerNote string
	if !test && gone && access == "read" && !real && e.lateScannerRead(oa.PID, createTime, image, baitID, oa.Path) {
		e.trustedTouch(oa, image, trusted.WhyScanner, "your scanner (its run had ended)", baitID)
		return // (an ended run of your scanner: latereader.go)
	}
	// (An ended reader's read gets no pass to check: nothing of it is left
	// to look at. Its write still ends its run's pass.)
	if !test && !(gone && access == "read") {
		cls, scannerNote = e.scannerView(cls, access, real, oa.PID, createTime, image)
	}

	// 1-2. Instant verdict, freeze first.
	ref.Path = oa.Path
	fb.baitID, fb.image = baitID, image
	pre := cls.Prelim(image, oa.PID, ref)
	fb.tier = pre.Tier
	if isSweep && !cls.SweepExempt(image, oa.PID, nil) && !e.sweepVouched(cls, image, oa.PID, nil, swept) {
		pre = e.sweepVerdict(pre, swept)
	} else if kindSwept != nil {
		pre = e.kindSweepVerdict(pre, kindSwept, kindReader)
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
	if access == "strike" && !pre.Ignored && !pre.Builtin {
		pre = e.strikeVerdict(pre, oa.Strike) // (frozen before its signature is known, like any critical reader)
	}
	if access == "online" || access == "autostart" {
		// Only ever about a program from an untrusted folder (see
		// untrusted.go): nothing else is judged for it.
		pre = classify.Verdict{Tier: config.TierInfo}
	}
	if trap {
		// What it did is the verdict there, and for a program from a
		// folder you marked untrusted, nothing it did there is only worth
		// a word (see untrusted.go).
		pre = cls.Strict(pre, image, sourcePIDForPolicy(oa, gone))
	}
	// One of your rules covers it: done, unless it used a trick to dodge
	// detection (decided further down). Only a rule an administrator made for
	// exactly that covers a trick (`aba ignore add --allow-tricks`), and none
	// covers a copy of ABA.
	tricky := oa.Alias != "" || e.evasion(oa.PID) != ""
	tricksOK := false
	if tricky && !disguise && image != "" && cls.HasTricksRule() {
		s := e.verifyRunning(oa.PID, image)
		tricksOK = cls.TricksAllowed(image, oa.PID, baitID, &s)
	}
	evading = disguise || (tricky && !tricksOK)
	// (Nor if it's rewriting folder after folder: that's judged below, once
	// its signature is known, whatever rule covers it.)
	if pre.Ignored && !instant && (pre.Builtin || (!evading && !isWreck)) {
		e.Ops.Logf("ignored %s of %s by %s (%s)", access, oa.Path, image, strings.Join(pre.Reasons, "; "))
		if !test {
			if e.QuietRead != nil && oa.Op == detect.OpRead {
				e.QuietRead(oa.Path)
			}
			why, detail := trustedWhy(pre)
			e.trustedTouch(oa, image, why, detail, baitID)
			e.pinOld(cls, image, oa.PID, "", false) // (a rule from an older ABA: scriptpin.go)
			if pre.ByScanner {
				e.scannerReadQuiet(oa.PID, createTime, image, baitID, oa.Path)
			}
		}
		return
	}
	if evading && !pre.Builtin && pre.Tier != config.TierCritical {
		pre = classify.Verdict{Tier: config.TierCritical, Reasons: pre.Reasons} // freeze first, like any critical reader
	}
	frozen := preFrozen
	fb.frozen = &frozen // (a crash from here on keeps them: fallback.go)
	var latency time.Duration
	if !instant && !gone && !e.stillReader(oa) {
		markGone()
	}
	canTouch := !gone && e.touchable(oa.PID, image)
	// What looks like the genuine browser going through a fake profile isn't
	// frozen before its signature is known: a browser installed in your own
	// folders looks like any unsigned program there until then, and if it's
	// the one you're using, it's never frozen at all (see host.go).
	ownerWait := access == DomainBlockID || access == "honey" || (ref.Unadopted || real) && !isSweep && kindSwept == nil && !evading && !trap && cls.OwnerCandidate(image, ref)
	if instant {
		latency = time.Since(oa.Time)
		if oa.FrozeAt.After(oa.Time) {
			latency = oa.FrozeAt.Sub(oa.Time)
		}
	} else if canTouch && !ownerWait && config.Has(keepGoing(actionsFor(pre.Tier), pre), config.ActionFreeze) {
		if !tryFreeze() {
			if claimedNow() {
				return // the instant path froze it and reports it
			}
		} else if frozen, canTouch = e.freezeReader(oa, oa.PID); canTouch {
			latency = time.Since(oa.Time)
		} else {
			e.unmarkEventFrozen(oa.PID, procCT) // (nothing was frozen: frozenmark.go)
			markGone()
		}
	}

	// 3-4. Signature and final verdict.
	sig := provenance.Result{}
	if image != "" {
		sig = e.verifyRunning(oa.PID, image)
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
	if access != DomainBlockID && !real && ownerSlow(cls, image, ref, sig) {
		// Where the genuine app installs (its decoy's owner), but its
		// signature couldn't be checked in time (right after you sign in, on
		// a slow disk; or a fake there padded to be slow): held frozen while
		// it's checked with up to ownerCheck, then judged on what that finds.
		// (Not frozen where critical readers aren't: Alert only.)
		if len(frozen) == 0 && canTouch && config.Has(actionsFor(config.TierCritical), config.ActionFreeze) && (instant || tryFreeze()) {
			if frozen, canTouch = e.freezeReader(oa, oa.PID); canTouch {
				latency = time.Since(oa.Time)
			} else {
				markGone()
			}
		}
		if done, ok := e.longHold(); ok {
			longDone = done
			pending()
			sig = e.runningSig(oa.PID, image, func() provenance.Result { return e.Ops.VerifyWithin(image, ownerCheck) })
		} else {
			e.Ops.Logf("%s: %d long checks under way already; not checked longer", image, maxLongHolds)
		}
		ownerHeld = sig.Unknown
	}
	v := cls.Final(image, oa.PID, ref, sig)
	if ref.SharedSDK && v.Ignored && e.noSDKPass(cls, oa, image, ref, sig, now) {
		ref.SharedSDK = false
		v = cls.Final(image, oa.PID, ref, sig)
	}
	var domainBlockPath, domainBlockSum string
	if access == DomainBlockID {
		// No provisional freeze. Confirm the same image and the independent
		// classification first, then use the ordinary critical response.
		if gone || !canTouch || image != oa.Image || !e.stillReader(oa) || !domainBlockEligible(cls, image, oa.PID, sig, v) {
			return
		}
		if domainBlockPython(image) {
			domainBlockPath, domainBlockSum = domainBlockScript(cls, image, oa.PID)
			if domainBlockSum == "" {
				return
			}
		}
		v.Reasons = append([]string{"The DNS filter blocked its request for " + oa.Domain + " on the malware list."}, v.Reasons...)
	}
	if ownerHeld {
		v = classify.Verdict{Tier: config.TierCritical, Reasons: []string{
			filepath.Base(image) + " is where the genuine app installs, but ABA couldn't check its signature even in " + ownerCheck.String() + ": it isn't let go on its place alone", sig.String()}}
	}
	if isSweep && !cls.SweepExempt(image, oa.PID, &sig) && !e.sweepVouched(cls, image, oa.PID, &sig, swept) {
		v = e.sweepVerdict(v, swept)
	} else if kindSwept != nil {
		v = e.kindSweepVerdict(v, kindSwept, kindReader)
	}
	if access == "read" && !test && !hostOpen && !unswept && !ownerHeld && !real && v.AgentSearch != nil {
		// A coding agent's own search: ended (never the agent) and counted;
		// another soon after is critical. See agentsearch.go.
		// (By the open's own time, as the instant path counted it: a word
		// of the same read that comes late is never a second search. The
		// fourth re-check, F2.)
		if v = e.agentSearchCount(v, oa.PID, createTime, baitID, openedAt(oa.Time, now)); v.AgentSearch != nil {
			v = e.endAgentSearch(v, oa.PID)
		}
	}
	// One look, then the same rules for everyone: see budget.go.
	if access == "read" && !test && !hostOpen && !unswept && !ownerHeld && (e.sweepable(oa.PID) || real && e.realSweepable(oa)) {
		if real {
			v = budgetRealVerdict(v, oa, image)
		} else {
			before := v
			v = e.budgetBait(cls, v, oa.PID, createTime, image, sig, oa.UserID, baitID, oa.Path, now)
			markHeldFrom(&v, before) // (scanneroffer.go)
		}
	}
	// It was told about mildly for opening the bait, and then contacted
	// a place stealers send what they take to: see strike.go. (Unless
	// it's trusted by now, or what the bait's read never held against.)
	if access == "strike" {
		if v.Ignored || v.Builtin || v.DecoyOwner || v.Host || v.KeepRunning {
			e.letGo(frozen, oa.PID, procCT, instant)
			e.Ops.Logf("second strike of %s by %s: left alone (%s)", oa.Strike.Place, image, strings.Join(v.Reasons, "; "))
			return
		}
		v = e.strikeVerdict(v, oa.Strike)
	}
	// It looked up a server only ABA's decoys name: see honey.go.
	if access == "honey" {
		if v.Ignored || v.Builtin || v.DecoyOwner || v.KeepRunning {
			e.letGo(frozen, oa.PID, procCT, instant)
			e.Ops.Logf("honey host %s looked up by %s: left alone (%s)", oa.Honey.Host, image, strings.Join(v.Reasons, "; "))
			return
		}
		v = e.honeyVerdict(v, oa.Honey)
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
	if access == "online" || access == "autostart" {
		v = classify.Verdict{Tier: config.TierInfo}
	}
	if trap {
		v = cls.Strict(v, image, sourcePIDForPolicy(oa, gone))
	}
	if (access == "online" || access == "autostart") && v.Untrusted == nil {
		e.letGo(frozen, oa.PID, procCT, instant)
		e.Ops.Logf("%s (pid %d) %s: not from an untrusted folder after all", image, oa.PID, hit.Name)
		return
	}
	if oa.Shadow != "" {
		v.Reasons = append(append([]string(nil), v.Reasons...), shadowReason(oa.Shadow))
	}
	// A Windows program reading app data is how injected stealers look: check
	// whether it's running code that isn't from any file on disk. (Trust rules
	// don't skip this; Defender and Windows Search do.)
	// (Running as administrator or as a service is no pass: stealers get
	// administrator rights by asking for them. See admins.go.)
	// (Held past its one look is no reason to skip it: see budget.go.)
	if !test && !gone && !v.Builtin && !v.DecoyOwner && (v.Tier != config.TierCritical || v.Budget != nil) && access == "read" &&
		cls.SystemBinary(image) {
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
		case e.retiringRead(v, image, baitID):
			// the genuine app reading the decoy ABA is retiring for it: not a
			// catch, however late or blind the event (retiring.go)
		default:
			if why := e.flood(oa.PID); why != "" && floodHostile(v) {
				v = evasive(v, why)
			} else if why := e.degradedAt(oa.Time); why != "" && floodHostile(v) {
				v = evasive(v, "it read a bait while "+why+", and nothing vouches for it")
			}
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
	if real && !v.Ignored && v.Budget == nil && oa.Real.Budget != "look" && (v.DecoyOwner || v.Host || (v.Tier == config.TierInfo && !oa.Real.ForRemote) || v.NoStop || v.Agent != "") {
		// The app reading its own data, a program that looks legitimate (the
		// system's own, a backup or sync tool, a browser importing), or a
		// coding agent ABA trusts: never judged on real data. (Its one look
		// is told, a coding agent's too; past it, it's held as anyone: see
		// budget.go.)
		e.letGo(frozen, oa.PID, procCT, instant)
		e.Ops.Logf("%s (pid %d) read %s (%s): not judged (%s)", image, oa.PID, oa.Path, oa.Real.Name, strings.Join(v.Reasons, "; "))
		return
	}
	if real && len(oa.Real.Before) > 0 && (v.Ignored || v.Tier != config.TierCritical) {
		// (The standard level acts on the clear-cut case only, and tells
		// nothing else: judged again here, it isn't one after all.)
		e.letGo(frozen, oa.PID, procCT, instant)
		e.Ops.Logf("%s (pid %d) read %s (%s) after %d other app(s)' data: noted (%s)", image, oa.PID, oa.Path, oa.Real.Name, len(oa.Real.Before), strings.Join(v.Reasons, "; "))
		return
	}
	if real && !v.Ignored && v.Tier != config.TierCritical && oa.Real.Ask == "" && e.repeat(image, RealData+"|"+oa.Real.ID, now) {
		// (Not a question of something the person set up: it is asked by
		// what started the tool, once (starterask.go's askOver), whatever
		// was told about the tool before. A scheduled job's question was
		// lost to ssh-keygen told about 23 minutes earlier for a typed
		// command: Windows run, re-check 4h, line 23.)
		// Told about already lately: not another line in the history.
		e.letGo(frozen, oa.PID, procCT, instant)
		e.Ops.Logf("%s (pid %d) read %s (%s) again: told already", image, oa.PID, oa.Path, oa.Real.Name)
		return
	}
	if v.Ignored {
		e.letGo(frozen, oa.PID, procCT, instant)
		e.Ops.Logf("ignored %s of %s by %s (%s)", access, oa.Path, image, strings.Join(v.Reasons, "; "))
		if !test {
			if e.QuietRead != nil && oa.Op == detect.OpRead {
				e.QuietRead(oa.Path)
			}
			why, detail := trustedWhy(v)
			e.trustedTouch(oa, image, why, detail, baitID)
			e.pinOld(cls, image, oa.PID, sig.Signer, true)
			if v.ByScanner {
				e.scannerReadQuiet(oa.PID, createTime, image, baitID, oa.Path)
			}
		}
		return
	}
	if scannerNote == "" && !test {
		scannerNote = e.scannerNote(oa.PID, createTime) // (a pass this read ended: other code loaded into it)
	}
	if scannerNote != "" {
		v.Reasons = append(v.Reasons, scannerNote)
	}
	// A sweep split over several programs, each reading too little to look
	// like one: together they went through several apps' data.
	// (Not the genuine browser going through its fake profile: that's settled
	// by the host policy, about that browser alone. A stealer's copy of it is
	// frozen with what started it, a closed case; the browser you use is cut
	// off. Either way, its read mustn't make a stranger that reads a bait
	// later on the "last member" of a team it has nothing to do with.)
	var teammates []teamRead
	if !test && access == "read" && !v.DecoyOwner && !v.Builtin && !v.Host && !unswept && !real &&
		e.sweepable(oa.PID) && !cls.SweepExempt(image, oa.PID, &sig) {
		if units, members := e.joinTeam(oa.PID, baitID, image, now); units != nil && len(v.Swept) == 0 {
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
				e.letGo(frozen, oa.PID, procCT, instant)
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
				e.letGo(frozen, oa.PID, procCT, instant)
				e.Ops.Logf("%s (pid %d): %s", image, oa.PID, snapshotWhy(image, oa.Path, c))
				e.trustedTouch(oa, image, trusted.WhySnapshot, "the browser backing up its profile folders", baitID)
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
	// Opened while someone is connected from outside through a remote
	// tool: the session is what's cut, never this program (remotecut.go).
	var remote *remotePlan
	if real && oa.Real.AddOnHost != "" && oa.Real.Budget == "look" && v.Budget == nil {
		// (A coding agent's add-on part at the keychain, its one look
		// today, let go and noted: what VS Code does at every start, not
		// something done through the session. Started while someone was
		// connected (Screen Sharing, ssh), it was "someone connected opened
		// your login keychain" and the session cut: the Mac test computer,
		// round 3. On 4h it had the full pass and nothing was said. A
		// second secret, held, is the remote rule's as any.)
	} else {
		v, remote = e.remoteVerdict(cls, v, image, oa.PID, sig, access, test || gone)
	}
	if remote == nil && gone && !test && oa.Created != 0 {
		remote = e.outrightInSession(v, oa.PID, oa.Created, access, false) // (gone: the session is cut all the same)
	}
	if real && remote == nil && oa.Real.ForRemote {
		e.letGo(frozen, oa.PID, procCT, instant) // (handed here only for the remote-session rule: realread.go)
		e.Ops.Logf("%s (pid %d) read %s (%s) during a remote session: noted (%s)", image, oa.PID, oa.Path, oa.Real.Name, strings.Join(v.Reasons, "; "))
		return
	}
	acts := keepGoing(actionsFor(v.Tier), v)
	if access == DomainBlockID {
		// A blocked lookup does not justify ending a program or isolating the
		// whole computer. Leave alert-only settings alone. Limit the response
		// to the attributed program and let the person decide what to do next.
		if gone || !e.stillReader(oa) {
			return
		}
		acts = domainBlockActions(acts)
		if domainBlockPath != "" {
			path, sum := domainBlockScript(cls, image, oa.PID)
			if path != domainBlockPath || sum != domainBlockSum || !e.stillReader(oa) {
				return
			}
			// A path-wide block would disconnect every script using Python.
			acts = without(acts, config.ActionBlockProgram)
		}
	}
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
	// A command typed into a shell window that ended before ABA heard of
	// it (on a Mac a typed cat always has) is put down to the shell: the
	// shell is still the window you typed into, never part of it. It's
	// left running, and so is your prompt; the catch is the command's. A
	// shell running a script, fed by a pipe, or opened by a program nobody
	// vouches for isn't a typed window and is frozen as before. See
	// classify's TypedWindow.
	var readerWindow *alerts.TypedWindow
	if oa.Opener != "" && !test && !v.Host && v.Tier == config.TierCritical {
		if where, ok := typedWindowOf(cls, oa.PID, image); ok {
			readerWindow = &alerts.TypedWindow{Shell: filepath.Base(image), Where: where, PID: oa.PID}
			acts = without(acts, config.ActionFreeze, config.ActionKill, config.ActionBlockProgram)
			e.Ops.Logf("%s (pid %d) left running: the window you typed the command into (%s); %s had ended", filepath.Base(image), oa.PID, where, filepath.Base(oa.Opener))
		}
	}
	// A browser that isn't the one you're using is frozen from its main
	// process: all of it, whichever of its processes opened the bait.
	freezeRoot := oa.PID
	stopHost := host != nil && host.stop
	if stopHost {
		freezeRoot = host.inst.Main
	}
	if len(frozen) > 0 && !config.Has(acts, config.ActionFreeze) {
		e.letGo(frozen, oa.PID, procCT, instant) // (frozenmark.go)
		frozen = nil
	} else if len(frozen) == 0 && canTouch && config.Has(acts, config.ActionFreeze) {
		if instant || tryFreeze() {
			if frozen, canTouch = e.freezeReader(oa, freezeRoot); canTouch {
				latency = time.Since(oa.Time)
			} else {
				gone = true
				acts = without(acts, config.ActionKill)
			}
		} else if claimedNow() {
			return // the instant path froze it and reports it
		}
	}

	// Freeze the rest of it. A stealer is rarely one process: a loader starts
	// it, it runs copies of itself, it has helpers. Freezing only the process
	// that touched the bait leaves the others free to upload, or to un-freeze it.
	var also []string
	var typedWindow *alerts.TypedWindow // (the window it was typed into, left running)
	var det detachedResult              // (what it had started that left its tree: detached.go)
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
	// (A reader that had exited, known to the record: what started it may
	// be running still, a stealer that had Git's cat read the bait for it,
	// or a script that ran curl at a honey host.)
	goneKnown := gone && createTime != 0 && (access == "read" || access == "honey") && config.Has(acts, config.ActionFreeze)
	var upChain []chainFrozen // (what the walk up its chain froze: see aboveCaught)
	if access != DomainBlockID && (len(frozen) > 0 && !gone || goneKnown) && v.Tier == config.TierCritical && !test {
		grow := func(root uint32, img string) []uint32 {
			name := fmt.Sprintf("%s (pid %d)", filepath.Base(img), root)
			if classify.IsShell(img) {
				// (A shell frozen with it ran it: a script, or a command it
				// was handed. One you typed into is never: see TypedWindow.)
				name += ", the command window that ran it"
			}
			if stopHost && hasPID(frozen, root) {
				// The instant path froze it already, with the browser.
				also = append(also, name)
				return nil
			}
			more := e.Ops.SuspendMore(root, frozen)
			if len(more) > 0 {
				frozen = append(frozen, more...)
				also = append(also, name)
			}
			return more
		}
		// Up from the browser's main process, past the browser itself (it
		// restarts itself to update): its starter by the host policy's rule,
		// then on by the usual one.
		var launchers []string
		chain := e.Ops.Ancestors(freezeRoot)
		switch {
		case gone:
			chain = e.exitedAncestors(oa.PID, createTime)
		case !stopHost:
			// (Those that have exited too, from the record: see ancestors.)
			chain = e.ancestors(freezeRoot)
		}
		// Nothing only the record's start reports name is frozen or cut
		// off (procinfo.ReportOnly): the walk ends at the first such link
		// (the verdict names it, where it was the launcher).
		if c, u := reportSure(chain); u != nil {
			e.Ops.Logf("chain of %s (pid %d): ends at %s (pid %d): only ABA's record of program starts names it, unconfirmed", filepath.Base(image), oa.PID, filepath.Base(u.Image), u.PID)
			chain = c
		}
		for i, anc := range chain {
			if anc.Exited {
				// Gone, its PID perhaps someone else's by now: nothing to
				// freeze, but its file is still what it was. An unsigned
				// program in your folders that started it (a fake app that
				// started Java and closed) is cut off from the internet the
				// next time it runs, and its copies still running are frozen
				// below; a signed runtime or console it went through is
				// looked past, as the launcher rule does.
				if e.goneButPartOfIt(cls, anc) {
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
			// A shell window you opened and typed the command into isn't
			// part of it, whoever runs it (you, or an administrator's
			// window): left running, and the walk ends there (above it are
			// the terminal and the desktop). One running something for a
			// program (a script, a command it was handed, a pipe, a hidden
			// console, or a console a program nobody vouches for opened)
			// is judged as before. See classify's TypedWindow.
			if where, ok := cls.TypedWindow(anc.PID, anc.Image); ok {
				typedWindow = &alerts.TypedWindow{Shell: filepath.Base(anc.Image), Where: where, PID: anc.PID}
				e.Ops.Logf("chain of %s (pid %d): %s (pid %d) left running: a window you typed the command into (%s)", filepath.Base(image), oa.PID, filepath.Base(anc.Image), anc.PID, where)
				break
			}
			if part, why := e.partOfItWhy(cls, anc.PID, anc.Image); !part {
				if v.Privilege != "" && cls.PassesOn(anc.Image) {
					// The part of Windows it was started through to skip
					// the prompt (fodhelper.exe…), still running: what
					// started that is what's behind it.
					continue
				}
				e.Ops.Logf("chain of %s (pid %d): %s (pid %d) left running, and what started it: %s", filepath.Base(image), oa.PID, filepath.Base(anc.Image), anc.PID, why)
				break
			} else {
				e.Ops.Logf("chain of %s (pid %d): %s (pid %d) frozen with it: %s", filepath.Base(image), oa.PID, filepath.Base(anc.Image), anc.PID, why)
			}
			more := grow(anc.PID, anc.Image)
			own := cls.UserWritable(anc.Image) && !e.Ops.Verify(anc.Image).Valid
			if own {
				blockToo[anc.Image] = true
				launchers = append(launchers, anc.Image)
			}
			cf := chainFrozen{pid: anc.PID, ct: anc.CreateTime, image: anc.Image, pids: more, own: own}
			if !own && anc.PID != oa.PID {
				cf.mark = e.judgeAbove(cf)
				if cf.mark.above && i+1 < len(chain) && e.stranger(cls, chain[i+1]) {
					// A console (or any host with nothing of its own to run)
					// that a program nobody vouches for opened is that
					// program's, not yours: never let go, and the walk goes
					// on to that program. (A window you typed into ended the
					// walk above already: TypedWindow.)
					cf.mark = aboveMark{}
				}
			}
			upChain = append(upChain, cf)
			if cf.mark.above && (e.ancestorSig(anc).Valid || cls.SystemBinary(anc.Image)) {
				// Let go by "Not mine" and "End it" (see aboveCaught):
				// nothing above it is touched. (Signed or the system's: never
				// the starter the alert may turn out to be about, which the
				// walk goes on past: see shownStarter.)
				e.Ops.Logf("chain of %s (pid %d): the walk ends at %s (pid %d), which runs nothing nobody vouches for", filepath.Base(image), oa.PID, filepath.Base(anc.Image), anc.PID)
				break
			}
		}
		// Other running copies of an unsigned program in your folders that
		// started it, as for the reader's own copies below: a fake app that
		// runs several copies of itself, each with its own Java or Python
		// doing the stealing (issue #101), would start over from the next.
		// (Copies of a caught file are frozen whoever runs them: one rule,
		// sameFileCopy in exitedstarter.go.)
		growCopy := func(p uint32, img string) {
			if more := e.freezeCopy(p, frozen); len(more) > 0 {
				frozen = append(frozen, more...)
				also = append(also, fmt.Sprintf("%s (pid %d), another copy of it still running", filepath.Base(img), p))
			}
		}
		for _, img := range launchers {
			for _, p := range e.Ops.RunningImage(img) {
				if !hasPID(frozen, p) && e.sameFileCopy(cls, p, img) {
					growCopy(p, img)
				}
			}
		}
		if e.ownFile(cls, image, sig) {
			for _, p := range e.Ops.RunningImage(image) { // other running copies of the same unsigned file
				if p != oa.PID && !hasPID(frozen, p) && e.sameFileCopy(cls, p, image) {
					growCopy(p, image)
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
		if !gone && cls.SystemBinary(image) && (access == "mine" || injectedNow(e.Ops, oa.PID)) {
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
			if !e.teamPart(cls, oa.PID, createTime, gone, m) {
				e.Ops.Logf("sweep of %s (pid %d): %s (pid %d) read a bait in the same minutes, which looked legitimate, and nothing ties it to this one: left running", filepath.Base(image), oa.PID, filepath.Base(m.image), m.pid)
				continue
			}
			grow(m.pid, m.image)
			blockToo[m.image] = true
		}
		// What it (or what's frozen with it) started that ran on without it
		// (its parent exited, a double fork, setsid, nohup, start): found in
		// the record of process starts, frozen with it (detached.go).
		var skipRoot func(uint32) bool
		if stopHost {
			skipRoot = func(p uint32) bool { return p == host.inst.Main || hasPID(host.inst.PIDs, p) }
		}
		det = e.freezeDetached(e.detachedRoots(v, oa.PID, createTime, frozen, oa.Helpers, skipRoot), frozen, now, e.detachedJudge(cls, v))
		defer func() {
			for _, f := range det.pending {
				f()
			}
		}()
		frozen = append(frozen, det.frozen...)
		for _, n := range det.names {
			also = append(also, n+", started by it earlier")
		}
		delete(blockToo, image)
		for img := range blockToo {
			// (Never a program the whole computer shares: a teammate or
			// what a trick started that's bash or powershell.exe is frozen,
			// not cut off for everyone.)
			// (combined build: by file on purpose: img is never oa's own program, deleted above, so oa's running code would judge the wrong program; a decision about blocking a file)
			// (Nor the file ABA runs: cutting it off would cut off ABA; a
			// process running it is still judged by itself, own.go. By
			// its path: a copy of it elsewhere is cut off like any.)
			if sharedProgram(cls, img, e.Ops.Verify(img), nil, false, func() bool { return e.usedByOthers(img, append(append([]uint32(nil), frozen...), oa.PID), oa.UserID) }) || e.selfFile(img) {
				delete(blockToo, img)
			}
		}
	}
	// All of it had exited, and the verdict is about the program that
	// started the reader: that's the program the alert is about, the
	// reader what it opened the bait with (see exitedstarter.go). Its
	// other copies still running are frozen with it, on every system (on
	// Windows, a launcher's are above already).
	// The same for a program of your own that read the bait itself and had
	// exited: the catch is about its file, so every running copy of that
	// file is frozen, whoever runs it.
	if access == DomainBlockID && gone {
		return
	}
	starter, starterSig := e.shownStarter(cls, v, oa, image, gone, test, frozen)
	if starter != nil && !starter.Exited && !hasPID(frozen, starter.PID) && config.Has(acts, config.ActionFreeze) {
		// A system tool held frozen for a program still running that the
		// chain above didn't freeze: the program is the catch, frozen too,
		// checked right after to be the one meant (exitedstarter.go).
		if e.Ops.CreateTime(starter.PID) == starter.CreateTime && e.touchable(starter.PID, starter.Image) {
			got := e.freezeCopy(starter.PID, frozen)
			if e.Ops.CreateTime(starter.PID) != starter.CreateTime {
				e.Ops.Resume(got)
				starter.Exited = true
			} else if len(got) > 0 {
				frozen = append(frozen, got...)
				also = append(also, fmt.Sprintf("%s (pid %d), which had it open the bait", baseName(starter.Image), starter.PID))
			}
		} else {
			starter.Exited = true
		}
	}
	var copies copiesDone
	copyOf, skipCopy := "", uint32(0)
	switch {
	case starter != nil:
		copyOf = starter.Image
		if !starter.Exited {
			skipCopy = starter.PID // (the program itself, not another copy)
		}
	case gone && !test && !v.Ignored && e.ownFile(cls, image, sig):
		copyOf = image
	}
	if copyOf != "" {
		copies = e.starterCopies(cls, copyOf, config.Has(acts, config.ActionFreeze), frozen, skipCopy)
		frozen = append(frozen, copies.more...)
		also = append(also, copies.names...)
	}
	v.Reasons = typedToolReasons(v, image, oa.Opener)
	if !v.Ignored && !test && (classify.CopyTool(image) || classify.CopyScript(image, clsCmd(cls, oa.PID)) != "") && len(v.Reasons) > 0 {
		// A backup you said was yours, but its script has changed since,
		// this run was started differently (or ABA couldn't see how), or it
		// connected somewhere new: judged as any other, and said (backup.go).
		if d := cls.BackupMiss(image, oa.PID, ref, sig.Signer, true); d != nil {
			v.Reasons = append([]string{v.Reasons[0], d.Words()}, v.Reasons[1:]...)
			v.NotBackup = d
		}
	}
	if !v.Ignored && !test && v.NotBackup == nil && classify.CodeHost(image) && len(v.Reasons) > 0 {
		// A script you said was yours, edited since (or unreadable this
		// time): a new script, and said (scriptpin.go).
		if d := cls.ScriptMiss(image, oa.PID, ref, sig.Signer, true); d != nil {
			v.Reasons = append([]string{v.Reasons[0], d.Words()}, v.Reasons[1:]...)
			v.NotBackup = d
		}
	}
	if !v.Ignored && !test && v.NotBackup == nil && len(v.Reasons) > 0 {
		// A command you said was yours, but a program on its PATH in a
		// folder of yours was added or changed since (classify's
		// start_linux.go): said, by name and folder.
		if d := cls.ShadowMiss(oa.PID); d != nil {
			v.Reasons = append([]string{v.Reasons[0], d.Words()}, v.Reasons[1:]...)
			v.NotBackup = d
		}
	}
	if real {
		// When the freeze took: the reader's own freeze (latency, taken the
		// moment it held), not now. Freezing what's part of it (its
		// starter, copies, what it left running) comes after and can take
		// seconds; timed from now, the guard said "froze 1616 ms after the
		// read" of a program held 69 ms after it, that a bait open 97 ms
		// after the read already found frozen (F2, test 2026-12-14).
		now := time.Now()
		at := realFrozeAt(oa, latency, now)
		v = realVerdict(v, oa.Real, len(frozen) > 0, gone, at)
		if len(frozen) > 0 && gone {
			// (It had ended: what's frozen is what started it.)
			e.Ops.Logf("real data guard: %s (pid %d) had already finished; froze what started it (pids %v) %d ms after the read that gave it %s (read at %s%s)",
				image, oa.PID, frozen, at.Sub(oa.Real.Had).Milliseconds(), realWhatAll(v.RealData), clock(oa.Real.Had), heardAfter(oa))
		} else if len(frozen) > 0 {
			// (How quick the guard was, for every system: the Windows check in
			// docs/test-runs/2026-12-10-realdata-fast.md reads this line.)
			e.Ops.Logf("real data guard: froze %s (pid %d) %d ms after the read that gave it %s (read at %s%s); %s",
				image, oa.PID, at.Sub(oa.Real.Had).Milliseconds(), realWhatAll(v.RealData), clock(oa.Real.Had), heardAfter(oa), realFrozeWho(instant, at, now))
		}
	}
	if starter != nil {
		v.Reasons = starterReasons(v.Reasons, starter, starterSig, image)
	}
	relaunchFirst(&v, oa.Relaunch)
	if letRun != nil {
		// (A run you let go on, now doing something of another kind: said
		// first. See answered.go.)
		v.LetRun = letRun
		v.Reasons = append([]string{letRun.Words()}, v.Reasons...)
	}
	fb.tier = v.Tier
	a := &alerts.Alert{
		ID: alerts.NewID(now), Time: now, Kind: alerts.KindRead, Tier: v.Tier, Verdict: v,
		Test: test, Status: "open",
		Baits:   []alerts.BaitHit{hit},
		Process: &alerts.Process{PID: oa.PID, Image: image, User: oa.User, Signature: sig, Opener: oa.Opener},
	}
	if upgrade != nil {
		a.ID, a.Baits = upgrade.ID, nil
		for _, h := range upgrade.Baits {
			if !strings.EqualFold(h.Path, hit.Path) || h.Access != hit.Access {
				a.Baits = append(a.Baits, h)
			}
		}
		a.Baits = append(a.Baits, hit)
	}
	if real && len(oa.Real.Before) > 0 {
		e.mu.Lock()
		for _, prev := range oa.Real.Before {
			e.addRealOwnerLocked(a, prev.ID, prev.Name, "", prev.Had)
		}
		e.mu.Unlock()
	}
	switch {
	case starter != nil && (!gone || !starter.Exited):
		// (A system tool held frozen for it, or that had exited while it
		// runs on: see exitedstarter.go.)
		if starter.Exited {
			a.Process = starterProcess(starter, starterSig, image, oa.User)
			a.Process.OpenerFrozen = true
		} else {
			a.Process = heldStarterProcess(starter, starterSig, image, oa.User)
			a.Process.OpenerFrozen = !gone
		}
		a.Process.CopiesFrozen, a.Process.LeftRunning, a.Process.LeftChecked = copies.frozen, copies.left, true
		how := "held frozen"
		if gone {
			how = "which had exited"
		}
		e.Ops.Logf("%s of %s by %s (pid %d), %s: put down to %s (pid %d%s), which started it; %s is shown as what it used", access, oa.Path, image, oa.PID, how, starter.Image, starter.PID, map[bool]string{true: ", which had exited", false: ", running"}[starter.Exited], baseName(image))
	case starter != nil:
		a.Process = starterProcess(starter, starterSig, image, oa.User)
		a.Process.CopiesFrozen, a.Process.LeftRunning, a.Process.LeftChecked = copies.frozen, copies.left, true
		e.Ops.Logf("%s of %s by %s (pid %d), which had exited: put down to %s, which started it and had exited too (ABA's record of process starts)", access, oa.Path, image, oa.PID, starter.Image)
	case copyOf != "":
		// (The reader itself had exited: its other copies, frozen above
		// or not, so the words say what's true.)
		a.Process.CopiesFrozen, a.Process.LeftRunning, a.Process.LeftChecked = copies.frozen, copies.left, true
	}
	a.Instant = instant && len(frozen) > 0
	a.Detached = det.info
	if typedWindow == nil {
		typedWindow = readerWindow
	}
	a.TypedWindow = typedWindow
	if access == "delete" {
		a.Kind = alerts.KindDelete
	}
	if access == "write" {
		a.Kind = alerts.KindWrite
	}
	if access == "swap" {
		a.Kind = alerts.KindClipper
		if sw := oa.Swap; !a.Test && sw != nil && sw.IncidentID != "" {
			a.AddressSwap = &alerts.AddressSwap{IncidentID: sw.IncidentID, Restoration: sw.Restoration}
		}
	}
	if access == "mine" {
		a.Kind = alerts.KindPoolClient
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
	if access == DomainBlockID {
		a.Kind = alerts.KindDNSBlock
	}
	if access == "online" {
		a.Kind = alerts.KindOnline
	}
	if access == "autostart" {
		a.Kind = alerts.KindAutostart
		as := oa.Autostart
		a.Startup = &alerts.Startup{ID: as.ID, Kind: as.Kind, Name: as.Name, Where: as.Where, Command: as.Command, Off: as.Off}
		if as.Off {
			a.AddAction(config.ActionPutBack, nil, "switched "+as.Name+" off: it won't start by itself (it's still on the Startup screen)")
		} else if as.OffErr != "" {
			a.AddAction(config.ActionPutBack, errors.New(as.OffErr), "")
		}
	}
	if test {
		a.Kind = alerts.KindTest
	}
	if config.Has(acts, config.ActionFreeze) {
		if len(frozen) > 0 {
			detail := config.Processes(len(frozen)) + " frozen"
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
			case starter != nil && !gone:
				// (A system tool held frozen for it: exitedstarter.go.)
				detail += fmt.Sprintf(": %s (pid %d), which it had read the bait with", baseName(image), oa.PID)
				if instant {
					detail += ", the moment it opened the bait"
				}
				if len(also) > 0 {
					detail += "; with it: " + strings.Join(also, ", ")
				}
			case gone || starter != nil:
				// (The reader itself had finished: what was frozen is what
				// started it. config.Action.Done shows it; the app says it in
				// the person's language, words.js didWords.)
				reader := baseName(oa.Image)
				if reader == "" {
					reader = baseName(image)
				}
				detail += ": what started it"
				if len(also) > 0 {
					detail += ": " + strings.Join(also, ", ")
				}
				detail += ". " + reader + " had already finished."
			default:
				if instant {
					detail += " the moment it opened the bait"
				}
				if len(also) > 0 {
					detail += "; with it: " + strings.Join(also, ", ")
				}
			}
			a.AddAction(config.ActionFreeze, nil, detail)
		} else if gone || starter != nil {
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

	// The automatic check ends at the actual freeze. Its owner holds the
	// child handle and closes it on every exit. Keep late duplicate events
	// together, without publishing a catch, starting a background check or paging
	// anyone. A failed manual check must not open a "Test passed" card.
	if test && tr.Target != "" {
		a.Process.CreateTime = createTime
		outcome := tr.Outcome(a)
		if outcome == config.TestPassed && !hasPID(frozen, oa.PID) {
			outcome = config.TestNotFrozen
		}
		if tr.Result != nil || outcome != config.TestPassed {
			fb.saved = true
			// Retain only the identity, never a callback or result channel.
			key := &TestRequest{PID: tr.PID, Created: tr.Created, Since: tr.Since, Target: tr.Target}
			e.mu.Lock()
			e.incidents[oa.PID] = &incident{alert: a, createTime: tr.Created, last: time.Now(), verification: key}
			if e.claimed[oa.PID].ct == tr.Created {
				delete(e.claimed, oa.PID)
			}
			e.mu.Unlock()
			if tr.Result != nil {
				select {
				case tr.Result <- outcome:
				default:
				}
			} else if outcome == config.TestNotFrozen && tr.OnFailure != nil {
				tr.OnFailure()
			}
			return
		}
	}

	// 5. Forensics while frozen.
	if starter != nil && !starter.Exited {
		// The program held frozen with the tool it had read the bait, or
		// running on after that tool had exited: looked into while it's
		// still that one (exitedstarter.go). (Not "gone": the tool being
		// gone said nothing about it; the card called it exited. The PC
		// test's first Windows run of these tests, 2026-12-10.)
		before := *a.Process
		if e.Ops.CreateTime(starter.PID) == starter.CreateTime {
			e.Ops.Forensics(starter.PID, a.Process)
		}
		if e.Ops.CreateTime(starter.PID) != starter.CreateTime {
			*a.Process = before
			a.Process.Exited = true
		}
	} else if gone || starter != nil || len(frozen) == 0 && !e.stillReader(oa) {
		a.Process.Exited = true // (and not someone else's process looked into)
	} else {
		before := *a.Process
		a.Process.CreateTime = e.Ops.CreateTime(oa.PID) // ("Not mine" later: is that PID still this process?)
		e.Ops.Forensics(oa.PID, a.Process)
		if len(frozen) == 0 && !e.stillReader(oa) {
			// It quit while ABA looked: what was read may be the next
			// program's with its number. None of it is kept.
			*a.Process = before
			a.Process.Exited = true
		}
	}
	if domainBlockPath != "" {
		// Retain the specific file that qualified this run, even if the
		// interpreter no longer has its command line when forensics runs.
		a.Process.Hosted = &alerts.Hosted{Kind: hosted.KindScript, Path: domainBlockPath, SHA256: domainBlockSum}
	}
	if !test && (classify.ScriptHost(image) || classify.CopyTool(image)) {
		// What a folder of the person's own on its PATH put before system
		// programs, as it is at this run: "It's mine" keeps it (Linux).
		a.Process.PathShadows = classify.PathShadowPins(oa.PID)
	}
	if gone && !test {
		e.exitedHost(cls, a.Process, oa.PID, createTime, image) // (its command and script, as kept: scriptpin.go)
		if a.Process.CommandLine == "" && classify.FixedArgs(image) && cls.CommandLine != nil {
			// (A plain reader that had ended: its command as seen while it
			// was held in its open, for "It's mine" to remember. Final
			// test phase, Fedora: an `npm run` that cats a file.)
			a.Process.CommandLine = cls.CommandLine(oa.PID)
		}
	}
	if starter == nil && !test && (classify.CopyTool(image) || classify.CopyScript(image, clsCmd(cls, oa.PID)) != "") {
		// A copy tool (or one that's a script: python3 running borg): what
		// started it, and (one that had finished) its command as seen
		// while it ran, for "It's mine" to remember the backup by
		// (backup.go, trust.Rule).
		if gone && a.Process.CommandLine == "" && cls.CommandLine != nil {
			a.Process.CommandLine = cls.CommandLine(oa.PID)
		}
		if cls.StarterOf != nil {
			if st := cls.StarterOf(oa.PID, image); st != "" {
				a.Process.Starter = st
				if !cls.SystemBinary(st) {
					a.Process.StarterSHA256 = strings.ToLower(e.Ops.Hash(st))
				}
				if cls.StarterCmdOf != nil {
					a.Process.StarterCommandLine = cls.StarterCmdOf(oa.PID, image)
				}
			}
		}
		a.Process.Dest = e.captureDestination(cls, oa.PID, createTime, a.Process.CommandLine, gone)
		if cls.SentHosts != nil && gone {
			// Where this run connected, as ABA's network record saw it: for
			// "It's mine" to remember (config.IgnoreRule.Hosts). Only a
			// finished run can establish "none". For a frozen run, afterAlert
			// collects positive observations in the background.
			a.Process.SentTo, a.Process.SentKnown = cls.SentHosts(oa.PID)
		}
	}
	if starter == nil && !test && plainReaderStarter(image) && cls.StarterOf != nil {
		// A plain reader (cat, head, grep) a script of yours ran (a typed
		// ./peek.sh, a make target, a timer's script): that script, as the
		// file it is now, for "It's mine" to remember it by (trust.Rule).
		// Without it the rule was refused at every next run, "started by
		// …/peek.sh, a script nobody vouches for" (final test phase,
		// Fedora re-check). Linux only: only there is a rule pinned to a
		// command checked against what started it (classify/start_linux.go).
		if st := cls.StarterOf(oa.PID, image); st != "" && !cls.SystemBinary(st) {
			if sum := strings.ToLower(e.Ops.Hash(st)); sum != "" {
				a.Process.Starter, a.Process.StarterSHA256 = st, sum
			}
		}
	}
	// A tool a script ran (bash grab.sh ran cat, a .bat ran xcopy): the
	// script is what's named and dealt with (see toolScript). Never for a
	// coding agent at work or the browser you use.
	if a.Process.Hosted == nil && !test && !v.NoStop && v.Agent == "" && !v.Host && !v.KeepRunning && starter == nil {
		h := e.toolScript(oa.PID, image, gone, createTime)
		if h == nil && gone {
			h = e.seenScript(oa.PID, createTime) // (seen while it ran: the one the reasons name)
		}
		if h != nil && untrustedScriptOK(v.Untrusted, h) {
			a.Process.Hosted = h
		}
	}
	// The command, entered by hand, it all started from (the paste scam's
	// way in): said only on a real match. Never for a coding agent at work.
	if !test && v.Agent == "" {
		a.Process.Entered = e.entered(oa.PID, image, a.Process, gone, createTime)
	}
	if host != nil && host.gone {
		a.Process.Exited = true
	}

	// 6. Remaining responses.
	var blocked, isolated, killAfter bool
	var adapters, alsoBlocked []string
	// What's cut off is the alert's program: for a starter that had exited
	// (exitedstarter.go), its file, never the tool it had open the bait
	// (Git's cat.exe, a Java: everyone's), which is gone anyway.
	blockImg, blockSig := image, sig
	if starter != nil {
		blockImg, blockSig = starter.Image, starterSig
		delete(blockToo, starter.Image)
	}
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
						fb.blocked = append(fb.blocked, img)
						did = append(did, img)
					}
				}
				if len(did) > 0 {
					sort.Strings(did)
					a.AddAction(act, nil, config.StarterBlocked+strings.Join(did, ", "))
				}
				continue
			}
			if blockImg == "" {
				a.AddAction(act, fmt.Errorf("unknown executable"), "")
				continue
			}
			// (A system tool that had exited, cat: nothing of it to cut, and
			// never its file, which is everyone's.)
			if (len(frozen) > 0 || gone || v.Untrusted != nil) && (sharedProgram(cls, blockImg, blockSig, a.Process.Hosted, v.KeepRunning, func() bool {
				caught := append(append([]uint32(nil), frozen...), oa.PID)
				// (A script's interpreter whose reader is gone and whose
				// account can't be read: not cut for everyone on a guess.
				// Round 4.)
				return e.usedByOthers(blockImg, caught, oa.UserID) || a.Process.Hosted != nil && e.accountUnknown(caught, oa.UserID)
			}) || gone && starter == nil && cls.SystemBinary(blockImg)) {
				// bash, cat, powershell.exe a script ran in: only the
				// processes caught lose their internet, never every copy
				// of the program (yours too). They're frozen (or gone),
				// which stops them, and the connections they had open are
				// closed (netguard.CutProcesses).
				// (One that couldn't be frozen keeps the old cut: it's all
				// that stops it. Explorer is one. Not a system tool a
				// program from a marked folder ran: one that couldn't be
				// frozen is ending, and what started it is kept offline.)
				cut := frozen
				if len(cut) == 0 && !gone && e.stillReader(oa) {
					cut = []uint32{oa.PID}
				}
				// (And the caught user's other processes of it: U06 round 3.)
				if runtime.GOOS == "linux" && !blockSig.Valid {
					more := e.sameUserCopies(blockImg, append(append([]uint32(nil), frozen...), oa.PID), oa.UserID)
					cut = append(append([]uint32(nil), cut...), more...)
					if len(more) > 0 {
						a.Summary += fmt.Sprintf(". ABA also closed the connections of %s started with it (in the same session or after it); they can connect again, and your other %s programs weren't touched",
							config.Processes(len(more)), filepath.Base(blockImg))
					}
				}
				if len(cut) > 0 {
					if did, err := e.Ops.CutProcesses(cut); did || err != nil {
						a.AddAction(act, err, config.OnlyCaught+image)
					}
				}
			} else {
				blocked = e.cutFile(a, act, blockImg)
				if blocked {
					fb.blocked = append(fb.blocked, blockImg)
					if runtime.GOOS == "linux" && !blockSig.Valid && classify.ScriptHost(blockImg) {
						// (A runtime of your own, cut off for everyone: say
						// how it gets its internet back. Round 4.)
						a.Summary += ". " + filepath.Base(blockImg) + " is cut off the internet for everyone on this computer: if it's yours, answer this alert (It's mine or Release) to give it back"
					}
				}
				// And the frozen processes themselves, by process (their
				// token, their open connections): a copy of it under
				// another name is cut too. (The instant path did it at the
				// freeze already; doing it again costs nothing.)
				if len(frozen) > 0 && !gone {
					e.Ops.CutProcesses(frozen)
				} else if len(copies.more) > 0 {
					e.Ops.CutProcesses(copies.more) // (the starter's copies, and what they started)
				}
			}
			var did []string
			for img := range blockToo {
				if e.Ops.BlockProgram(img) == nil {
					alsoBlocked = append(alsoBlocked, img)
					fb.blocked = append(fb.blocked, img)
					did = append(did, img)
				}
			}
			if len(did) > 0 {
				sort.Strings(did)
				a.AddAction(act, nil, config.AlsoBlocked+strings.Join(did, ", "))
			}
		case config.ActionKill:
			if gone || len(frozen) == 0 && !e.stillReader(oa) {
				a.AddAction(act, fmt.Errorf("it had already exited"), "")
				continue
			}
			if !canTouch {
				a.AddAction(act, fmt.Errorf("refused"), "protected system process")
				continue
			}
			if len(frozen) > 0 && needsDetails(a, v, frozen) {
				// Ended once the background check has saved the evidence: killing it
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
			if hs := heldStarter(starter, frozen); hs != 0 {
				if err2 := e.Ops.KillTree(hs); err == nil {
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
					if e.Ops.CreateTime(c.inst.Starter) == c.inst.StarterCreate && e.touchable(c.inst.Starter, c.inst.StarterImage) && !e.isOwn(c.inst.Starter, c.inst.StarterCreate) && e.frozenBy(c.inst.Starter, c.inst.StarterCreate) == "" {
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
			a.AddAction(config.ActionFreeze, nil, config.InjectorFrozen+strings.Join(injectedBy, ", ")+started+"; "+config.Processes(len(injFrozen))+" frozen, the "+alerts.BrowserName(image)+" itself keeps running")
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

	if remote != nil {
		more, cut := e.cutRemote(a, remote)
		frozen = append(frozen, more...)
		alsoBlocked = append(alsoBlocked, cut...)
		v = a.Verdict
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
	// (What was frozen above the caught program, in the chain that started
	// it: "Not mine" and "End it" let it go, never end it. See aboveCaught.)
	caughtPIDs := []uint32{oa.PID}
	if starter != nil && !starter.Exited {
		caughtPIDs = append(caughtPIDs, starter.PID)
	}
	if h := a.Process.Hosted; h != nil && h.ByPID != 0 {
		caughtPIDs = append(caughtPIDs, h.ByPID)
	}
	above := aboveCaught(upChain, caughtPIDs)
	e.Ops.UpdateState(func(st *config.State) error {
		for _, p := range frozen {
			ct := e.Ops.CreateTime(p)
			img, _ := e.Ops.ImagePath(p)
			up := above[p]
			st.Frozen = append(st.Frozen, config.FrozenProcess{PID: p, CreateTime: ct, Image: img, AlertID: a.ID, Since: now, Above: up.above, Runs: up.runs, Script: up.what})
		}
		if blocked && !st.IsBlocked(blockImg) {
			st.Blocked = append(st.Blocked, config.BlockedProgram{Path: blockImg, AlertID: a.ID, Since: now})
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
	fb.recordedAs = a.ID // (a crash from here on: the fallback alert is this one, fallback.go)
	// Once handle is done with a (the alert saved, held, told, or noted
	// quietly), its program's details that need its files are looked up
	// in the background, unless the background check does it (it lists what's
	// loaded while the program is frozen): see Engine.afterAlert. A
	// warning or a note gets the cheap part only (a program of up to
	// cheapProgram fingerprinted), not seconds of reading for every alert.
	collectingDetails := false
	defer func() {
		if test || collectingDetails || a.Process == nil {
			return
		}
		full := a.Tier == config.TierCritical || len(frozen) > 0
		go func() {
			defer func() {
				if r := recover(); r != nil {
					e.Ops.Logf("PANIC looking at what %s ran: %v", a.ID, r)
				}
			}()
			c := caught.Case{AlertID: a.ID, PID: oa.PID, Image: image}
			if starter != nil {
				c = caught.Case{AlertID: a.ID, Image: starter.Image} // (gone: its file only)
				if !starter.Exited {
					c.PID = starter.PID // (held frozen with the tool)
				}
			}
			if e.afterAlert(a, c, full) {
				e.saveCopy(a, "with its program's details")
			}
		}()
	}()
	fb.saved = true
	// Stamped (saveorder.go): an alert this one takes the place of may
	// still have a copy on its way to the disk, which must land first or
	// not at all.
	e.mu.Lock()
	seq := e.saves.stamp(a)
	e.mu.Unlock()
	if err := e.saves.save(e.Ops, a, seq); err != nil {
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
	if !gone || createTime != 0 {
		// (One that had exited joins it by when it started too: its next
		// baits are this same run, one alert. Not one ABA can't say when it
		// started: its PID may be someone else's, whose next bait read is
		// its own alert.)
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
	if access == "read" && !test && len(frozen) == 0 && !gone && a.Tier != config.TierCritical {
		e.noteFirstStrike(v, oa.PID, createTime, image, baitID, oa.Path, a) // (see strike.go)
	}
	e.mu.Lock()
	for p, ct := range members {
		e.incidents[p] = &incident{alert: a, createTime: ct, last: time.Now(), wrecked: isWreck, quiet: quiet, own: own}
	}
	if fb.made != nil {
		fb.made() // (on record: what waited for it joins it, once the lock is free)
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
		return
	}
	if quiet {
		e.Ops.Logf("alert %s: %s read %s, which looks legitimate: noted quietly, no popup", a.ID, image, baitID)
		return
	}

	if v.DecoyOwner && !test && e.repeat(image, baitID, now) {
		// You've been told the decoy goes. It waits for the app to close (see
		// the service's RetireDecoy), and the app reads it again meanwhile:
		// asked once more, not told again.
		e.Ops.Logf("alert %s: repeat of %s reading its own decoy %s, not notified again", a.ID, image, baitID)
		e.noteRetiring(baitID, image)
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
		e.quickOrigin(a, a.Process.Image)
	}
	e.tell(a)
	if v.DecoyOwner {
		e.noteRetiring(baitID, image)
		e.Ops.RetireDecoy(baitID, a.Summary)
	}
	if test {
		// Now, not after the background check, which takes a second or two: `aba test`
		// has its alert already, and the next test's request may arrive
		// meanwhile. Clearing later would wipe that one.
		e.Ops.ClearTest()
	}
	// 7. The background check, now that the alert is out: what had it already taken?
	if needsDetails(a, v, frozen) {
		c := caught.Case{AlertID: a.ID, Test: test, PID: oa.PID, RunnerID: oa.UserID, Image: image, Tree: append([]uint32(nil), a.Process.TreePIDs...),
			Frozen: append([]uint32(nil), frozen...), BaitAt: oa.Time, Conns: append([]procinfo.Conn(nil), a.Process.Connections...),
			Blocked: a.Did(config.ActionBlockProgram), Exited: gone}
		if !gone && len(frozen) == 0 && !e.stillReader(oa) {
			// (Not frozen, and quit since: its number may be another
			// program's, never looked into as this one.)
			c.Exited, gone = true, true
		}
		if len(frozen) > 0 && a.LatencyMS > 0 && !oa.Time.IsZero() {
			c.FrozenAt = oa.Time.Add(time.Duration(a.LatencyMS) * time.Millisecond)
		}
		if classify.CopyTool(image) && cls.SystemBinary(image) && starter == nil && a.Process.Hosted == nil {
			c.CopyCommand = a.Process.CommandLine // (the report: see caught.Case)
		}
		if gone {
			// (When it started, from ABA's record, the watcher or what was
			// seen of it while it ran: zero if not known. Each system's own
			// unit: on macOS and Linux it isn't a FILETIME.)
			c.Start = procinfo.CreateTimeAt(createTime)
		}
		if starter != nil {
			// The starter that had exited: what it, and what it started,
			// did, from when it started (ABA's record knows, or it's "can't
			// tell", as for any program gone before ABA looked). One still
			// running, held frozen with the tool it had read the bait
			// (exitedstarter.go): looked into as itself.
			c.PID, c.Image, c.Exited = starter.PID, starter.Image, starter.Exited
			c.Start = procinfo.CreateTimeAt(starter.CreateTime)
		}
		if oa.Swap != nil {
			c.Wallet = oa.Swap.Replacement
		}
		if oa.Mine != nil {
			c.Wallet, c.WalletNote = oa.Mine.Wallet, "the wallet it mines for"
		}
		scopeToOpener(&c, oa, frozen)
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
			if hs := heldStarter(starter, frozen); hs != 0 {
				kill = append(kill, hs)
			}
		}
		if test {
			e.collectDetails(a, c) // before the test reader is ended below
		} else {
			go e.collectDetails(a, c, kill...)
		}
		collectingDetails = true
	} else if len(injFrozen) > 0 {
		// The browser you're using gets none (it reads your real data all
		// day); the program that put its code into it does, while it's
		// frozen: where it was sending, what it staged, its memory. What its
		// code read inside the browser can't be told from the browser's own
		// opens: that store is "can't tell" (Case.Hijacked).
		c := caught.Case{AlertID: a.ID, PID: injRoot.pid, Image: injRoot.image, Frozen: append([]uint32(nil), injFrozen...),
			BaitAt: oa.Time, Blocked: hasString(alsoBlocked, injRoot.image), Hijacked: baitID, HijackedName: alerts.BrowserName(image)}
		// The browser's own processes (in its tree when it started the
		// browser) open your real data and send all day: "can't tell".
		c.Running = e.ownApps(cls, append(append([]uint32{oa.PID}, host.inst.PIDs...), host.inst.Main))
		go e.collectDetails(a, c)
		collectingDetails = true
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
	return false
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
	ct := oa.Created
	if ct == 0 {
		ct = e.Ops.CreateTime(oa.PID)
	}
	e.mu.Lock()
	hit := alerts.BaitHit{ID: baitID, Name: e.baitNames[baitID], Path: oa.Path, Access: access, Time: oa.Time}
	e.identifyLocked(&hit, e.accountKeyLocked(baitID, false))
	inc := e.incidentOf(oa.PID, ct)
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

// needsDetails: a program caught as a stealer or clipper (or `aba test`'s),
// or anything frozen, gets looked into. A warning about a program that's
// still running free doesn't: it's no verdict that it stole anything.
//
// Nor does the browser you're using that was left running (classify.Verdict
// KeepRunning): it reads your real cookies and passwords all day, so the
// check would announce a theft that is only your browser at work.
func needsDetails(a *alerts.Alert, v classify.Verdict, frozen []uint32) bool {
	if a.Process == nil || v.DecoyOwner || v.Ignored || v.KeepRunning || v.Remote != nil {
		return false // (a remote-session catch: the program that opened it is the person's own)
	}
	switch a.Kind {
	case alerts.KindRead, alerts.KindWrite, alerts.KindDelete, alerts.KindClipper, alerts.KindPoolClient, alerts.KindPassword, alerts.KindElevate, alerts.KindTest,
		alerts.KindOnline, alerts.KindAutostart, alerts.KindDNSBlock:
	default:
		return false
	}
	return v.Tier == config.TierCritical || len(frozen) > 0 || a.Test
}

// collectDetails saves the program's activity before ending it.
func (e *Engine) collectDetails(a *alerts.Alert, c caught.Case, kill ...uint32) {
	defer func() {
		if r := recover(); r != nil {
			e.Ops.Logf("PANIC in the background check of %s: %v", c.AlertID, r)
		}
		for _, k := range kill {
			if err := e.Ops.KillTree(k); err != nil {
				e.Ops.Logf("alert %s: ending pid %d after the background check: %v", c.AlertID, k, err)
			}
		}
	}()
	// What it ran, what it had loaded and who started it, while it's still
	// frozen (the list can't change then): after the alert is out, never
	// before.
	// Keep this bounded so a slow file cannot delay the response indefinitely.
	more := !c.Test && e.afterAlert(a, c, true)
	if more {
		e.saveCopy(a, "with what it ran and loaded")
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
	part, _ := e.partOfItWhy(cls, pid, image)
	return part
}

// partOfItWhy is partOfIt, and why, in a few words for the service log.
func (e *Engine) partOfItWhy(cls *classify.Classifier, pid uint32, image string) (bool, string) {
	switch {
	case image == "":
		return false, "can't see its program"
	case !e.touchable(pid, image):
		return false, "a protected part of the system"
	case !e.Ops.UserSession(pid):
		return false, "not in a user's session (a service)"
	case e.ownPID(pid):
		return false, "ABA itself"
	}
	// (An administrator's program isn't, unless it got its rights by a
	// way around the prompt: see tricked.)
	if e.Ops.Elevated(pid) && !e.trickedImage(cls, pid, image) && !cls.IsUntrusted(image, pid) {
		return false, "runs as administrator"
	}
	sig := e.verifyRunning(pid, image)
	if sig.Unchecked == provenance.UncheckedSlow && !cls.UserWritable(image) {
		return false, "its signature couldn't be checked in time, where only administrators write" // (not frozen with it)
	}
	v := cls.Final(image, pid, classify.Bait{}, sig)
	why := ""
	if len(v.Reasons) > 0 {
		why = v.Reasons[0]
	}
	switch {
	case v.Ignored:
		return false, "trusted (" + why + ")"
	case v.Tier != config.TierCritical:
		return false, "judged " + string(v.Tier) + " itself (" + why + ")"
	}
	return true, "critical itself (" + why + ")"
}

// goneButPartOfIt is partOfIt for a program up a critical reader's chain
// that has exited: judged by its file alone (by path: its PID may be
// someone else's by now), as it would be reading the bait itself. Your
// rules and Windows' own processes still count.
func (e *Engine) goneButPartOfIt(cls *classify.Classifier, anc procinfo.Ancestor) bool {
	image := anc.Image
	if image == "" || !strings.ContainsAny(image, `\/`) || cls.ProtectedProcess(image) || e.isOwn(anc.PID, anc.CreateTime) {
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
	return classify.Verdict{Tier: config.TierCritical, Swept: units, Evasion: v.Evasion, Privilege: v.Privilege, Reasons: append([]string{why}, v.Reasons...),
		ExitedStarter: carriedStarter(v), Starter: carriedLive(v)}
}

// filesUnit stands for all the plain-file baits together (passwords.txt on
// the Desktop, in Documents…).
const filesUnit = "files"

// sweepUnit is what a bait counts as in a sweep. Plain files in your folders
// all count as one: OneDrive, a backup or zipping up Documents legitimately
// reads them all. Each app's data (a browser, Discord, a wallet) counts on its
// own: nothing but a backup of AppData or a stealer goes through those.
func sweepUnit(baitID string) string {
	if s, ok := baits.ByStateID(baitID); ok && s.Kind == baits.KindFile {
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

// unitSecret is what kind of secret a sweep unit (see sweepUnit) stands
// for (classify.SecretOf; "" for none ABA knows).
func unitSecret(unit string) string {
	if unit == filesUnit {
		return classify.SecretFiles
	}
	if s, ok := baits.ByStateID(unit); ok {
		return classify.SecretOf(s.Category, s.ID)
	}
	return ""
}

// kindSweep reports the sweep units that make what pid opened within
// kindWindow a sweep of kinds, or nil if it isn't one: two or more
// unrelated kinds of secrets (classify.SweepGroup: a browser's passwords
// and a wallet, a wallet and a chat app's login, your password files and
// a browser's), not counting what the program is for or does for a good
// reason (classify.SweepCounts: your text files in a text editor, another
// browser's data in a browser). That's what stealer code inside a normal,
// signed program does, so it's critical whoever the program is. The
// processes of the same program that started it count with it (a
// browser's or a chat app's: stealer code may be in any of them), and it
// with them. It goes by what touch recorded: call it after touch. sig may
// be nil (not checked yet): then nothing is excused.
func (e *Engine) kindSweep(cls *classify.Classifier, pid uint32, image string, sig *provenance.Result, now time.Time) []string {
	if cls == nil || pid == 0 {
		return nil
	}
	// Each process's program, worked out once (outside the lock: it looks
	// at the running processes); and the first process of it up its chain,
	// only for this one and those of the same program: no other counts
	// below. (Finding it looks at every running process. Done for every
	// reader each time, ten stealers reading at once had each decision
	// look ten times over, every one of them before its freeze: test,
	// 2026-12-07.)
	e.mu.Lock()
	var unknown []uint32
	for p, sw := range e.touched {
		if !sw.imaged && (p == pid || fresh(sw, now)) {
			unknown = append(unknown, p)
		}
	}
	e.mu.Unlock()
	images := map[uint32]string{}
	for _, p := range unknown {
		img := image
		if p != pid {
			img, _ = e.Ops.ImagePath(p)
		}
		images[p] = img
	}
	e.mu.Lock()
	for p, img := range images {
		if sw := e.touched[p]; sw != nil && !sw.imaged {
			sw.image, sw.imaged = img, true
		}
	}
	mine := e.touched[pid]
	var unrooted []uint32
	images = map[uint32]string{}
	if mine != nil {
		for p, sw := range e.touched {
			if !sw.rooted && sw.imaged && (p == pid || (fresh(sw, now) && sw.image != "" && paths.Same(sw.image, mine.image))) {
				unrooted = append(unrooted, p)
				images[p] = sw.image
			}
		}
	}
	e.mu.Unlock()
	roots := map[uint32]uint32{}
	for _, p := range unrooted {
		roots[p] = e.treeRoot(p, images[p])
	}
	e.mu.Lock()
	for p, r := range roots {
		if sw := e.touched[p]; sw != nil && !sw.rooted {
			sw.root, sw.rooted = r, true
		}
	}
	me := e.touched[pid]
	if me == nil {
		e.mu.Unlock()
		return nil
	}
	units := map[string]bool{}
	for p, sw := range e.touched {
		if p != pid && (!sw.rooted || sw.root != me.root || sw.image == "" || !paths.Same(sw.image, me.image)) {
			continue
		}
		for u, t := range sw.baits {
			if now.Sub(t) < kindWindow {
				units[u] = true
			}
		}
	}
	e.mu.Unlock()
	groups := map[string]bool{}
	var out []string
	for u := range units {
		secret := unitSecret(u)
		if !cls.SweepCounts(image, pid, sig, secret) {
			continue
		}
		groups[classify.SweepGroup(secret)] = true
		out = append(out, u)
	}
	if len(groups) < 2 {
		return nil
	}
	sort.Strings(out)
	return out
}

// fresh reports whether sw has a read within kindWindow.
func fresh(sw *sweep, now time.Time) bool {
	for _, t := range sw.baits {
		if now.Sub(t) < kindWindow {
			return true
		}
	}
	return false
}

// treeRoot is the first process of the same program (image) up the chain
// that started pid, as long as each one on the way is that program too;
// pid itself if its parent is something else.
func (e *Engine) treeRoot(pid uint32, image string) uint32 {
	root := pid
	if image == "" {
		return root
	}
	for _, a := range e.liveAncestors(pid) {
		if a.Image == "" || !paths.Same(a.Image, image) {
			break
		}
		root = a.PID
	}
	return root
}

// kindSweepOf is kindSweep for the event log's path, before the program's
// signature has been looked at: first with nothing excused (no signature
// needed), and only if that's a sweep of kinds, with its signature, and
// with what it's called for the alert. Never for a program that may go
// through everything, or an administrator's own tool (see admins.go), nor
// for a bait read (read) by a run of your scanner (started at ct), still
// running, whose pass is on: a scan goes through every kind, and its pass covers that as
// it covers each read (scannerpass.go). Before, a scan that went through a
// browser's folder and your password files was caught for it whatever you
// had said (Mac look on 4h, after the answer). A read of a run that has
// ended is never looked at with the scanner's view here (its settings can't
// be read any more, so the view would end its pass): lateScannerRead covers
// it when the pass is on record, as before.
func (e *Engine) kindSweepOf(oa *detect.Access, gone, read bool, ct int64) (units []string, reader string) {
	e.mu.Lock()
	cls := e.classifierLocked(e.accountKeyLocked(e.index[paths.Key(oa.Path)], false))
	e.mu.Unlock()
	image := oa.Image
	if live, err := e.Ops.ImagePath(oa.PID); !gone && err == nil && live != "" {
		image = live
	}
	if read {
		cls, _ = e.scannerView(cls, "read", false, oa.PID, ct, image)
	}
	now := time.Now()
	if cls == nil || e.kindSweep(cls, oa.PID, image, nil, now) == nil || !e.kindSweepable(cls, oa.PID, image) {
		return nil, ""
	}
	sig := provenance.Result{}
	if image != "" {
		sig = e.verifyRunning(oa.PID, image)
	}
	if cls.SweepExempt(image, oa.PID, &sig) || (!gone && e.adminKindPass(cls, oa.PID, image, sig)) {
		return nil, ""
	}
	if units = e.kindSweep(cls, oa.PID, image, &sig, now); units == nil || cls.SweepVouched(image, oa.PID, &sig, units) {
		return nil, ""
	}
	return units, cls.ReaderName(image, oa.PID, &sig)
}

// kindSweepVerdict turns a verdict into a critical one: the reader (what
// people call it) went through unrelated kinds of secrets (see kindSweep).
func (e *Engine) kindSweepVerdict(v classify.Verdict, units []string, reader string) classify.Verdict {
	names := e.unitNames(units)
	why := fmt.Sprintf("%s went through unrelated kinds of secrets within %d seconds (%s): that's what stealer code hiding inside a normal program does, and %s has no reason to",
		reader, int(kindWindow.Seconds()), strings.Join(names, ", "), reader)
	return classify.Verdict{Tier: config.TierCritical, Swept: units, Reader: v.Reader, Evasion: v.Privilege != "", Privilege: v.Privilege,
		Reasons: append([]string{why}, v.Reasons...), ExitedStarter: carriedStarter(v), Starter: carriedLive(v)}
}

// newKind reports whether baitID is a kind of secret (see unitSecret) none
// of alert a's baits is.
func newKind(a *alerts.Alert, baitID string) bool {
	secret := unitSecret(sweepUnit(baitID))
	for _, h := range a.Baits {
		if unitSecret(sweepUnit(h.ID)) == secret {
			return false
		}
	}
	return true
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
	return e.ancestorsBy(pid, e.Ops.Lineage)
}

// shellInputs is an Ops that can say where a shell takes its commands
// from (the service's: procinfo.ShellInputOf), for classify's TypedWindow.
type shellInputs interface {
	ShellInput(pid uint32) procinfo.ShellInput
}

// quickLineage is an Ops that can say what started a process from what has
// reached its record of process starts so far, without waiting for the
// rest (the service's: see netrec.Record.LineageNow). late: more may still
// be on its way.
type quickLineage interface {
	LineageNow(pid uint32, createTime int64) (out []procinfo.Ancestor, late bool)
}

// instantView is cls for an instant decision: what started a process comes
// from the record as far as it has got, never waiting for it to catch up
// (Windows hands process starts over about once a second, and a program
// whose starter had exited waited for that before it was frozen: 356 ms
// instead of about 100 on the PC test, 2026-12-10). late is set when a look
// ended where more was on its way: then a verdict that doesn't freeze isn't
// final (see decideInstant). cls itself when Ops can't look without
// waiting.
func (e *Engine) instantView(cls *classify.Classifier, late *atomic.Bool) *classify.Classifier {
	q, ok := e.Ops.(quickLineage)
	if cls == nil || cls.Ancestors == nil || !ok {
		return cls
	}
	v := *cls
	v.Ancestors = func(p uint32) []procinfo.Ancestor {
		return e.ancestorsBy(p, func(pid uint32, ct int64) []procinfo.Ancestor {
			out, l := q.LineageNow(pid, ct)
			if l {
				late.Store(true)
			}
			return out
		})
	}
	return &v
}

// ancestorsBy is ancestors with lineage for ABA's record of process starts.
func (e *Engine) ancestorsBy(pid uint32, lineage func(uint32, int64) []procinfo.Ancestor) []procinfo.Ancestor {
	return e.withCommandLines(e.chainBy(pid, ancestorDepth, lineage))
}

// chainBy is ancestorsBy (room links at most) without the command lines.
// The one walk every chain is made by: Windows' running tree (trueLive)
// as far as it goes, then ABA's record of process starts (fromRecordBy),
// which hands back to the running tree where it reaches a program still
// running. So a link between two running programs is always Windows' own
// word, never only the record's.
func (e *Engine) chainBy(pid uint32, room int, lineage func(uint32, int64) []procinfo.Ancestor) []procinfo.Ancestor {
	if pid == 0 || room <= 0 {
		return nil // (a program judged by its file alone)
	}
	out, done := e.trueLive(pid, room)
	if len(out) > room {
		out = out[:room]
	}
	if i, from, ct, ok := e.reparented(pid, out, lineage); ok {
		// (macOS, Linux: a program whose parent quit is handed to the
		// system's root process, which the running tree then names; ABA's
		// record, the system's own word there, remembers who started it)
		return e.fromRecordRoom(out[:i], from, ct, room, lineage)
	}
	if len(out) == room || done {
		return out
	}
	from, ct := pid, e.Ops.CreateTime(pid)
	if n := len(out); n > 0 {
		from, ct = out[n-1].PID, out[n-1].CreateTime
	}
	if ct == 0 {
		return out // (not known which process it was)
	}
	return e.fromRecordRoom(out, from, ct, room, lineage)
}

// origins is an Ops that can say what really started a process, where it
// named another program as its parent (the service's: see netrec's
// origin.go). faked: real started it (real.PID 0 when the record can't
// name it), and real.Claimed is the parent it named; confirmed false: the
// record didn't see it start, so its parent is only the one it named. ok
// false: the record can't say.
type origins interface {
	Origin(pid uint32, createTime int64) (real procinfo.Ancestor, faked, confirmed, ok bool)
}

// trueLive is liveAncestors (room at most) as ABA's record of process
// starts says they came to be. Where a process named another program as
// its parent (on Windows any program may: a stealer names Explorer, to
// look double-clicked, or a terminal, to look typed), what really started
// it takes that one's place, with the parent it named kept as Claimed, and
// the list goes on from it: as it runs now, or from the record once it
// has exited (the caller goes on from the last one). A parent named by a
// process the record didn't see start is marked Unconfirmed. done: the
// list ends here, at a start made by something the record can't name.
func (e *Engine) trueLive(pid uint32, room int) (out []procinfo.Ancestor, done bool) {
	live := e.liveAncestors(pid)
	o, ok := e.Ops.(origins)
	if !ok {
		return live, false
	}
	cur, ct := pid, e.Ops.CreateTime(pid)
	for _, a := range live {
		if len(out) >= room {
			return out, false
		}
		real, faked, confirmed, known := o.Origin(cur, ct)
		if known && faked {
			if real.PID == 0 {
				return out, true
			}
			real.Exited = real.Exited || real.CreateTime == 0 || e.Ops.CreateTime(real.PID) != real.CreateTime
			if !confirmed {
				// Only the record's start reports say it made this one
				// (the kernel's own record doesn't confirm it, or wasn't
				// running): named, never judged or frozen on that word
				// (procinfo.ReportOnly), and nothing above it is followed.
				real.Recorded, real.Unconfirmed = true, true
				return append(out, real), true
			}
			out = append(out, real)
			if real.Exited || len(out) >= room {
				return out, false
			}
			more, d := e.trueLive(real.PID, room-len(out))
			return append(out, more...), d
		}
		if known && !confirmed {
			a.Unconfirmed = true
		}
		out = append(out, a)
		cur, ct = a.PID, a.CreateTime
	}
	return out, false
}

// fromRecord adds to out (up to ancestorDepth) what started the process
// pid created at ct, as ABA's record of process starts saw it.
func (e *Engine) fromRecord(out []procinfo.Ancestor, pid uint32, ct int64) []procinfo.Ancestor {
	return e.fromRecordBy(out, pid, ct, e.Ops.Lineage)
}

func (e *Engine) fromRecordBy(out []procinfo.Ancestor, pid uint32, ct int64, lineage func(uint32, int64) []procinfo.Ancestor) []procinfo.Ancestor {
	return e.fromRecordRoom(out, pid, ct, ancestorDepth, lineage)
}

// fromRecordRoom is fromRecordBy up to max links in all. Where the
// record's list reaches a program still running (the one it saw), what
// started that one is Windows' running tree again (chainBy), not the
// record's word: so its parent, which Windows lists, is followed and
// judged even where the record couldn't confirm that start (one made
// before the kernel's record was running: after boot, after installing
// ABA without a restart).
func (e *Engine) fromRecordRoom(out []procinfo.Ancestor, pid uint32, ct int64, max int, lineage func(uint32, int64) []procinfo.Ancestor) []procinfo.Ancestor {
	list := lineage(pid, ct)
	for i, a := range list {
		if len(out) >= max {
			break
		}
		// Running still only if it's still the process the record saw
		// (its exit may not have reached the record yet).
		a.Exited = a.Exited || a.CreateTime == 0 || e.Ops.CreateTime(a.PID) != a.CreateTime
		a.Recorded = true
		if !a.Exited && !strings.ContainsAny(a.Image, `\/`) {
			// Known to the record by its short name only (the look at what
			// ran when the record began: after a restart or an update of
			// ABA, every Terminal window's shell): its file, as it runs
			// now. Mac night: a "zsh" was judged a program whose file is
			// gone, and the Terminal window it was was frozen.
			if img, err := e.Ops.ImagePath(a.PID); err == nil && img != "" && e.Ops.CreateTime(a.PID) == a.CreateTime {
				a.Image = img
			}
		}
		out = append(out, a)
		// Past a program still running, the record's next link is
		// followed where it's confirmed (macOS and Linux: always; there a
		// running program whose parent quit is the root process's in the
		// running tree, and the record is the only memory of its real
		// starter). Where it isn't (Windows: that program started before
		// the kernel's record was running), or the record ends there,
		// what started it is the running tree again.
		if !a.Exited && (i+1 >= len(list) || list[i+1].Unconfirmed) {
			return append(out, e.chainBy(a.PID, max-len(out), lineage)...)
		}
	}
	return out
}

// reparented finds, in the running tree out of pid, the first link that
// stands in for a parent that quit: the program it is the parent of was,
// in ABA's record, started by another, confirmed, process that has since
// exited. On macOS and Linux a program's parent changes only so: when its
// parent exits it is handed to the nearest still-running ancestor that
// made itself a "child subreaper" (Linux prctl PR_SET_CHILD_SUBREAPER:
// systemd --user on a desktop, also a container's or a terminal's own),
// else to the system's first process (launchd, init). Which processes are
// subreapers the kernel doesn't say about another process, so this goes by
// what it does, not by names. A program the running parent really started
// (a user service systemd started) has that same parent in the record, so
// it stays credited to it. The chain is out up to i, then the record from
// the program that link was the parent of (from, created at ct). Windows
// keeps a program's parent number when the parent exits (a faked parent
// is trueLive's), so there the record's starter is the running link.
func (e *Engine) reparented(pid uint32, out []procinfo.Ancestor, lineage func(uint32, int64) []procinfo.Ancestor) (i int, from uint32, ct int64, ok bool) {
	if !systemReparents() {
		return 0, 0, 0, false
	}
	from, ct = pid, e.Ops.CreateTime(pid)
	for i, a := range out {
		if i > 0 {
			from, ct = out[i-1].PID, out[i-1].CreateTime
		}
		if ct == 0 || a.Recorded {
			return 0, 0, 0, false // (past what the running tree names)
		}
		rec := lineage(from, ct)
		if len(rec) == 0 || rec[0].Unconfirmed || rec[0].PID == a.PID && (rec[0].CreateTime == 0 || rec[0].CreateTime == a.CreateTime) {
			continue
		}
		if !handedOver(e, rec[0]) {
			continue
		}
		return i, from, ct, true
	}
	return 0, 0, 0, false
}

// systemReparents: this system hands a program whose parent exited to
// another (macOS, Linux); Windows keeps the parent's number. (A variable:
// the tests walk each system's rule on every system.)
var systemReparents = func() bool { return runtime.GOOS != "windows" }

// handedOver: the record's starter s is no longer running (its number is
// free or is another process now), so a program it started has a new
// parent in the running tree. Not known when it started: not said.
func handedOver(e *Engine, s procinfo.Ancestor) bool {
	return s.Exited || s.CreateTime != 0 && e.Ops.CreateTime(s.PID) != s.CreateTime
}

// exitedAncestors are what started a reader that had exited (pid, created
// at ct): from ABA's record of process starts, and where that ends at one
// still running, on from it as ancestors goes. Nothing is asked about pid
// itself, perhaps someone else's by now.
func (e *Engine) exitedAncestors(pid uint32, ct int64) []procinfo.Ancestor {
	if pid == 0 || ct == 0 {
		return nil
	}
	return e.withCommandLines(e.fromRecord(nil, pid, ct))
}

// recordStart is when the reader of oa started (a FILETIME), from ABA's
// record of process starts, when it's the program the event names: 0 if
// the record can't say, or names another program.
func (e *Engine) recordStart(oa *detect.Access) int64 {
	ct, img := e.Ops.StartOf(oa.PID, oa.Time)
	if ct == 0 || (img != "" && oa.Image != "" && !strings.EqualFold(baseName(img), baseName(oa.Image))) {
		return 0
	}
	return ct
}

// baseName is a path's file name, whichever separator it's written with.
func baseName(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// exitedView is cls for judging a reader that had exited (pid, created at
// ct, known from ABA's record of process starts): what started it comes
// from that record (exitedAncestors), and nothing is read off its PID,
// perhaps someone else's by now (its command line, its environment).
func (e *Engine) exitedView(cls *classify.Classifier, pid uint32, ct int64) *classify.Classifier {
	if cls == nil {
		return nil
	}
	v := *cls
	v.Exited = pid
	if anc := cls.Ancestors; anc != nil {
		v.Ancestors = func(p uint32) []procinfo.Ancestor {
			if p == pid {
				return e.exitedAncestors(pid, ct)
			}
			return anc(p)
		}
	}
	// (A copy tool seen while it ran: its command, and what started it, as
	// seen then. See backup.go.)
	seen, saw := e.seenOf(pid, ct)
	if cl := cls.CommandLine; cl != nil {
		v.CommandLine = func(p uint32) string {
			if p == pid {
				if saw {
					return seen.cmd
				}
				if cmd, ok := e.seenCmd(pid, ct); ok {
					return cmd // (a plain reader, as seen in its open: backup.go)
				}
				return e.recordedCmd(pid, ct) // (kept as it started: scriptpin.go)
			}
			return cl(p)
		}
	}
	// (Where it was sending: only as verified while this same run went on,
	// for the command seen then. Nothing is looked up by its PID.)
	v.ExitedDest = func(cmd string) (config.BackupDest, bool) { return e.destOf(pid, ct, cmd) }
	if so := cls.StarterOf; so != nil {
		v.StarterOf = func(p uint32, img string) string {
			if p == pid {
				if saw {
					return seen.starter
				}
				st, _ := e.goneStarter(pid, img, ct)
				return st
			}
			return so(p, img)
		}
	}
	if sc := cls.StarterCmdOf; sc != nil {
		v.StarterCmdOf = func(p uint32, img string) string {
			if p == pid {
				if saw {
					return seen.starterCmd
				}
				_, cmd := e.goneStarter(pid, img, ct)
				return cmd
			}
			return sc(p, img)
		}
	}
	if so := cls.StartOf; so != nil {
		v.StartOf = func(p uint32) int64 {
			if p == pid {
				return ct
			}
			return so(p)
		}
	}
	if sh := cls.SentHosts; sh != nil {
		v.SentHosts = func(p uint32) ([]string, bool) {
			if p == pid {
				return e.sentHostsAt(pid, ct)
			}
			return sh(p)
		}
	}
	if env := cls.Environ; env != nil {
		v.Environ = func(p uint32) []string {
			if p == pid {
				return nil
			}
			return env(p)
		}
	}
	e.exitedScript(&v, pid, ct, seen)
	return &v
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
	return classify.Verdict{Tier: config.TierCritical, Evasion: v.Privilege != "", Privilege: v.Privilege, Reasons: append([]string{why}, v.Reasons...)}
}

// sweepVouched is classify's SweepVouched, before the signature is known
// (sig nil) with it looked at: only a sweep is worth that look (a rule
// pinned to its signer covers it only then).
func (e *Engine) sweepVouched(cls *classify.Classifier, image string, pid uint32, sig *provenance.Result, units []string) bool {
	if cls.SweepVouched(image, pid, sig, units) {
		return true
	}
	if sig != nil || image == "" {
		return false
	}
	s := e.verifyRunning(pid, image)
	return cls.SweepVouched(image, pid, &s, units)
}

func (e *Engine) sweepVerdict(v classify.Verdict, swept []string) classify.Verdict {
	names := e.unitNames(swept)
	why := fmt.Sprintf("it read the data of %d different apps within %d minutes (%s): stealers sweep everything, real apps only touch their own",
		len(swept), int(window.Minutes()), strings.Join(names, ", "))
	return classify.Verdict{Tier: config.TierCritical, Swept: swept, Evasion: v.Privilege != "", Privilege: v.Privilege, Reasons: append([]string{why}, v.Reasons...),
		ExitedStarter: carriedStarter(v), Starter: carriedLive(v)}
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
	exe := a.ShownName() // (a launcher's script by its name: see ShownName)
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
	case a.Kind == alerts.KindPoolClient:
		a.Title = "Crypto miner caught: " + exe + " tried to mine on your " + platform.PC
	case a.Kind == alerts.KindPassword:
		a.Title = passwordTitle(a, v)
	case len(a.Baits) > 0 && a.Baits[0].Access == AccessInjectWallet:
		a.Title = "Stealer caught: " + exe + " tried to change " + walletName(a.Baits[0].Name) + " to steal your recovery phrase"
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
	case a.Kind == alerts.KindDNSBlock:
		a.Title = "The DNS filter blocked a risky site requested by " + exe
	case a.Kind == alerts.KindOnline:
		a.Title = exe + " tried to go online from a folder you marked untrusted"
		if len(a.Baits) > 0 && a.Baits[0].Name != "" && a.Baits[0].Name != onlineName(nil) {
			a.Title = exe + " tried to go online " + a.Baits[0].Name + ", from a folder you marked untrusted"
		}
	case a.Kind == alerts.KindAutostart:
		a.Title = exe + " tried to make itself start with your " + platform.PC + ", from a folder you marked untrusted"
	case v.Copied != nil && v.Tier != config.TierCritical && !a.Test:
		// A command typed at a terminal that copied a whole folder (see
		// typedtwice.go): not a "Possible stealer".
		where := "your home folder"
		if !v.Copied.Home {
			where = baseName(v.Copied.Folder)
		}
		a.Title = "You copied a folder with baits in it: " + exe + " read baits in " + where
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
	case v.Budget != nil && v.Budget.Ask != "":
		// (Something the person set up, at its question: never a
		// "Possible stealer" without another sign. starterask.go.)
		a.Title = askTitle(v.Budget.Ask, v.Budget.AskName, len(v.Budget.Read))
	case v.RealData != nil && v.Tier == config.TierCritical:
		a.Title = threat + ": " + exe + " " + what + " " + realWhatAll(v.RealData)
	case v.RealData != nil:
		a.Title = exe + " " + what + " " + realWhatAll(v.RealData)
	case v.Host && v.Tier == config.TierCritical:
		// (The browser itself is named by what gave it away: see handle.)
		a.Title = threat + " inside " + alerts.BrowserName(exe) + ": a copy of it " + what + " your bait"
		if a.Process != nil && a.Process.Exited {
			a.Title = threat + " inside " + alerts.BrowserName(exe) + ": a copy of it that exited at once " + what + " your bait"
		}
	case v.Honey != nil && v.Tier == config.TierCritical:
		a.Title = threat + ": " + exe + " went for a server only your " + honeyBaitName(v.Honey) + " bait names"
	case v.Honey != nil:
		a.Title = exe + " went for a server only your " + honeyBaitName(v.Honey) + " bait names"
	case v.Strike != nil && v.Tier == config.TierCritical:
		a.Title = threat + ": " + exe + " opened your bait, then contacted " + v.Strike.Name
	case v.Tier == config.TierCritical:
		a.Title = threat + ": " + exe + " " + what + " your bait"
	case v.Yours && len(a.Baits) > 0 && a.Kind == alerts.KindRead:
		// You opened it yourself (see classify's readers.go).
		a.Title = "You opened " + filepath.Base(a.Baits[0].Path) + " in " + readerOr(v, exe)
	case v.Unusual && len(a.Baits) > 0 && a.Kind == alerts.KindRead:
		bait := a.Baits[0].Name
		if bait == "" {
			bait = "a bait"
		}
		a.Title = readerOr(v, exe) + " " + what + " " + bait + ": it has no reason to"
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

// readerOr is what people call the program the verdict is about, when
// ABA knows its kind ("Notepad"), else its file's name.
func readerOr(v classify.Verdict, exe string) string {
	if v.Reader != "" {
		return v.Reader
	}
	return exe
}

// AddressDecoy is the bait ID of the fake wallet address ABA puts on the
// clipboard. It's not a file, so it's never in the index.
const AddressDecoy = "clipboard"

const addressDecoyName = "Clipboard (a fake wallet address)"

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
		reasons = append(reasons, "the bait address: "+sw.Bait+" (a real one, whose key ABA holds: anything sent to it isn't lost)")
	} else {
		reasons = append(reasons, "the bait address: "+sw.Bait+" (invalid on purpose: no wallet accepts it)")
	}
	return classify.Verdict{Tier: config.TierCritical, Reasons: reasons}
}

const PoolLogin = "miners"

const PoolLoginName = "Mining pool (ABA's fake one on this " + platform.PC + ")"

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

func mineVerdict(m *detect.Mine, image string, system bool) classify.Verdict {
	if m == nil {
		m = &detect.Mine{}
	}
	pool := "a mining pool"
	if m.Pool != "" {
		pool = "a mining pool (" + m.Pool + ")"
	}
	reasons := []string{"it tried to mine cryptocurrency on this " + platform.PC + ": it connected to " + pool +
		", which resolves to a decoy on this " + platform.PC + ", and logged in to mine. Hidden miners use your " + platform.PC + " to make money for someone else"}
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
	reasons = append(reasons, "mining on purpose? Then this is your own miner, caught connecting to a decoy: check its settings, then let the program go (answer this alert \"It's mine\", or `aba resume` with its number)")
	return classify.Verdict{Tier: config.TierCritical, Reasons: reasons}
}

// keepGoing is the response acts for verdict v, less everything that would
// stop the program or cut it off when v says never to (a coding agent at
// work, classify.Verdict NoStop): at any protection level, Strict and your
// own included, it's only noted or told.
func keepGoing(acts []config.Action, v classify.Verdict) []config.Action {
	if v.Blocked && !v.NoStop && !config.Has(acts, config.ActionFreeze) {
		// On the blocklist ("Not mine"): frozen at once whatever the
		// protection level says (the person already answered for it).
		acts = append([]config.Action{config.ActionFreeze}, acts...)
	}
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
	return e.SystemAlertWith(kind, tier, title, summary, hits, nil)
}

// SystemAlertWith is SystemAlert with fill (nil: nothing) setting more of
// the alert before it's saved and told.
func (e *Engine) SystemAlertWith(kind string, tier config.Tier, title, summary string, hits []alerts.BaitHit, fill func(*alerts.Alert)) *alerts.Alert {
	now := time.Now()
	a := &alerts.Alert{ID: alerts.NewID(now), Time: now, Kind: kind, Tier: tier, Title: title, Summary: summary,
		Baits: hits, Status: "open", Verdict: classify.Verdict{Tier: tier, Reasons: []string{summary}}}
	if fill != nil {
		fill(a)
	}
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
	} else if runtime.GOOS != "windows" {
		// macOS, Linux: the script a shell, an interpreter or a clipboard
		// watcher runs (wl-paste --watch ~/Downloads/swap.sh), named, like
		// a Windows host program's, instead of the system's own program.
		if s := classify.HostedScript(pid, p.Image); s != "" {
			p.Hosted = &alerts.Hosted{Kind: hosted.KindScript, Path: s, Unchecked: true}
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
	var files []string
	if p.Hosted.File() {
		files = append(files, p.Hosted.Path) // (the script it ran came first: see look)
	}
	files = append(files, p.Image)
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

// cutFile cuts program img off the internet for alert a and records it:
// whether it was cut. Nothing running it on a Mac (config.ErrNothingToCut:
// the Mac cuts processes, not files) records nothing, so the catch never
// says it was cut off, and nothing waits on a cut ("Kill it", "Unfreeze
// once", "Something is cut off").
func (e *Engine) cutFile(a *alerts.Alert, act config.Action, img string) bool {
	err := e.Ops.BlockProgram(img)
	if errors.Is(err, config.ErrNothingToCut) {
		return false
	}
	a.AddAction(act, err, img)
	return err == nil
}

// reportSure is chain up to the first link only ABA's record's start
// reports name (procinfo.ReportOnly), and that link (nil: none).
func reportSure(chain []procinfo.Ancestor) ([]procinfo.Ancestor, *procinfo.Ancestor) {
	return procinfo.ReportSure(chain)
}

// startsUnchecked says the kernel's own record of process starts isn't
// running (Windows), so a starter only the record's start reports name
// couldn't be checked.
func (e *Engine) startsUnchecked() bool {
	k, ok := e.Ops.(KernelStarts)
	if !ok {
		return false
	}
	_, checked := k.KernelOffspring(0, 0)
	return !checked
}

// relaunchFirst: a program you had ended, started again and gone before
// ABA could stop it (words: the service's, empty when it wasn't), said
// first, and never only noted quietly, whoever its read was put down to.
// Told, nothing more done to what it was put down to (Terminal, on the
// Mac look on 4h, lines 1 and 3).
func relaunchFirst(v *classify.Verdict, words string) {
	if words == "" {
		return
	}
	v.Reasons = append([]string{words}, v.Reasons...)
	if v.Tier == config.TierInfo {
		v.Tier = config.TierWarn
	}
}
