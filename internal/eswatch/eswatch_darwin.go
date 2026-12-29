// Package eswatch notices bait files being opened on macOS, through Apple's
// Endpoint Security: for now through eslogger, Apple's command-line client
// for it, which needs root and Full Disk Access but no entitlement from Apple.
//
// eslogger can't be told which files to watch: it reports every open on the
// Mac (on a busy one, thousands a second) as a line of JSON. So each line is
// first searched for the bait paths as plain bytes, and only the few that
// mention one are read as JSON. It reports after the fact: by the time ABA
// hears of an open, the program may have read the file (a few milliseconds
// earlier, typically). A native Endpoint Security client, once Apple grants
// ABA the entitlement, would be told only about the baits and could hold the
// opener inside its open, the way Linux and Windows do; it would replace
// eslogger behind the same Watcher.
//
// Besides the baits it follows two more things, because the program that
// opens a bait is often not the one behind it:
//
//   - Every program started (exec), with its parent, arguments and signature:
//     a short-lived reader (cat, a shell running one line) and what started
//     it are usually gone by the time the engine looks.
//   - Finder's log of who sends it Apple events (finder_darwin.go): a script
//     that tells Finder to copy a file has the file opened by Finder's helper,
//     not by itself.
package eswatch

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Op is what was done to the bait.
type Op int

const (
	Read   Op = iota + 1 // opened for reading, or copied (clone, copyfile)
	Delete               // deleted, or renamed away
	Link                 // given a second name (a hard link)
	Write                // opened only to write: to overwrite it, not to read it
)

// Process is what the kernel said about a process in an event.
type Process struct {
	PID, PPID uint32
	// OrigPPID is the process that started it, whoever its parent is now
	// (macOS hands an orphan to launchd); 0 if eslogger didn't say.
	OrigPPID  uint32
	UID       uint32
	Image     string
	Platform  bool   // Apple's own code
	TeamID    string // the developer's team, for Developer ID and App Store code
	SigningID string
	CSFlags   uint32
	CDHash    string // the running code's fingerprint (hex, lower case; "" unsigned)
	TTY       string // its controlling terminal ("" for none)
	Started   time.Time
}

// CSValid is the kernel's "the signature is valid" flag (CS_VALID).
const CSValid = 0x1

// Event is one bait touched.
type Event struct {
	At   time.Time // when it happened, by the kernel's clock
	Got  time.Time // when the watcher heard of it
	Op   Op
	Kind string // eslogger's name for it: open, clone, copyfile, rename, link, unlink…
	// Path is the bait. Alias is the other name involved: where a hard link
	// or a renamed bait now is.
	Path  string
	Alias string
	// Dev and Ino are the file read, whatever its name (0: not said).
	Dev, Ino uint64
	Proc     Process
}

// Exec is one program started.
type Exec struct {
	Proc  Process
	Args  []string
	Cwd   string
	Stdin string // the terminal its input comes from, "" if a pipe or nothing
}

// Watcher follows eslogger. Set OnEvent (and OnExec, OnStoreOpen) before Run.
type Watcher struct {
	OnEvent func(Event)
	OnExec  func(Exec)
	// OnFork gets every process started (the new one), OnExit every
	// process that ended, with when; OnUp is told when eslogger starts
	// (true) and stops (false). They keep ABA's record of which process
	// started which (see netrec.Record.Offspring).
	OnFork func(Process)
	OnExit func(p Process, at time.Time)
	OnUp   func(up bool)
	// OnStoreOpen gets every read of a file under one of the store prefixes
	// (see SyncStores): the flight recorder's feed. It's never an alert.
	OnStoreOpen func(Event)
	// OnChange gets every change (a write, a rename, a new file, a copy or
	// a link made, a delete) of a file under one of the watched prefixes
	// (see SyncChanges): a wallet app's bundle (wallet software).
	OnChange func(Event)
	Logf     func(format string, a ...any)

	mu      sync.Mutex
	files   []string
	added   map[string]time.Time // bait path (lower case) -> when it became one
	aliases map[string][2]string // another name for a bait (a hard link), in lower case -> as written, the bait
	needles [][]byte
	baitM   *matcher
	stores  [][]byte // the real stores' path prefixes, as needles (see SyncStores)
	storeM  *matcher
	storeID storeIDs // the real stores' files and folders by identity: storeids_darwin.go
	wdirs   []string // folders whose writes are reported (see SyncWriteDirs)
	writeM  *matcher
	onWrite func(Event)
	kids    map[*child]bool // the eslogger processes running (two during a swap)
	changes [][]byte        // the watched prefixes for OnChange, as needles
	changeM *matcher
	running bool
	since   time.Time
	lastErr error
	closed  bool
	wake    chan struct{}
	// unreadTold: when an unreadable event was last told (see unreadable).
	unreadTold time.Time

	// OnGap is told when macOS dropped events (see seq): how many, and from
	// when (on the system's clock) what started may be unseen. dropped 0: a
	// swap of eslogger missed events (see swapLost), how many unknown.
	OnGap func(dropped uint64, since time.Time)

	// Where macOS's numbering of events stands (see seq): seq0 for lines
	// read without a child (tests), when it last skipped, and what was
	// dropped since a skip was last logged.
	seq0      seqState
	lastGap   time.Time
	gapTold   time.Time
	gapUntold uint64

	// lineMu: one line handled at a time, whichever eslogger it came from.
	lineMu sync.Mutex
	// handling: when the line being handled now began (0: none). One
	// that doesn't end holds every later line (StuckSince).
	handling atomic.Int64
	// lineAt: when the last line came; evAt: the event time of the last
	// sampled line (ProcessedTo).
	lineAt, evAt atomic.Int64
	tl           tally // who the lines are about, sampled (flood_darwin.go)
	lim          limits
	spawn        func() (proc, error)
	memOf        func(pid int) (uint64, error)
	lag          atomic.Int64 // how far behind eslogger was at the last sample

	Lines, Bytes, Matched, StoreLines, Swaps atomic.Uint64
	// Unreadable: eslogger lines about a bait or a start that couldn't be read.
	Unreadable atomic.Uint64
	// Gaps is how many times macOS's numbering skipped, Dropped how many
	// events it dropped in all (see seq).
	Gaps, Dropped atomic.Uint64
	// MissedSwaps is how many swaps stopped an eslogger before it had
	// reported everything, Missed about how much time of events they
	// missed (see swapLost); lastMiss when the last was.
	MissedSwaps atomic.Uint64
	Missed      atomic.Int64
	lastMiss    time.Time
}

func New() *Watcher {
	w := &Watcher{wake: make(chan struct{}, 1), lim: defaultLimits, spawn: startEslogger, memOf: footprint}
	labLimits(&w.lim)
	return w
}

// Events eslogger is asked for: everything that reads, copies or moves a
// file, and every program started.
var events = []string{"open", "clone", "copyfile", "rename", "link", "unlink", "exchangedata", "create", "exec", "fork", "exit"}

// ErrNoAccess is returned (by Status) while macOS won't let eslogger run:
// the service lacks Full Disk Access.
var ErrNoAccess = errors.New("macOS won't let ABA watch files until File Access Monitor has Full Disk Access")

// Sync sets which files are baits.
func (w *Watcher) Sync(files []string) {
	w.mu.Lock()
	added := map[string]time.Time{}
	for _, f := range files {
		k := strings.ToLower(f)
		if t, ok := w.added[k]; ok {
			added[k] = t
		} else {
			added[k] = time.Now()
		}
	}
	w.added = added
	for k, a := range w.aliases {
		if _, ok := added[strings.ToLower(a[1])]; !ok {
			delete(w.aliases, k)
		}
	}
	w.files = append([]string(nil), files...)
	w.rebuild()
	w.mu.Unlock()
}

// SyncStores sets the path prefixes of the real stores the flight recorder
// watches (baits.Store.Prefixes). A line that mentions one is read as JSON
// and every read in it handed to OnStoreOpen: which of them are really a
// store's files is for the recorder to say.
func (w *Watcher) SyncStores(prefixes []string) {
	n := needles(prefixes)
	w.mu.Lock()
	w.stores = n
	w.rebuildStores()
	w.mu.Unlock()
}

// SyncChanges sets the path prefixes (folders, app bundles) whose files'
// changes are handed to OnChange.
func (w *Watcher) SyncChanges(prefixes []string) {
	var low [][]byte
	for _, p := range prefixes {
		if p = strings.TrimSuffix(p, "/"); p != "" {
			low = append(low, []byte(strings.ToLower(p)))
		}
	}
	m := newMatcher(needlesFold(prefixes))
	w.mu.Lock()
	w.changes, w.changeM = low, m
	if len(low) == 0 {
		w.changeM = nil
	}
	w.mu.Unlock()
}

// SyncWriteDirs sets the folders whose writes are reported to on: every
// file opened for writing below one, and every file copied, cloned or
// renamed to a place below one (Event.Path: that place; Op: Write). The
// folders are compared whatever the case, as macOS does.
func (w *Watcher) SyncWriteDirs(dirs []string, on func(Event)) {
	n := needlesFold(dirs)
	w.mu.Lock()
	w.wdirs, w.writeM, w.onWrite = append([]string(nil), dirs...), newMatcher(n), on
	if len(dirs) == 0 {
		w.writeM, w.onWrite = nil, nil
	}
	w.mu.Unlock()
}

// under says whether p is below one of the write folders.
func (w *Watcher) under(dirs []string) func(string) (string, string, bool) {
	return func(p string) (string, string, bool) {
		p = onDataVolume(p)
		lp := strings.ToLower(p)
		for _, d := range dirs {
			ld := strings.TrimSuffix(strings.ToLower(d), "/")
			if lp == ld || strings.HasPrefix(lp, ld+"/") {
				return p, "", true
			}
		}
		return "", "", false
	}
}

// AddAlias watches another name a bait was given (a hard link made to it), so
// that reading it by that name is reported as reading the bait.
func (w *Watcher) AddAlias(alias, bait string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	// A queued link event can arrive after Sync removed its bait.
	if _, ok := w.added[strings.ToLower(bait)]; !ok {
		return
	}
	if w.aliases == nil {
		w.aliases = map[string][2]string{}
	}
	w.aliases[strings.ToLower(alias)] = [2]string{alias, bait}
	w.rebuild()
}

// DropAlias stops watching a second name a bait was given.
func (w *Watcher) DropAlias(alias string) {
	w.mu.Lock()
	delete(w.aliases, strings.ToLower(alias))
	w.rebuild()
	w.mu.Unlock()
}

func (w *Watcher) rebuild() {
	all := append([]string(nil), w.files...)
	for _, a := range w.aliases {
		all = append(all, a[0])
	}
	w.needles = needlesFold(all)
	w.baitM = newMatcher(w.needles)
}

// onDataVolume is p without the data volume's own prefix: /Users is a
// firmlink to /System/Volumes/Data/Users, and a file there can be named
// either way. macOS hands eslogger the first; should it ever hand the
// second, it's the same file.
func onDataVolume(p string) string {
	const data = "/System/Volumes/Data"
	if len(p) > len(data) && p[len(data)] == '/' && strings.EqualFold(p[:len(data)], data) {
		return p[len(data):]
	}
	return p
}

// bait says which bait path is, by its own name or another one.
func (w *Watcher) bait(path string) (bait, alias string, ok bool) {
	path = onDataVolume(path)
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, f := range w.files {
		if strings.EqualFold(f, path) {
			return f, "", true
		}
	}
	if a, found := w.aliases[strings.ToLower(path)]; found {
		return a[1], path, true
	}
	return "", "", false
}

// before reports whether ev happened before its file became a bait: eslogger
// reports a moment late, and a file made a bait just after its own program
// wrote it (`aba bait add --file`) would otherwise have that write judged as
// a write to a bait. Only just before, and only heard of just after: what
// the kernel's clock says (ev.At) can't be trusted far, since the clock can
// be set back, so the window is a few seconds, and the time since the file
// became a bait is measured on this process's own (monotonic) clock.
func (w *Watcher) before(ev Event) bool {
	const lag = 5 * time.Second
	w.mu.Lock()
	t, ok := w.added[strings.ToLower(ev.Path)]
	w.mu.Unlock()
	if !ok || !ev.At.Before(t) || t.Sub(ev.At) > lag {
		return false
	}
	got := ev.Got
	if got.IsZero() {
		got = time.Now()
	}
	return got.Sub(t) <= 2*lag // (both from time.Now: monotonic)
}

// Watching reports whether path is one of the baits.
func (w *Watcher) Watching(path string) bool {
	_, _, ok := w.bait(path)
	return ok
}

// Counts reports how many bait files are watched right now, and how many
// should be.
func (w *Watcher) Counts() (armed, want int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.running && time.Since(w.since) > time.Second && w.StuckSince().IsZero() {
		return len(w.files), len(w.files)
	}
	return 0, len(w.files)
}

// Status says whether eslogger is running and its reports are read, and if
// not, why. One whose reading is held inside one line (StuckSince) isn't:
// nothing it reports is seen.
func (w *Watcher) Status() (running bool, since time.Time, err error) {
	stuck := w.StuckSince()
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.running && !stuck.IsZero() {
		return false, w.since, &StuckError{Since: stuck}
	}
	return w.running, w.since, w.lastErr
}

// StuckAfter is how long the handling of one of eslogger's lines may take
// before the watch counts as stuck. Handling one takes milliseconds.
var StuckAfter = 30 * time.Second

// StuckSince is when the handling of the line being handled now began, if
// it has gone on for StuckAfter (zero otherwise): a fact ABA measures, not
// a guess from how long nothing came.
func (w *Watcher) StuckSince() time.Time {
	h := w.handling.Load()
	if h == 0 {
		return time.Time{}
	}
	at := time.Unix(0, h)
	if time.Since(at) < StuckAfter {
		return time.Time{}
	}
	return at
}

// StuckError is Status's error while the watch is stuck (StuckSince).
type StuckError struct{ Since time.Time }

func (e *StuckError) Error() string {
	return "ABA's handling of one of eslogger's reports hasn't finished since " + e.Since.Format("15:04:05")
}

// readerState says, for the log, whether the reading of eslogger's output
// is held inside one line (and where: its goroutine's stack), or waits for
// more output.
func (w *Watcher) readerState() string {
	h := w.handling.Load()
	if h == 0 {
		return "it was waiting for more of eslogger's output"
	}
	return "it was held inside the handling of one line since " + time.Unix(0, h).Format("15:04:05.000") + ": " + readerStack()
}

// readerStack is the stack of the goroutine reading eslogger's output, on
// one line, to find what held it.
func readerStack() string {
	buf := make([]byte, 1<<20)
	buf = buf[:runtime.Stack(buf, true)]
	for _, g := range bytes.Split(buf, []byte("\n\n")) {
		// (The one inside a line: its innermost frame of this package isn't
		// readFrom itself, as it is for one waiting for output, or for its
		// turn behind it.)
		i := bytes.Index(g, []byte("eswatch."))
		if bytes.Contains(g, []byte("eswatch.(*Watcher).readFrom")) && i >= 0 && !bytes.HasPrefix(g[i:], []byte("eswatch.(*Watcher).readFrom")) {
			return strings.Join(strings.Fields(string(g)), " ")
		}
	}
	return "(its stack wasn't found)"
}

// Close stops watching.
func (w *Watcher) Close() {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	w.closed = true
	var kids []*child
	for c := range w.kids {
		kids = append(kids, c)
	}
	w.mu.Unlock()
	for _, c := range kids {
		go stop(c)
	}
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// Retry makes Run try eslogger again now instead of at its next attempt
// (after Full Disk Access was switched on).
func (w *Watcher) Retry() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

func (w *Watcher) logf(f string, a ...any) {
	if w.Logf != nil {
		w.Logf(f, a...)
	}
}

// Run keeps eslogger running until Close: it's started again whenever it
// stops (macOS may end it; Full Disk Access may be switched on only later).
//
// One that was watching and stopped (macOS ended it, or something killed
// it) is started again at once: every moment it's down is a moment no bait
// open is seen. Test 2026-12-14: with the doubling wait below, a program
// that killed eslogger a few times in a row left ABA blind for 32 s. Only
// when it keeps stopping as soon as it's up (restartQuick times within a
// minute) does the wait grow, and then to restartMax at most. A start
// that fails (eslogger can't be run at all) keeps the doubling wait.
func (w *Watcher) Run() {
	wait := time.Second
	quick := 0 // eslogger stopped after watching, within a minute of each other
	var lastQuick time.Time
	for {
		w.mu.Lock()
		closed := w.closed
		w.mu.Unlock()
		if closed {
			return
		}
		started := time.Now()
		up, err := w.runOnce()
		w.mu.Lock()
		w.running = false
		if w.closed {
			w.mu.Unlock()
			return
		}
		w.lastErr = err
		w.mu.Unlock()
		ran := time.Since(started)
		if ran > time.Minute {
			wait = time.Second
		}
		pause := wait
		switch {
		case errors.Is(err, ErrNoAccess):
			// Asking is what puts the program in Full Disk Access's list.
			touchPrivacyDatabase()
			wait, pause = 3*time.Second, 3*time.Second
		case up:
			if time.Since(lastQuick) > time.Minute {
				quick = 0
			}
			quick++
			lastQuick = time.Now()
			pause = restartPause
			if quick > restartQuick {
				pause = min(wait, restartMax)
				wait = min(wait*2, restartMax)
			}
			w.logf("eslogger stopped after watching for %s: %v; bait opens aren't seen until it's back: starting it again in %s", ran.Round(time.Millisecond), err, pause)
		default:
			w.logf("eslogger stopped: %v; starting it again in %s", err, wait)
			if wait < 30*time.Second {
				wait *= 2
			}
		}
		select {
		case <-w.wake:
		case <-time.After(pause):
		}
	}
}

// How soon an eslogger that was watching is started again (see Run).
const (
	restartPause = 100 * time.Millisecond
	restartQuick = 5
	restartMax   = 5 * time.Second
)

// touchPrivacyDatabase tries to read a file only programs with Full Disk
// Access may read. The attempt is what makes macOS list the program in
// System Settings > Privacy & Security > Full Disk Access, ready to be
// switched on.
func touchPrivacyDatabase() {
	if f, err := os.Open("/Library/Application Support/com.apple.TCC/TCC.db"); err == nil {
		f.Close()
	}
}

// HasFullDiskAccess reports whether this process may read what only
// programs with Full Disk Access may.
func HasFullDiskAccess() bool {
	f, err := os.Open("/Library/Application Support/com.apple.TCC/TCC.db")
	if err != nil {
		return false
	}
	f.Close()
	return true
}

// runOnce starts eslogger and keeps it going (swapped for a fresh one when
// it grows too big or old) until it stops. up: it had started (and was
// watching) before it stopped.
func (w *Watcher) runOnce() (up bool, err error) {
	c, err := w.start(nil)
	if err != nil {
		return false, err
	}
	w.mu.Lock()
	w.running, w.since, w.lastErr = true, time.Now(), nil
	w.mu.Unlock()
	if w.OnUp != nil {
		w.OnUp(true)
	}
	err = w.supervise(c)
	if w.OnUp != nil {
		w.OnUp(false)
	}
	return true, err
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	return l
}

type limited struct {
	w io.Writer
	n int
}

func (l *limited) Write(p []byte) (int, error) {
	if l.n > 0 {
		k := min(len(p), l.n)
		l.w.Write(p[:k])
		l.n -= k
	}
	return len(p), nil
}

var (
	execMarks = [][]byte{[]byte(`"event_type":9,`), []byte(`"event_type":9}`)}
	// ES_EVENT_TYPE_NOTIFY_FORK and _EXIT.
	forkMarks = [][]byte{[]byte(`"event_type":11,`), []byte(`"event_type":11}`)}
	exitMarks = [][]byte{[]byte(`"event_type":15,`), []byte(`"event_type":15}`)}
	self      = uint32(os.Getpid())
)

func (w *Watcher) read(out io.Reader) { w.readFrom(nil, out) }

// readFrom hands every line of c's output to line, once (see gate).
func (w *Watcher) readFrom(c *child, out io.Reader) {
	r := bufio.NewReaderSize(out, 4<<20)
	st := &w.seq0
	if c != nil {
		st = &c.seq
	}
	for {
		line, err := r.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			w.lineMu.Lock()
			st.lost()
			w.lineMu.Unlock()
			// One event bigger than the buffer (an exec with a huge
			// environment): skip the rest of it.
			for err == bufio.ErrBufferFull {
				_, err = r.ReadSlice('\n')
			}
			continue
		}
		if len(line) > 0 {
			n := w.Lines.Add(1)
			w.Bytes.Add(uint64(len(line)))
			w.lineAt.Store(time.Now().UnixNano())
			w.lineMu.Lock()
			w.handling.Store(time.Now().UnixNano())
			w.seq(st, line, time.Now())
			if n%tallyEvery == 0 {
				w.tallyLine(line, time.Now())
			}
			if c == nil || !c.gated || w.gate(c, line) {
				w.line(line)
				labHold(line)
			}
			w.handling.Store(0)
			w.lineMu.Unlock()
			if n%4096 == 0 {
				w.sampleLag(line, time.Now())
			}
		}
		if err != nil {
			return
		}
	}
}

func (w *Watcher) line(line []byte) {
	got := time.Now()
	w.mu.Lock()
	bm, sm, ss, cm, cs := w.baitM, w.storeM, w.stores, w.changeM, w.changes
	sid := w.storeID
	wm, wd, onWrite := w.writeM, w.wdirs, w.onWrite
	w.mu.Unlock()
	if w.OnFork != nil && matchAny(line, forkMarks) {
		var e rawEvent
		if json.Unmarshal(line, &e) == nil {
			if p, ok := e.fork(); ok {
				w.OnFork(p)
			}
		}
		return
	}
	if w.OnExit != nil && matchAny(line, exitMarks) {
		var e rawEvent
		if json.Unmarshal(line, &e) == nil {
			if _, ok := e.Event["exit"]; ok {
				at, err := time.Parse(time.RFC3339Nano, e.Time)
				if err != nil {
					at = got
				}
				w.OnExit(e.Process.facts(), at)
			}
		}
		return
	}
	isExec := matchAny(line, execMarks)
	isBait := !isExec && bm.match(line)
	isStore := !isExec && w.OnStoreOpen != nil && (sm.match(line) || sid.hit(line))
	isChange := !isExec && w.OnChange != nil && cm != nil && cm.match(line)
	isWrite := !isExec && onWrite != nil && wm != nil && wm.match(line)
	if !isExec && !isBait && !isStore && !isChange && !isWrite {
		return
	}
	var e rawEvent
	if err := json.Unmarshal(line, &e); err != nil {
		// Never silently: an event about a bait that can't be read is a
		// bait open ABA didn't judge.
		w.unreadable(err, isExec)
		return
	}
	if isExec {
		if x, ok := e.exec(); ok && w.OnExec != nil {
			w.OnExec(x)
		}
		return
	}
	if e.Process.AuditToken.Pid == self {
		return // ABA's own service planting and checking baits
	}
	if isChange {
		for _, ev := range e.changes(got, cs) {
			w.OnChange(ev)
		}
	}
	if isWrite {
		for _, ev := range e.writes(got, w.under(wd)) {
			onWrite(ev)
		}
	}
	if isStore {
		w.StoreLines.Add(1)
		w.storeRenames(&e, ss, sid)
		for _, ev := range e.touches(got, w.storeOf(ss, &e, sid), nil) {
			if ev.Op == Read {
				w.OnStoreOpen(ev)
			}
		}
	}
	if !isBait {
		return
	}
	for _, ev := range e.touches(got, w.bait, w.DropAlias) {
		if w.before(ev) {
			continue
		}
		w.Matched.Add(1)
		if w.OnEvent != nil {
			w.OnEvent(ev)
		}
	}
}

// unreadable says, at most once every 10 minutes, that eslogger lines about
// baits (or program starts) couldn't be read, with how many since.
func (w *Watcher) unreadable(err error, exec bool) {
	n := w.Unreadable.Add(1)
	what := "a bait"
	if exec {
		what = "a program start"
	}
	w.mu.Lock()
	tell := time.Since(w.unreadTold) > 10*time.Minute
	if tell {
		w.unreadTold = time.Now()
	}
	w.mu.Unlock()
	if tell {
		w.logf("an eslogger event about %s couldn't be read (%v); %d such event(s) since ABA started", what, err, n)
	}
}

// ---- eslogger's JSON ----

type auditToken struct {
	Pid  uint32 `json:"pid"`
	EUID uint32 `json:"euid"`
}

type file struct {
	Path string    `json:"path"`
	Stat *fileStat `json:"stat"`
}

// fileStat is what of a file's stat ABA uses: which file it is.
type fileStat struct {
	Dev devNum `json:"st_dev"`
	Ino uint64 `json:"st_ino"`
}

// devNum is a stat's st_dev, a dev_t: eslogger writes it as the signed
// 32-bit number it is, and devfs's is often negative (test 2026-12-14: the
// terminal of everything started in Terminal, /dev/ttys001, had st_dev
// -283971860). Read as a plain unsigned number, that one failed the whole
// event, so whatever ran in Terminal (AMOS's script copying 78 baits) was
// never seen. Kept as its 32 bits, the way the rest of ABA keeps a
// syscall.Stat_t's Dev (uint64(uint32(…))).
type devNum uint64

func (d *devNum) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		return nil
	}
	n, err := strconv.ParseInt(string(b), 10, 64)
	if err != nil {
		u, uerr := strconv.ParseUint(string(b), 10, 64)
		if uerr != nil {
			return err
		}
		*d = devNum(u)
		return nil
	}
	if n < 0 {
		*d = devNum(uint32(int32(n)))
	} else {
		*d = devNum(n)
	}
	return nil
}

type rawProcess struct {
	AuditToken auditToken `json:"audit_token"`
	PPid       uint32     `json:"ppid"`
	OrigPPid   uint32     `json:"original_ppid"`
	Executable file       `json:"executable"`
	SigningID  string     `json:"signing_id"`
	TeamID     *string    `json:"team_id"`
	CSFlags    uint32     `json:"codesigning_flags"`
	CDHash     string     `json:"cdhash"`
	Platform   bool       `json:"is_platform_binary"`
	StartTime  string     `json:"start_time"`
	TTY        *file      `json:"tty"`
}

func (p *rawProcess) facts() Process {
	out := Process{PID: p.AuditToken.Pid, PPID: p.PPid, OrigPPID: p.OrigPPid, UID: p.AuditToken.EUID, Image: p.Executable.Path,
		Platform: p.Platform, SigningID: p.SigningID, CSFlags: p.CSFlags, CDHash: strings.ToLower(p.CDHash)}
	if strings.Trim(out.CDHash, "0") == "" {
		out.CDHash = "" // (all zeroes: no signature)
	}
	if p.TeamID != nil {
		out.TeamID = *p.TeamID
	}
	if p.TTY != nil {
		out.TTY = p.TTY.Path
	}
	out.Started, _ = time.Parse(time.RFC3339Nano, p.StartTime)
	return out
}

type rawEvent struct {
	Time    string                     `json:"time"`
	Process rawProcess                 `json:"process"`
	Event   map[string]json.RawMessage `json:"event"`
}

// fork is the process a fork event says was started.
func (e *rawEvent) fork() (Process, bool) {
	raw, ok := e.Event["fork"]
	if !ok {
		return Process{}, false
	}
	var x struct {
		Child rawProcess `json:"child"`
	}
	if json.Unmarshal(raw, &x) != nil || x.Child.AuditToken.Pid == 0 {
		return Process{}, false
	}
	return x.Child.facts(), true
}

func (e *rawEvent) exec() (Exec, bool) {
	raw, ok := e.Event["exec"]
	if !ok {
		return Exec{}, false
	}
	var x struct {
		Target rawProcess `json:"target"`
		Args   []string   `json:"args"`
		Cwd    *file      `json:"cwd"`
		FDs    []struct {
			FD     int `json:"fd"`
			FDType int `json:"fdtype"`
		} `json:"fds"`
	}
	if json.Unmarshal(raw, &x) != nil {
		return Exec{}, false
	}
	out := Exec{Proc: x.Target.facts(), Args: x.Args}
	if x.Cwd != nil {
		out.Cwd = x.Cwd.Path
	}
	// Its input: a file (fdtype 1) when it's a terminal; a pipe (6) or
	// socket (2) otherwise.
	for _, fd := range x.FDs {
		if fd.FD == 0 && fd.FDType == 1 {
			out.Stdin = out.Proc.TTY
		}
	}
	return out, true
}

// storeOf is touches' matcher for the real stores: a path under one of the
// prefixes (the recorder says which store, if any, it belongs to).
func (w *Watcher) storeOf(ss [][]byte, e *rawEvent, sid storeIDs) func(string) (string, string, bool) {
	var stats map[string]fileStat // (read from the event only when needed)
	statOf := func(p string) (fileStat, bool) {
		if stats == nil {
			stats = e.stats()
		}
		st, ok := stats[p]
		return st, ok
	}
	return func(p string) (string, string, bool) {
		p = onDataVolume(p)
		if q := sid.unalias(p); q != "" && named(ss, q) {
			return q, p, true // (a watched folder, renamed: followed first)
		}
		if named(ss, p) {
			if sid.known(p) {
				if st, ok := statOf(p); ok {
					w.storeSeen(p, st) // (made anew under its name: the new file is it)
				}
			}
			return p, "", true
		}
		if st, ok := statOf(p); ok {
			if q, ok := sid.which(st, false); ok {
				return q, p, true
			}
		}
		return "", "", false
	}
}

// named says whether p is under one of the store prefixes ss.
func named(ss [][]byte, p string) bool {
	q, _ := json.Marshal(p)
	q = q[1 : len(q)-1]
	for _, n := range ss {
		if bytes.HasPrefix(q, n) {
			return true
		}
	}
	return false
}

// touches lists the baits this event is about.
func (e *rawEvent) touches(got time.Time, baitOf func(string) (string, string, bool), dropAlias func(string)) []Event {
	at, err := time.Parse(time.RFC3339Nano, e.Time)
	if err != nil {
		at = got
	}
	base := Event{At: at, Got: got, Proc: e.Process.facts()}
	var out []Event
	add := func(op Op, path, alias string) {
		if path == "" {
			return
		}
		bait, via, ok := baitOf(path)
		if !ok {
			return
		}
		if via != "" && op == Delete && dropAlias != nil {
			// Removing (or renaming) the second name a bait was given leaves
			// the bait where it was: nothing to report, and nothing more to
			// watch under that name.
			dropAlias(via)
			return
		}
		if via != "" && op != Link {
			alias = via // read through a hard link it made earlier
		}
		ev := base
		ev.Op, ev.Path, ev.Alias = op, bait, alias
		out = append(out, ev)
	}
	for kind, raw := range e.Event {
		base.Kind, base.Dev, base.Ino = kind, 0, 0
		var x map[string]json.RawMessage
		if json.Unmarshal(raw, &x) != nil {
			continue
		}
		switch kind {
		case "open":
			var flag uint32
			json.Unmarshal(x["fflag"], &flag)
			switch {
			case flag&0x1 != 0: // FREAD
				base.Dev, base.Ino = idOf(x["file"])
				add(Read, pathOf(x["file"]), "")
			case flag&0x2 != 0: // FWRITE alone: what ransomware and wipers ask for
				add(Write, pathOf(x["file"]), "")
			}
		case "clone", "copyfile":
			base.Dev, base.Ino = idOf(x["source"])
			add(Read, pathOf(x["source"]), "")
		case "link":
			var dir file
			var name string
			json.Unmarshal(x["target_dir"], &dir)
			json.Unmarshal(x["target_filename"], &name)
			add(Link, pathOf(x["source"]), join(dir.Path, name))
		case "rename":
			add(Delete, pathOf(x["source"]), renameTarget(x["destination"]))
		case "unlink":
			add(Delete, pathOf(x["target"]), "")
		case "exchangedata":
			// Swapping a bait's contents with another file's: a read of it.
			add(Read, pathOf(x["file1"]), pathOf(x["file2"]))
			add(Read, pathOf(x["file2"]), pathOf(x["file1"]))
		}
	}
	return out
}

// changes lists what this event changed under one of the prefixes ps (as
// needles): a file opened to write, made, renamed (either name), linked
// to, copied to, deleted. Op is Write for all of them; Kind says which.
func (e *rawEvent) changes(got time.Time, ps [][]byte) []Event {
	at, err := time.Parse(time.RFC3339Nano, e.Time)
	if err != nil {
		at = got
	}
	under := func(p string) bool {
		q := []byte(strings.ToLower(p))
		for _, n := range ps {
			if bytes.HasPrefix(q, n) && (len(q) == len(n) || q[len(n)] == '/') {
				return true
			}
		}
		return false
	}
	base := Event{At: at, Got: got, Op: Write, Proc: e.Process.facts()}
	var out []Event
	add := func(kind, p, alias string) {
		if p = onDataVolume(p); under(p) {
			ev := base
			ev.Kind, ev.Path, ev.Alias = kind, p, alias
			out = append(out, ev)
		}
	}
	for kind, raw := range e.Event {
		var x map[string]json.RawMessage
		if json.Unmarshal(raw, &x) != nil {
			continue
		}
		switch kind {
		case "open":
			var flag uint32
			json.Unmarshal(x["fflag"], &flag)
			if flag&0x2 != 0 { // FWRITE
				add(kind, pathOf(x["file"]), "")
			}
		case "create":
			add(kind, renameTarget(x["destination"]), "")
		case "rename":
			src, dst := pathOf(x["source"]), renameTarget(x["destination"])
			if under(dst) {
				add(kind, dst, src)
			} else {
				add(kind, src, dst)
			}
		case "unlink":
			add(kind, pathOf(x["target"]), "")
		case "link":
			var dir file
			var name string
			json.Unmarshal(x["target_dir"], &dir)
			json.Unmarshal(x["target_filename"], &name)
			add(kind, join(dir.Path, name), pathOf(x["source"]))
		case "clone", "copyfile":
			var dir file
			var name string
			json.Unmarshal(x["target_dir"], &dir)
			json.Unmarshal(x["target_name"], &name)
			add(kind, join(dir.Path, name), pathOf(x["source"]))
			if t := pathOf(x["target_file"]); t != "" {
				add(kind, t, pathOf(x["source"]))
			}
		case "exchangedata":
			add(kind, pathOf(x["file1"]), pathOf(x["file2"]))
			add(kind, pathOf(x["file2"]), pathOf(x["file1"]))
		}
	}
	return out
}

// writes lists the files this event wrote, or put in place, that inside
// says are wanted: a file opened for writing (with or without reading), the
// new file of a copy or clone, and the new name of a rename.
func (e *rawEvent) writes(got time.Time, inside func(string) (string, string, bool)) []Event {
	at, err := time.Parse(time.RFC3339Nano, e.Time)
	if err != nil {
		at = got
	}
	base := Event{At: at, Got: got, Proc: e.Process.facts(), Op: Write}
	var out []Event
	add := func(kind, path string) {
		if path == "" {
			return
		}
		if _, _, ok := inside(path); ok {
			ev := base
			ev.Kind, ev.Path = kind, path
			out = append(out, ev)
		}
	}
	for kind, raw := range e.Event {
		var x map[string]json.RawMessage
		if json.Unmarshal(raw, &x) != nil {
			continue
		}
		switch kind {
		case "open":
			var flag uint32
			json.Unmarshal(x["fflag"], &flag)
			if flag&0x2 != 0 { // FWRITE
				add(kind, pathOf(x["file"]))
			}
		case "clone":
			var name string
			json.Unmarshal(x["target_name"], &name)
			add(kind, join(pathOf(x["target_dir"]), name))
		case "copyfile":
			if t := pathOf(x["target_file"]); t != "" {
				add(kind, t)
				continue
			}
			var name string
			json.Unmarshal(x["target_name"], &name)
			add(kind, join(pathOf(x["target_dir"]), name))
		case "rename":
			add(kind, renameTarget(x["destination"]))
		case "create":
			// A new file: macOS reports its creation, not an open to write.
			add(kind, renameTarget(x["destination"]))
		}
	}
	return out
}

func pathOf(raw json.RawMessage) string {
	var f file
	if len(raw) == 0 || json.Unmarshal(raw, &f) != nil {
		return ""
	}
	return f.Path
}

// idOf is which file raw is (0, 0 when its stat isn't there).
func idOf(raw json.RawMessage) (dev, ino uint64) {
	var f file
	if len(raw) == 0 || json.Unmarshal(raw, &f) != nil || f.Stat == nil {
		return 0, 0
	}
	return uint64(f.Stat.Dev), f.Stat.Ino
}

func renameTarget(raw json.RawMessage) string {
	var d struct {
		Existing *file `json:"existing_file"`
		New      *struct {
			Dir      file   `json:"dir"`
			Filename string `json:"filename"`
		} `json:"new_path"`
	}
	if json.Unmarshal(raw, &d) != nil {
		return ""
	}
	if d.Existing != nil {
		return d.Existing.Path
	}
	if d.New != nil {
		return join(d.New.Dir.Path, d.New.Filename)
	}
	return ""
}

func join(dir, name string) string {
	if dir == "" || name == "" {
		return ""
	}
	return strings.TrimSuffix(dir, "/") + "/" + name
}

// needlesFold is needles for the paths as written and in lower case (an
// alias is kept in lower case).
func needlesFold(paths []string) [][]byte {
	var all []string
	for _, p := range paths {
		all = append(all, p)
		if l := strings.ToLower(p); l != p {
			all = append(all, l)
		}
	}
	return needles(all)
}

// needles turns bait paths into the byte strings to look for in a raw line,
// so that only lines about a bait are ever read as JSON. JSON may write "/"
// as "\/", so both spellings are searched. File names are compared as
// written: macOS hands eslogger the name the file has on disk.
func needles(paths []string) [][]byte {
	var n [][]byte
	for _, p := range paths {
		q, _ := json.Marshal(p)
		plain := q[1 : len(q)-1]
		n = append(n, append([]byte(nil), plain...))
		if esc := bytes.ReplaceAll(plain, []byte("/"), []byte(`\/`)); !bytes.Equal(esc, plain) {
			n = append(n, esc)
		}
	}
	return n
}

// matcher finds any of a set of needles in a line in about one pass, not
// one per needle: needles are grouped by their first bytes (bait and store
// paths nearly all start with the home folder), each group's first bytes
// are searched for once, and only where they occur are the needles compared.
type matcher struct {
	groups []group
}

type group struct {
	anchor []byte
	rest   [][]byte // each needle, past the anchor
}

const anchorLen = 10

func newMatcher(ns [][]byte) *matcher {
	m := &matcher{}
	idx := map[string]int{}
	for _, n := range ns {
		k := len(n)
		if k > anchorLen {
			k = anchorLen
		}
		a := string(n[:k])
		i, ok := idx[a]
		if !ok {
			i = len(m.groups)
			idx[a] = i
			m.groups = append(m.groups, group{anchor: []byte(a)})
		}
		m.groups[i].rest = append(m.groups[i].rest, n[k:])
	}
	return m
}

func (m *matcher) match(line []byte) bool {
	if m == nil {
		return false
	}
	for _, g := range m.groups {
		for off := 0; off < len(line); {
			i := bytes.Index(line[off:], g.anchor)
			if i < 0 {
				break
			}
			at := off + i + len(g.anchor)
			for _, r := range g.rest {
				if bytes.HasPrefix(line[at:], r) {
					return true
				}
			}
			off += i + 1
		}
	}
	return false
}

func matchAny(line []byte, ns [][]byte) bool {
	for _, n := range ns {
		if bytes.Contains(line, n) {
			return true
		}
	}
	return false
}
