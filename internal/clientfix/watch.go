package clientfix

import (
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
)

// Watch is what the service keeps between looks at the startup files (the
// health check, a catch's report, a write seen live), and decides what each
// look comes to. One look at a time: one doesn't put back what another is
// keeping as evidence.
type Watch struct {
	mu sync.Mutex
	// recent are the files put back lately (the newest last), with the
	// program seen writing each (0: none was), for the report of the
	// program caught for it.
	recent []recentFix
	// told are the files already alerted about without a catch (by
	// path|SHA-256, or path|unreadable): each is alerted about once, not
	// every five minutes.
	told map[string]bool
	// unread is how many health checks in a row couldn't read a file.
	unread map[string]int
	// failed is how many times a file (path|SHA-256) couldn't be put back.
	failed map[string]int
	// Busy says whether a file has a look of its own coming, for a write
	// just seen (the live watch: see the service's clientWritten). The health
	// check leaves it to that: put back first, the writer would go uncaught.
	Busy func(path string) bool
	// Now and Logf: tests swap them.
	Now  func() time.Time
	Logf func(format string, args ...any)
}

type recentFix struct {
	alerts.ClientFix
	pid uint32
}

const (
	// keepRecent is how long a file put back stays in recent.
	keepRecent = 2 * time.Hour
	// maxTries is how many times the same file (the same contents in the
	// same place) is put back before ABA stops trying: something puts it
	// straight back, or won't let it be written. It's alerted about all
	// the same, and its evidence is kept once.
	maxTries = 3
	// unreadAfter is how many health checks in a row may fail to read a
	// file (it's being written, or replaced by Discord's updater) before
	// that's alerted about. A file made so that ABA won't read it the safe
	// way (baits.Blocked) is alerted about at once.
	unreadAfter = 2
	// maxTold: past this many, what was told is forgotten (and may be told
	// again), so a file rewritten all day doesn't grow it without end.
	maxTold = 1000
	// duringSlack is how much earlier than the program's start a file may
	// have changed and still count as its doing (the file's time is the
	// file system's clock).
	duringSlack = 5 * time.Second
)

func (w *Watch) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

func (w *Watch) logf(format string, args ...any) {
	if w.Logf != nil {
		w.Logf(format, args...)
	}
}

func (w *Watch) init() {
	if w.told == nil || len(w.told) > maxTold {
		w.told = map[string]bool{}
	}
	if w.unread == nil {
		w.unread = map[string]int{}
	}
	if w.failed == nil {
		w.failed = map[string]int{}
	}
}

// tellOnce reports whether key wasn't told yet, and marks it told.
func (w *Watch) tellOnce(key string) bool {
	if w.told[key] {
		return false
	}
	w.told[key] = true
	return true
}

// tellAgain reports whether code found in a file (key) is to be alerted
// about: the first time; and every time it was put back, since then it was
// written again (a stealer that keeps putting its code back). A file that
// couldn't be put back is told about once, not every five minutes.
func (w *Watch) tellAgain(key string, fix alerts.ClientFix) bool {
	first := w.tellOnce(key)
	if fix.Restored {
		delete(w.told, key)
		return true
	}
	return first
}

// Told marks a loader of path (with that SHA-256) as alerted about already
// (it was, as it was written): the health check doesn't again.
func (w *Watch) Told(path, sum string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.init()
	w.told[path+"|"+sum] = true
}

func (w *Watch) note(f alerts.ClientFix, pid uint32) {
	cut := w.now().Add(-keepRecent)
	keep := w.recent[:0]
	for _, r := range w.recent {
		if r.Time.After(cut) {
			keep = append(keep, r)
		}
	}
	w.recent = append(keep, recentFix{f, pid})
}

// restore puts file s back unless it has failed maxTries times already
// (then ok is false, and nothing is done). A failed try is counted.
func (w *Watch) restore(s Seen, o IO, pid uint32) (fix alerts.ClientFix, ok bool) {
	key := s.Path + "|" + s.Sum()
	if s.Data == nil && s.Hash == "" {
		key = "" // (too big to read, and its hash unknown: every such file would share one count; not counted)
	}
	if key != "" && w.failed[key] >= maxTries {
		fix = Fix(s, w.now())
		fix.Problem = "ABA tried " + strconv.Itoa(maxTries) + " times, and something put it straight back or wouldn't let it be written"
		return fix, false
	}
	fix = Restore(s, o)
	switch {
	case key == "":
	case fix.Restored:
		delete(w.failed, key)
	case w.failed[key]+1 == maxTries:
		w.failed[key]++
		w.logf("discord check: %s couldn't be put back %d times (%s): not tried again while it holds the same", s.Path, maxTries, fix.Problem)
	default:
		w.failed[key]++
	}
	w.note(fix, pid)
	return fix, true
}

// Person is one person's startup files, and how to reach them.
type Person struct {
	Files []File
	IO    IO
}

// Health is what a health check found.
type Health struct {
	// Found is how many startup files there are; Bad how many were
	// changed to steal, Loaders how many load a file ABA doesn't know, and
	// Unchecked how many couldn't be read.
	Found, Bad, Loaders, Unchecked int
	// Crit (code, put back), Warn (a loader) and Unreadable are the files
	// to alert about now: each once.
	Crit, Warn, Unreadable []alerts.ClientFix
}

// Health looks at every startup file of people. Code written into one is
// put back at once (a copy kept as evidence): whatever wrote it may be gone,
// but Discord would go on stealing. A loader of a file ABA doesn't know is
// only alerted about. A known mod is left alone. A file ABA can't read is
// alerted about too: reading it the safe way is what a stealer would stop
// to hide what it wrote.
func (w *Watch) Health(people []Person) Health {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.init()
	var h Health
	for _, p := range people {
		for _, f := range p.Files {
			h.Found++
			if w.Busy != nil && w.Busy(f.Path) {
				w.logf("discord check: %s was just written: left to the look at that write", f.Path)
				continue
			}
			seen := Look(f, p.IO)
			if seen.Err != nil {
				w.unread[f.Path]++
				w.logf("discord check: %s: %v", f.Path, seen.Err)
				if p.IO.Blocked != nil && p.IO.Blocked(seen.Err) || w.unread[f.Path] >= unreadAfter {
					h.Unchecked++
					if w.tellOnce(f.Path + "|unreadable") {
						h.Unreadable = append(h.Unreadable, Unread(f, p.IO.why(seen.Err), w.now()))
					}
				}
				continue
			}
			delete(w.unread, f.Path)
			delete(w.told, f.Path+"|unreadable") // (told again if it happens again)
			switch seen.Kind {
			case Empty:
				w.logf("discord check: %s is empty (being written?): looked at again next time", f.Path)
			case Injected:
				h.Bad++
				fix, tried := w.restore(seen, p.IO, 0)
				if tried {
					w.logf("discord check: code was written into %s (sha256 %s); put back: %v %s; evidence %s", f.Path, fix.SHA256, fix.Restored, fix.Problem, fix.Evidence)
				}
				if w.tellAgain(f.Path+"|"+seen.Sum(), fix) {
					h.Crit = append(h.Crit, fix)
				}
			case Loader:
				h.Loaders++
				if w.tellOnce(f.Path + "|" + seen.Sum()) {
					w.logf("discord check: %s loads %s", f.Path, strings.Join(seen.Loads, ", "))
					h.Warn = append(h.Warn, Fix(seen, w.now()))
				}
			}
		}
	}
	return h
}

// Unread is the fix (nothing done) for file f that couldn't be read: why.
func Unread(f File, why string, now time.Time) alerts.ClientFix {
	return alerts.ClientFix{Client: f.Client, Path: f.Path, Found: string(Unreadable), Problem: why, Time: now}
}

func (o IO) why(err error) string {
	if o.Why != nil {
		return o.Why(err)
	}
	return err.Error()
}

// AfterCatch is what a caught program did to the Discord apps, for its
// report (mine): a file it was seen writing (one of pids, its processes),
// put back already; and a file that changed while it ran (since started;
// zero: not known, so none did), put back when it holds code (a loader is
// only said, as everywhere).
// Code found in a file that didn't change while it ran is put back all the
// same, but it isn't this program's doing: those are others, to alert about
// on their own (each once).
func (w *Watch) AfterCatch(people []Person, started time.Time, pids []uint32) (mine, others []alerts.ClientFix) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.init()
	seen := map[string]bool{}
	at := map[string]int{} // a file put back twice (again, once its writer was frozen): its latest
	for _, f := range w.recent {
		if f.pid == 0 || !slices.Contains(pids, f.pid) {
			continue
		}
		k := strings.ToLower(f.Path)
		if i, ok := at[k]; ok {
			mine[i] = f.ClientFix
			continue
		}
		at[k] = len(mine)
		mine = append(mine, f.ClientFix)
		seen[k] = true
	}
	since := started.Add(-duringSlack)
	during := func(t time.Time) bool { return !started.IsZero() && !t.IsZero() && t.After(since) }
	for _, p := range people {
		for _, f := range p.Files {
			if seen[strings.ToLower(f.Path)] || w.Busy != nil && w.Busy(f.Path) {
				continue // (one just written: its own look comes, and catches the writer)
			}
			got := Look(f, p.IO)
			if got.Err != nil {
				continue
			}
			switch {
			case got.Kind == Injected:
				fix, tried := w.restore(got, p.IO, 0)
				if tried {
					w.logf("after a catch: %s held code (sha256 %s); put back: %v %s; evidence %s", f.Path, fix.SHA256, fix.Restored, fix.Problem, fix.Evidence)
				}
				switch {
				case during(got.Changed):
					mine = append(mine, fix)
				case w.tellAgain(f.Path+"|"+got.Sum(), fix):
					others = append(others, fix)
				}
			case (got.Kind == Loader || got.Kind == Mod) && during(got.Changed):
				// Said in the report, and left as it is: a loader is a
				// warning wherever it's found (it may be a mod of yours).
				mine = append(mine, Fix(got, w.now()))
			}
		}
	}
	return mine, others
}

// Written is a look at file f, seen written: code there is put back at once
// (fixed; at most maxTries times for the same contents). Which program wrote
// it is told after (Note), once its event is in.
func (w *Watch) Written(f File, o IO) (got Seen, fix alerts.ClientFix, fixed bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.init()
	got = Look(f, o)
	if got.Err != nil || got.Kind != Injected {
		return got, alerts.ClientFix{}, false
	}
	fix, _ = w.restore(got, o, 0)
	return got, fix, true
}

// Note says fix (from Written) was the program pid's doing: its report
// lists it (see AfterCatch).
func (w *Watch) Note(fix alerts.ClientFix, pid uint32) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for i := len(w.recent) - 1; i >= 0; i-- {
		if w.recent[i].Path == fix.Path && w.recent[i].Time.Equal(fix.Time) {
			w.recent[i].pid = pid
			return
		}
	}
	w.note(fix, pid)
}
