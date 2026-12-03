package service

// Discord's startup file (see package clientfix): checked at every health
// check, put back when a stealer has written into it, and looked at again
// after every catch, for the report. On Windows the writer is also named as
// it writes (clients_windows.go) and caught like a program reading a bait.

import (
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/clientfix"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/engine"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
)

// clientWork is what the Discord check keeps between runs.
var clientWork struct {
	// mu: one check of the files at a time (the health check, a catch's
	// report, a write seen live), so one doesn't put back what another is
	// keeping as evidence.
	mu sync.Mutex
	// recent are the files put back lately (the newest last), for the report
	// of the program caught for it.
	recent []recentFix
	// told are the changed files already alerted about without a catch
	// (path|SHA-256): each is alerted about once, not every five minutes.
	told map[string]bool
}

// keepRecent is how long a file put back stays in recent.
const keepRecent = 2 * time.Hour

// clientPeople are the people whose Discord apps are checked: the person ABA
// was set up for, and everyone else it has planted baits for.
func clientPeople(cfg *config.Config) []config.UserInfo {
	out := []config.UserInfo{cfg.User}
	st, err := config.LoadState()
	if err != nil || st == nil {
		return out
	}
	seen := map[string]bool{strings.ToLower(cfg.User.Profile): true}
	for _, u := range st.BaitOwners {
		if k := strings.ToLower(u.Profile); k != "" && !seen[k] {
			seen[k] = true
			out = append(out, u)
		}
	}
	return out
}

// clientIO does the file work for the person u, the safe way (see
// baits.ReadAppFile).
func clientIO(u config.UserInfo) clientfix.IO {
	return clientfix.IO{
		GOOS: runtime.GOOS,
		Read: func(p string, max int64) ([]byte, error) {
			b, err := baits.ReadAppFile(u, p, max)
			if err == baits.ErrTooBig {
				err = clientfix.ErrTooBig
			}
			return b, err
		},
		Rewrite:  func(p string, b []byte) error { return baits.RewriteAppFile(u, p, b) },
		Changed:  func(p string) (time.Time, bool) { return baits.AppFileChanged(u, p) },
		Evidence: paths.EvidenceDir(),
	}
}

// recentFix is a file put back, and the program seen writing it (0: none
// was, the health check or a report found it).
type recentFix struct {
	alerts.ClientFix
	pid uint32
}

func noteRecent(f alerts.ClientFix, pid uint32) {
	cut := time.Now().Add(-keepRecent)
	keep := clientWork.recent[:0]
	for _, r := range clientWork.recent {
		if r.Time.After(cut) {
			keep = append(keep, r)
		}
	}
	clientWork.recent = append(keep, recentFix{f, pid})
}

// clientHealth checks every Discord startup file. Code written into one is
// put back at once (a copy kept as evidence) and alerted about: whatever
// wrote it may be gone, but Discord would go on stealing. A loader of a file
// ABA doesn't know is only alerted about, once. A known mod is left alone.
func (s *server) clientHealth(cfg *config.Config, add func(name string, ok bool, detail string)) {
	clientWork.mu.Lock()
	defer clientWork.mu.Unlock()
	if clientWork.told == nil {
		clientWork.told = map[string]bool{}
	}
	found, bad := 0, 0
	var crit, warn []alerts.ClientFix // to alert about: one alert each, however many files
	for _, u := range clientPeople(cfg) {
		o := clientIO(u)
		for _, f := range clientfix.Find(u, runtime.GOOS, nil) {
			s.armClient(u, f.Modules)
			found++
			seen := clientfix.Look(f, o)
			if seen.Err != nil {
				s.log.Printf("discord check: %s: %v", f.Path, seen.Err)
				continue
			}
			switch seen.Kind {
			case clientfix.Empty:
				s.log.Printf("discord check: %s is empty (being written?): looked at again next time", f.Path)
			case clientfix.Injected:
				bad++
				fix := clientfix.Restore(seen, o)
				noteRecent(fix, 0)
				s.log.Printf("discord check: code was written into %s (sha256 %s); put back: %v %s; evidence %s", f.Path, fix.SHA256, fix.Restored, fix.Problem, fix.Evidence)
				key := f.Path + "|" + fix.SHA256
				if clientWork.told[key] {
					continue
				}
				clientWork.told[key] = true
				crit = append(crit, fix)
			case clientfix.Loader:
				key := f.Path + "|" + clientfix.Sum(seen.Data)
				if clientWork.told[key] {
					continue
				}
				clientWork.told[key] = true
				s.log.Printf("discord check: %s loads %s", f.Path, strings.Join(seen.Loads, ", "))
				warn = append(warn, clientfix.Fix(seen, time.Now()))
			}
		}
	}
	if len(crit) > 0 {
		s.clientAlert(crit, config.TierCritical)
	}
	if len(warn) > 0 {
		s.clientAlert(warn, config.TierWarn)
	}
	switch {
	case found == 0:
	case bad > 0:
		add("Discord", false, "a stealer had changed Discord to steal your login: see the alert")
	default:
		add("Discord", true, "the file Discord starts from is Discord's own (checked every 5 minutes)")
	}
}

// clientAlert raises the alert for changed Discord files found with no
// program caught for them.
func (s *server) clientAlert(fixes []alerts.ClientFix, tier config.Tier) {
	app := fixes[0].Client
	var lines []string
	var hits []alerts.BaitHit
	for _, f := range fixes {
		lines = append(lines, clientfix.Line(f))
		hits = append(hits, alerts.BaitHit{ID: engine.ClientTrap, Name: engine.ClientTrapName(f.Client), Path: f.Path, Access: "inject", Time: f.Time})
	}
	title := app + " was changed to steal your Discord login"
	summary := strings.Join(lines, " ") + " Whatever changed it wasn't caught doing it (it ran before ABA, or while ABA wasn't watching): a stealer has been on this " + platform.PC + "."
	if tier != config.TierCritical {
		title = app + " was changed to load something ABA doesn't know"
		summary = strings.Join(lines, " ") + " If you didn't just install a Discord mod, reinstall Discord and change your Discord password."
	}
	a := s.eng.SystemAlert(alerts.KindRead, tier, title, summary, hits)
	if a != nil && tier == config.TierCritical {
		// Its report: what was found, and what to do first.
		a.Autopsy = &alerts.Autopsy{Started: fixes[0].Time, Finished: time.Now()}
		clientfix.Apply(a.Autopsy, fixes)
		s.SaveAlert(a)
	}
}

// clientsAfterCatch is what a caught program did to the Discord apps, for its
// report: a file it was seen writing (one of pids, its processes), put back
// already; code written into a startup file is put back whenever it's found;
// a loader, or a mod's file, is in the report only when it was changed while
// the program ran (since started; zero: not known), and a loader is then put
// back too.
func (s *server) clientsAfterCatch(cfg *config.Config, started time.Time, pids []uint32) []alerts.ClientFix {
	clientWork.mu.Lock()
	defer clientWork.mu.Unlock()
	var out []alerts.ClientFix
	seen := map[string]bool{}
	since := started.Add(-time.Minute) // (clocks: the file's time is the file system's)
	at := map[string]int{}             // a file put back twice (again, once its writer was frozen): its latest
	for _, f := range clientWork.recent {
		if f.pid == 0 || !slices.Contains(pids, f.pid) {
			continue
		}
		k := strings.ToLower(f.Path)
		if i, ok := at[k]; ok {
			out[i] = f.ClientFix
			continue
		}
		at[k] = len(out)
		out = append(out, f.ClientFix)
		seen[k] = true
	}
	during := func(t time.Time) bool { return !started.IsZero() && !t.IsZero() && t.After(since) }
	for _, u := range clientPeople(cfg) {
		o := clientIO(u)
		for _, f := range clientfix.Find(u, runtime.GOOS, nil) {
			if seen[strings.ToLower(f.Path)] {
				continue
			}
			got := clientfix.Look(f, o)
			if got.Err != nil {
				continue
			}
			switch {
			case got.Kind == clientfix.Injected, got.Kind == clientfix.Loader && during(got.Changed):
				fix := clientfix.Restore(got, o)
				noteRecent(fix, 0)
				s.log.Printf("after a catch: %s held %s (sha256 %s); put back: %v %s; evidence %s", f.Path, got.Kind, fix.SHA256, fix.Restored, fix.Problem, fix.Evidence)
				out = append(out, fix)
			case got.Kind == clientfix.Mod && during(got.Changed):
				out = append(out, clientfix.Fix(got, time.Now()))
			}
		}
	}
	return out
}
