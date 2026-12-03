package service

// Discord's startup file (see package clientfix): checked at every health
// check, put back when a stealer has written into it, and looked at again
// after every catch, for the report. On Windows the writer is also named as
// it writes (clients_windows.go) and caught like a program reading a bait.

import (
	"runtime"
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

// clientWork is what the Discord check keeps between looks (see
// clientfix.Watch); clientLogOnce gives it the service's log, once.
var (
	clientWork    clientfix.Watch
	clientLogOnce sync.Once
)

func (s *server) clientWatch() *clientfix.Watch {
	clientLogOnce.Do(func() { clientWork.Logf, clientWork.Busy = s.log.Printf, clientBusy })
	return &clientWork
}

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
		Hash:     func(p string) (string, error) { return baits.HashAppFile(u, p) },
		Blocked:  baits.Blocked,
		Why:      baits.BlockedWhy,
		Evidence: paths.EvidenceDir(),
	}
}

// clientFiles are the Discord startup files of everyone ABA protects.
func clientFiles(cfg *config.Config) []clientfix.Person {
	var out []clientfix.Person
	for _, u := range clientPeople(cfg) {
		out = append(out, clientfix.Person{Files: clientfix.Find(u, runtime.GOOS, nil), IO: clientIO(u)})
	}
	return out
}

// clientHealth checks every Discord startup file (see clientfix.Watch.Health)
// and alerts about what it found, one alert for each kind; and makes sure
// the live watch is on every Discord version's modules folder.
func (s *server) clientHealth(cfg *config.Config, add func(name string, ok bool, detail string)) {
	var people []clientfix.Person
	who := clientPeople(cfg)
	done := map[string]bool{}
	for _, u := range who {
		files := clientfix.Find(u, runtime.GOOS, nil)
		for _, f := range files {
			if k := strings.ToLower(f.Modules); !done[k] {
				done[k] = true
				s.armClient(u, f.Modules)
			}
		}
		people = append(people, clientfix.Person{Files: files, IO: clientIO(u)})
	}
	s.pruneClients(done, who)
	h := s.clientWatch().Health(people)
	if len(h.Crit) > 0 {
		s.clientAlert(h.Crit, config.TierCritical)
	}
	if len(h.Warn) > 0 {
		s.clientAlert(h.Warn, config.TierWarn)
	}
	if len(h.Unreadable) > 0 {
		s.clientUnreadAlert(h.Unreadable)
	}
	switch {
	case h.Found == 0:
	case h.Bad > 0:
		add("Discord", false, "a stealer had changed Discord to steal your login: see the alert")
	case h.Unchecked > 0:
		add("Discord", false, "ABA can't check the file Discord starts from: see the alert")
	case h.Loaders > 0:
		add("Discord", false, "the file Discord starts from loads something ABA doesn't know: see the alert")
	default:
		add("Discord", true, "nothing a stealer would put there in the file Discord starts from (checked every 5 minutes)")
	}
}

// clientAlert raises the alert for changed Discord files found with no
// program caught for them; a critical one with its report.
func (s *server) clientAlert(fixes []alerts.ClientFix, tier config.Tier) {
	app := fixes[0].Client
	var lines []string
	var hits []alerts.BaitHit
	for _, f := range fixes {
		lines = append(lines, clientfix.Line(f))
		hits = append(hits, alerts.BaitHit{ID: engine.ClientTrap, Name: engine.ClientTrapName(f.Client), Path: f.Path, Access: fixAccess(f), Time: f.Time})
	}
	title := app + " was changed to steal your Discord login"
	summary := strings.Join(lines, " ") + " Whatever changed it wasn't caught doing it (it ran before ABA, or while ABA wasn't watching): a stealer has been on this " + platform.PC + "."
	var ap *alerts.Autopsy
	if tier == config.TierCritical {
		// Its report: what was found, and what to do first (part of the
		// alert from the start).
		ap = &alerts.Autopsy{Started: fixes[0].Time, Finished: time.Now()}
		clientfix.Apply(ap, fixes)
	} else {
		title = app + " was changed to load something ABA doesn't know"
		summary = strings.Join(lines, " ") + " If you didn't just install a Discord mod, reinstall Discord and change your Discord password."
	}
	s.eng.SystemAlertReport(alerts.KindRead, tier, title, summary, hits, ap)
}

// fixAccess is the bait access an alert's hit says for what was found in f.
func fixAccess(f alerts.ClientFix) string {
	if f.Found == string(clientfix.Loader) {
		return engine.AccessInjectLoad
	}
	return engine.AccessInject
}

// clientUnreadAlert warns about Discord startup files ABA can't read the
// safe way: made so on purpose (a link, a second name, another owner), or
// failing at check after check. What's in them can't be told, so they're
// to be put right by reinstalling Discord.
func (s *server) clientUnreadAlert(fixes []alerts.ClientFix) {
	var lines []string
	var hits []alerts.BaitHit
	for _, f := range fixes {
		lines = append(lines, clientfix.Line(f))
		hits = append(hits, alerts.BaitHit{ID: engine.ClientTrap, Name: engine.ClientTrapName(f.Client), Path: f.Path, Access: engine.AccessInjectHide, Time: f.Time})
	}
	s.eng.SystemAlert(alerts.KindRead, config.TierWarn, "ABA can't check "+fixes[0].Client+" for a stealer's code",
		strings.Join(lines, " ")+" A stealer can do that to hide the code it wrote into Discord. Reinstall Discord (uninstall it, delete its folder, install it from discord.com) and change your Discord password from another device.", hits)
}

// clientsAfterCatch is what a caught program did to the Discord apps, for its
// report (see clientfix.Watch.AfterCatch). Code found in a file it didn't
// change is put back too, and alerted about on its own: it isn't this
// program's doing.
func (s *server) clientsAfterCatch(cfg *config.Config, started time.Time, pids []uint32) []alerts.ClientFix {
	mine, others := s.clientWatch().AfterCatch(clientFiles(cfg), started, pids)
	if len(others) > 0 {
		s.clientAlert(others, config.TierCritical)
	}
	return mine
}
