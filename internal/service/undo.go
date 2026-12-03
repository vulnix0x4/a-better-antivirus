package service

// Ransomware undo, the service's side (docs/ransomware-undo.md): copies on
// a schedule and after a stealer's catch, pruning, the copies a ransomware
// catch needs held, and the tripwire on ABA's own copies.

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"github.com/vulnix0x4/a-better-antivirus/internal/undo"
)

// How often the service looks after the copies (pruning, a scheduled copy
// when one is due), and looks for ABA's copies having vanished. Looking
// after them talks to the Volume Shadow Copy service, which then stays up a
// few minutes: not more often than this. Looking for vanished copies
// doesn't (see undo.System.Gone).
const (
	undoEvery  = 30 * time.Minute
	undoWatch  = time.Minute
	undoSettle = 2 * time.Minute // after the service starts
)

type undoState struct {
	undoMu   sync.Mutex // one copy job at a time
	undoSeen sync.Map   // alert IDs already handled
	undoKick chan struct{}
}

func (s *server) undoCfg() *config.Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg == nil || !s.cfg.Undo.On {
		return nil
	}
	return s.cfg
}

// undoLoop runs until ctx is done.
func (s *server) undoLoop(ctx context.Context) {
	if undo.Sys().Supported() != nil {
		return
	}
	undo.Logf = s.log.Printf
	sleep(ctx, undoSettle)
	s.safe("ransomware undo", s.undoMaintain)
	tick := time.NewTicker(undoEvery)
	watch := time.NewTicker(undoWatch)
	if runtime.GOOS != "windows" {
		watch.Reset(10 * time.Minute) // listing a Mac's snapshots runs tmutil
	}
	defer tick.Stop()
	defer watch.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s.safe("ransomware undo", s.undoMaintain)
		case <-s.undoKick:
			s.safe("ransomware undo", s.undoMaintain)
		case <-watch.C:
			s.safe("ransomware undo tripwire", s.undoWatch)
		}
	}
}

// undoMaintain prunes ABA's copies, notes each disk's room, and takes a
// copy when one is due. Off, it only lets ABA's copies age out (and puts
// the storage limit back once none is left), and says once that it went
// off: something that turns undo off can't take the copies with it.
func (s *server) undoMaintain() {
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	if cfg == nil {
		return
	}
	s.undoMu.Lock()
	defer s.undoMu.Unlock()
	unlock, err := undo.Lock(30 * time.Second)
	if err != nil {
		return // the CLI is at work on them: next time
	}
	defer unlock()
	sys, now := undo.Sys(), time.Now()
	s.undoNoticeOff(cfg)
	if !cfg.Undo.On {
		undo.Reconcile(sys)
		if st, _ := config.LoadState(); st != nil && st.Undo != nil && len(st.Undo.Copies) > 0 {
			s.undoWatchLocked(cfg)
			if drops, err := undo.PruneNow(sys, cfg, now); err == nil {
				for _, d := range drops {
					s.log.Printf("ransomware undo (off): let go of ABA's copy %s from %s: %s", d.Copy.ID, d.Copy.Created.Local().Format(time.DateTime), d.Why)
				}
			}
			s.undoDisks(cfg)
		} else if st != nil && st.Undo != nil && len(st.Undo.Storage) > 0 {
			for _, l := range undo.PutLimitsBack(sys) {
				s.log.Printf("ransomware undo (off): %s", l)
			}
		}
		return
	}
	undo.Reconcile(sys)
	s.undoWatchLocked(cfg)
	if drops, err := undo.PruneNow(sys, cfg, now); err != nil {
		s.log.Printf("ransomware undo: pruning: %v", err)
	} else {
		for _, d := range drops {
			s.log.Printf("ransomware undo: deleted ABA's copy %s from %s: %s", d.Copy.ID, d.Copy.Created.Local().Format(time.DateTime), d.Why)
		}
	}
	if undo.DueNow(sys, cfg, now) {
		s.undoTake(cfg, "scheduled")
	}
	s.undoDisks(cfg)
}

// undoNoticeOff says, once, that undo went off (the app, the terminal,
// Setup's /UNDO=0): a warning on the desktop and the phone, so a program
// that switched it off is noticed.
func (s *server) undoNoticeOff(cfg *config.Config) {
	var was bool
	config.UpdateState(func(st *config.State) error {
		if st.Undo == nil {
			st.Undo = &config.UndoState{}
		}
		was = st.Undo.WasOn
		st.Undo.WasOn = cfg.Undo.On
		return nil
	})
	if !was || cfg.Undo.On {
		return
	}
	n := len(undo.Copies())
	keep := undo.PolicyOf(cfg.Undo).Keep
	left := fmt.Sprintf("Its %d copies stay until they're %d days old", n, int(keep.Hours()/24))
	switch n {
	case 0:
		left = "It had no copies yet"
	case 1:
		left = fmt.Sprintf("Its copy stays until it's %d days old, so files can still be put back meanwhile", int(keep.Hours()/24))
	default:
		left += ", so files can still be put back meanwhile"
	}
	summary := fmt.Sprintf("ABA takes no new copies of your disk. %s. "+
		"If you didn't turn it off, something else did: turn it back on in Settings › Undo, and check this %s.", left, platform.PC)
	s.log.Printf("ransomware undo: turned off; %d copies left to age out", n)
	s.eng.SystemAlert(alerts.KindTamper, config.TierWarn, "Ransomware undo was turned off", summary, nil)
}

func (s *server) undoTake(cfg *config.Config, why string) {
	made, skipped, err := undo.Take(undo.Sys(), cfg, time.Now())
	for _, c := range made {
		s.log.Printf("ransomware undo: took a copy (%s): %s", why, c.ID)
	}
	for _, sk := range skipped {
		s.log.Printf("ransomware undo: no copy (%s): %s", why, sk)
	}
	if err != nil {
		s.log.Printf("ransomware undo: copy failed (%s): %v", why, err)
	}
}

// undoDisks notes each disk's room for the app and `aba undo`.
func (s *server) undoDisks(cfg *config.Config) { undo.NoteDisks(undo.Sys(), cfg) }

func (s *server) undoWatch() {
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	if cfg == nil || len(undo.Copies()) == 0 {
		return
	}
	if !s.undoMu.TryLock() {
		return // a copy job is running: it may be deleting ABA's own
	}
	defer s.undoMu.Unlock()
	unlock, err := undo.Lock(0)
	if err != nil {
		return // the CLI is at work on them (it may be deleting ABA's own)
	}
	defer unlock()
	s.undoWatchLocked(cfg)
}

// undoWatchLocked: ABA's copies that vanished without ABA. Windows dropping
// the oldest to make room is noted; anything else is what ransomware does
// first, with administrator rights: a critical alert, now (on a Mac, where
// macOS deletes snapshots by itself after a day, only the log and doctor).
func (s *server) undoWatchLocked(cfg *config.Config) {
	gone, evicted := undo.Vanished(undo.Sys(), cfg)
	if len(gone) == 0 {
		return
	}
	var ids []string
	for _, g := range gone {
		ids = append(ids, g.ID)
	}
	if evicted {
		s.log.Printf("ransomware undo: the system removed ABA's cop%s itself (to make room, or a feature update): %s", plural(len(gone)), strings.Join(ids, ", "))
		if runtime.GOOS == "windows" {
			// Told quietly: a note in History, no popup, nothing to the phone.
			s.eng.SystemAlert(alerts.KindTamper, config.TierInfo, fmt.Sprintf("Windows removed %d of ABA's restore copies", len(gone)),
				"Windows dropped them itself: its records say it deleted shadow copies to make room (the disk or the copies' storage was full), or a feature update was installed. ABA takes a new copy at its next check.", nil)
		}
		return
	}
	s.log.Printf("ransomware undo: ABA's cop%s vanished without ABA: %s", plural(len(gone)), strings.Join(ids, ", "))
	if runtime.GOOS != "windows" {
		return
	}
	summary := fmt.Sprintf("%d of ABA's restore copies of your disk were deleted, and not by ABA or by Windows making room. "+
		"Ransomware deletes them first, with administrator rights, just before it encrypts. If you didn't do this "+
		"(System Protection, Disk Cleanup, vssadmin), unplug this PC from the network now and check it.", len(gone))
	s.eng.SystemAlert(alerts.KindTamper, config.TierCritical, "Something deleted ABA's restore copies", summary, nil)
}

func plural(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}

// undoOnAlert is told about every alert as it's saved: a ransomware catch
// holds the copies from before it; another critical catch (a stealer, a
// loader: ransomware often comes second) takes one more copy, at most one
// an hour.
func (s *server) undoOnAlert(a *alerts.Alert) {
	if a == nil || a.Test || a.Tier != config.TierCritical || a.Kind == alerts.KindTamper {
		return
	}
	if _, done := s.undoSeen.LoadOrStore(a.ID, true); done {
		return
	}
	// Ransomware mostly reads a file before it rewrites it: a reader's
	// catch holds the copy from before it too (on or off: a copy left to age
	// out after undo went off is worth keeping for it).
	if undo.Offer(a) && len(undo.Copies()) > 0 {
		undo.HoldCopies(a, time.Now())
		s.log.Printf("ransomware undo: holding ABA's copies from before %s for alert %s", a.Time.Local().Format(time.DateTime), a.ID)
	}
	cfg := s.undoCfg()
	if cfg == nil || undo.Ransomware(a) {
		return // off, or a copy now would hold the damage
	}
	switch a.Kind {
	case alerts.KindRead, alerts.KindClipper, alerts.KindMiner, alerts.KindPassword, alerts.KindDefender, alerts.KindElevate:
	default:
		return
	}
	go s.safe("ransomware undo (catch)", func() {
		s.undoMu.Lock()
		defer s.undoMu.Unlock()
		unlock, err := undo.Lock(time.Minute)
		if err != nil {
			return
		}
		defer unlock()
		st, _ := config.LoadState()
		if st != nil && st.Undo != nil && time.Since(st.Undo.LastCatchCopy) < undo.CatchEvery {
			return
		}
		config.UpdateState(func(st *config.State) error {
			if st.Undo == nil {
				st.Undo = &config.UndoState{}
			}
			st.Undo.LastCatchCopy = time.Now()
			return nil
		})
		s.undoTake(cfg, "after catch "+a.ID)
	})
}

// undoHealth is the health list's line.
func (s *server) undoHealth(add func(name string, ok bool, detail string)) {
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	if cfg == nil || !cfg.Undo.On {
		return
	}
	st, _ := config.LoadState()
	us := undo.StatusOf(undo.Sys(), cfg, st, time.Now())
	switch {
	case !us.Supported:
		add("Ransomware undo", false, us.Why)
	case us.Problem != "":
		add("Ransomware undo", false, us.Problem)
	case us.Copies == 0:
		add("Ransomware undo", true, "on; the first copy is being taken")
	default:
		add("Ransomware undo", true, fmt.Sprintf("on, %d cop%s, the newest from %s", us.Copies, plural(us.Copies), us.Newest.Local().Format("15:04")))
	}
}
