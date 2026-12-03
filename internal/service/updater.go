package service

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os/exec"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/notify"
	"github.com/vulnix0x4/a-better-antivirus/internal/session"
	"github.com/vulnix0x4/a-better-antivirus/internal/update"
)

// updateLoop checks for a new signed release a few minutes after start, then
// about once a day, when the user turned automatic updates on.
func (s *server) updateLoop(ctx context.Context) {
	// The desktop app of this version, on a PC that doesn't have it yet
	// (updated by a version from before the app): whether or not automatic
	// updates are on, like the list of mining pools.
	go s.safe("desktop app", func() {
		update.KeepApp(ctx, Version, s.log.Printf, func() { s.safe("app news", s.appNewsCheck) })
	})
	// An update by hand from before (the old version's code ran), a first
	// install's "What's new" list: put right once. Then the app news: the
	// app came with the update itself, so say so a minute after the new
	// service starts (then at every health check, until someone's signed in).
	go func() {
		s.safe("app news", s.appNewsStart)
		select {
		case <-ctx.Done():
		case <-time.After(time.Minute):
			s.safe("app news", s.appNewsCheck)
		}
	}()
	wait := 5*time.Minute + rand.N(15*time.Minute)
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		s.safe("update check", func() { s.checkForUpdate(ctx) })
		wait = 24*time.Hour + rand.N(2*time.Hour)
	}
}

// learningCheck announces, once, that learning mode has ended (only when it
// actually changes something, i.e. non-critical readers have responses).
func (s *server) learningCheck() {
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	if cfg == nil || cfg.LearningUntil.IsZero() || cfg.Learning(time.Now()) || !cfg.LearningMatters() {
		return
	}
	st, err := config.LoadState()
	if err != nil || st.LearningNotice.Equal(cfg.LearningUntil) {
		return
	}
	if time.Since(cfg.LearningUntil) > 7*24*time.Hour {
		// Ended long ago (service was off): just record it, no stale toast.
	} else {
		note, _ := json.Marshal(notify.Envelope{LearningEnded: true, Trusted: len(cfg.Ignore)})
		if n, err := session.LaunchWithInput(s.cliExe, note, "notify"); err != nil || n == 0 {
			return // nobody signed in yet: try again at the next check
		}
	}
	until := cfg.LearningUntil
	config.UpdateState(func(st *config.State) error { st.LearningNotice = until; return nil })
	s.log.Printf("learning mode ended (%s); user notified", until.Format(time.RFC3339))
}

func recordUpdate(latest, result string) {
	config.UpdateState(func(st *config.State) error {
		if st.Update == nil {
			st.Update = &config.UpdateStatus{}
		}
		st.Update.LastCheck = time.Now()
		if latest != "" {
			st.Update.Latest = latest
		}
		st.Update.LastResult = result
		return nil
	})
}

func (s *server) checkForUpdate(ctx context.Context) {
	s.mu.Lock()
	on := s.cfg != nil && s.cfg.AutoUpdate
	channel := update.Stable
	if s.cfg != nil {
		channel = update.Channel(s.cfg.UpdateChannel)
	}
	s.mu.Unlock()
	if !on || !update.Updatable(Version) {
		return
	}
	// Never touch the install while something is frozen or the PC is isolated:
	// a restart in the middle of an incident is the last thing you want.
	if st, err := config.LoadState(); err == nil && (st.Isolation != nil || len(st.Frozen) > 0) {
		s.log.Printf("update check skipped: an incident is in progress")
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	rel, err := update.Find(ctx, channel)
	if err != nil {
		s.log.Printf("update check (%s): %v", channel, err)
		recordUpdate("", "check failed: "+err.Error())
		return
	}
	if !update.Newer(Version, rel.Tag) {
		recordUpdate(rel.Tag, "up to date")
		return
	}
	// Not the day it comes out: a version made with a stolen key or from a
	// taken-over account is usually found and pulled within a day or two,
	// and this PC shouldn't be among the first to run it. The newest version
	// known here for long enough is installed, or the newest one at once if
	// it's marked urgent with the offline backup key; `aba update` doesn't
	// wait.
	s.mu.Lock()
	delay := s.cfg.UpdateDelay()
	s.mu.Unlock()
	inst, err := s.agedRelease(ctx, rel, channel, delay, time.Now())
	if err != nil {
		s.log.Printf("update: %v", err)
		recordUpdate(rel.Tag, "waiting: "+err.Error())
		return
	}
	s.log.Printf("update: %s is available on %s (running %s); downloading", inst.Tag, channel, Version)
	exe, err := update.Download(ctx, inst, update.Dir(), channel)
	if err != nil {
		s.log.Printf("update: %v", err)
		recordUpdate(rel.Tag, "not installed: "+err.Error())
		return
	}
	update.Cleanup(exe)
	s.log.Printf("update: %s verified (signature + checksum); handing over to it", inst.Tag)
	recordUpdate(rel.Tag, "installing "+inst.Tag)

	// The new binary stops this service, swaps the files and starts itself.
	// It must outlive us, so it runs detached.
	cmd := exec.Command(exe, "update", "apply", "--file", exe, "--from", Version)
	detach(cmd)
	if err := cmd.Start(); err != nil {
		s.log.Printf("update: could not start the installer: %v", err)
		recordUpdate(rel.Tag, "not installed: "+err.Error())
		return
	}
	cmd.Process.Release()
}

// agedRelease is what automatic updates install now, newer than this
// version and offered on channel (latest is the newest the channel offers):
// latest at once if it's marked urgent (update.Urgent), otherwise the newest
// version this PC has known about for at least delay. When each was first
// seen is kept in the state, so a restart doesn't reset the wait. A version
// taken down since, or no longer offered on this channel, is never
// installed.
func (s *server) agedRelease(ctx context.Context, latest *update.Release, channel string, delay time.Duration, now time.Time) (*update.Release, error) {
	var ready []string
	var next time.Time
	err := config.UpdateState(func(st *config.State) error {
		if st.Update == nil {
			st.Update = &config.UpdateStatus{}
		}
		if st.Update.Seen == nil {
			st.Update.Seen = map[string]time.Time{}
		}
		ready, next = update.Aged(st.Update.Seen, Version, latest, delay, now)
		return nil
	})
	if err != nil {
		ready, next = nil, time.Time{} // first seen can't be kept: only an urgent version goes ahead
	}
	if (len(ready) == 0 || ready[0] != latest.Tag) && update.Urgent(ctx, latest) {
		if update.Installable(channel, latest) == nil {
			s.log.Printf("update: %s is marked urgent with the backup release key: not waiting", latest.Tag)
			return latest, nil
		}
	}
	if err != nil {
		// Without the state, nothing says how long this PC has known a
		// version: wait rather than install one seen for the first time.
		return nil, fmt.Errorf("%s is available, but when it was first seen can't be kept (%v): not installing it yet", latest.Tag, err)
	}
	var gone []string
	defer func() {
		if len(gone) > 0 {
			config.UpdateState(func(st *config.State) error {
				for _, tag := range gone {
					delete(st.Update.Seen, tag)
				}
				return nil
			})
		}
	}()
	for _, tag := range ready {
		r := latest
		if tag != latest.Tag {
			var err error
			if r, err = update.ByTag(ctx, tag); err != nil {
				s.log.Printf("update: %s isn't published any more (%v); not installing it", tag, err)
				gone = append(gone, tag)
				continue
			}
		}
		if err := update.Installable(channel, r); err != nil {
			continue // a beta seen on the beta channel (back on stable now), or not for this system
		}
		return r, nil
	}
	if next.IsZero() {
		return nil, fmt.Errorf("%s is available (running %s), but no newer version this PC can take has waited long enough", latest.Tag, Version)
	}
	return nil, fmt.Errorf("%s is available (running %s); installs automatically from %s", latest.Tag, Version, next.Format("2006-01-02 15:04"))
}
