package service

import (
	"context"
	"os"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/session"
)

// trayEvery is how often the service looks for new sign-ins.
const trayEvery = 3 * time.Second

// trayLoop starts ABA's icon and window in the sessions people sign in to
// (see tray.go), until ctx is done.
func (s *server) trayLoop(ctx context.Context) {
	k := newTrayKeeper()
	t := time.NewTicker(trayEvery)
	defer t.Stop()
	for {
		s.safe("tray", func() { s.trayTick(k, time.Now()) })
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *server) trayTick(k *trayKeeper, now time.Time) {
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	if cfg == nil {
		return
	}
	app := paths.InstalledApp()
	if fi, err := os.Stat(app); err != nil || !fi.Mode().IsRegular() {
		return // no app (left out, or still to come): no icon, no window
	}
	ins, err := session.SignIns()
	if err != nil {
		if s.once("tray sessions", time.Hour) {
			s.log.Printf("tray: listing the sessions: %v", err)
		}
		return
	}
	logons := map[uint32]time.Time{}
	for _, in := range ins {
		logons[in.Session] = in.At
	}
	starts := k.plan(logons, cfg.TrayOn(), cfg.OpenAtStartup, now)
	for _, st := range starts {
		if st.icon {
			// The icon goes away when the status anyone may read says it's
			// off. Just switched back on, that file may still say off (it's
			// written after the settings are read again): the VM showed a
			// new icon reading it and going at once. Written now, it agrees.
			s.publish()
			break
		}
	}
	for _, st := range starts {
		var iconErr, windowErr error
		if st.icon {
			// As the person, without administrator rights: it only reads
			// what anyone may read, and opens the app the usual way.
			if iconErr = session.LaunchWithInputIn(st.logon.session, app, nil, "--tray"); iconErr == nil {
				s.log.Printf("tray: ABA's icon started in session %d", st.logon.session)
			}
		}
		if st.window {
			// The usual way: the app asks Windows for administrator rights
			// (declined: its locked view).
			if windowErr = session.LaunchWithInputIn(st.logon.session, app, nil, "--elevate"); windowErr == nil {
				s.log.Printf("tray: ABA's window opened in session %d as they signed in", st.logon.session)
			}
		}
		if iconErr != nil || windowErr != nil {
			k.failed(st.logon, iconErr != nil, windowErr != nil)
			if s.once("tray start", 10*time.Minute) {
				s.log.Printf("tray: starting in session %d: icon %v, window %v", st.logon.session, iconErr, windowErr)
			}
		}
	}
}
