package tray

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

var now = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

func intp(n int) *int { return &n }

// healthy is a running service's status with nothing caught.
func healthy() *config.Public {
	return &config.Public{Version: "v0.12.0", Heartbeat: now.Add(-30 * time.Second), Baits: 20, BaitsHealthy: 20,
		Health: []config.HealthItem{{Name: "Baits", OK: true}}, Waiting: intp(0), CutOff: intp(0)}
}

func TestDecide(t *testing.T) {
	cases := []struct {
		name       string
		pub        func() *config.Public
		svc        Service
		seen       time.Time
		icon, tip  string
		alert      string
		alertOn    bool
		gone       bool
		ago        string
		agoN       int
		wantNilAgo bool
	}{
		{name: "no status file", pub: func() *config.Public { return nil }, icon: IconOff, tip: "tray.tip.off", alert: "tray.noAlerts"},
		{name: "uninstalled", pub: healthy, svc: ServiceMissing, icon: IconOff, tip: "tray.tip.off", alert: "tray.noAlerts", gone: true},
		{name: "switched off", pub: func() *config.Public { p := healthy(); p.TrayOff = true; return p }, svc: ServiceRunning,
			icon: IconOff, tip: "tray.tip.off", alert: "tray.noAlerts", gone: true},
		{name: "protected, nothing caught ever", pub: healthy, svc: ServiceRunning, icon: IconProtected, tip: "tray.tip.protected", alert: "tray.noAlerts"},
		{name: "protected, alerts before", pub: func() *config.Public {
			p := healthy()
			p.Alerts = 3
			p.Latest = &config.PublicAlert{Time: now.Add(-72 * time.Hour), Open: true}
			return p
		}, svc: ServiceRunning, icon: IconProtected, tip: "tray.tip.protected", alert: "tray.latest", alertOn: true},
		{name: "service stopped, file still fresh", pub: healthy, svc: ServiceStopped, icon: IconOff, tip: "tray.tip.off", alert: "tray.noAlerts"},
		{name: "heartbeat stale", pub: func() *config.Public { p := healthy(); p.Heartbeat = now.Add(-time.Hour); return p },
			icon: IconOff, tip: "tray.tip.off", alert: "tray.noAlerts"},
		{name: "frozen", pub: func() *config.Public {
			p := healthy()
			p.Frozen, p.Alerts, p.OpenAlerts, p.Waiting = 1, 1, 1, intp(1)
			p.Latest = &config.PublicAlert{Time: now.Add(-2 * time.Minute), Open: true}
			return p
		}, svc: ServiceRunning, icon: IconCaught, tip: "tray.tip.frozen", alert: "tray.caught", alertOn: true},
		{name: "waiting for an answer, nothing frozen", pub: func() *config.Public {
			p := healthy()
			p.Alerts, p.OpenAlerts, p.Waiting = 1, 1, intp(1)
			p.Latest = &config.PublicAlert{Time: now.Add(-48 * time.Hour), Open: true}
			return p
		}, svc: ServiceRunning, seen: now, icon: IconCaught, tip: "tray.tip.frozen", alert: "tray.caught", alertOn: true},
		{name: "offline after a catch", pub: func() *config.Public {
			p := healthy()
			since := now.Add(-time.Minute)
			p.IsolatedSince, p.Alerts = &since, 1
			return p
		}, svc: ServiceRunning, icon: IconCaught, tip: "tray.tip.isolated", alert: "tray.caught", alertOn: true},
		{name: "the safe test, 10 minutes ago", pub: func() *config.Public {
			p := healthy()
			p.Alerts, p.OpenAlerts = 1, 1 // a test waits for nothing
			p.Latest = &config.PublicAlert{Time: now.Add(-10 * time.Minute), Test: true, Open: true}
			return p
		}, svc: ServiceRunning, icon: IconCaught, tip: "tray.tip.caughtTest", alert: "tray.caught", alertOn: true, ago: "ago.min", agoN: 10},
		{name: "the safe test, opened from the icon since", pub: func() *config.Public {
			p := healthy()
			p.Alerts, p.OpenAlerts = 1, 1
			p.Latest = &config.PublicAlert{Time: now.Add(-10 * time.Minute), Test: true, Open: true}
			return p
		}, svc: ServiceRunning, seen: now.Add(-time.Minute), icon: IconProtected, tip: "tray.tip.protected", alert: "tray.latest", alertOn: true},
		{name: "the safe test, two hours ago", pub: func() *config.Public {
			p := healthy()
			p.Alerts, p.OpenAlerts = 1, 1
			p.Latest = &config.PublicAlert{Time: now.Add(-2 * time.Hour), Test: true, Open: true}
			return p
		}, svc: ServiceRunning, icon: IconProtected, tip: "tray.tip.protected", alert: "tray.latest", alertOn: true},
		{name: "a catch still open, 3 hours ago", pub: func() *config.Public {
			p := healthy()
			p.Alerts, p.OpenAlerts = 2, 1
			p.Latest = &config.PublicAlert{Time: now.Add(-3 * time.Hour), Open: true}
			return p
		}, svc: ServiceRunning, icon: IconCaught, tip: "tray.tip.caught", alert: "tray.caught", alertOn: true, ago: "ago.h", agoN: 3},
		{name: "a catch answered", pub: func() *config.Public {
			p := healthy()
			p.Alerts = 2
			p.Latest = &config.PublicAlert{Time: now.Add(-3 * time.Hour)}
			return p
		}, svc: ServiceRunning, icon: IconProtected, tip: "tray.tip.protected", alert: "tray.latest", alertOn: true},
		{name: "a catch open, two days ago", pub: func() *config.Public {
			p := healthy()
			p.Alerts, p.OpenAlerts = 2, 1
			p.Latest = &config.PublicAlert{Time: now.Add(-48 * time.Hour), Open: true}
			return p
		}, svc: ServiceRunning, icon: IconProtected, tip: "tray.tip.protected", alert: "tray.latest", alertOn: true},
		{name: "a bait broken", pub: func() *config.Public { p := healthy(); p.BaitsHealthy = 19; return p }, svc: ServiceRunning,
			icon: IconLook, tip: "tray.tip.look", alert: "tray.noAlerts"},
		{name: "a check failed", pub: func() *config.Public {
			p := healthy()
			p.Health = []config.HealthItem{{Name: "Event log", OK: false}}
			return p
		}, svc: ServiceRunning, icon: IconLook, tip: "tray.tip.look", alert: "tray.noAlerts"},
		{name: "an older service: no counts of what waits", pub: func() *config.Public {
			p := healthy()
			p.Waiting, p.CutOff = nil, nil
			p.Alerts, p.OpenAlerts = 1, 1
			return p
		}, svc: ServiceUnknown, icon: IconCaught, tip: "tray.tip.frozen", alert: "tray.caught", alertOn: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := Decide(Input{Public: c.pub(), Service: c.svc, Now: now, Seen: c.seen})
			if v.Icon != c.icon || v.Tip.Key != c.tip || v.Alert.Key != c.alert || v.AlertOn != c.alertOn || v.Gone != c.gone {
				t.Errorf("got %s %q %q %v gone %v, want %s %q %q %v gone %v", v.Icon, v.Tip.Key, v.Alert.Key, v.AlertOn, v.Gone,
					c.icon, c.tip, c.alert, c.alertOn, c.gone)
			}
			switch {
			case c.ago == "" && v.Tip.Ago != nil:
				t.Errorf("ago %+v", *v.Tip.Ago)
			case c.ago != "" && (v.Tip.Ago == nil || v.Tip.Ago.Key != c.ago || v.Tip.Ago.N != c.agoN):
				t.Errorf("ago %+v, want %s %d", v.Tip.Ago, c.ago, c.agoN)
			}
		})
	}
}

// Every icon the decisions can pick is one there is.
func TestIconsAreKnown(t *testing.T) {
	known := map[string]bool{}
	for _, i := range Icons {
		known[i] = true
	}
	for _, i := range []string{IconProtected, IconCaught, IconLook, IconOff} {
		if !known[i] {
			t.Errorf("%s isn't in Icons", i)
		}
	}
}

func TestText(t *testing.T) {
	de := map[string]string{"tray.tip.caught": "ABA hat {ago} etwas gefangen", "ago.min": "vor {n} Min."}
	en := map[string]string{"tray.tip.caught": "ABA caught something {ago}", "ago.min": "{n} min ago", "tray.tip.off": "ABA isn't running"}
	look := func(m map[string]string) func(string) (string, bool) {
		return func(k string) (string, bool) { s, ok := m[k]; return s, ok }
	}
	ago := Ago(5 * time.Minute)
	m := Msg{Key: "tray.tip.caught", Ago: &ago}
	if got := m.Text(look(de), look(en)); got != "ABA hat vor 5 Min. etwas gefangen" {
		t.Errorf("de: %q", got)
	}
	if got := m.Text(look(en), look(en)); got != "ABA caught something 5 min ago" {
		t.Errorf("en: %q", got)
	}
	if got := (Msg{Key: "tray.tip.off"}).Text(look(de), look(en)); got != "ABA isn't running" {
		t.Errorf("fallback: %q", got)
	}
	if got := (Msg{Key: "nope"}).Text(look(de), look(en)); got != "nope" {
		t.Errorf("unknown: %q", got)
	}
	for _, c := range []struct {
		d   time.Duration
		key string
		n   int
	}{{10 * time.Second, "ago.now", 0}, {59 * time.Minute, "ago.min", 59}, {90 * time.Minute, "ago.h", 1}, {23 * time.Hour, "ago.h", 23}} {
		if a := Ago(c.d); a.Key != c.key || a.N != c.n {
			t.Errorf("Ago(%v) = %+v", c.d, a)
		}
	}
}
