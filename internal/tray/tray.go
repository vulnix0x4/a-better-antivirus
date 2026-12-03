// Package tray decides what ABA's icon in the taskbar's corner shows
// (docs/tray.md): which picture, the one line under the mouse, and the menu's
// alert item. It reads only what anyone may read: the public status
// (config.Public) and whether the service runs. The drawing is the app's
// (cmd/aba-app, tray_windows.go); a macOS menu bar item could use the same
// decisions.
//
// Words are message keys of the app's catalogs (frontend/js/i18n), with
// their values, so every language the app speaks says them.
package tray

import (
	"strconv"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/appapi"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Icons.
const (
	// IconProtected is ABA's own icon: all is well.
	IconProtected = "protected"
	// IconCaught has a red mark: something was caught, is frozen or waits
	// for an answer, or the PC is offline because of a catch.
	IconCaught = "caught"
	// IconLook has an amber mark: something needs a look (a bait isn't
	// healthy, a check failed).
	IconLook = "look"
	// IconOff is grey: ABA isn't running.
	IconOff = "off"
)

// Icons are every icon, for loading them.
var Icons = []string{IconProtected, IconCaught, IconLook, IconOff}

// Service is the service as the system says it is.
type Service int

const (
	ServiceUnknown Service = iota // couldn't tell: go by the status file
	ServiceRunning
	ServiceStopped
	ServiceMissing // not installed (ABA was removed)
)

// RecentFor is how long a catch keeps the red mark once nothing waits for
// an answer any more (an open alert, unless clicked through); a test, which
// waits for nothing, keeps it for RecentTest.
const (
	RecentFor  = 24 * time.Hour
	RecentTest = time.Hour
)

// Msg is a message key and what it fills in: {n} with N, {ago} with Ago
// (a message of its own: "ago.min" with N 5).
type Msg struct {
	Key string
	N   int
	Ago *Msg
}

// View is what the icon shows.
type View struct {
	Icon string
	// Tip is the line under the mouse ("ABA: Protected").
	Tip Msg
	// Alert is the menu's alert item; AlertOn: there's an alert to open
	// (else the item is greyed).
	Alert   Msg
	AlertOn bool
	// Gone: ABA was removed from this PC, or the icon was switched off:
	// the icon goes.
	Gone bool
}

// Input is what the icon goes by.
type Input struct {
	Public  *config.Public // the status file (nil: none, or unreadable)
	Service Service
	Now     time.Time
	// Seen is when the person last opened ABA from the icon: a catch from
	// before then no longer marks it (one still frozen or waiting does).
	Seen time.Time
}

// Decide is what the icon shows for in.
func Decide(in Input) View {
	p := in.Public
	if in.Service == ServiceMissing || (p != nil && p.TrayOff) {
		return View{Icon: IconOff, Tip: Msg{Key: "tray.tip.off"}, Alert: Msg{Key: "tray.noAlerts"}, Gone: true}
	}
	v := View{Alert: Msg{Key: "tray.noAlerts"}}
	if p != nil && (p.Alerts > 0 || p.Latest != nil) {
		v.Alert, v.AlertOn = Msg{Key: "tray.latest"}, true
	}
	if in.Service == ServiceStopped {
		p = nil // whatever the file says, nothing is watching now
	}
	lv := appapi.LockedView(p, "", "", in.Now)
	catch := recentCatch(p, in.Now, in.Seen)
	switch {
	case lv.State == "stopped":
		v.Icon, v.Tip = IconOff, Msg{Key: "tray.tip.off"}
	case lv.State == "isolated":
		v.Icon, v.Tip = IconCaught, Msg{Key: "tray.tip.isolated"}
	case lv.State == "frozen" || lv.OpenAlerts > 0:
		v.Icon, v.Tip = IconCaught, Msg{Key: "tray.tip.frozen"}
	case catch != nil && catch.Test:
		v.Icon, v.Tip = IconCaught, Msg{Key: "tray.tip.caughtTest"}
	case catch != nil:
		v.Icon, v.Tip = IconCaught, Msg{Key: "tray.tip.caught"}
	case lv.State == "attention":
		v.Icon, v.Tip = IconLook, Msg{Key: "tray.tip.look"}
	default:
		v.Icon, v.Tip = IconProtected, Msg{Key: "tray.tip.protected"}
	}
	if v.Icon == IconCaught && v.AlertOn {
		v.Alert = Msg{Key: "tray.caught"}
	}
	if catch != nil && (v.Tip.Key == "tray.tip.caught" || v.Tip.Key == "tray.tip.caughtTest") {
		ago := Ago(in.Now.Sub(catch.Time))
		v.Tip.Ago = &ago
	}
	return v
}

// recentCatch is the latest alert while it still marks the icon: newer
// than Seen, and within RecentFor while it's open (RecentTest for a test,
// which stays open), nil otherwise.
func recentCatch(p *config.Public, now, seen time.Time) *config.PublicAlert {
	if p == nil || p.Latest == nil {
		return nil
	}
	l := p.Latest
	if !l.Time.After(seen) || l.Time.After(now.Add(time.Minute)) {
		return nil
	}
	keep := RecentFor
	if l.Test {
		keep = RecentTest
	} else if !l.Open {
		return nil // answered: you've seen to it
	}
	if now.Sub(l.Time) > keep {
		return nil
	}
	return l
}

// Ago is how long ago d was, as the app says it ("5 min ago").
func Ago(d time.Duration) Msg {
	switch {
	case d < time.Minute:
		return Msg{Key: "ago.now"}
	case d < time.Hour:
		return Msg{Key: "ago.min", N: int(d / time.Minute)}
	}
	return Msg{Key: "ago.h", N: int(d / time.Hour)}
}

// Text is m in a language: lookup gives a message by its key (false: the
// language hasn't got it; english then has it). Only {n} and {ago} are
// filled in: the tray's messages have no plurals.
func (m Msg) Text(lookup, english func(key string) (string, bool)) string {
	s, ok := lookup(m.Key)
	if !ok {
		if s, ok = english(m.Key); !ok {
			s = m.Key
		}
	}
	s = strings.ReplaceAll(s, "{n}", strconv.Itoa(m.N))
	if m.Ago != nil {
		s = strings.ReplaceAll(s, "{ago}", m.Ago.Text(lookup, english))
	}
	return s
}
