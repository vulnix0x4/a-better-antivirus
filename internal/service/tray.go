package service

import "time"

// ABA in the taskbar's corner (docs/tray.md): the service starts the icon
// (aba-app.exe --tray, as the person, without administrator rights) in
// each session someone signs in to, and, when asked for, ABA's window. No
// Run key or scheduled task: the setting is the PC's (an administrator's),
// it holds for everyone who signs in, and it goes with ABA. The icon
// itself goes when it's switched off (it reads that in the public status),
// when ABA is removed, and makes way for a newer copy after an update.

// trayFresh is how soon after signing in the window still opens: a service
// that starts later (an update, a restart) doesn't open it in the middle
// of someone's work.
const trayFresh = 3 * time.Minute

// trayTries is how many times a start is tried for one sign-in (the first
// seconds of a sign-in, Windows may not hand out the person's token yet).
const trayTries = 15

// trayLogon is one sign-in: a session, and when it was signed in to.
type trayLogon struct {
	session uint32
	at      int64 // UnixNano
}

// trayStart is what to start in a session.
type trayStart struct {
	logon        trayLogon
	icon, window bool
}

// trayKeeper remembers, per sign-in, whether the icon was started and the
// window was decided on (opened, or too late), and how many tries failed.
type trayKeeper struct {
	icon, window map[trayLogon]bool
	tries        map[trayLogon]int
}

func newTrayKeeper() *trayKeeper {
	return &trayKeeper{icon: map[trayLogon]bool{}, window: map[trayLogon]bool{}, tries: map[trayLogon]int{}}
}

// plan is what to start now: logons are the sessions in use and when each
// was signed in to; iconOn and windowOn the settings. What it returns is
// marked as done; failed puts a start back for another try.
func (k *trayKeeper) plan(logons map[uint32]time.Time, iconOn, windowOn bool, now time.Time) []trayStart {
	here := map[trayLogon]bool{}
	var out []trayStart
	for s, at := range logons {
		l := trayLogon{session: s, at: at.UnixNano()}
		here[l] = true
		st := trayStart{logon: l}
		if !iconOn {
			delete(k.icon, l) // switched on again: started again
		} else if !k.icon[l] && k.tries[l] < trayTries {
			st.icon, k.icon[l] = true, true
		}
		if !k.window[l] {
			k.window[l] = true // decided once per sign-in
			age := now.Sub(at)
			st.window = windowOn && age >= -time.Minute && age < trayFresh
		}
		if st.icon || st.window {
			out = append(out, st)
		}
	}
	// Signed out (or switched away from: back again, the icon is started
	// again, and its own single copy per session makes that harmless).
	for _, m := range []map[trayLogon]bool{k.icon, k.window} {
		for l := range m {
			if !here[l] {
				delete(m, l)
			}
		}
	}
	for l := range k.tries {
		if !here[l] {
			delete(k.tries, l)
		}
	}
	return out
}

// failed: starting the icon (or the window) for l didn't work: it's tried
// again on the next look, up to trayTries times.
func (k *trayKeeper) failed(l trayLogon, icon, window bool) {
	k.tries[l]++
	if icon {
		delete(k.icon, l)
	}
	if window && k.tries[l] < trayTries {
		delete(k.window, l)
	}
}
