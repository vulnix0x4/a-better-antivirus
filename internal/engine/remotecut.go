package engine

// A bait opened during a live remote session.
//
// A bait opened by a program people use every day to look at their files
// (Notepad, File Explorer's preview, TextEdit, gedit, a browser), or by the
// file manager on the person's behalf, is the person's own: a quiet note.
// While someone is connected from outside through a remote tool (AnyDesk,
// TeamViewer, ScreenConnect, NetSupport, Quick Assist, Remote Desktop,
// Screen Sharing, VNC, SSH: the privacy package's watch says who, about
// every 10 seconds), the same open is someone at the remote end going
// through the person's files: a critical catch.
//
// What ABA does about it (unless "Cut a remote session that opens a bait"
// is off: config.NoRemoteCut): it cuts the session at once, before it asks
// anything, because a question on the screen could be answered by the
// person at the other end. A remote tool's own program is frozen and its
// internet cut, as a caught program's is; a session that lives in a system
// service (Remote Desktop, SSH, macOS Screen Sharing, xrdp) is
// disconnected, that session only, and the service is never frozen. The
// program that opened the bait is left alone (it's the person's Notepad).
// "End it" (Keep it cut) ends the frozen tool; "It was me" lets it run
// again and keeps quiet for the rest of that session (config.RemoteMine).
//
// NoteRemote records connection changes. RemoteHooks handles session actions.

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/cmdline"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/remotelive"
)

// RemoteSession is someone connected in from outside, as the watch saw it.
// Only sessions coming in count: the person's own outgoing use of a remote
// tool never shows here.
type RemoteSession struct {
	// Tool names it in plain words: "AnyDesk", "Remote Desktop", "Screen
	// Sharing", "sshd".
	Tool string
	// Kind: "remote" (a remote-control tool, or a remote desktop or VNC
	// server), "rdp" (Windows' Remote Desktop), "ssh".
	Kind string
	From string // the address connected from ("" not known)
	// Hosted: it lives in a system service, which is never frozen: the
	// session is disconnected instead (RemoteHooks.Disconnect).
	Hosted bool
	// PID and Image: the process that holds the connection, when known;
	// Session: Windows' session number of a Remote Desktop session.
	PID     uint32
	Image   string
	Session uint32
	// Remote: the address and port connected from, "addr:port" ("" not
	// known): which of an SSH service's connections it is.
	Remote string
	// Shared: the process serves every session (ending it would stop the
	// service): for the service's Disconnect, which then refuses.
	Shared bool
	// Unsure: a session the watch can't be sure of, in one of two ways, told
	// apart by Hosted: either the watch can't tell whether anyone has signed
	// in (Hosted: macOS Screen Sharing whose sign-ins it couldn't read): a
	// bait opened then is an alert that says so, never critical, and the
	// session is left as it is (a failed or abandoned sign-in is no session);
	// or it is only a possible session (not Hosted: an always-on management
	// agent seen sending, with no connection in: unknown activity): the
	// rule alerts, and never cuts it.
	Unsure bool
	// Reader: for Disconnect only, the caught program (0: none): Windows'
	// SSH service tells a connection by it, or by its account (round 7).
	Reader uint32
	// Since: when its connection was first seen (zero: not known), which
	// is before the sign-in the watch confirms it by a look later: the
	// session's start (the "since" of sessionNow) is this, not that look.
	Since time.Time
}

// cutNoter is a Disconnect answer that cut the session in a wider way than
// asked, with a sentence for the alert (Windows SSH: every connection of
// the caught program's account, all sessions).
type cutNoter interface{ CutNote() string }

// RemoteProc is one running process of a remote tool.
type RemoteProc struct {
	PID   uint32
	Image string
}

// RemoteHooks are what the service lends the engine for the rule.
type RemoteHooks struct {
	// ToolProcs: the running processes of a session's remote tool (not
	// Hosted): every process of its program, by name, folder or signer.
	ToolProcs func(s RemoteSession) []RemoteProc
	// Disconnect ends a Hosted session, that session only, never the
	// service that serves it.
	Disconnect func(s RemoteSession) error
	// ToolOf: the remote tool a program is ("" none), so the tool's own
	// file transfer opening a bait counts too.
	ToolOf func(image string) string
	// Mine: the "It was me" answers on record (config.State.RemoteMine).
	Mine func() []config.RemoteMine
	// StartupEntries (optional): the start-up entries (a launch item, a
	// scheduled task, an autostart entry) that run program image, with when
	// ABA first saw each: a program set to start later, from within a
	// session, counts as started in it (round 5; round 6: by ABA's own
	// sighting, never by a date the entry's writer can set).
	StartupEntries func(image string) []StartupEntry
	// ImageChanged (optional): when a program's file was last changed, by
	// a date its writer can't set back (zero: not known): a program put in
	// place, in a session, under a start-up entry that was there before is
	// started in it (round 6).
	ImageChanged func(image string) time.Time
	// SessionBegan (optional): a session with the keyboard at the remote
	// end began: ABA looks at the start-up entries now and says when (zero:
	// it couldn't), so that one written in the session is one it first sees
	// after that look (round 6). Called with no lock held; it's quick.
	SessionBegan func() time.Time
}

// StartupEntry is one start-up entry that runs a program (RemoteHooks.
// StartupEntries).
type StartupEntry struct {
	// FirstSeen: when ABA first saw it (zero: ABA keeps no record of it).
	FirstSeen time.Time
	// Claimed: when it says it was written (its file's last change): its
	// writer can set that, so it only ever counts against the entry.
	Claimed time.Time
}

// startupIn reports whether start-up entry x was written in the session
// from since to until (zero: still live), as far as ABA can tell. looked:
// ABA's look at the start-up entries as the session began (zero: none).
//   - The date it claims is in the session.
//   - Or ABA first saw it after that look, and either while the session
//     lasted, or later with a date older than the session: it wasn't there
//     as the session began, so that date was set back (round 6).
func startupIn(x StartupEntry, since, until, looked time.Time) bool {
	in := func(at time.Time) bool {
		return !at.IsZero() && !at.Before(since.Add(-2*time.Second)) && (until.IsZero() || !at.After(until))
	}
	if in(x.Claimed) {
		return true
	}
	if looked.IsZero() || x.FirstSeen.IsZero() || !x.FirstSeen.After(looked) {
		return false // (there as the session began, or ABA can't say)
	}
	return until.IsZero() || !x.FirstSeen.After(until) || !x.Claimed.IsZero() && x.Claimed.Before(since)
}

// remoteGrace: a session that drops for a moment (the tool frozen and let
// go, a reconnect) is still the same session if it's back within this.
const remoteGrace = 5 * time.Minute

// remoteHold: a session that stops showing (round 4) is still taken as
// live this long after its last look: a remote-control tool is seen by
// what it sends, and a still screen (a terminal waiting for the next
// command, a file being read) sends little. Its connection is no better
// evidence: these tools keep their relay connection up all day, session
// or not. Three minutes covers a person at the other end reading or
// typing at a still screen; the person's own work after a real session
// ended is judged as theirs again soon after.
const remoteHold = 3 * time.Minute

// remoteWatch is what the engine knows of the sessions now.
type remoteWatch struct {
	hooks   *RemoteHooks
	live    []RemoteSession
	held    map[string]heldSession // sessions that stopped showing, live for remoteHold more
	past    []pastSession          // sessions with the keyboard at the remote end that ended, kept PastFor
	pastSig string                 // what PastSessions last gave (to say a change)
	since   map[string]time.Time   // when each tool's session (with its short drops) began
	looked  map[string]time.Time   // ABA's look at the start-up entries as it began (RemoteHooks.SessionBegan)
	gone    map[string]time.Time   // when each tool's session was last seen to drop
}

type heldSession struct {
	s     RemoteSession
	until time.Time
}

// pastSession is a session with the keyboard at the remote end that ended:
// live from from to to (round 5: a program started later from within it, a
// delay or a start-up entry written then, is still its).
type pastSession struct {
	s                RemoteSession
	from, to, looked time.Time
}

// PastFor: how long an ended session is kept for that (round 6: three
// days, a delayed start set for the next day or the one after included).
const PastFor = 72 * time.Hour

// pastMax: at most this many ended sessions are kept (the oldest go
// first; many short reconnects in a day still fit).
const pastMax = 256

// PastSession is a session with the keyboard at the remote end that ended
// (or, held, will end: see remoteHold), as kept on disk across restarts of
// ABA and of the computer (round 6: "now restart your computer" forgot
// it).
type PastSession struct {
	Session RemoteSession `json:"session"`
	From    time.Time     `json:"from"`
	To      time.Time     `json:"to"`
	Looked  time.Time     `json:"looked,omitzero"` // ABA's look at the start-up entries as it began
}

// PastSessions are the ended sessions to keep (the held ones too, as ended
// at the end of their hold), and whether they changed since last asked.
func (e *Engine) PastSessions() ([]PastSession, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	r := &e.remote
	r.liveNow(time.Now())
	var out []PastSession
	for _, p := range r.past {
		out = append(out, PastSession{Session: p.s, From: p.from, To: p.to, Looked: p.looked})
	}
	for k, h := range r.held {
		if remoteKeyboard(h.s) && !h.s.Unsure {
			out = append(out, PastSession{Session: h.s, From: r.since[k], To: h.until, Looked: r.looked[k]})
		}
	}
	sig := fmt.Sprint(out)
	changed := sig != r.pastSig
	r.pastSig = sig
	return out, changed
}

// LoadPastSessions puts back the ended sessions kept on disk (at start).
func (e *Engine) LoadPastSessions(ps []PastSession, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	r := &e.remote
	for _, p := range ps {
		if p.From.IsZero() || p.To.Before(p.From) || now.Sub(p.To) > PastFor || p.To.After(now.Add(remoteHold+time.Minute)) || !remoteKeyboard(p.Session) {
			continue
		}
		r.past = append(r.past, pastSession{s: p.Session, from: p.From, to: p.To, looked: p.Looked})
	}
	r.pastSig = ""
}

// liveNow is who's connected now: the last look's sessions, and those
// still held (remoteHold). Under e.mu.
func (r *remoteWatch) liveNow(now time.Time) []RemoteSession {
	out := append([]RemoteSession(nil), r.live...)
	for len(r.past) > 0 && (now.Sub(r.past[0].to) > PastFor || len(r.past) > pastMax) {
		r.past = r.past[1:]
	}
	for k, h := range r.held {
		if now.After(h.until) {
			if remoteKeyboard(h.s) && !h.s.Unsure {
				r.past = append(r.past, pastSession{s: h.s, from: r.since[k], to: h.until, looked: r.looked[k]})
			}
			delete(r.held, k)
			continue
		}
		out = append(out, h.s)
	}
	return out
}

// SetRemoteHooks sets the session operations used in a response.
func (e *Engine) SetRemoteHooks(h *RemoteHooks) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.remote.hooks = h
}

// NoteRemote tells the engine who's connected now (every change the watch
// sees, and every few minutes).
func (e *Engine) NoteRemote(live []RemoteSession, now time.Time) {
	var began []string
	starts := map[string]time.Time{} // (each new session's start, as set below)
	defer func() {
		e.mu.Lock()
		h := e.remote.hooks
		e.mu.Unlock()
		if len(began) == 0 || h == nil || h.SessionBegan == nil {
			return
		}
		at := h.SessionBegan()
		e.mu.Lock()
		defer e.mu.Unlock()
		for _, k := range began {
			if e.remote.since[k].Equal(starts[k]) {
				e.remote.looked[k] = at
			}
		}
	}()
	e.mu.Lock()
	defer e.mu.Unlock()
	r := &e.remote
	if r.since == nil {
		r.since, r.gone = map[string]time.Time{}, map[string]time.Time{}
	}
	if r.looked == nil {
		r.looked = map[string]time.Time{}
	}
	here := map[string]bool{}
	for _, s := range live {
		k := strings.ToLower(s.Tool)
		if here[k] {
			continue
		}
		here[k] = true
		_, was := r.since[k]
		g, dropped := r.gone[k]
		start := now
		if !s.Since.IsZero() && s.Since.Before(now) {
			start = s.Since
		}
		fresh := false
		switch {
		case !was:
			r.since[k], fresh = start, true
		case dropped && now.Sub(g) > remoteGrace:
			if start.Before(g) {
				start = g
			}
			r.since[k], fresh = start, true // (a new session, not the one that dropped)
		}
		// (A new session: its start may be its connection, before this look
		// (Since, the sign-in step), so it's known by fresh, not by now.)
		if fresh {
			starts[k] = r.since[k]
			delete(r.looked, k)
			if remoteKeyboard(s) && !s.Unsure {
				began = append(began, k)
			}
		}
		delete(r.gone, k)
	}
	for k := range r.since {
		if here[k] {
			continue
		}
		if g, ok := r.gone[k]; !ok {
			r.gone[k] = now
		} else if now.Sub(g) > 24*time.Hour {
			delete(r.since, k)
			delete(r.gone, k)
			delete(r.looked, k)
		}
	}
	if r.held == nil {
		r.held = map[string]heldSession{}
	}
	for _, x := range r.live {
		if k := strings.ToLower(x.Tool); !here[k] {
			r.held[k] = heldSession{s: x, until: now.Add(remoteHold)}
		}
	}
	for k := range here {
		delete(r.held, k)
	}
	r.live = append([]RemoteSession(nil), live...)
}

// remoteSession is the session a bait open by image happened during: the
// tool's own when image is a remote tool's program; else a tool's session
// before a system service's (it's what can be cut), Remote Desktop's
// before another service's (it can be disconnected by its number). ok
// false: nobody's connected. since: when that session began.
func (e *Engine) remoteSession(image string) (s RemoteSession, since time.Time, byTool, ok bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	r := &e.remote
	live := r.liveNow(time.Now())
	if r.hooks == nil || len(live) == 0 {
		return RemoteSession{}, time.Time{}, false, false
	}
	tool := ""
	if r.hooks.ToolOf != nil && image != "" {
		tool = r.hooks.ToolOf(image)
	}
	rank := func(x RemoteSession) int {
		unsure := 0
		if x.Unsure {
			unsure = 10 // (someone surely signed in comes first)
		}
		switch {
		case tool != "" && strings.EqualFold(x.Tool, tool):
			return 0 + unsure
		case !x.Hosted:
			return 1 + unsure
		case x.Kind == "rdp":
			return 2 + unsure
		}
		return 3 + unsure
	}
	best := -1
	for i, x := range live {
		if best < 0 || rank(x) < rank(live[best]) {
			best = i
		}
	}
	s = live[best]
	byTool = tool != "" && strings.EqualFold(s.Tool, tool)
	if tool != "" && !byTool {
		return RemoteSession{}, time.Time{}, false, false // (a tool not connected now: its own business)
	}
	return s, r.since[strings.ToLower(s.Tool)], byTool, true
}

// sameSignIns are s and every other live session of the same service from
// the same place (two SSH sign-ins from one computer are one person, and
// which one opened the bait can't be told): all of them are cut.
func (e *Engine) sameSignIns(s RemoteSession) []RemoteSession {
	out := []RemoteSession{s}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, x := range e.remote.live {
		if x.Hosted && x != s && x.Kind == s.Kind && strings.EqualFold(x.Tool, s.Tool) && s.From != "" && x.From == s.From && (x.PID != 0 || x.Session != 0) {
			out = append(out, x)
		}
	}
	return out
}

// saidMine reports whether "It was me" was said during this session of tool.
func (e *Engine) saidMine(tool string, since time.Time) bool {
	e.mu.Lock()
	h := e.remote.hooks
	e.mu.Unlock()
	if h == nil || h.Mine == nil {
		return false
	}
	for _, m := range h.Mine() {
		if strings.EqualFold(m.Tool, tool) && !m.At.Before(since) {
			return true
		}
	}
	return false
}

// remotePlan is what the rule decided for one bait open.
type remotePlan struct {
	session RemoteSession
	off     bool   // the setting says: alert only
	reader  uint32 // the program that opened the bait: never frozen
	// outright: the program was caught on its own (critical, frozen), and
	// started during the session: the session is cut too, the alert stays
	// the program's own (security review 2026-12-14, U04 round 3).
	outright bool
	// shell: an outright catch started during an SSH session, which is a
	// command line of its own, not the screen: the session is left as it
	// is, and the alert says so and why (final Windows run, line 14).
	shell bool
	// after: the program itself started after the session had ended (in
	// the hold that follows one, or by something set up during it): the
	// words say "shortly after", not "while" (sessionEnd).
	after bool
}

// remoteVerdict turns v, a verdict that's the person's own (a quiet note,
// or a warning about an everyday program), into a remote-session catch
// while someone is connected from outside. nil plan: the rule doesn't
// apply, and v is as it was.
//
// Security review 2026-12-14, U04: in a remote-control or Remote Desktop
// session the keyboard may be at the remote end. So there a command typed
// at a terminal counts too (the "you typed it yourself" excuse doesn't
// hold), and so does a program started after the session began that
// nothing else vouches for: the remote person started it. A program that
// was running before the session (the person's own long-running app) is
// judged as before, and so is everything in an SSH session (typing at a
// shell is what SSH is for). "It was me" and the Advanced switch
// (config.NoRemoteCut) work as before.
func (e *Engine) remoteVerdict(cls *classify.Classifier, v classify.Verdict, image string, pid uint32, sig provenance.Result, access string, test bool) (classify.Verdict, *remotePlan) {
	if p := e.outrightInSession(v, pid, 0, access, test); p != nil {
		return v, p
	}
	if test || (access != "read" && access != "honey") || cls == nil || v.Tier == config.TierCritical || v.Ignored || v.Builtin || v.DecoyOwner ||
		v.Host || v.Agent != "" || len(v.Swept) > 0 {
		return v, nil
	}
	s, since, byTool, ok := e.remoteSession(image)
	ended := false
	if !ok {
		// (Round 5: a program set, in a session that has ended since, to
		// start later, by a delay or a start-up entry, is still that
		// session's.)
		if v.Typed || v.Yours || v.NoStop || v.ByRule || cls.EverydayReader(image, pid, &sig) || cls.FileManager(image) || previewer(cls, image, sig) {
			return v, nil
		}
		if s, since, ok = e.startedInPast(pid, 0); !ok {
			return v, nil
		}
		ended = true
	}
	remoteKeys := remoteKeyboard(s)
	// COMBINE with part E: base this SSH exemption on "descends from the session's sshd", not on v.Typed (E's ownerStarter may set it more broadly).
	if v.Typed && !remoteKeys {
		return v, nil // (an SSH session's typed command: its own rules)
	}
	// (Round 2: with the keyboard at the remote end, the person's own chat
	// app, running since before the session, attaching a password file
	// counts too: it's how the file leaves in a remote-support scam.)
	everyday := !v.Typed && (byTool || v.Yours || cls.EverydayReader(image, pid, &sig) || cls.FileManager(image) || previewer(cls, image, sig) ||
		remoteKeys && cls.ChatApp(image, pid, &sig))
	typed := v.Typed && remoteKeys
	if ended {
		everyday, byTool = false, false
	}
	typed = typed && !ended
	started := !everyday && !typed && remoteKeys && !v.NoStop && !v.ByRule && (ended || e.startedIn(pid, 0, since, time.Time{}, e.lookedAt(since)))
	if !(everyday || typed || started) || e.saidMine(s.Tool, since) {
		return v, nil
	}
	e.mu.Lock()
	off := e.cfg != nil && e.cfg.NoRemoteCut
	e.mu.Unlock()
	unsure := s.Unsure && !s.Hosted && !off // (an always-on agent seen only sending: RemoteSession.Unsure)
	out := v
	out.Tier = config.TierCritical
	out.Yours = false
	out.Remote = &classify.RemoteMark{Tool: s.Tool, Kind: s.Kind, From: s.From, Hosted: s.Hosted, Off: off, ByTool: byTool, Unsure: s.Unsure && s.Hosted && !byTool}
	who := "someone connected through " + s.Tool
	if s.From != "" {
		who += " from " + s.From
	}
	if out.Remote.Unsure {
		// (A sign-in ABA can't read: an alert that says so, the session
		// left as it is.)
		out.Tier = config.TierWarn
		out.NoStop = true
		out.Reasons = append([]string{"it was opened while " + s.Tool + " had a connection (" + who + "), and ABA couldn't tell whether anyone had signed in"}, v.Reasons...)
		return out, &remotePlan{session: s, off: off, reader: pid}
	}
	plan := &remotePlan{session: s, off: off || unsure, reader: pid}
	switch {
	case typed:
		// (Frozen too, as any critical reader: the command may be the remote
		// person's, and it isn't the person's everyday program.)
		out.Typed = false
		plan.reader = 0
		out.Reasons = append([]string{"it was typed at a terminal while " + who + ": with someone at the other end, the keyboard isn't only yours; remote scammers and intruders read password files this way"}, v.Reasons...)
	case started && ended:
		plan.reader = 0
		out.Reasons = append([]string{"it was set to start while " + who + " (a start-up entry or a delayed start), and nothing vouches for it: remote scammers and intruders leave programs like this behind to read password files once they've gone"}, v.Reasons...)
	case started:
		plan.reader = 0
		out.Reasons = append([]string{"it was started after " + who + ", and nothing vouches for it: remote scammers and intruders start programs like this to read password files"}, v.Reasons...)
	default:
		out.NoStop = true // (the program that opened it is the person's own: it's the session that's cut)
		out.Reasons = append([]string{"it was opened while " + who + ": people don't open their own password files while someone is connected to their computer; remote scammers and intruders do"}, v.Reasons...)
	}
	if off || unsure {
		// The Advanced switch ("alert only", for people who remote into
		// their own computer): alert only, in every preset. Nothing is
		// frozen, cut off or isolated: an isolated computer would lose the
		// session it's being used through, and can only be let go at it.
		// (Security review 2026-12-14, U04 round 2.) The same for a
		// session ABA can't be sure of (RemoteSession.Unsure, round 3).
		out.NoStop = true
	}
	return out, plan
}

// outrightInSession: a program caught outright (critical and frozen, at a
// bait or by the real-data guard) that was started in or after a live
// incoming session with the keyboard at the remote end was most likely
// started by the person at the other end: the session is cut too, unless
// the Advanced switch says alert only or "It was me" was said for it. The
// verdict itself is the program's own, unchanged.
//
// created (0: ask the system) is when the program started, for one that
// has exited already (round 4: a reader gone by the time it's judged, as
// a smash-and-grab stealer often is, is critical from its file alone; its
// session is cut all the same, and nothing of it is frozen).
func (e *Engine) outrightInSession(v classify.Verdict, pid uint32, created int64, access string, test bool) *remotePlan {
	if test || pid == 0 || (access != "read" && access != "honey") || v.Tier != config.TierCritical || v.NoStop || v.KeepRunning ||
		v.Ignored || v.Builtin || v.DecoyOwner || v.Host {
		return nil
	}
	s, since, _, ok := e.remoteSession("")
	shell := false
	switch {
	case ok && remoteKeyboard(s) && e.startedIn(pid, created, since, time.Time{}, e.lookedAt(since)):
	case ok && s.Kind == "ssh" && e.startedIn(pid, created, since, time.Time{}, e.lookedAt(since)):
		shell = true // (never cut: said, see remotePlan.shell)
	default:
		// (Not started in a live session: maybe in one that ended, by a
		// delay or a start-up entry set then. Round 5.)
		if s, since, ok = e.startedInPast(pid, created); !ok {
			return nil
		}
	}
	if e.saidMine(s.Tool, since) {
		return nil
	}
	e.mu.Lock()
	off := e.cfg != nil && e.cfg.NoRemoteCut
	e.mu.Unlock()
	after := false
	if end, ended := e.sessionEnd(s, since); ended {
		if created == 0 {
			created = e.Ops.CreateTime(pid)
		}
		at := remoteBorn(created)
		after = !at.IsZero() && at.After(end)
	}
	return &remotePlan{session: s, off: off || s.Unsure, outright: true, shell: shell, after: after}
}

// sessionEnd is when the session s (that began at since) was last seen,
// if it has ended: one in the hold that follows a session (remoteHold), or
// one kept as past. Mac re-check 2026-12-15 (notes item 19): programs
// started 7 to 10 minutes after a Screen Sharing session had ended were
// said to be "started while someone connected".
func (e *Engine) sessionEnd(s RemoteSession, since time.Time) (time.Time, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	r := &e.remote
	r.liveNow(time.Now())
	for _, x := range r.live {
		if strings.EqualFold(x.Tool, s.Tool) {
			return time.Time{}, false // (still showing: live)
		}
	}
	if h, ok := r.held[strings.ToLower(s.Tool)]; ok {
		return h.until.Add(-remoteHold), true
	}
	for i := len(r.past) - 1; i >= 0; i-- {
		if p := r.past[i]; strings.EqualFold(p.s.Tool, s.Tool) && p.from.Equal(since) {
			return p.to.Add(-remoteHold), true
		}
	}
	return time.Time{}, false
}

// remoteKeyboard: in a session of kind remote (a remote-control tool, a
// remote desktop or VNC server) or rdp, the person at the other end has
// the keyboard and mouse; in SSH they have a shell of their own.
func remoteKeyboard(s RemoteSession) bool { return remotelive.Counts(s.Kind) }

// startedIn reports whether the program pid (created: its start, 0 ask
// the system), or a program above it, started in the session from since to
// until (zero: still live), or a start-up entry that runs it was written
// then (round 5: "sleep 200; ./stealer", a launch item or a scheduled task
// set during the session, start it later).
func (e *Engine) startedIn(pid uint32, created int64, since, until, looked time.Time) bool {
	if pid == 0 || since.IsZero() {
		return false
	}
	in := func(at time.Time) bool {
		return !at.IsZero() && !at.Before(since.Add(-2*time.Second)) && (until.IsZero() || !at.After(until))
	}
	if created == 0 {
		created = e.Ops.CreateTime(pid)
	}
	if in(remoteBorn(created)) {
		return true
	}
	var chain []procinfo.Ancestor
	if e.Ops.CreateTime(pid) == created {
		chain = e.ancestors(pid)
	} else {
		chain = e.exitedAncestors(pid, created)
	}
	chain, _ = reportSure(chain) // (combined build: only what the system confirms; reportSure, the starter-rule step)
	images := []string{}
	lines := []string{} // (their command lines, for the files they run)
	if img, err := e.Ops.ImagePath(pid); err == nil && img != "" && e.Ops.CreateTime(pid) == created {
		images = append(images, img)
		lines = append(lines, e.Ops.CommandLine(pid))
	} else {
		lines = append(lines, e.Ops.RecordedCommandLine(pid, created))
	}
	for _, a := range chain {
		if a.PID <= 1 || a.Image == "" {
			break
		}
		if desktopShell(a.Image) {
			// (The desktop itself, restarted in a session, would make
			// everything opened after that the session's.)
			continue
		}
		if in(remoteBorn(a.CreateTime)) {
			return true
		}
		images = append(images, a.Image)
		if !a.Exited && e.Ops.CreateTime(a.PID) == a.CreateTime {
			lines = append(lines, e.Ops.CommandLine(a.PID))
		} else {
			lines = append(lines, e.Ops.RecordedCommandLine(a.PID, a.CreateTime))
		}
	}
	e.mu.Lock()
	h, cls := e.remote.hooks, e.classifier
	e.mu.Unlock()
	if h != nil && h.ImageChanged != nil && cls != nil {
		// A file swapped in, in the session, under an entry that was there
		// before: the program itself, a helper above it, or a script or
		// file named on one's command line (a script run through Python or
		// a shell). Only files anyone can write (round 6: the program
		// itself; round 7: the rest of the chain and the files they run).
		for _, f := range swappable(images, lines) {
			if cls.UserWritable(f) && in(h.ImageChanged(f)) {
				return true
			}
		}
	}
	if h == nil || h.StartupEntries == nil {
		return false
	}
	for _, img := range images {
		for _, x := range h.StartupEntries(img) {
			if startupIn(x, since, until, looked) {
				return true
			}
		}
	}
	return false
}

// swappable are the files to ask RemoteHooks.ImageChanged about: the
// programs of the chain, and the files their command lines name by full
// path (a script an interpreter runs, a file a helper is told to run).
// Each once, at most a few per command line.
func swappable(images, lines []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(f string) {
		if f != "" && !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	for _, im := range images {
		add(im)
	}
	for _, l := range lines {
		args := cmdline.Args(l)
		n := 0
		for i, a := range args {
			if i == 0 || n >= 8 {
				continue // (the program itself is in images)
			}
			if _, v, ok := strings.Cut(a, "="); ok && strings.HasPrefix(a, "-") {
				a = v // (--script=/path)
			}
			if filepath.IsAbs(a) || len(a) > 2 && a[1] == ':' && (a[2] == '\\' || a[2] == '/') {
				add(a)
				n++
			}
		}
	}
	return out
}

// desktopShell: the program that is the person's desktop (it starts what
// they open), by its file name.
func desktopShell(image string) bool {
	switch strings.ToLower(filepath.Base(strings.ReplaceAll(image, `\`, "/"))) {
	case "explorer.exe", "finder", "dock", "loginwindow", "gnome-shell", "plasmashell", "xfce4-panel", "xfdesktop", "cinnamon", "mate-panel",
		"start-hyprland", "hyprland", "sway", "niri":
		return true
	}
	return false
}

// lookedAt: ABA's look at the start-up entries as the live session that
// began at since began (zero: none).
func (e *Engine) lookedAt(since time.Time) time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	for k, at := range e.remote.since {
		if at.Equal(since) {
			return e.remote.looked[k]
		}
	}
	return time.Time{}
}

// startedInPast: the ended session with the keyboard at the remote end
// (pastSession) the program pid was started in, if any.
func (e *Engine) startedInPast(pid uint32, created int64) (RemoteSession, time.Time, bool) {
	e.mu.Lock()
	e.remote.liveNow(time.Now()) // (moves held sessions that ended to past)
	past := append([]pastSession(nil), e.remote.past...)
	e.mu.Unlock()
	for i := len(past) - 1; i >= 0; i-- {
		if e.startedIn(pid, created, past[i].from, past[i].to, past[i].looked) {
			return past[i].s, past[i].from, true
		}
	}
	return RemoteSession{}, time.Time{}, false
}

// remoteBorn turns a process's start (Ops.CreateTime) into a time (tests).
var remoteBorn = procinfo.CreateTimeAt

// RemoteKeysLive reports whether someone is connected in now through a
// session with the keyboard at the remote end (remoteKeyboard) and no "It
// was me" for it: the real-data guard then hands every read to the rule.
func (e *Engine) RemoteKeysLive() bool {
	e.mu.Lock()
	r := e.remote
	live := r.liveNow(time.Now())
	hooks := r.hooks
	since := map[string]time.Time{}
	for k, v := range r.since {
		since[k] = v
	}
	e.mu.Unlock()
	if hooks == nil {
		return false
	}
	for _, s := range live {
		// (A session ABA can't be sure of counts too: Screen Sharing whose
		// sign-in can't be read, and an always-on agent while it shows as
		// one; remotelive.Counts, the same rule as respond's liveOf.)
		if remoteKeyboard(s) && !e.saidMine(s.Tool, since[strings.ToLower(s.Tool)]) {
			return true
		}
	}
	return false
}

// previewer: the system's own file preview, which shows a file someone
// clicked on (Windows' preview pane, prevhost.exe; macOS's Quick Look
// window), the genuine one.
func previewer(cls *classify.Classifier, image string, sig provenance.Result) bool {
	if !sig.Valid || cls.UserWritable(image) {
		return false
	}
	switch strings.ToLower(filepath.Base(image)) {
	case "prevhost.exe", "quicklookuiservice", "qlmanage":
		return true
	}
	return false
}

// otherKeyboardSessions are the live sessions with the keyboard at the
// remote end other than s (and not only possible ones: Unsure).
func (e *Engine) otherKeyboardSessions(s RemoteSession) []RemoteSession {
	e.mu.Lock()
	live := e.remote.liveNow(time.Now())
	e.mu.Unlock()
	var out []RemoteSession
	for _, o := range live {
		if remoteKeyboard(o) && !o.Unsure && !sameCut(o, s) {
			out = append(out, o)
		}
	}
	return out
}

// noteSentence is note as a sentence after another ("": none).
func noteSentence(note string) string {
	if note == "" {
		return ""
	}
	return " " + strings.ToUpper(note[:1]) + note[1:] + "."
}

// sameCut: cutting s cuts o too: the same session, or one of the same
// remote-control tool, whose processes are frozen with it. Another session
// a system service holds (a second Remote Desktop or SSH connection) is
// one of its own (round 6).
func sameCut(o, s RemoteSession) bool {
	if !strings.EqualFold(o.Tool, s.Tool) {
		return false
	}
	if !o.Hosted || !s.Hosted {
		return true
	}
	return o.PID == s.PID && o.Session == s.Session && o.Remote == s.Remote
}

// cutSession cuts session s for alert a: disconnects a session a system
// service holds, or freezes the remote tool's processes (sparing reader)
// and cuts their internet. why says what kept it from being cut.
func (e *Engine) cutSession(a *alerts.Alert, h *RemoteHooks, s RemoteSession, reader uint32) (frozen []uint32, blocked []string, cut bool, why string) {
	if s.Hosted {
		if h.Disconnect == nil {
			return nil, nil, false, "ABA can't disconnect " + s.Tool + " sessions on this system"
		}
		var cutErr error
		note := "" // (how it was cut, when wider than asked: round 7)
		for _, x := range e.sameSignIns(s) {
			x.Reader = reader
			if err := h.Disconnect(x); err != nil {
				var n cutNoter
				if errors.As(err, &n) {
					// (cut, in a wider way than asked: counted as cut, with its note)
					cut = true
					e.Ops.Logf("alert %s: %s", a.ID, n.CutNote())
					if note == "" {
						note = n.CutNote()
					} else if !strings.Contains(note, n.CutNote()) {
						note += " " + n.CutNote()
					}
					continue
				}
				cutErr = err
				continue
			}
			cut = true
			e.Ops.Logf("alert %s: disconnected the %s session from %q (pid %d; the service itself left running)", a.ID, s.Tool, s.From, x.PID)
		}
		if !cut && cutErr != nil {
			return nil, nil, false, cutErr.Error()
		}
		return nil, nil, cut, note
	}
	var procs []RemoteProc
	if h.ToolProcs != nil {
		procs = h.ToolProcs(s)
	}
	spare := func(pid uint32, image string) bool {
		return pid == reader || !e.touchable(pid, image) || e.ownPID(pid) // (ABA by its process: part E)
	}
	var names []string
	images := map[string]bool{}
	for _, pr := range procs {
		if hasPID(frozen, pr.PID) || spare(pr.PID, pr.Image) {
			continue
		}
		more := e.Ops.SuspendTreeSparing(pr.PID, spare)
		if len(more) == 0 {
			continue
		}
		frozen = append(frozen, more...)
		names = append(names, fmt.Sprintf("%s (pid %d)", filepath.Base(pr.Image), pr.PID))
		if strings.ContainsAny(pr.Image, `\/`) { // (its file's path, not only a name)
			images[pr.Image] = true
		}
	}
	if len(frozen) == 0 {
		return nil, nil, false, "ABA couldn't find " + s.Tool + "'s program running"
	}
	a.AddAction(config.ActionFreeze, nil, config.RemoteFrozen+strings.Join(names, ", ")+"; "+config.Processes(len(frozen))+" frozen, the program that opened the bait keeps running")
	cutNet, err := e.Ops.CutProcesses(frozen)
	var did []string
	for img := range images {
		if e.Ops.BlockProgram(img) == nil {
			blocked = append(blocked, img)
			did = append(did, img)
		}
	}
	if cutNet || err != nil || len(did) > 0 {
		a.AddAction(config.ActionBlockProgram, err, config.RemoteBlocked+strings.Join(did, ", "))
	}
	e.Ops.Logf("alert %s: froze %s and cut its internet (%s)", a.ID, s.Tool, strings.Join(names, ", "))
	return frozen, blocked, true, ""
}

// cutRemote cuts the session of plan p for alert a (unless the setting
// says alert only), and says so in a's words: the processes it froze and
// the programs it cut off, for the caller to put on record with a.
func (e *Engine) cutRemote(a *alerts.Alert, p *remotePlan) (frozen []uint32, blocked []string) {
	s := p.session
	m := a.Verdict.Remote
	if p.shell {
		who := "someone connected through " + s.Tool
		if s.From != "" {
			who += " from " + s.From
		}
		a.Summary = strings.TrimRight(a.Summary, ". ") + ". It was started while " + who +
			". The SSH session was left as it is (it's a command line of its own, not your screen: ABA stops what was started in it, not the session). If it wasn't you, end it yourself."
		return nil, nil
	}
	if p.outright {
		// (Its own mark: the alert stays the program's, its buttons too.)
		m = &classify.RemoteMark{Tool: s.Tool, Kind: s.Kind, From: s.From, Hosted: s.Hosted, Off: p.off && !s.Unsure, Unsure: s.Unsure && s.Hosted}
	}
	if m == nil {
		return nil, nil
	}
	e.mu.Lock()
	h := e.remote.hooks
	e.mu.Unlock()
	cutNote := ""                             // (how it was cut, when wider than asked)
	unsure := s.Unsure && !s.Hosted && !m.Off // (an always-on agent seen only sending: RemoteSession.Unsure)
	switch {
	case m.Unsure:
		// (left as it is: someone still at the sign-in, or one who failed, is no session)
		if p.outright {
			m.Why = "ABA couldn't tell whether anyone had signed in"
		}
	case unsure:
		m.Why = s.Tool + " runs all day, and ABA can't tell someone watching from its own traffic, so it only alerts"
	case p.off:
		m.Why = "your settings say to alert only"
	case h == nil:
		m.Why = "ABA can't act on remote sessions here"
	default:
		var why string
		var more []uint32
		var bl []string
		more, bl, m.Cut, why = e.cutSession(a, h, s, p.reader)
		frozen, blocked = append(frozen, more...), append(blocked, bl...)
		if !m.Cut {
			m.Why = why
		} else {
			cutNote = why
		}
		// Every other session with the keyboard at the remote end is cut
		// too (round 5): a second tool connected alongside would keep the
		// screen, and could answer the alert itself.
		for _, o := range e.otherKeyboardSessions(s) {
			more, bl, cut, why := e.cutSession(a, h, o, p.reader)
			frozen, blocked = append(frozen, more...), append(blocked, bl...)
			if !cut {
				e.Ops.Logf("alert %s: couldn't cut the other session through %s too: %s", a.ID, o.Tool, why)
			}
		}
	}
	if p.outright {
		who := "someone connected through " + s.Tool
		if s.From != "" {
			who += " from " + s.From
		}
		a.Verdict.SessionCut = m // ("It was me" answers for the session: respond)
		when := "while " + who
		if p.after {
			when = "shortly after " + strings.Replace(who, "someone connected", "someone was connected", 1)
		}
		a.Summary = strings.TrimRight(a.Summary, ". ") + ". It was started " + when + ". "
		switch {
		case m.Cut:
			a.Summary += "ABA cut the remote session too." + noteSentence(cutNote)
		case p.off && !unsure && !m.Unsure:
			a.Summary += "The remote session was left as it is (your settings say to alert only)."
		default:
			a.Summary += "ABA couldn't cut the remote session (" + m.Why + "): end it yourself."
		}
		return frozen, blocked
	}
	what := "one of your baits"
	if len(a.Baits) > 0 && a.Baits[0].Name != "" {
		what = a.Baits[0].Name
	}
	who := "Someone connected through " + s.Tool
	did := " opened " + what
	if h := a.Verdict.Honey; h != nil { // (a server only that bait names: honey.go)
		did = " went for a server only your " + what + " bait names"
	}
	a.Title = "Remote session: " + strings.ToLower(who[:1]) + who[1:] + did
	switch {
	case m.Unsure:
		a.Title = "Opened while " + s.Tool + " was connected: " + what
		a.Summary = what + " was opened while " + s.Tool + " had a connection, and ABA couldn't tell whether anyone had signed in. The session was left as it is: if it wasn't you, end it yourself."
		a.Summary = strings.ToUpper(a.Summary[:1]) + a.Summary[1:]
	case m.Cut:
		a.Summary = who + did + ". ABA cut the remote session." + noteSentence(cutNote)
	case p.off && !unsure:
		a.Summary = who + did + ". The remote session was left as it is (your settings say to alert only)."
	default:
		a.Summary = who + did + ". ABA couldn't cut the remote session (" + m.Why + "): end it yourself."
	}
	return frozen, blocked
}
