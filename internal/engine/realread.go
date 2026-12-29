package engine

// "Protect my real data": reads of your real secrets, judged like bait reads.
//
// ABA catches stealers when they open a bait. A stealer written to dodge
// ABA could visit only the profiles your browser lists, and only the apps
// that are really installed, and never open a bait. The flight recorder
// sees those reads (package recorder) but never acts on them. The service
// hands each one here as well, and the program is judged by the same
// classifier as for a bait. Two levels (config.RealDataLevel):
//
//   - Standard, on unless switched off: only the clear-cut case is acted
//     on. A program the bait judge rates critical (an unknown, unsigned
//     program; a script or runtime run by one; a trick; one on the
//     blocklist), and not a command typed at a terminal, a coding agent
//     ABA trusts, a program you trusted, or one you opened the file in
//     yourself, that reads the secret files of two or more different apps
//     within realSpreadWindow (two browsers' logins, a browser's and a chat
//     app's) is frozen at its second app. One app's data alone is a quiet
//     line in the log: one tool of yours reading one app's data is common,
//     a program going through several apps' secrets is what a stealer is.
//     A chat app's login (Discord's token store, Telegram's session) is
//     the exception: no tool of yours reads it, so such a program is
//     frozen at its first read of one (tokenStore).
//     Nothing it reads is told as a warning at this level.
//   - Every read, the stricter level, off unless switched on: every read by
//     a program the judge rates critical is acted on as if it were a bait,
//     and what the judge rates a warning is told.
//
// What's the same at both levels:
//
//   - What's guarded: browsers (saved passwords, cookies and the key that
//     unlocks them), wallets, chat app logins, and the system's own
//     password store (Guarded). Not developer keys (SSH, cloud keys, git
//     logins) one at a time, and not games' or other apps' logins: tools
//     that read those all day are, as often as not, unsigned programs in
//     your own folders, which is exactly what the judge freezes. A burst of
//     developer keys by a program from Downloads or a temporary folder is
//     the exception (devkeys.go).
//   - Who is never judged, before anything else (realOwner): the app whose
//     data it is, checked by its signature and where it's installed, not
//     by its name. Then, in handle: your trust rules, the system's own
//     programs and security tools (the classifier's built-in exceptions),
//     coding agents ABA trusts, and anything the classifier only notes.
//   - What's done: only a critical verdict is acted on, with your
//     protection level's response for critical (a freeze, the program's
//     internet cut). A warning is a warning and never more, whatever the
//     protection level (Strict freezes warnings about baits, not about real
//     data): signed software, installed, reading another app's data is
//     what importing, backing up and syncing look like.
//   - No sweeps, no "second bait": copying a whole profile reads every file
//     of it, which says nothing a first read didn't.
//
// The data was read before the freeze: ABA can't hold your real files the
// way it holds a bait (the app opens them all day). What it stops is the
// program sending them, and the catch says so plainly.
//
// The browser reads its own files thousands of times a day. That costs one
// map lookup per open: each process is looked at once per store
// (RealFirst), and the app's own program is let go at that first look.
//
// See docs/real-data-guard.md for every decision and what is and isn't
// prevented.

import (
	"fmt"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/cmdline"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// RealData is the bait ID a read of your real data is filed under: one for
// every store, so that trusting a program from such an alert covers it for
// all your real data (and for no bait), and is never asked about again.
const RealData = config.RealDataBait

// RealDataName is how a trust rule for RealData is described.
const RealDataName = "your real passwords, cookies, wallets and logins"

// Guarded reports whether reads of st are judged while the switch is on.
func Guarded(st baits.Store) bool {
	switch st.Kind {
	case baits.StoreBrowser, baits.StoreWallet, baits.StoreSession:
		return true
	case baits.StoreKeys:
		return baits.SystemStore(st.ID)
	}
	return false
}

// realKey is one process's reads of one store.
type realKey struct {
	pid   uint32
	ct    int64
	store string
}

// maxRealSeen bounds the processes remembered (the list starts over when full).
const maxRealSeen = 8192

// RealGuardOn reports whether "Protect my real data" is on.
func (e *Engine) RealGuardOn() bool { return e.realOn.Load() }

// RealFirst reports whether this is the first read of store by the process
// pid that ABA hears of, and remembers it: only that one is judged. (The
// watcher calls it on every open, so it must be cheap.)
func (e *Engine) RealFirst(pid uint32, store string) bool {
	k := realKey{pid: pid, ct: e.Ops.CreateTime(pid), store: store}
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.realSeen[k]; ok {
		return false
	}
	if e.realSeen == nil || len(e.realSeen) >= maxRealSeen {
		e.realSeen = map[realKey]struct{}{}
	}
	e.realSeen[k] = struct{}{}
	return true
}

// HandleRealRead judges a read of one of your real stores (oa.Real set) as
// a bait read, when the switch is on.
func (e *Engine) HandleRealRead(oa *detect.Access) {
	if oa == nil || oa.Real == nil || oa.PID == 0 || oa.PID == e.SelfPID {
		return
	}
	e.mu.Lock()
	cfg, cls := e.cfg, e.classifierLocked(e.accountKeyLocked(oa.Real.ID, true))
	e.mu.Unlock()
	if cfg == nil || cls == nil {
		return
	}
	level := dataLevelFor(cfg, oa.Real)
	// The switch off and no folder marked untrusted: nothing asked of the
	// system at all.
	if level == config.RealDataOff && cls.Untrusted == nil && cls.Marked == nil {
		return
	}
	image := oa.Image
	if live, err := e.Ops.ImagePath(oa.PID); err == nil && live != "" {
		image = live
	} else if ct, img := e.exitedReader(oa); ct != 0 {
		// Gone before ABA looked (a tool that reads the keys and ends
		// within a millisecond): ABA's record of program starts still
		// says which program it was, and what started it. Judged as
		// that, by what started it (exitedView); what started it is
		// frozen if it's part of it (handle).
		cp := *oa
		cp.Created, cp.Exited = ct, true
		if cp.Image == "" {
			cp.Image = img
		}
		oa, image = &cp, cp.Image
		cls = e.exitedView(cls, oa.PID, ct)
	}
	// Always on for a program from a folder you marked untrusted, whatever
	// the switch says (see untrusted.go).
	untrusted := cls.IsUntrusted(image, oa.PID)
	if level == config.RealDataOff && !untrusted {
		return
	}
	if image == "" {
		// Gone, and not on the record either: never silent (see
		// nameless).
		e.nameless(oa)
		return
	}
	if e.isOwn(oa.PID, readerCT(e.Ops, oa)) {
		return // (ABA itself: the service, or what it started, own.go; never a copy of its file)
	}
	ref := e.realRef(oa.Real, oa.Path)
	if why := e.realOwner(cls, image, oa.PID, ref); why != "" {
		return // the app at work on its own data
	}
	if config.CatalogBaitID(oa.Real.ID) == "keychain" && e.trustRead(oa, image) {
		e.Ops.Logf("%s (pid %d) read %s (%s): ABA's own look at your trusted certificates (its privacy watch): never judged", image, oa.PID, oa.Path, oa.Real.Name)
		return
	}
	if why := e.realImportLook(cls, oa, image, ref); why != "" {
		e.Ops.Logf("%s (pid %d) read %s (%s): %s: not counted, never judged", image, oa.PID, oa.Path, oa.Real.Name, why)
		return
	}
	if why := e.keychainClient(cls, oa, image, ref); why != "" {
		e.Ops.Logf("%s (pid %d) read %s (%s): %s: never judged", image, oa.PID, oa.Path, oa.Real.Name, why)
		return
	}
	if oa.Real.Dev != "" {
		sig := e.verifyRunning(oa.PID, image) // (the running program: candidate 4, step 7)
		if own := e.devOwnerOf(cls, oa.Real.Dev, oa.PID, image, sig, oa.Path); own.why != "" {
			// (Whom the read belongs to: ownerstart.go.)
			ct := readerCT(e.Ops, oa)
			cr := e.ownerStarter(cls, cls.Final(image, oa.PID, ref, sig), oa.PID, ct, image, sig, oa.UserID)
			switch {
			case cr.ask != nil:
				// (Something the person set up: counted under it; at its
				// limit, one question, answered for good. Round 6.)
				a, u := cr.ask, budgetStoreUnit(oa.Real, readTime(oa))
				_, before, allowed := e.budget.note(a.line.key, a.prog, u)
				if allowed {
					e.Ops.Logf("%s (pid %d) read %s (%s): %s, %s, allowed (its question answered)", image, oa.PID, oa.Path, oa.Real.Name, own.why, cr.how)
					return
				}
				if !e.askOver(a, before, u) {
					e.Ops.Logf("%s (pid %d) read %s (%s): %s, %s, never judged (counted for %s)", image, oa.PID, oa.Path, oa.Real.Name, own.why, cr.how, a.line.who)
					return
				}
				oa.Real.CountAs, oa.Real.CountAsWho, oa.Real.Owner = a.line.key, a.line.who, true
				oa.Real.Ask, oa.Real.AskName, oa.Real.AskWhere, oa.Real.AskProg = a.kind, a.name, a.where, a.prog
				e.Ops.Logf("%s (pid %d) read %s (%s): %s, %s: its question", image, oa.PID, oa.Path, oa.Real.Name, own.why, cr.how)
			case cr.unknown:
				// (Every read whose starter ABA couldn't see, of this
				// account: one stranger's count. Re-check 5.)
				u := unknownStarter(oa.UserID)
				oa.Real.CountAs, oa.Real.CountAsWho, oa.Real.Owner = u.key, u.who, true
				e.Ops.Logf("%s (pid %d) read %s (%s): %s, but %s: counted with every such read", image, oa.PID, oa.Path, oa.Real.Name, own.why, cr.how)
			case cr.quiet && !own.byRecord:
				e.Ops.Logf("%s (pid %d) read %s (%s): %s, %s, never judged", image, oa.PID, oa.Path, oa.Real.Name, own.why, cr.how)
				return
			case cr.quiet && !e.ownerBurst(cr.line.key, e.progID(oa.PID, image), budgetStoreUnit(oa.Real, readTime(oa))):
				e.Ops.Logf("%s (pid %d) read %s (%s): %s, %s, never judged (counted for %s)", image, oa.PID, oa.Path, oa.Real.Name, own.why, cr.how, cr.line.who)
				return
			case cr.quiet:
				// (A third kind in one burst, by owners known only by a
				// record: counted and judged as that session's or app's.)
				oa.Real.CountAs, oa.Real.CountAsWho, oa.Real.Owner = cr.line.key, cr.line.who, true
				e.Ops.Logf("%s (pid %d) read %s (%s): %s, %s, a third kind of developer key in one burst: judged", image, oa.PID, oa.Path, oa.Real.Name, own.why, cr.how)
			case cr.by != nil:
				// (The read is the starter's own: judged as if it had
				// opened the file itself.)
				e.Ops.Logf("%s (pid %d) read %s (%s): %s, but %s: judged as that program's own read", image, oa.PID, oa.Path, oa.Real.Name, own.why, cr.how)
				cp := *oa
				cp.PID, cp.Image, cp.Created = cr.by.PID, cr.by.Image, cr.by.CreateTime
				cp.Exited = cr.by.CreateTime != 0 && e.Ops.CreateTime(cr.by.PID) != cr.by.CreateTime
				oa, image = &cp, cr.by.Image
				if cp.Exited {
					cls = e.exitedView(cls, cp.PID, cp.Created)
				}
				ref = e.realRef(oa.Real, oa.Path)
			default:
				oa.Real.Owner = true
				e.Ops.Logf("%s (pid %d) read %s (%s): %s, but %s: judged as any reader", image, oa.PID, oa.Path, oa.Real.Name, own.why, cr.how)
			}
		}
	}
	if sig := e.verifyRunning(oa.PID, image); sig.Valid {
		if v := classify.SecurityVendor(sig); v != "" {
			e.Ops.Logf("%s (pid %d) read %s (%s): a security product by %s, never judged", image, oa.PID, oa.Path, oa.Real.Name, v)
			return
		}
	}
	// One judgment at a time per process: four kinds of keys read in a
	// burst (ssh, aws, gcloud, kube) came at once and each made an alert of
	// its own (Linux test, rc 60805c20). In turn, the first one's alert is
	// on record for the rest, which fold into it.
	defer e.realTurn(oa.PID)()
	// Already caught (frozen at a bait a moment ago, or being decided about
	// right now), or already told about your real data this run: nothing
	// more to judge. But the read is said, by name, so
	// the guard's own lines name every app it reached, as its report does
	// (the flight recorder has the read already). Never dropped unsaid: a
	// stealer that read Chrome, then Edge, then hit a bait had both reads
	// told only by the report (F1, 2026-12-10).
	if how := e.realCaught(oa); how != "" {
		e.Ops.Logf("%s (pid %d) read %s (%s) at %s%s: %s", image, oa.PID, oa.Path, oa.Real.Name, clock(oa.Time), heardAfter(oa), how)
		return
	}
	// One look, then the same rules for everyone (budget.go): held past it,
	// or at the first read by what isn't a viewer.
	// (At every read, a critical reader is acted on below as before, in
	// its words; the budget is about the rest.)
	sig := e.verifyRunning(oa.PID, image)
	if oa.Real.AddOnHost != "" {
		// (The part of a coding agent's app that runs add-ons, at the
		// keychain: its one look today, quietly; a second secret held.)
		fv := cls.Final(image, oa.PID, ref, sig)
		if fv.AgentScoped == "" && fv.Agent == "" {
			fv.AgentScoped = oa.Real.AddOnHost // (counted with the agent's own, whether or not this start was taken for it)
		}
		if b := e.addOnLook(cls, fv, oa, image); b != "" {
			oa.Real.Budget = b
			if oa.Real.Had.IsZero() {
				oa.Real.Had = oa.Time
			}
			e.handle(oa, nil)
		}
		return
	}
	if v := cls.Final(image, oa.PID, ref, sig); level == config.RealDataStandard || v.Tier != config.TierCritical {
		if b := e.budgetReal(cls, v, oa, image, sig); b != "" {
			oa.Real.Budget = b
			if oa.Real.Had.IsZero() {
				oa.Real.Had = oa.Time
			}
			e.handle(oa, nil)
			return
		}
	}
	// (A program from a folder you marked untrusted: every read, at any
	// level. Developer keys, at every level: only a burst of them, see
	// devkeys.go.)
	if (oa.Real.Dev != "" || (level == config.RealDataStandard && !untrusted)) && !e.realSpreads(cls, oa, image, ref) {
		if !e.RemoteKeysLive() {
			return
		}
		// Someone is connected in with the keyboard at the remote end: the
		// remote-session rule looks at it (remotecut.go); if that doesn't
		// take it, it's only noted, as before.
		oa.Real.ForRemote = true
	}
	if oa.Real.Had.IsZero() {
		oa.Real.Had = oa.Time // (every read: it had them from this read on)
	}
	e.handle(oa, nil)
}

func (e *Engine) keychainClient(cls *classify.Classifier, oa *detect.Access, image string, ref classify.Bait) string {
	if oa.Real == nil || !baits.SystemStore(oa.Real.ID) {
		return ""
	}
	id := config.CatalogBaitID(oa.Real.ID)
	if id != "keychain" && id != "keyring" {
		return ""
	}
	sig := e.verifyRunning(oa.PID, image) // (the code that runs, not the file now at its name)
	why := cls.KeychainClient(image, oa.PID, sig, oa.Path)
	if why == "" {
		return ""
	}
	v, addOn, own := cls.KeychainFinal(image, oa.PID, ref, sig)
	if addOn != "" {
		if !e.drivenApp(cls, oa, image) {
			oa.Real.AddOnHost = addOn // (the daily allowance, not a pass: addOnLook)
		}
		return ""
	}
	if v.Tier == config.TierCritical || v.Untrusted != nil || v.Blocked || v.HighAlert || v.Known != "" {
		return ""
	}
	if own {
		if how := e.agentPassDriven(cls, oa, image); how != "" {
			// (No pass: judged as before this branch, the coding-agent
			// scope's critical read of a secrets store.)
			e.Ops.Logf("%s (pid %d) read %s (%s): part of a coding agent's own app, but %s: no keychain pass", image, oa.PID, oa.Path, oa.Real.Name, how)
			return ""
		}
	}
	if id == "keyring" {
		// (No drivenApp: the switches and settings it looks for are
		// browsers', Node's and macOS's, and gnome-keyring-daemon's own -r,
		// --replace, is no --require. A library from a folder of yours, or a
		// starter nobody vouches for, made v critical above; one from memory
		// didn't.)
		if how := e.keyringTampered(cls, oa); how != "" {
			e.Ops.Logf("%s (pid %d) read %s (%s): %s, but %s: no pass", image, oa.PID, oa.Path, oa.Real.Name, why, how)
			return ""
		}
		return why + ", managing its own password store"
	}
	if e.drivenApp(cls, oa, image) {
		return "" // (made to run someone else's code: judged as before)
	}
	return why + ", keeping its own passwords in the keychain"
}

// agentPassDriven says why a coding agent's own app's program reading the
// keychain (classify.KeychainFinal's own: VS Code's Code, Code Helper,
// (GPU), (Renderer)) was started to run someone else's code, so gets no
// keychain pass ("" when it wasn't, as far as ABA can read). The second
// look at 87488894, LATER-1: an extension starting the editor's main
// program (or a plain helper) as Node on its own script, or with a
// debugger or a loader, had the pass.
//
//   - Its command line and environment must be readable: when either isn't
//     (it ended first, or the system wouldn't say), no pass.
//   - Run as plain Node at all (ELECTRON_RUN_AS_NODE, BUN_BE_BUN, any
//     value, whoever started it: ownHelper doesn't excuse it here), or
//     takeover's switches and loaders (classify.RunsOthersCode), or
//     drivenApp's.
//   - Started by a program of the same install that's still running: that
//     one must be the app's main program (Electron starts its helpers
//     from it), not a helper such as the add-on host, and it must not
//     itself run someone else's code (as Node, it must run the app's own
//     script: VS Code's command line, cli.js), its environment readable.
//
// What a stealer would have to be to keep the pass: started as the app
// itself starts it, from the app's own main program, with none of those
// switches or settings, under the agent maker's own signing identifier.
func (e *Engine) agentPassDriven(cls *classify.Classifier, oa *detect.Access, image string) string {
	if oa.Exited || cls == nil || cls.Environ == nil {
		return "how it was started can't be read (it ended first)"
	}
	cmd := e.Ops.RecordedCommandLine(oa.PID, readerCT(e.Ops, oa))
	if cmd == "" {
		cmd = e.Ops.CommandLine(oa.PID)
	}
	if cmd == "" {
		return "its command line can't be read"
	}
	env := cls.Environ(oa.PID)
	if env == nil {
		return "its environment can't be read"
	}
	root := installRoot(image)
	if why := classify.RunsOthersCode(cmdline.Args(cmd), env, root, true); why != "" {
		return why
	}
	if e.drivenApp(cls, oa, image) {
		return "it was started to be driven by another program"
	}
	anc, _ := reportSure(e.ancestors(oa.PID))
	if len(anc) == 0 || anc[0].Exited || anc[0].Image == "" || !sameInstall(anc[0].Image, image) {
		return ""
	}
	p := anc[0]
	if !mainProgramOf(p.Image, root) {
		return "it was started by " + baseName(p.Image) + ", a part of the same app that isn't its main program"
	}
	pcmd := e.Ops.CommandLine(p.PID)
	penv := cls.Environ(p.PID)
	if pcmd == "" || penv == nil {
		return "how " + baseName(p.Image) + ", which started it, was started can't be read"
	}
	if why := classify.RunsOthersCode(cmdline.Args(pcmd), penv, root, false); why != "" {
		return "it was started by " + baseName(p.Image) + ", and " + why
	}
	return ""
}

// installRoot is the app folder (".app") image is part of, else its folder.
func installRoot(image string) string {
	if i := strings.Index(image, ".app/"); i >= 0 {
		return image[:i+4]
	}
	return image[:max(strings.LastIndexAny(image, `/\`), 0)]
}

// mainProgramOf: image is the main program of the app at root
// (root/Contents/MacOS/<name>), not one of the helper apps inside it.
func mainProgramOf(image, root string) bool {
	rest, ok := strings.CutPrefix(image, root+"/Contents/MacOS/")
	return ok && rest != "" && !strings.ContainsAny(rest, `/\`) && strings.HasSuffix(root, ".app")
}

// drivenApp reports whether oa's reader, a signed app, was started or set
// up to run someone else's code rather than its own: an Electron app run
// as plain Node (ELECTRON_RUN_AS_NODE, not by its own app), Node's options
// or switches that load a script or open its debugger (NODE_OPTIONS,
// --require, --inspect), a browser started to be driven, another app
// folder given to it (--app), code put in at its start (DYLD_INSERT_
// LIBRARIES), Bun run as Bun. (teampart.go's checks, and these.)
func (e *Engine) drivenApp(cls *classify.Classifier, oa *detect.Access, image string) bool {
	return e.drivenAppAt(cls, oa.PID, readerCT(e.Ops, oa), oa.Exited, image)
}

// drivenAppAt is drivenApp for the process pid (started at ct; exited: it
// had ended) running image.
func (e *Engine) drivenAppAt(cls *classify.Classifier, pid uint32, ct int64, exited bool, image string) bool {
	cmd := e.Ops.RecordedCommandLine(pid, ct)
	if cmd == "" && !exited {
		cmd = e.Ops.CommandLine(pid)
	}
	if startedToBeDriven(cmd) {
		return true
	}
	for _, a := range cmdline.Args(cmd) {
		name, _, _ := strings.Cut(strings.ToLower(strings.Trim(a, `"'`)), "=")
		switch name {
		case "--require", "-r", "--import", "--loader", "--experimental-loader", "--app", "--remote-debugging-port", "--remote-debugging-pipe":
			return true
		}
	}
	if cls == nil || cls.Environ == nil || exited {
		return false
	}
	env := cls.Environ(pid)
	if env == nil {
		return envReadable && !e.envLimited.Load() // (the careful case: see envReadable)
	}
	if envDriven(env, func() bool { return e.ownHelper(pid, image) }) {
		return true
	}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(k) {
		case "NODE_OPTIONS":
			for _, a := range strings.Fields(v) {
				name, _, _ := strings.Cut(strings.ToLower(strings.Trim(a, `"'`)), "=")
				switch name {
				case "--require", "-r", "--import", "--loader", "--experimental-loader":
					return true
				}
			}
		case "BUN_BE_BUN":
			if v != "" && v != "0" {
				return true
			}
		}
	}
	return false
}

// drivenAbove reports whether a program of the reader's own install above
// it (its parent, a helper's helper, up to the first program outside the
// install) was started to run someone else's code: drivenAppAt, or a
// switch that lets other code run in it (classify.TakeoverArg: code
// --extensionDevelopmentPath=<folder> runs that folder in a helper of the
// same file whose own command line is clean). True too when such a link
// can't be read (ended, no command line, no environment): the careful side.
func (e *Engine) drivenAbove(cls *classify.Classifier, pid uint32, image string) bool {
	anc, _ := reportSure(e.ancestors(pid))
	for _, a := range anc {
		if a.Image == "" {
			return true
		}
		if !sameInstall(a.Image, image) {
			return false
		}
		if a.Exited || (a.CreateTime != 0 && e.Ops.CreateTime(a.PID) != a.CreateTime) {
			return true
		}
		cmd := e.Ops.RecordedCommandLine(a.PID, a.CreateTime)
		if cmd == "" {
			cmd = e.Ops.CommandLine(a.PID)
		}
		if cmd == "" || cls == nil || cls.Environ == nil || cls.Environ(a.PID) == nil {
			return true
		}
		if classify.TakeoverArg(cmdline.Args(cmd)) != "" || e.drivenAppAt(cls, a.PID, a.CreateTime, false, a.Image) {
			return true
		}
	}
	return false
}

// realCaught says how oa's reader is already caught ("" when it isn't):
// frozen at a bait or for your real data, by the instant path or the event
// log, and not let go by you since (then a new read is judged anew; one
// from before the freeze isn't). A decision about it in progress (a bait
// held open right now) is waited for first.
func (e *Engine) realCaught(oa *detect.Access) string {
	e.waitDecision(oa.PID)
	ct := oa.Created
	if ct == 0 {
		ct = e.Ops.CreateTime(oa.PID)
	}
	// A hold with no alert yet is a bait judged right now (the event log's
	// hold before the verdict): its verdict is waited for. Let go (a rule
	// of yours that names the signer covers it only once the signature is
	// known), this read is judged; caught, it joins that alert (Mac look 3
	// on 4i, line 11: a scan you trusted read your login keychain during
	// one of those holds, and it was never judged).
	var a *alerts.Alert
	var marked bool
	for start := time.Now(); ; {
		e.mu.Lock()
		a = nil
		if inc := e.incidentOf(oa.PID, ct); inc != nil {
			a = inc.alert
		}
		marked = e.heldNowLocked(oa.PID, ct) // (a hold let go since isn't one: frozenmark.go)
		e.mu.Unlock()
		if a != nil || !marked || time.Since(start) >= heldVerdictWait {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	// Its run already has an alert about your real data (frozen or only
	// told): this read is a line in it (the app, in realData.also), never a
	// second alert. Unless you let it go since and this read came after:
	// then it's something new it did.
	// (Not when that alert was the one look, and this read is past it: then
	// it's judged, see budget.go.)
	past := a != nil && a.Tier != config.TierCritical && !a.Did(config.ActionFreeze) && a.Verdict.Lineage != "" &&
		e.budget.noteHeld(a.Verdict.Lineage, e.progID(oa.PID, alertImage(a)), budgetStoreUnit(oa.Real, readTime(oa)))
	if a != nil && a.Verdict.RealData != nil && !past && !(e.undone(a) && !oldNews(oa.Time, a)) {
		added := e.foldReal(oa, a)
		how := "already told about this run's reads of your real data"
		if a.Did(config.ActionFreeze) {
			how = "already frozen for reading your real data"
		}
		if added {
			how += "; added to that alert"
		}
		return how + " (" + alerts.ShortID(a.ID) + ", " + clock(a.Time) + "): not a second alert"
	}
	switch {
	case past:
		return "" // (marked by a hold while its look was judged: never frozen for it)
	case a != nil && a.Did(config.ActionFreeze):
		if e.undone(a) && !oldNews(oa.Time, a) {
			return ""
		}
	case !marked:
		return ""
	}
	how := "already frozen"
	if a != nil {
		if len(a.Baits) > 0 && a.Baits[0].Name != "" {
			how += fmt.Sprintf(" (caught at %q", a.Baits[0].Name)
		} else {
			how += " (caught"
		}
		how += " at " + clock(a.Time) + ")"
		if !oa.Time.IsZero() && oa.Time.Before(a.Time) {
			how += fmt.Sprintf("; it read this %d ms before that", a.Time.Sub(oa.Time).Milliseconds())
		}
	} else {
		how += " (caught a moment ago)"
	}
	return how + ": not judged again, and in that catch's report (the flight recorder has this read)"
}

// heldVerdictWait: how long a real-data read waits for the verdict of a
// hold on its reader with no alert yet (a signature checked cold takes
// seconds on a large program).
var heldVerdictWait = 15 * time.Second

// readTime is when oa's read happened (now, when it doesn't say).
func readTime(oa *detect.Access) time.Time {
	if oa.Time.IsZero() {
		return time.Now()
	}
	return oa.Time
}

// realTurn waits for any judgment of pid's real reads in progress (3 s at
// most), and returns the end of this one's.
func (e *Engine) realTurn(pid uint32) func() {
	for i := 0; ; i++ {
		e.mu.Lock()
		if e.realBusy == nil {
			e.realBusy = map[uint32]chan struct{}{}
		}
		ch := e.realBusy[pid]
		if ch == nil || i >= 30 {
			mine := make(chan struct{})
			e.realBusy[pid] = mine
			e.mu.Unlock()
			return func() {
				e.mu.Lock()
				if e.realBusy[pid] == mine {
					delete(e.realBusy, pid)
				}
				e.mu.Unlock()
				close(mine)
			}
		}
		e.mu.Unlock()
		select {
		case <-ch:
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// foldReal adds the app whose real data oa read to a's (the run's real-data
// alert), when it isn't there yet, and saves it; true when it was added.
func (e *Engine) foldReal(oa *detect.Access, a *alerts.Alert) bool {
	r := oa.Real
	app := classify.RealApp{App: realApp(r.Name), Kind: r.Kind, In: r.In}
	e.mu.Lock()
	m := a.Verdict.RealData
	if m == nil {
		e.mu.Unlock()
		return false
	}
	added := e.addRealOwnerLocked(a, r.ID, r.Name, oa.Path, oa.Time)
	if !(m.App == app.App && m.Kind == app.Kind && m.In == app.In) && !slices.Contains(m.Also, app) && len(m.Also) < 32 {
		nm := *m
		nm.Also = append(append([]classify.RealApp(nil), m.Also...), app)
		a.Verdict.RealData = &nm
		added = true
	}
	if !added {
		e.mu.Unlock()
		return false
	}
	cp := *a
	cp.Baits = slices.Clone(a.Baits)
	seq := e.saves.stamp(a)
	e.mu.Unlock()
	e.saves.save(e.Ops, &cp, seq)
	return true
}

// clock is t for the service log, to the millisecond, local time ("-" if
// not known).
func clock(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("15:04:05.000")
}

// heardAfter is how late ABA heard of oa, for the service log:
// ", heard 1290 ms after it" ("" if not known).
func heardAfter(oa *detect.Access) string {
	if oa.Real == nil || oa.Real.Heard.IsZero() || oa.Time.IsZero() {
		return ""
	}
	via := ""
	if oa.Real.Via != "" {
		via = " (" + oa.Real.Via + ")"
	}
	return fmt.Sprintf(", heard %d ms after it%s", oa.Real.Heard.Sub(oa.Time).Milliseconds(), via)
}

// realLate is how long a program may have had your data before the freeze
// for the catch not to say it: less is "a moment" (the freeze landing
// right after the read); more, the catch says for how long, honestly.
const realLate = 500 * time.Millisecond

// realSpreadWindow is how close together two apps' secrets must be read
// for the standard level to act: stealers go through every app they know
// in seconds; a person's tools that read one app's data now and another's
// later aren't caught by it.
const realSpreadWindow = 2 * time.Minute

// maxRealSpread bounds the programs remembered (the list starts over).
const maxRealSpread = 4096

// realReadAt is one app's real data, read by a program at at.
type realReadAt struct {
	store detect.RealStore
	at    time.Time
}

// clearCut says why v (the bait judge's verdict on a reader of your real
// data) is the clear-cut case the standard level acts on, "" when it isn't.
// Only a critical verdict, and none of what the judge says about the
// person being behind it: a command typed at a terminal, a coding agent,
// your own rule, the file opened in a program by you.
func clearCut(v classify.Verdict) string {
	switch {
	case v.Tier != config.TierCritical, v.Ignored, v.Builtin, v.DecoyOwner, v.Host,
		v.NoStop, v.Agent != "", v.Typed, v.Yours: // COMBINE with part E: under E's budget (budgetReal), v.Typed must not exempt here.
		return ""
	case v.Blocked:
		return "on your blocklist"
	case v.Evasion:
		return "it used a trick"
	}
	return "nothing vouches for it"
}

// realSpreads notes oa (a read of your real data by image) for the
// standard level, and reports whether it's the clear-cut case: the program
// is one the judge rates critical (clearCut), and it read another app's
// secrets within realSpreadWindow. Then oa.Real.Before lists those apps.
// Otherwise it's only a line in the log.
//
// A program is known by its file. A script host or tool (python, cmd,
// bash, cp) runs what it's told, so its file says nothing: it's known by
// its own process, and by the script hosts that ran it (the shell running
// a script that copies one app's files, then another's).
//
// Everything is by the reads' own times (oa.Time: the system's clock for
// the read), never by when ABA got to them: reports that come in late, or
// out of order (the second app's before the first's), are counted as they
// happened, and oa.Real.Had is when the program had more than one app's.
//
// The first app's clear-cut verdict is kept for the process (armed): its
// next app's read is decided at once, with no second look at the program.
func (e *Engine) realSpreads(cls *classify.Classifier, oa *detect.Access, image string, ref classify.Bait) bool {
	at := oa.Time
	if at.IsZero() {
		at = time.Now()
	}
	arm := fmt.Sprintf("%d:%d", oa.PID, readerCT(e.Ops, oa))
	e.mu.Lock()
	armed, ok := e.realArmed[arm]
	e.mu.Unlock()
	why := ""
	if ok && armed.image == image && !at.Before(armed.at.Add(-realSpreadWindow)) && at.Sub(armed.at) <= realSpreadWindow {
		why = armed.why
	} else {
		sig := e.verifyRunning(oa.PID, image)
		v := cls.Final(image, oa.PID, ref, sig)
		why = clearCut(v)
		if why == "" {
			e.Ops.Logf("%s (pid %d) read %s (%s) at %s%s: noted (%s: %s)", image, oa.PID, oa.Path, oa.Real.Name, clock(oa.Time), heardAfter(oa), v.Tier, strings.Join(v.Reasons, "; "))
			return false
		}
	}
	from := ""
	if oa.Real.Dev != "" {
		// (Developer keys count only for a program from where stealers
		// come from: see devkeys.go.)
		if from = e.devFrom(cls, oa, image); from == "" {
			e.Ops.Logf("%s (pid %d) read %s (%s) at %s%s: noted (developer keys, read by a program that isn't from Downloads, a temporary or an untrusted folder)", image, oa.PID, oa.Path, oa.Real.Name, clock(oa.Time), heardAfter(oa))
			return false
		}
	}
	keys := append(e.realKeys(oa, image), e.strangerKeys(cls, oa, image)...)
	e.mu.Lock()
	if e.realSpread == nil || len(e.realSpread) >= maxRealSpread {
		e.realSpread = map[string][]realReadAt{}
	}
	if e.realArmed == nil || len(e.realArmed) >= maxRealSpread {
		e.realArmed = map[string]realArm{}
	}
	if _, ok := e.realArmed[arm]; !ok {
		e.realArmed[arm] = realArm{image: image, why: why, at: at}
	}
	// Apps are counted for the rule (a wallet add-on is its browser's: one
	// program reading one browser's profile is one app, as before); what it
	// read is named store by store (the browser's passwords and the
	// Phantom wallet in it, both said).
	// Apps are counted for the rule (a wallet add-on is its browser's: one
	// program reading one browser's profile is one app, as before; two
	// kinds of developer keys are two); what it read is named store by
	// store (the browser's passwords and the Phantom wallet in it, both
	// said).
	var before []detect.RealStore
	self := appOf(oa.Real)
	seen := map[string]bool{storeKey(oa.Real): true}
	firstOf := map[string]time.Time{self: at} // each app's earliest read
	firstStore := map[string]time.Time{}      // each store's
	fromOf := from                            // (where a reader of developer keys came from)
	for _, k := range keys {
		var kept []realReadAt
		for _, r := range e.realSpread[k] {
			if at.Sub(r.at) > realSpreadWindow || r.at.Sub(at) > realSpreadWindow {
				continue
			}
			kept = append(kept, r)
			a, sk := appOf(&r.store), storeKey(&r.store)
			if t, ok := firstOf[a]; !ok || r.at.Before(t) {
				firstOf[a] = r.at
			}
			if t, ok := firstStore[sk]; !ok || r.at.Before(t) {
				firstStore[sk] = r.at
			}
			if !seen[sk] {
				seen[sk] = true
				before = append(before, r.store)
				if fromOf == "" {
					fromOf = r.store.From
				}
			}
		}
		e.realSpread[k] = append(kept, realReadAt{store: detect.RealStore{ID: oa.Real.ID, Name: oa.Real.Name, Kind: oa.Real.Kind, In: oa.Real.In, Dev: oa.Real.Dev, From: from, Had: at}, at: at})
	}
	e.mu.Unlock()
	if len(firstOf) < 2 && tokenStore(oa.Real) {
		// A chat app's login (Discord's token store, Telegram's session):
		// enough on its own. Test 2026-12-14 (bzk334d): its Python stealer
		// read the real Discord store, one app, "noted", and was frozen
		// only 130 ms later at the Discord PTB bait; one that sent the
		// token at once would have had it. Nothing but the app itself (its
		// own program and updater: realOwner), a program you trusted or a
		// command you typed (clearCut) reads it.
		oa.Real.Before, oa.Real.Had, oa.Real.Within = before, at, 0
		e.Ops.Logf("%s (pid %d) read %s (%s) at %s%s: a chat app's login, which nothing but the app reads: frozen at this first read (%s)",
			image, oa.PID, oa.Path, oa.Real.Name, clock(oa.Time), heardAfter(oa), why)
		return true
	}
	if len(firstOf) < 2 {
		e.Ops.Logf("%s (pid %d) read %s (%s) at %s%s: noted, the first app's data it read (%s; frozen if it reads another app's within %s)",
			image, oa.PID, oa.Path, oa.Real.Name, clock(oa.Time), heardAfter(oa), why, realSpreadWindow)
		return false
	}
	// What it read in the order it read it (one reported late comes first
	// when it was read first), and when it had enough of the apps: a
	// second app's, or the developer keys that make a burst (devkeys.go).
	sort.SliceStable(before, func(i, j int) bool { return firstStore[storeKey(&before[i])].Before(firstStore[storeKey(&before[j])]) })
	type got struct {
		at  time.Time
		dev bool
	}
	order := make([]got, 0, len(firstOf))
	for a, t := range firstOf {
		order = append(order, got{t, strings.HasPrefix(a, "dev:")})
	}
	sort.Slice(order, func(i, j int) bool { return order[i].at.Before(order[j].at) })
	apps, devs := 0, 0
	var had time.Time
	for _, g := range order {
		if g.dev {
			devs++
		} else {
			apps++
		}
		if apps >= 2 || devCaught(apps, devs) {
			had = g.at
			break
		}
	}
	if had.IsZero() {
		e.Ops.Logf("%s (pid %d) read %s (%s) at %s%s: noted (%d apps' data and %d kinds of developer keys within %s: not yet a stealer's)",
			image, oa.PID, oa.Path, oa.Real.Name, clock(oa.Time), heardAfter(oa), apps, devs, realSpreadWindow)
		return false
	}
	oa.Real.Before, oa.Real.Had, oa.Real.Within = before, had, had.Sub(order[0].at)
	if devs >= devWithApp {
		oa.Real.From = fromOf
		e.Ops.Logf("%s (pid %d) read %s (%s) at %s%s: %d kinds of developer keys and %d apps' data %s (from %s; %s)",
			image, oa.PID, oa.Path, oa.Real.Name, clock(oa.Time), heardAfter(oa), devs, apps, withinWords(oa.Real.Within), fromOf, why)
		return true
	}
	e.Ops.Logf("%s (pid %d) read %s (%s) at %s%s: a second app's data within %s (%s, first read at %s; %s)",
		image, oa.PID, oa.Path, oa.Real.Name, clock(oa.Time), heardAfter(oa), realSpreadWindow, before[0].Name, clock(firstStore[storeKey(&before[0])]), why)
	return true
}

// tokenStore reports whether r is a chat app's login (Discord's token
// store, Telegram Desktop's session): whoever has it is logged in as you,
// and no tool of yours reads it. At the standard level one read of it by a
// clear-cut program is acted on, not the second app (see realSpreads).
func tokenStore(r *detect.RealStore) bool {
	return r != nil && r.Kind == baits.StoreSession && r.Dev == "" && r.In == ""
}

// realArm is the clear-cut verdict on a process's first app's read, kept
// so its next app's read is acted on at once (see realSpreads).
type realArm struct {
	image, why string
	at         time.Time
}

// appOf is the app a store is (two stores of one app are one app; two of
// one kind of developer secret are one kind). A wallet add-on is its
// browser's (r.In).
func appOf(r *detect.RealStore) string {
	if r.Dev != "" {
		return "dev:" + r.Dev
	}
	if r.In != "" {
		return strings.ToLower(r.In)
	}
	return strings.ToLower(realApp(r.Name))
}

// storeKey is one thing of yours read: a store, or a wallet add-on in it.
func storeKey(r *detect.RealStore) string { return r.ID + "|" + strings.ToLower(r.Name) }

// RealStoreOf is a read of path, a file of st, as the guard judges it: a
// file of a wallet add-on inside a browser's profile is that wallet's
// ("your Phantom wallet", In "Chrome"; the add-ons are named in the bait
// places, "wallet-addon"), not the browser's. first is what the read is
// known by for RealFirst: the wallet's read is judged apart from the
// browser's own files, so it is named even when the browser's were read
// first.
func RealStoreOf(st baits.Store, path string) (r detect.RealStore, first string) {
	r = detect.RealStore{ID: st.ID, Name: st.Name, Kind: st.Kind}
	// GNOME Keyring and KWallet share a store, but have different daemons.
	// Judge the first read of each, even if the other was read already.
	if st.Kind == baits.StoreKeys && config.CatalogBaitID(st.ID) == "keyring" {
		return r, st.ID + "#" + filepath.Ext(path)
	}
	if st.Kind != baits.StoreBrowser {
		return r, st.ID
	}
	w := baits.BrowserWalletName(path)
	if w == "" {
		return r, st.ID
	}
	r.Name, r.Kind, r.In = "your "+w+" wallet", baits.StoreWallet, realApp(st.Name)
	return r, st.ID + "#" + strings.ToLower(w)
}

// realKeys are what a reader is known by for the standard level (see
// realSpreads).
func (e *Engine) realKeys(oa *detect.Access, image string) []string {
	if !classify.ScriptHost(filepath.Base(image)) {
		return []string{"i:" + strings.ToLower(image)}
	}
	pid := oa.PID
	keys := []string{fmt.Sprintf("p:%d:%d", pid, readerCT(e.Ops, oa))}
	for i, a := range e.readerAncestors(oa) {
		if i == 3 || a.Image == "" || !classify.ScriptHost(filepath.Base(a.Image)) {
			break
		}
		keys = append(keys, fmt.Sprintf("p:%d:%d", a.PID, a.CreateTime))
	}
	return keys
}

// strangerKeys are the burst's keys for the programs nothing vouches for
// that started the reader (itself one), up its chain: one stealer's helpers
// reading a kind each are one burst, as its lineage is one (budget.go;
// re-check 4).
func (e *Engine) strangerKeys(cls *classify.Classifier, oa *detect.Access, image string) []string {
	if cls == nil || !e.stranger(cls, procinfo.Ancestor{PID: oa.PID, Image: image, CreateTime: readerCT(e.Ops, oa)}) {
		return nil
	}
	var keys []string
	for i, a := range e.readerAncestors(oa) {
		if i == 4 || !e.stranger(cls, a) {
			break
		}
		keys = append(keys, "i:"+strings.ToLower(a.Image))
	}
	return keys
}

// realRef is what the classifier knows about a real store: the genuine app
// it belongs to, from the same catalog the baits come from.
func (e *Engine) realRef(r *detect.RealStore, path string) classify.Bait {
	b := classify.Bait{ID: RealData, Path: path, Secret: realSecret(r.Kind)}
	// (telegram@snap: Telegram's; a store no bait stands in for, LibreWolf's:
	// the store's own owner lines.)
	s, installed, ok := baits.OwnerOf(r.ID)
	if !ok {
		return b
	}
	b.OwnerExes, b.OwnerSigner, b.OwnerInstalled = append([]string(nil), s.OwnerExes...), s.Signer, installed
	if sec := classify.SecretOf(s.Category, s.ID); sec != "" {
		b.Secret = sec
	}
	if u := e.baitUser(r.ID); u.Profile != "" {
		b.OwnerDirs = baits.OwnerDirs(s, u)
		if runtime.GOOS == "linux" {
			// (Linux names programs by their file: telegram-desktop.)
			if s.Markers != nil {
				for _, m := range s.Markers(u) {
					b.OwnerExes = appendUnique(b.OwnerExes, strings.ToLower(filepath.Base(m)))
				}
			}
		}
	}
	return b
}

func realSecret(kind string) string {
	switch kind {
	case baits.StoreBrowser:
		return classify.SecretBrowser
	case baits.StoreWallet:
		return classify.SecretWallet
	case baits.StoreSession:
		return classify.SecretChat
	}
	return classify.SecretDev
}

// realOwner says why image is the genuine app whose data this is ("" if it
// isn't): never judged for reading it.
//
//   - Its own program (one of the app's program names), installed where the
//     app installs, signed by the app's publisher: the bait rule for a decoy's
//     real owner.
//   - Another program of the same publisher in the app's own folder (Discord's
//     updater, Chrome's helpers), never a script host.
//   - Its own program, installed where the app installs, but its signature
//     couldn't be checked just then for reasons that say nothing about it (a
//     slow disk right after you sign in): it isn't frozen for the system
//     being slow. (A file padded to be too big to check is "too big", not
//     slow: that isn't excused.)
//   - An app whose maker doesn't sign it (LibreWolf on Windows): its own
//     program in its own install folder, where only an administrator can
//     put it, that keeps the gentle treatment for installed software (see
//     unsignedOwner).
//   - Linux has no signatures. A program packaged by the system counts as
//     signed (the first rule). An app you unpacked yourself (Telegram's own
//     download) can only be told by its name: one named like the app is
//     taken for it, except in the folders programs are dropped in to run
//     once (/tmp and the like).
func (e *Engine) realOwner(cls *classify.Classifier, image string, pid uint32, ref classify.Bait) string {
	if image == "" || (len(ref.OwnerExes) == 0 && ref.OwnerSigner == "") || classify.ScriptHost(filepath.Base(image)) {
		return ""
	}
	if ref.OwnerInstalled {
		if why := unsignedOwner(cls, e.verifyRunning(pid, image), image, pid, ref); why != "" {
			return why
		}
	}
	candidate := cls.OwnerCandidate(image, ref)
	sig := e.verifyRunning(pid, image)
	switch {
	case candidate && sig.Valid && ref.OwnerSigner != "" && provenance.SignedBy(sig.Signer, ref.OwnerSigner):
		return "the app's own program"
	case !candidate && sig.Valid && ref.OwnerSigner != "" && provenance.SignedBy(sig.Signer, ref.OwnerSigner) && underAny(image, ref.OwnerDirs):
		return "a program of the same publisher, in the app's own folder"
	case candidate && sig.NotItsDoing():
		return "the app's own program (its signature couldn't be checked just then)"
	case runtime.GOOS == "linux" && candidate && !sig.Valid && !dropZone(image):
		return "the app's own program, by its name (Linux has no signatures)"
	}
	return ""
}

func underAny(image string, dirs []string) bool {
	for _, d := range dirs {
		if paths.Under(image, d) {
			return true
		}
	}
	return false
}

// dropZone reports whether image is in a folder programs are put in to run
// once (Linux: never where an app you unpacked lives).
func dropZone(image string) bool {
	for _, d := range []string{"/tmp", "/var/tmp", "/dev/shm", "/run/user"} {
		if paths.Under(image, d) {
			return true
		}
	}
	return false
}

// realApp is the app a store belongs to, as people call it: "your Chrome" ->
// "Chrome", "your Exodus wallet" -> "Exodus".
func realApp(name string) string {
	n := strings.TrimSpace(strings.TrimPrefix(name, "your "))
	for _, suf := range []string{" browser profile", " profile", " desktop session", " session", " token store", " wallet"} {
		if len(n) > len(suf) && strings.EqualFold(n[len(n)-len(suf):], suf) {
			n = n[:len(n)-len(suf)]
			break
		}
	}
	return n
}

// realWhat is what of an app's was read, for a sentence: "your real Chrome
// passwords and cookies", "your real Phantom wallet (in Chrome)" (in: a
// wallet add-on's browser).
func realWhat(app, kind, in string) string {
	switch kind {
	case baits.StoreBrowser:
		return "your real " + app + " passwords and cookies"
	case baits.StoreWallet:
		if in != "" {
			return "your real " + app + " wallet (in " + in + ")"
		}
		return "your real " + app + " wallet"
	case baits.StoreSession:
		return "your real " + app + " login"
	}
	return "your real " + app
}

// realWhatAll is everything of whose a RealData verdict says was read: "your
// real Chrome and Edge passwords and cookies", "your real Chrome passwords
// and cookies and your real Discord login".
func realWhatAll(m *classify.RealMark) string {
	apps := append(append([]classify.RealApp(nil), m.Also...), classify.RealApp{App: m.App, Kind: m.Kind, In: m.In, Dev: m.Dev})
	if w := devWhatAll(apps); w != "" {
		return w
	}
	same := true
	for _, a := range apps {
		same = same && a.Kind == m.Kind && a.In == ""
	}
	if same && len(apps) > 1 {
		names := make([]string, len(apps))
		for i, a := range apps {
			names[i] = a.App
		}
		return realWhat(andList(names), m.Kind, "")
	}
	parts := make([]string, len(apps))
	for i, a := range apps {
		parts[i] = realWhat(a.App, a.Kind, a.In)
	}
	return andList(parts)
}

// devWhatAll is what a reader caught for developer keys read: "your SSH
// keys, AWS keys and Google Cloud keys", "your SSH keys and AWS keys and
// your real Chrome passwords and cookies"; "" when there were none.
func devWhatAll(apps []classify.RealApp) string {
	var keys, rest []string
	for _, a := range apps {
		if a.Dev != "" {
			if w := devWords[a.Dev]; w != "" {
				keys = append(keys, w)
			}
		} else {
			rest = append(rest, realWhat(a.App, a.Kind, a.In))
		}
	}
	if len(keys) == 0 {
		return ""
	}
	return andList(append([]string{"your " + andList(keys)}, rest...))
}

// andList is "a", "a and b", "a, b and c".
func andList(xs []string) string {
	switch len(xs) {
	case 0:
		return ""
	case 1:
		return xs[0]
	}
	return strings.Join(xs[:len(xs)-1], ", ") + " and " + xs[len(xs)-1]
}

// realFrozeAt is when the reader of oa was frozen: the moment its own
// freeze held (oa.Time plus the latency handle took then), or now when
// that's not known (what started a reader that had ended, frozen later).
func realFrozeAt(oa *detect.Access, latency time.Duration, now time.Time) time.Time {
	if latency > 0 && !oa.Time.IsZero() {
		if at := oa.Time.Add(latency); at.Before(now) {
			return at
		}
	}
	return now
}

// realFrozeWho says, for the guard's freeze line, which catch froze the
// reader first and when, and how much later the line itself is: the bait
// trap's lines ("kept frozen") and this one then agree on one time.
func realFrozeWho(instant bool, at, now time.Time) string {
	who := "the real data guard froze it first"
	if instant {
		who = "a bait trap froze it first"
	}
	s := who + ", at " + clock(at)
	if d := now.Sub(at); d >= 50*time.Millisecond {
		s += fmt.Sprintf(" (this line %d ms later, after freezing what is part of it)", d.Milliseconds())
	}
	return s
}

// realVerdict says, in the verdict, why a read of real data was judged at
// all (the app and its notifications say it in your language).
//
// now is when it was frozen: how long it had the data before that, from the
// read that gave it the last of it (r.Had), is kept in the verdict, and
// said when it's more than a moment (realLate): late reports of the reads
// (Windows' Security log) mean a late freeze, and the catch never hides it.
func realVerdict(v classify.Verdict, r *detect.RealStore, frozen, gone bool, now time.Time) classify.Verdict {
	v.RealData = &classify.RealMark{App: realApp(r.Name), Kind: r.Kind, In: r.In, Dev: r.Dev, Within: r.Within, From: r.From, Gone: gone, Look: r.Budget == "look", AddOn: r.AddOnHost}
	dev := r.Dev != ""
	for _, b := range r.Before {
		v.RealData.Also = append(v.RealData.Also, classify.RealApp{App: realApp(b.Name), Kind: b.Kind, In: b.In, Dev: b.Dev})
		dev = dev || b.Dev != ""
	}
	late := ""
	if frozen && !r.Had.IsZero() && now.After(r.Had) {
		had := now.Sub(r.Had)
		v.RealData.HadMs = had.Milliseconds()
		if had >= realLate {
			late = fmt.Sprintf(", and had them for %.1f s before the freeze", had.Seconds())
		}
	}
	line := "It read " + realWhatAll(v.RealData) + "."
	switch {
	case gone && v.Tier == config.TierCritical && dev && len(r.Before) > 0:
		// (It had ended before ABA saw the reads: named from the record
		// of program starts, see exitedreader.go. Never "froze it".)
		line = "It read " + realWhatAll(v.RealData) + " " + withinWords(r.Within) + " and had already finished when ABA saw it. " + fromWords(r.From) +
			" going through several kinds of developer keys at once is what a stealer does"
		if frozen {
			line += ", so ABA froze what started it and cut its internet. Revoke each of them and make new ones"
		} else {
			line += ": revoke each of them and make new ones"
		}
	case gone && v.Tier == config.TierCritical && len(r.Before) > 0:
		line += " It had already finished when ABA saw it. A program nobody vouches for going through more than one app's secrets is what a stealer does"
		if frozen {
			line += ", so ABA froze what started it and cut its internet. Change those passwords and sign out of those accounts everywhere"
		} else {
			line += ": change those passwords and sign out of those accounts everywhere"
		}
	case gone && !frozen && v.Tier == config.TierCritical && r.Ask == "" && r.Budget != "look":
		// (It had ended before the freeze could reach it, on any level: never
		// "your protection level doesn't freeze programs" when it does.)
		line += " It had already finished when ABA saw it, so there was nothing left to freeze"
		switch {
		case dev:
			line += ". If it wasn't you, revoke those keys and make new ones"
		case tokenStore(r):
			line += ". If it wasn't you, sign out of " + realApp(r.Name) + " on every device and change your password"
		default:
			line += ". If it wasn't you, change those passwords and sign out of those accounts everywhere"
		}
	case dev && len(r.Before) > 0 && frozen:
		// (Caught for developer keys: how fast, where it came from, and
		// that they were read first. Never that they're safe.)
		line = "It read " + realWhatAll(v.RealData) + " " + withinWords(r.Within) + ". " + fromWords(r.From) +
			" going through several kinds of developer keys at once is what a stealer does, so ABA froze it and cut its internet. It read them first" + late + ": revoke each of them and make new ones"
	case dev && len(r.Before) > 0:
		line = "It read " + realWhatAll(v.RealData) + " " + withinWords(r.Within) + ". " + fromWords(r.From) +
			" going through several kinds of developer keys at once is what a stealer does, but your protection level doesn't freeze programs: kill it, then revoke each of them and make new ones"
	case v.Untrusted != nil && frozen:
		// (Judged whatever the switch says: see untrusted.go.)
		line += " It runs from a folder you marked untrusted, so ABA froze it before it could send them anywhere"
	case v.Untrusted != nil:
		line += " It runs from a folder you marked untrusted, but your protection level doesn't freeze programs"
	case len(r.Before) > 0 && frozen:
		// (The standard level: the data was read before the freeze. Never
		// say it's safe.)
		line += " A program nobody vouches for going through more than one app's secrets is what a stealer does, so ABA froze it. It read them first" + late + ": change those passwords and sign out of those accounts everywhere"
	case len(r.Before) > 0:
		line += " A program nobody vouches for going through more than one app's secrets is what a stealer does, but your protection level doesn't freeze programs: kill it, then change those passwords"
	case tokenStore(r) && v.Tier == config.TierCritical && frozen:
		// (A chat app's login on its own, at any level: see tokenStore.)
		line += " Nothing but " + realApp(r.Name) + " itself reads that, and a program nobody vouches for reading it is what a token stealer does, so ABA froze it. It read it first" + late + ": sign out of " + realApp(r.Name) + " on every device, which ends the copy it took, and change your password"
	case tokenStore(r) && v.Tier == config.TierCritical:
		line += " Nothing but " + realApp(r.Name) + " itself reads that, and a program nobody vouches for reading it is what a token stealer does, but your protection level doesn't freeze programs: kill it, then sign out of " + realApp(r.Name) + " on every device and change your password"
	case r.Ask != "" && frozen:
		// (Something you set up, at its one question: starterask.go. In
		// plain words, never a stealer's.)
		line += " ABA paused it until you answer"
	case r.Ask != "":
		line += " ABA tells you this once"
	case r.Budget == "look":
		// (budget.go: the one look, told; held past it.)
		line += " That's the one look ABA lets go in a day, whoever asks: another app's secrets, or a bait, are held"
		switch {
		case dev:
			line += ". If it wasn't you, kill it (Not mine), then revoke those keys and make new ones"
		case r.Kind == baits.StoreBrowser && r.In == "":
			line += ". If it wasn't you, kill it (Not mine), then change the passwords saved in " + realApp(r.Name) + " and sign out of your accounts there on every device"
		default:
			line += ". If it wasn't you, kill it (Not mine), then change those passwords and sign out of those accounts everywhere"
		}
	case r.Budget != "" && frozen:
		line += " ABA froze it. It read them first" + late + ": if it wasn't you, change those passwords and sign out of those accounts everywhere"
	case r.Budget != "":
		line += " Your protection level doesn't freeze programs: if it wasn't you, kill it, then change those passwords"
	case v.Tier != config.TierCritical:
		line += " Protect my real data is on, but this looks like software you installed, so ABA only tells you"
	case frozen:
		line += " Protect my real data is set to every read, so ABA froze it. It read them first" + late + ": if you don't know this program, change those passwords"
	default:
		line += " Protect my real data is on, but your protection level doesn't freeze programs"
	}
	v.Reasons = append([]string{line}, v.Reasons...)
	return v
}
