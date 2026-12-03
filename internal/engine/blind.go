package engine

// The Defender watch (package defblind): a program blinded Defender (an
// exclusion, part of its protection off) or a browser's own protection
// (App-Bound Encryption off, a file in its install folder). Unlike a bait
// read, the program Windows names is mostly one of its own tools doing the
// job for another (PowerShell's Add-MpPreference, reg.exe), so it's judged
// by what's behind it (classify's Changer), and both are dealt with: the
// tool and what started it are frozen, what it changed is put back.

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/autopsy"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// DefenderWatch is the bait ID of the Defender watch: like the clipboard
// bait and the miner trap, it's not a file. An ignore rule for it trusts a
// program's changes to Defender and the browsers' protection.
const DefenderWatch = classify.ChangerBait

// DefenderWatchName is its name in alerts.
const DefenderWatchName = "Defender and browser protection (ABA's watch)"

// blindRepeat is how long one change (by its Key) is reported once: Windows
// reports some twice within seconds (Defender's log and the policy watch).
// Made again after that (a stealer putting back what ABA undid), it's news.
const blindRepeat = 30 * time.Second

// blindCase is an alert about one program's changes, which its next
// changes within window join.
type blindCase struct {
	alert *alerts.Alert
	last  time.Time
}

// blindHit is the alert's line for change b.
func blindHit(b *detect.Blind, at time.Time) alerts.BaitHit {
	name := DefenderWatchName
	switch b.Kind {
	case "exclusion":
		name = "Defender exclusion"
	case "protection":
		name = "Defender protection"
	case "abe":
		name = "App-Bound Encryption"
	case "browser-file":
		name = "Browser install folder"
	}
	path := b.Setting
	if b.Kind == "exclusion" || b.Kind == "protection" {
		path = b.Target
	}
	return alerts.BaitHit{ID: DefenderWatch, Name: name, Path: path, Access: "change", Time: at}
}

// handleBlind is HandleAccess for detect.OpBlind.
func (e *Engine) handleBlind(oa *detect.Access) {
	b := oa.Blind
	now := time.Now()
	e.mu.Lock()
	cfg, cls := e.cfg, e.classifier
	if e.blindSeen == nil {
		e.blindSeen, e.blindCases = map[string]time.Time{}, map[string]*blindCase{}
	}
	for k, t := range e.blindSeen {
		if now.Sub(t) > blindRepeat {
			delete(e.blindSeen, k)
		}
	}
	if _, dup := e.blindSeen[b.Key]; dup && b.Key != "" {
		e.mu.Unlock()
		e.Ops.Logf("defender watch: %s (reported already)", b.What)
		return
	}
	e.blindSeen[b.Key] = now
	e.mu.Unlock()
	if cfg == nil || cls == nil {
		return
	}

	// Which program it was, if it's still that one (never someone else's
	// process that got its PID since).
	pid, created, image := oa.PID, oa.Created, oa.Image
	alive := false
	if pid != 0 {
		switch ct := e.Ops.CreateTime(pid); {
		case ct == 0:
		case created != 0:
			alive = ct == created
		default:
			// (No start time from Windows' report: it's still the one only
			// if it was running already when the change was made.)
			if st := fileTime(ct); st.IsZero() || !st.After(oa.Time.Add(time.Second)) {
				alive, created = true, ct
			}
		}
		if alive {
			if live, err := e.Ops.ImagePath(pid); err == nil && live != "" {
				image = live
			}
		}
	}
	if pid == e.SelfPID || (image != "" && e.Ops.IsSelf(image)) {
		return // ABA itself (putting something back)
	}
	sig := provenance.Result{}
	if strings.Contains(image, `\`) {
		sig = e.Ops.Verify(image)
	}
	var chain []procinfo.Ancestor
	switch {
	case alive:
		chain = e.ancestors(pid)
	case pid != 0 && created != 0:
		for _, a := range e.Ops.Lineage(pid, created) {
			a.Exited = a.Exited || a.CreateTime == 0 || e.Ops.CreateTime(a.PID) != a.CreateTime
			chain = append(chain, a)
		}
	}
	chain = e.withCommandLines(chain)
	v, actor := cls.Changer(image, pid, sig, chain, b.Strong)
	if actor.PID == pid && actor.Image == image && pid != 0 {
		actor.CreateTime, actor.Exited = created, !alive
	}
	actorAlive := actor.PID != 0 && !actor.Exited && actor.CreateTime != 0 && e.Ops.CreateTime(actor.PID) == actor.CreateTime
	if v.Ignored {
		e.Ops.Logf("defender watch: %s %s: ignored (%s)", nameOr(image), b.What, strings.Join(v.Reasons, "; "))
		return
	}

	// One program's changes in a row are one alert.
	keys := []string{}
	if pid != 0 {
		keys = append(keys, fmt.Sprintf("w%d:%d", pid, created))
	}
	// (The program behind it: that process, where it's known which; its
	// file only where it isn't. A copy of it started later, after this one
	// was dealt with, is news: it has to be stopped too.)
	switch {
	case actor.Image == "" || cls.SystemBinary(actor.Image):
	case actor.PID != 0 && actor.CreateTime != 0:
		keys = append(keys, fmt.Sprintf("a%d:%d", actor.PID, actor.CreateTime))
	default:
		keys = append(keys, "a"+strings.ToLower(actor.Image))
	}
	hit := blindHit(b, oa.Time)
	e.mu.Lock()
	for k, c := range e.blindCases {
		if now.Sub(c.last) > window {
			delete(e.blindCases, k)
		}
	}
	var joined *blindCase
	for _, k := range keys {
		if c := e.blindCases[k]; c != nil {
			joined = c
		}
	}
	if joined != nil {
		joined.last = now
		a := joined.alert
		a.Baits = append(a.Baits, hit)
		a.Verdict.Reasons = append(a.Verdict.Reasons, "it also "+b.What)
		e.mu.Unlock()
		if a.Tier == config.TierCritical && b.Undo != nil && !b.Blocked {
			detail, err := b.Undo()
			e.mu.Lock()
			a.AddAction(config.ActionPutBack, err, detail)
			e.mu.Unlock()
		}
		e.mu.Lock()
		cp := *a
		cp.Baits = append([]alerts.BaitHit(nil), a.Baits...)
		cp.Actions = append([]alerts.ActionResult(nil), a.Actions...)
		e.mu.Unlock()
		e.Ops.SaveAlert(&cp)
		e.Ops.Logf("alert %s: it also %s", a.ID, b.What)
		return
	}
	e.mu.Unlock()

	v.Reasons = append(blindReasons(b, image, v.Tier), v.Reasons...)
	if b.How != "" {
		v.Reasons = append(v.Reasons, "how ABA knows which program it was: "+b.How)
	}
	learning := cfg.Learning(now)
	acts := keepGoing(cfg.ActionsFor(v.Tier, now), v)
	critical := v.Tier == config.TierCritical

	// What's behind it, when it isn't Windows' own (the console or tool it
	// had make the change is frozen with it either way).
	behind := actor.Image != "" && !(actor.PID == pid && actor.Image == image) && !cls.SystemBinary(actor.Image)
	writerTouch := alive && e.touchable(pid, image)
	actorTouch := behind && actorAlive && e.touchable(actor.PID, actor.Image) && !e.Ops.IsSelf(actor.Image)
	var frozen []uint32
	var with []string
	if critical && config.Has(acts, config.ActionFreeze) {
		// (All of it, administrators' processes too: a change like this
		// takes administrator rights, so whatever made it has them.)
		grow := func(p uint32, img string, named bool) {
			if hasPID(frozen, p) || e.isFrozen(p, e.Ops.CreateTime(p)) {
				return
			}
			more, _ := e.Ops.SuspendTree(p)
			added := false
			for _, q := range more {
				if !hasPID(frozen, q) {
					frozen, added = append(frozen, q), true
				}
			}
			if added && named {
				with = append(with, fmt.Sprintf("%s (pid %d)", filepath.Base(img), p))
			}
		}
		// What's behind it first: what it started (the writer among them)
		// goes with it.
		if actorTouch {
			grow(actor.PID, actor.Image, writerTouch)
		}
		if writerTouch {
			grow(pid, image, false)
		}
		// Its other running copies, where it's a program nothing vouches
		// for in your folders (it may run several).
		if behind && cls.UserWritable(actor.Image) && !e.Ops.Verify(actor.Image).Valid {
			for _, p := range e.Ops.RunningImage(actor.Image) {
				if e.touchable(p, actor.Image) {
					grow(p, actor.Image, true)
				}
			}
		}
	}

	a := &alerts.Alert{ID: alerts.NewID(now), Time: now, Kind: alerts.KindDefender, Tier: v.Tier, Verdict: v, Status: "open",
		Learning: learning && !critical && len(cfg.Responses[v.Tier]) > 0, Baits: []alerts.BaitHit{hit}}
	shownPID, shownImage, shownSig, shownExited := pid, image, sig, !alive
	if behind {
		shownPID, shownImage, shownSig, shownExited = actor.PID, actor.Image, e.Ops.Verify(actor.Image), !actorAlive
	}
	if shownExited {
		shownPID = 0 // (its PID may be someone else's)
	}
	if shownImage != "" {
		a.Process = &alerts.Process{PID: shownPID, Image: shownImage, User: oa.User, Signature: shownSig, Exited: shownExited}
	}
	if critical && config.Has(acts, config.ActionFreeze) {
		switch {
		case len(frozen) > 0:
			detail := fmt.Sprintf("%d process(es) frozen", len(frozen))
			if len(with) > 0 {
				detail += "; with it: " + strings.Join(with, ", ")
			}
			a.AddAction(config.ActionFreeze, nil, detail)
		case a.Process != nil:
			a.AddAction(config.ActionFreeze, fmt.Errorf("it had already exited"), "")
		}
	}
	if a.Process != nil && shownPID != 0 {
		e.Ops.Forensics(shownPID, a.Process)
	}

	// The rest of the response, as for a bait read. Its internet is cut
	// where a program like it could have been put by a stealer (unsigned,
	// outside the Windows folder): never PowerShell or another of Windows'
	// own, for everyone, for one process's doing.
	var blocked []string
	var isolated bool
	var adapters []string
	for _, act := range acts {
		switch act {
		case config.ActionBlockProgram:
			for _, img := range []string{shownImage, image} {
				if img == "" || hasString(blocked, img) || cls.SystemBinary(img) || e.Ops.Verify(img).Valid {
					continue
				}
				err := e.Ops.BlockProgram(img)
				a.AddAction(act, err, img)
				if err == nil {
					blocked = append(blocked, img)
				}
			}
		case config.ActionKill:
			root := uint32(0)
			switch {
			case actorTouch:
				root = actor.PID
			case writerTouch:
				root = pid
			}
			if root == 0 {
				continue
			}
			err := e.Ops.KillTree(root)
			if writerTouch && root != pid {
				e.Ops.KillTree(pid)
			}
			a.AddAction(act, err, "")
			if err == nil {
				frozen = nil
			}
		case config.ActionIsolate:
			err := e.Ops.Isolate()
			a.AddAction(act, err, "")
			isolated = err == nil
		case config.ActionDisableAdapters:
			names, err := e.Ops.DisableAdapters()
			a.AddAction(act, err, strings.Join(names, ", "))
			adapters = names
		}
	}
	// Put back what it changed: what a program nothing vouches for did,
	// whatever your settings say about stopping programs (it only undoes
	// its doing). Not what Tamper Protection stopped: nothing took.
	if critical && b.Undo != nil && !b.Blocked {
		detail, err := b.Undo()
		a.AddAction(config.ActionPutBack, err, detail)
	}
	// (Only Windows' own tool is known, not what had it make the change.)
	toolOnly := actor.Image == "" && a.Process != nil && cls.SystemBinary(a.Process.Image)
	describeBlind(a, b, v, toolOnly)

	e.Ops.UpdateState(func(st *config.State) error {
		for _, p := range frozen {
			ct := e.Ops.CreateTime(p)
			img, _ := e.Ops.ImagePath(p)
			st.Frozen = append(st.Frozen, config.FrozenProcess{PID: p, CreateTime: ct, Image: img, AlertID: a.ID, Since: now})
		}
		for _, img := range blocked {
			if !st.IsBlocked(img) {
				st.Blocked = append(st.Blocked, config.BlockedProgram{Path: img, AlertID: a.ID, Since: now})
			}
		}
		if isolated && st.Isolation == nil {
			st.Isolation = &config.Isolation{Since: now, AlertID: a.ID, Method: "wfp"}
		}
		if len(adapters) > 0 {
			st.DisabledAdapters = appendUnique(st.DisabledAdapters, adapters...)
			if st.Isolation == nil {
				st.Isolation = &config.Isolation{Since: now, AlertID: a.ID, Method: "adapters"}
			}
		}
		return nil
	})
	if err := e.Ops.SaveAlert(a); err != nil {
		e.Ops.Logf("save alert: %v", err)
	}
	if len(frozen) > 0 {
		e.Ops.Hold(frozen)
	}
	e.mu.Lock()
	c := &blindCase{alert: a, last: now}
	for _, k := range keys {
		e.blindCases[k] = c
	}
	e.mu.Unlock()
	if e.Touched != nil {
		e.Touched(oa.Time, false)
	}
	e.tell(a)
	if len(frozen) > 0 && a.Process != nil {
		root, rootImage := pid, image
		if actorTouch {
			root, rootImage = actor.PID, actor.Image
		}
		sort.Slice(frozen, func(i, j int) bool { return frozen[i] < frozen[j] })
		go e.autopsy(a, autopsy.Case{AlertID: a.ID, PID: root, Image: rootImage, Tree: append([]uint32(nil), a.Process.TreePIDs...),
			Frozen: append([]uint32(nil), frozen...), BaitAt: oa.Time, Conns: append([]procinfo.Conn(nil), a.Process.Connections...),
			Blocked: len(blocked) > 0})
	}
	e.Ops.Logf("alert %s: %s [%s] actions=%d", a.ID, a.Title, a.Tier, len(a.Actions))
}

func nameOr(image string) string {
	if image == "" {
		return "a program"
	}
	return filepath.Base(image)
}

// blindReasons are the alert's first lines about change b by image: what it
// did, and what that means.
func blindReasons(b *detect.Blind, image string, t config.Tier) []string {
	first := nameOr(image) + " " + b.What
	if image == "" {
		first = "A program running as administrator " + b.What
	}
	out := []string{first}
	switch b.Kind {
	case "exclusion":
		out = append(out, "Defender doesn't look at what an exclusion covers: malware excludes the folder it lives in, or itself, so Defender can't find it")
		if t != config.TierCritical {
			out = append(out, "if that wasn't you or an app you allowed, remove it: Windows Security > Virus & threat protection > Manage settings > Exclusions")
		}
	case "protection":
		if b.Blocked {
			out = append(out, "Defender's Tamper Protection kept it as it was. What matters is that a program tried: only malware and a few \"optimizer\" tools switch Defender off")
		} else if t != config.TierCritical {
			out = append(out, "if that wasn't you, turn it back on: Windows Security > Virus & threat protection > Manage settings")
		}
	case "abe":
		out = append(out, "nothing on a home PC needs this: stealers switch it off to read the browser's saved passwords and cookies")
		if t != config.TierCritical && b.Setting != "" {
			out = append(out, "if that wasn't you or your administrator, delete the policy value: "+b.Setting)
		}
	case "browser-file":
		out = append(out, "the file: "+b.Setting)
		if t != config.TierCritical {
			out = append(out, "if you don't know what it is, delete it, then reinstall the browser")
		}
	}
	return out
}

// describeBlind gives a its title and summary. toolOnly: the program it
// names is one of Windows' own tools, and what used it isn't known.
func describeBlind(a *alerts.Alert, b *detect.Blind, v classify.Verdict, toolOnly bool) {
	exe := a.ExeName()
	what := "blinded Defender"
	switch b.Kind {
	case "exclusion":
		what = "hid something from Defender"
	case "protection":
		what = "switched part of Defender off"
		if b.Blocked {
			what = "tried to switch Defender off"
		}
	case "abe":
		what = "switched off " + b.Target + "'s password protection"
	case "browser-file":
		what = "put a program into " + browserOfFile(b.Setting) + "'s folder"
	}
	switch {
	case a.Process == nil:
		a.Title = "Something " + what
	case toolOnly:
		a.Title = "Something " + what + " (with " + exe + ")"
	case v.Tier == config.TierCritical:
		a.Title = "Possible stealer: " + exe + " " + what
	default:
		a.Title = exe + " " + what
	}
	if len(v.Reasons) > 0 {
		a.Summary = v.Reasons[0]
	}
	if a.Did(config.ActionPutBack) {
		a.Summary += ". ABA put it back"
	}
}

// browserOfFile names the browser a file in its install folder belongs to.
func browserOfFile(path string) string {
	p := strings.ToLower(path)
	switch {
	case strings.Contains(p, `\google\chrome\`):
		return "Chrome"
	case strings.Contains(p, `\microsoft\edge\`):
		return "Edge"
	case strings.Contains(p, `\bravesoftware\`):
		return "Brave"
	}
	return "the browser"
}
