// Package classify decides how suspicious a bait reader is.
//
// The key insight: stealers almost always run as unsigned executables from
// user-writable folders (Temp, AppData, Downloads), or through script hosts and
// "living off the land" binaries. Malware without admin rights cannot write to
// Program Files or Windows, so location + signature is a strong, cheap signal.
//
// The reasoning in this file is the same on every operating system: your own
// rules, the built-in exceptions, the real app reading its own decoy, script
// hosts and runtimes, then where the program lives and who vouches for it.
// What differs is the data it reasons with, in rules_<os>.go: which programs
// are script hosts and runtimes, which folders only administrators can write
// to, what the operating system's own programs look like, how paths and
// command lines are written, and the wording of the final verdict.
package classify

import (
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Bait is what the classifier needs to know about the touched bait.
type Bait struct {
	ID          string
	OwnerExes   []string // genuine app executables for a decoy (lowercase)
	OwnerSigner string   // substring of the genuine app's signer
	// OwnerDirs are the folders the genuine app installs into. Its name and
	// signature aren't enough to be "the real app": anyone can copy the
	// genuine, signed executable somewhere else and run their own DLL in it.
	// (Program Files always counts. Empty: any location.)
	OwnerDirs []string
	// Unadopted: the bait is a fake profile inside the real app's own data
	// that the app hasn't taken up. The app has no reason to open it, so its
	// read isn't "the owner reading its own data".
	Unadopted bool
	SharedSDK bool // read by a vendor SDK's default credential lookup (see baits.Spec)
}

type Verdict struct {
	Tier       config.Tier `json:"tier"`
	Ignored    bool        `json:"ignored,omitempty"`
	Reasons    []string    `json:"reasons"`
	DecoyOwner bool        `json:"decoyOwner,omitempty"` // the real app this decoy imitates is now installed
	Builtin    bool        `json:"builtin,omitempty"`    // Defender / Windows Search: never escalated
	ByRule     bool        `json:"byRule,omitempty"`     // ignored because of one of your rules
	Swept      []string    `json:"swept,omitempty"`      // bait IDs it went through (a sweep: several apps' data)
	Evasion    bool        `json:"evasion,omitempty"`    // it used a trick meant to dodge detection
	// Host: the genuine browser opened a fake profile it doesn't know (see
	// Bait.Unadopted): something is running inside it. What the engine does
	// about that depends on which browser it is: one started hidden, suspended
	// or by an untrusted program is a stealer's throwaway copy, the window
	// you're using is yours (see engine's host policy).
	Host bool `json:"host,omitempty"`
	// KeepRunning: never freeze or kill it, whatever the response for its
	// tier says (it's the browser you're using: its internet is cut instead).
	// Only the engine sets it, for a Host verdict.
	KeepRunning bool `json:"keepRunning,omitempty"`
	// OnScreen: a browser frozen whole because an untrusted program or
	// script started it had a window on your screen (it may have been your
	// own): the alert says so plainly. Only the engine sets it.
	OnScreen bool `json:"onScreen,omitempty"`
	// StartedBy names what started such a browser (a script's or program's
	// file name), StartedWhere where it is: "downloads", "desktop", "temp",
	// or a folder's path. For the app to say it in its own language.
	StartedBy    string `json:"startedBy,omitempty"`
	StartedWhere string `json:"startedWhere,omitempty"`
	// Agent names the coding agent behind the read (Claude Code, Cursor…),
	// when it's one ABA trusts (see agents.go).
	Agent string `json:"agent,omitempty"`
	// NoStop: never freeze, kill or cut off the program, at any protection
	// level, whatever the response for its tier says. ABA only notes the
	// read (or, for a warning, tells you). Set for a coding agent at work;
	// a verdict that something else turns critical (a sweep the agent isn't
	// exempt from, a trick) is a new verdict without it.
	NoStop bool `json:"noStop,omitempty"`
	// Elevation names the way around the administrator prompt the reader
	// got its rights by ("fodhelper.exe", "CMSTPLUA"…; see
	// Classifier.ElevatedByTrick): it gets none of the passes ABA gives an
	// administrator's own programs. Set with Evasion.
	Elevation string `json:"elevation,omitempty"`
}

// ScriptHost reports whether name (an executable's file name) runs code it's
// given: what it does depends on the script, not on the program.
func ScriptHost(name string) bool {
	n := toolName(strings.ToLower(filepath.Base(name)))
	return lolbins[n] || runtimes[n]
}

func set(xs ...string) map[string]bool {
	m := map[string]bool{}
	for _, x := range xs {
		m[x] = true
	}
	return m
}

// location is where a program lives, as far as who could have put it there.
type location int

const (
	locKernel       location = iota // no file: the kernel itself
	locSystem                       // the operating system's own folder
	locProgramFiles                 // where software gets installed, with administrator rights
	locUserWritable                 // anywhere a program running as you can write
)

// Classifier holds the environment and user rules.
type Classifier struct {
	Env    Env
	Ignore []config.IgnoreRule
	// Optional probes (nil: unknown). Hash returns a file's SHA-256 (for rules
	// pinned to one file), CommandLine a process's command line (for rules
	// pinned to one script), UserSession whether it runs in a user's session.
	Hash        func(image string) string
	CommandLine func(pid uint32) string
	UserSession func(pid uint32) bool
	// Ancestors lists the processes that started pid, parent first: those
	// still running, and those that have exited (Exited set) where ABA's
	// record of what started what is sure of them; the list ends where
	// it isn't (never a process whose PID was someone else's). Verify checks a file's
	// signature (bounded and cached by the caller). Together they say who
	// started a signed scripting runtime (see byLauncher). Either nil: not
	// looked at.
	Ancestors func(pid uint32) []procinfo.Ancestor
	Verify    func(image string) provenance.Result
	// Environ is a process's environment (NAME=value), Product the product
	// name in a Windows program's version information: for telling a coding
	// agent at work from its program made to run someone else's code (see
	// agents_windows.go). Either nil: no agent is recognized on Windows.
	Environ func(pid uint32) []string
	Product func(image string) string
	// Elevated reports whether a process runs as administrator: one that
	// got there by a way around the prompt is judged for that (see
	// elevation_windows.go). Nil: not looked at.
	Elevated func(pid uint32) bool
	// Armed names who wrote to one of the registry's hijack points (by
	// HijackPoint ID) lately ("" if no one ABA saw), for the alert about
	// what got its rights through it. TaskBorn reports whether the
	// scheduled task that starts image with cmdline was made by a stealer
	// at work, and says by whom (see TaskCreator). Either nil: not known.
	Armed    func(id string) string
	TaskBorn func(image, cmdline string) (why string, ok bool)
}

// SweepExempt reports whether a reader may go through many apps' baits:
// Defender and Windows Search, or a program you trusted for all baits (e.g. a
// backup tool, with `aba ignore add` or by trusting it from a sweep alert).
// Rules from trusting an app's single alert cover only that bait, so they
// don't exempt it. sig may be nil (not checked yet).
func (c *Classifier) SweepExempt(image string, pid uint32, sig *provenance.Result) bool {
	signer := ""
	if sig != nil {
		signer = sig.Signer
	}
	if c.sweepsAllowed(image, pid) {
		return true
	}
	for _, p := range builtinIgnore {
		if Glob(c.Env.expand(p), image) && (sig == nil || sig.NotItsDoing() || (sig.Valid && osVendor(signer))) {
			return true
		}
	}
	for _, r := range c.Ignore {
		if len(r.Baits) == 0 && c.ruleMatches(r, image, pid, "", signer, sig != nil) {
			return true
		}
	}
	return false
}

// HasTricksRule reports whether any of your rules allows evasion-like reads.
func (c *Classifier) HasTricksRule() bool {
	for _, r := range c.Ignore {
		if r.Tricks {
			return true
		}
	}
	return false
}

// TricksAllowed reports whether one of your rules lets this program read
// baitID in a way that otherwise counts as evasion (config.IgnoreRule.Tricks).
// sig may be nil (not checked yet): rules that name a signer then don't match.
func (c *Classifier) TricksAllowed(image string, pid uint32, baitID string, sig *provenance.Result) bool {
	signer := ""
	if sig != nil {
		signer = sig.Signer
	}
	for _, r := range c.Ignore {
		if r.Tricks && c.ruleMatches(r, image, pid, baitID, signer, sig != nil) {
			return true
		}
	}
	return false
}

// SystemBinary reports whether image lives where the operating system keeps
// its own programs (the Windows folder).
func (c *Classifier) SystemBinary(image string) bool {
	return c.Env.locate(image, 1) == locSystem
}

// FileManager reports whether image is the system's own file manager
// (Explorer, Finder, the desktop's file manager on Linux), where it's kept
// (only administrators can change it there): the program a person deletes
// or renames their files with.
func (c *Classifier) FileManager(image string) bool {
	if image == "" || c.UserWritable(image) {
		return false
	}
	for _, f := range systemFileManagers {
		if f = c.Env.expand(f); f == image || (paths.FoldsCase() && strings.EqualFold(f, image)) {
			return true
		}
	}
	return false
}

// OSVendorSigned reports whether sig is a valid signature of the operating
// system's own maker (Microsoft on Windows, Apple on macOS).
func OSVendorSigned(sig provenance.Result) bool { return sig.Valid && osVendor(sig.Signer) }

// securityVendors are the exact names security companies (antivirus and
// endpoint protection makers) sign their programs with, as Windows shows a
// signer, with the name to show. Exact, never a part of a name: "Preset
// Software Ltd" has "eset" in it, "Big Data Inc." "g data". A name that
// isn't listed just gets no sentence.
var securityVendors = map[string]string{
	"eset, spol. s r.o.": "ESET", "eset spol. s r.o.": "ESET",
	"ao kaspersky lab": "Kaspersky", "kaspersky lab jsc": "Kaspersky", "kaspersky lab": "Kaspersky",
	"bitdefender srl": "Bitdefender", "bitdefender s.r.l.": "Bitdefender",
	"avast software s.r.o.": "Avast", "avg technologies usa, llc": "AVG", "avg technologies cz, s.r.o.": "AVG",
	"gen digital inc.": "Gen Digital (Norton, Avast, AVG)", "nortonlifelock inc.": "Norton", "nortonlifelock inc": "Norton",
	"symantec corporation": "Symantec",
	"mcafee, llc":          "McAfee", "mcafee, inc.": "McAfee",
	"sophos ltd": "Sophos", "sophos limited": "Sophos",
	"trend micro, inc.": "Trend Micro", "trend micro inc.": "Trend Micro",
	"malwarebytes inc": "Malwarebytes", "malwarebytes inc.": "Malwarebytes", "malwarebytes corporation": "Malwarebytes",
	"f-secure corporation": "F-Secure", "withsecure oyj": "WithSecure",
	"panda security s.l.": "Panda Security", "panda security s.l.u.": "Panda Security",
	"g data cyberdefense ag": "G DATA", "g data software ag": "G DATA",
	"emsisoft ltd": "Emsisoft", "emsisoft gmbh": "Emsisoft",
	"crowdstrike, inc.": "CrowdStrike", "sentinelone inc.": "SentinelOne", "sentinel labs, inc.": "SentinelOne",
	"webroot inc.": "Webroot", "webroot inc": "Webroot",
	"avira operations gmbh & co. kg": "Avira", "avira operations gmbh": "Avira",
	"check point software technologies ltd.": "Check Point", "palo alto networks": "Palo Alto Networks",
	"palo alto networks, inc.": "Palo Alto Networks", "fortinet technologies (canada) ulc": "Fortinet", "fortinet inc": "Fortinet",
	"comodo security solutions, inc.": "Comodo", "xcitium, inc.": "Xcitium",
	"quick heal technologies limited": "Quick Heal", "k7 computing pvt ltd": "K7",
	"bullguard ltd": "BullGuard", "vipre security group": "VIPRE",
	"trellix, inc.": "Trellix", "musarubra us llc": "Trellix",
	"cylance, inc.": "Cylance", "carbon black, inc.": "Carbon Black",
	"beijing huorong network technology co., ltd.": "Huorong", "beijing qihu technology co., ltd.": "360",
	"heimdal security a/s": "Heimdal", "acronis international gmbh": "Acronis",
}

// SecurityVendor is the security company (antivirus maker) that sig is a
// valid signature of, by name ("" if none), going by the signer's exact
// name (case and spacing aside). It's for telling people, so they can
// judge a catch: ABA never trusts anything for it. (A certificate's name
// is checked by whoever issued it, so an exact name is hard to get for
// anyone but its company; a name that merely contains one isn't.)
func SecurityVendor(sig provenance.Result) string {
	if !sig.Valid || sig.Signer == "" {
		return ""
	}
	return securityVendors[strings.Join(strings.Fields(strings.ToLower(sig.Signer)), " ")]
}

// Prelim is the instant verdict before the (slower) signature check, assuming
// the binary is unsigned. Used to decide whether to freeze immediately.
func (c *Classifier) Prelim(image string, pid uint32, bait Bait) Verdict {
	return c.decide(image, pid, bait, nil)
}

// Final is the verdict once the signature is known.
func (c *Classifier) Final(image string, pid uint32, bait Bait, sig provenance.Result) Verdict {
	return c.decide(image, pid, bait, &sig)
}

func (c *Classifier) decide(image string, pid uint32, bait Bait, sig *provenance.Result) Verdict {
	name := toolName(strings.ToLower(filepath.Base(image)))
	valid := sig != nil && sig.Valid
	signer := ""
	if sig != nil {
		signer = sig.Signer
	}

	// Running as administrator because something went around the prompt
	// for it (see elevation_windows.go): a trick, whatever it is. Only a
	// rule made for tricks covers it (none from an alert), and the
	// built-in exceptions still hold (they're where only Windows' own
	// installer puts them).
	trick, tricked := c.byTrick(image, pid, sigNoteOf(sig))
	for _, r := range c.Ignore {
		if tricked && !r.Tricks {
			continue
		}
		if c.ruleMatches(r, image, pid, bait.ID, signer, sig != nil) {
			why := "matches your ignore rule"
			if r.Note != "" {
				why += " (" + r.Note + ")"
			}
			return Verdict{Tier: config.TierInfo, Ignored: true, ByRule: true, Reasons: []string{why}}
		}
	}
	for _, p := range builtinIgnore {
		// (Matched by its admin-only path; then by Microsoft's signature,
		// unless that couldn't be checked for reasons that say nothing about
		// the file: a slow disk after an update, ABA too busy.)
		if Glob(c.Env.expand(p), image) && (sig == nil || sig.NotItsDoing() || (valid && osVendor(signer))) {
			return Verdict{Tier: config.TierInfo, Ignored: true, Builtin: true, Reasons: []string{"built-in: antivirus / search indexer"}}
		}
	}
	if tricked {
		return trick
	}

	loc := c.Env.locate(image, pid)
	if loc == locKernel {
		return Verdict{Tier: config.TierWarn, Reasons: []string{"read by the kernel: usually a remote read over a network share (SMB)"}}
	}

	if sig != nil && sig.NotItsDoing() && bait.OwnerSigner != "" && contains(bait.OwnerExes, name) && c.installedAt(image, bait.OwnerDirs) {
		// It may well be the genuine app reading its own decoy (right after
		// you sign in, on a slow disk), but its signature couldn't be
		// checked just then: not frozen for that, and the decoy is kept
		// (it's retired only for an app ABA has checked). A padded fake is
		// "too big", not slow: that isn't excused.
		return Verdict{Tier: config.TierWarn, Reasons: []string{
			name + " is where the genuine app installs and read that app's (decoy) data, but ABA couldn't check its signature just then: not frozen for that, and the decoy stays", sig.String()}}
	}
	if sig != nil && valid && bait.OwnerSigner != "" && contains(bait.OwnerExes, name) &&
		strings.Contains(strings.ToLower(signer), strings.ToLower(bait.OwnerSigner)) && c.installedAt(image, bait.OwnerDirs) {
		if bait.Unadopted {
			return Verdict{Tier: config.TierWarn, Host: true, Reasons: []string{
				name + " opened a fake profile that isn't one of its own: the browser only opens the profiles it knows, so this is something else going through its data (an add-on tool, or code running inside it)", sig.String()}}
		}
		// A warning, not a note: you should hear about a bait going away. Running
		// the genuine app is also the one way left to make ABA remove a decoy.
		return Verdict{Tier: config.TierWarn, DecoyOwner: true,
			Reasons: []string{"the genuine " + signer + " app read its own (decoy) data: it looks like you installed it, so this decoy is being retired. If you didn't install it, something is trying to switch that bait off"}}
	}

	// Credential files every SDK reads on startup (~/.aws): a validly signed
	// app doing that is normal. Unsigned programs, script hosts and runtimes
	// still trip it, which is what stealers are.
	if sig != nil && valid && bait.SharedSDK && !lolbins[name] && !runtimes[name] {
		return Verdict{Tier: config.TierInfo, Ignored: true,
			Reasons: []string{"signed program (" + signer + ") doing the standard SDK credential lookup"}}
	}

	sigNote := sigNoteOf(sig)

	// Where the program's own file says too little about who is behind a
	// read, the operating system's rules judge first: on Linux a shell or a
	// tool like cat is judged by what started it (byOrigin, rules_<os>.go).
	if v, ok := c.byOrigin(image, name, pid, sig, sigNote); ok {
		return v
	}

	if lolbins[name] {
		return Verdict{Tier: config.TierCritical, Reasons: []string{name + " is a script host / built-in tool that malware commonly abuses", sigNote}}
	}
	if runtimes[name] {
		if valid {
			// The runtime is signed, but the program is the script it runs. One
			// sitting where downloads and double-clicked "games" land (a .jar on
			// the Desktop, a .py in Downloads) is what a stealer looks like.
			if c.CommandLine != nil {
				if script, where := DroppedScript(c.CommandLine(pid)); script != "" {
					return Verdict{Tier: config.TierCritical, Reasons: []string{
						name + " is running " + filepath.Base(script) + " from your " + where + ": typical of stealers disguised as games, cheats and tools", sigNote}}
				}
			}
			// Its script kept elsewhere (AppData, where npm and pip tools
			// live too): what started it may say more.
			if v, ok := c.byLauncher(name, pid, bait, sigNote); ok {
				return v
			}
			// Started by a scheduled task a stealer made (see byTask).
			if v, ok := c.byTask(image, name, pid, sigNote); ok {
				return v
			}
			return Verdict{Tier: config.TierWarn, Reasons: []string{name + " is a scripting runtime: some script read the bait", sigNote}}
		}
		return Verdict{Tier: config.TierCritical, Reasons: []string{"unsigned scripting runtime " + name, sigNote}}
	}

	v := c.byLocation(image, name, pid, loc, sig, sigNote)
	if v.Tier != config.TierCritical {
		if tv, ok := c.byTask(image, name, pid, sigNote); ok {
			return tv
		}
	}
	return v
}

// sigNoteOf is what a verdict says about the reader's signature.
func sigNoteOf(sig *provenance.Result) string {
	if sig == nil {
		return "signature not checked yet"
	}
	return sig.String()
}

func (c *Classifier) ruleMatches(r config.IgnoreRule, image string, pid uint32, baitID, signer string, sigKnown bool) bool {
	if r.Path == "" && r.Signer == "" && r.SHA256 == "" {
		return false
	}
	if !r.CoversBait(baitID) {
		return false
	}
	if r.Path != "" && !Glob(r.Path, image) {
		return false
	}
	if r.Signer != "" {
		if !sigKnown || !strings.Contains(strings.ToLower(signer), strings.ToLower(r.Signer)) {
			return false
		}
	}
	if r.SHA256 != "" {
		if c.Hash == nil || !strings.EqualFold(c.Hash(image), r.SHA256) {
			return false
		}
	}
	if r.CommandLine != "" {
		if c.CommandLine == nil || !SameCommandLine(c.CommandLine(pid), r.CommandLine) {
			return false
		}
	}
	if (r.CommandLine != "" || r.Dir != "") && !c.sameStart(r, pid) {
		return false
	}
	return true
}

// OwnerCandidate reports whether image could be the genuine app the bait
// imitates, going by its name and folder alone (its signature not checked
// yet): what Prelim can't tell from a copy dropped elsewhere.
func (c *Classifier) OwnerCandidate(image string, bait Bait) bool {
	return image != "" && contains(bait.OwnerExes, strings.ToLower(filepath.Base(image))) && c.installedAt(image, bait.OwnerDirs)
}

// installedAt reports whether image sits where the genuine app installs:
// under one of dirs, or anywhere in Program Files.
func (c *Classifier) installedAt(image string, dirs []string) bool {
	if len(dirs) == 0 || c.Env.locate(image, 1) == locProgramFiles {
		return true
	}
	for _, d := range dirs {
		if paths.Under(image, d) {
			return true
		}
	}
	return false
}

// UserWritable reports whether image lives outside the folders only
// administrators can write to (Windows, Program Files).
func (c *Classifier) UserWritable(image string) bool {
	return c.Env.locate(image, 1) == locUserWritable
}

// SameCommandLine compares command lines, ignoring outer spaces, and case
// where the operating system's file names do (on Linux a command naming
// /home/u/Notes isn't the one naming /home/u/notes).
func SameCommandLine(a, b string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" {
		return false
	}
	if paths.FoldsCase() {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if strings.EqualFold(v, x) {
			return true
		}
	}
	return false
}

func shortDir(image string) string { return filepath.Dir(image) }
