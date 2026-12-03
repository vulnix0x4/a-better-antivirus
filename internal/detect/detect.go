// Package detect is the shape of what a watcher tells the engine: "this
// program touched that bait". It says nothing about how the operating system
// noticed, which differs a lot:
//
//   - Windows: an oplock on every bait (package instant) pauses the opener
//     inside its open, and the Security event log (package evtlog) reports the
//     read a moment later, as a backup.
//   - Linux: fanotify permission events pause the opener and name it.
//   - macOS: Endpoint Security (or eslogger) may only report the open after it
//     happened.
//
// So a watcher talks to the engine in one of two ways, depending on whether
// the opener is being held at that moment:
//
//   - Held (it's paused inside the open and can't read yet): ask
//     engine.DecideInstant whether it should be frozen now. If so, freeze it,
//     let the open go through and report with engine.HandleOpen, passing what
//     was frozen. If not, let it through; unless another watcher will report
//     the read anyway, report it with engine.HandleAccess.
//   - Not held (the access already happened): report an Access with
//     engine.HandleAccess. The engine freezes the program itself if its verdict
//     calls for it.
package detect

import "time"

// Op is what was done to the bait.
type Op int

const (
	// OpRead: opened to get at its contents (reading, or mapping or executing
	// it, which reads without asking for read access).
	OpRead Op = iota + 1
	// OpDelete: deleted, or renamed away.
	OpDelete
	// OpSwap: replaced the wallet address ABA put on the clipboard with
	// another one: a clipper (see package clipbait). Path is empty and Swap
	// says what happened.
	OpSwap
	// OpWrite: opened to change its contents without reading them (overwrite,
	// truncate, append). Nothing has a reason to rewrite a bait; ransomware
	// and wipers rewrite everything.
	OpWrite
	// OpMine: logged in to mine cryptocurrency at the fake mining pool ABA's
	// miner trap runs on this PC (see package minertrap). Path is empty and
	// Mine says what it asked for.
	OpMine
	// OpPassword: showed a window asking for your password that isn't the
	// system's, or checked or used your password (macOS: osascript's
	// "display dialog … with hidden answer", dscl -authonly, security
	// unlock-keychain; see classify's prompt_darwin.go). Path is empty and
	// Password says what happened.
	OpPassword
	// OpBlind: blinded Defender or a browser's own protection: added a
	// Defender exclusion, switched part of Defender off, switched a
	// browser's App-Bound Encryption off, or put a program nothing vouches
	// for into a browser's install folder (see package defblind). Path is
	// empty and Blind says what it did.
	OpBlind
	// OpInject: rewrote the startup file of an app on this computer to run
	// code of its own in it (Discord's discord_desktop_core index.js: see
	// package clientfix). Path is that file and Inject says what it holds.
	OpInject
	// OpElevate: went to get administrator rights without the prompt, the
	// way only malware does (see package elevtrap): wrote a command where a
	// part of Windows that skips the prompt reads what to run, or tried to
	// make the look-alike Windows folder ABA keeps. Path says where;
	// Elevate says what.
	OpElevate
)

// Password is what a program caught by the fake-password-window trap did.
type Password struct {
	What string // "window", "check" or "keychain"
	Tool string // the command: osascript, dscl, security, sudo
	// Did is what it did, in words: never the password itself.
	Did string
	// Sure: it's a stealer's (critical). Otherwise it's said, never frozen.
	Sure bool
	// Why ABA says so, from who is behind it.
	Reasons []string
	// Window is the password window a check follows, if the same program
	// showed one.
	Window string
	// Agent is the coding agent behind it: never frozen (see classify's
	// agents.go).
	Agent string
}

// Elevate is what a program caught going around the administrator prompt did.
type Elevate struct {
	// Point is the hijack point's ID (classify.HijackPoints) or
	// MockFolder; Where is where that is (a registry key, a folder).
	Point string
	Where string
	Value string // the registry value it set ("" for the key's default value)
	Data  string // what it set it to: the command it wanted run
	// Why says what is wrong with the command, where that needs saying
	// (at the folder point, where file managers write too).
	Why string
	// Writer is the program that wrote it, when that isn't the program
	// named in the Access (a console or reg.exe that has exited: the
	// Access names the program that started it).
	Writer string
	// Removed: ABA took it out again. Refused: Windows refused it (the
	// look-alike folder is ABA's own).
	Removed bool
	Refused bool
	// Warn: only worth telling, not stopping (a file manager making itself
	// the program folders open in, as Explorer replacements do).
	Warn bool
	// Program is the program the command runs, with its %VARIABLES% filled
	// in as Windows would for the person ("" where it isn't known).
	Program string
	// Gone: the keys were made, but what was put there was gone again by
	// the time ABA looked (malware cleans up once the trick has worked).
	Gone bool
}

// MockFolder is Elevate.Point for the look-alike Windows folder
// ("C:\Windows \", with a space).
const MockFolder = "mock-folder"

// Swap is what a clipper did to the clipboard bait.
type Swap struct {
	Coin        string // the kind of address the bait imitated
	Bait        string // the fake address ABA put on the clipboard
	Replacement string // what the program put there instead: the attacker's address ("" if it only wiped it)
	How         string // how the program was pinned down
	LatencyMS   int64  // how quickly it swapped
	Keyed       bool   // the bait was a real address whose key ABA holds
}

// Mine is what a program caught by the miner trap asked for.
type Mine struct {
	Pool     string // the pool name it wanted ("" if it can't be told)
	PoolSure bool   // it said so (in TLS); otherwise Pool is the name looked up just before
	Port     int
	TLS      bool
	Method   string // the login it sent ("login", "mining.authorize", ...)
	Wallet   string // the wallet it mines for
	Pass     string
	Agent    string // the miner's own name and version
	Algo     []string
}

// Blind is what a program caught by the Defender watch changed.
type Blind struct {
	Kind string // defblind.Kind: "exclusion", "protection", "abe", "browser-file"
	// Key says which setting or file it is, the same way whichever of
	// Windows' reports ABA heard it from (so one change is one line).
	Key    string
	Target string // what it's about: the excluded folder, the setting, the browser, the file
	What   string // the change in a few words: "added a Defender exclusion for the folder C:\evil"
	// Setting is where Windows keeps it (the registry value, or the file).
	Setting string
	// Blocked: Defender's Tamper Protection stopped it. The attempt is the
	// evidence.
	Blocked bool
	// Strong: nothing legitimate on a home PC does this (a browser's
	// App-Bound Encryption switched off, a file in its install folder):
	// critical even when the program can't be named.
	Strong bool
	// How says how ABA knows which program did it ("" when it doesn't).
	How string
	// Undo puts the change back as it was, and says what it did. Nil when
	// there's nothing to undo (Tamper Protection blocked it).
	Undo func() (string, error)
}

// Inject is what a program caught by OpInject wrote into an app.
type Inject struct {
	Client string // the app ("Discord")
	// Code: it wrote code of its own there (else it only made the app load
	// another file, a "loader": see clientfix.Loader).
	Code  bool
	Loads []string // the files a loader loads
	Links []string // web addresses in the code
	// Restored: ABA put the app's own file back already; Evidence is the
	// copy of what the program wrote, and Problem why it wasn't put back.
	Restored bool
	Evidence string
	Problem  string
	// Hidden: after it wrote there, the file was made so that ABA won't read
	// it (a link, a second name, another owner): why. Code or not, that's
	// hiding what it wrote.
	Hidden string
}

// Access is one program touching one bait.
type Access struct {
	Time time.Time // when it happened
	Op   Op
	// Path is the bait file. Alias is set when the program reached it under
	// another name (a hard link to the bait): the name it actually used.
	Path  string
	Alias string
	// Shadow is set when the program read the bait's copy in a shadow copy
	// (a snapshot of the drive Windows keeps): the name it used. Path is
	// then the bait itself. Not a trick in itself: backup programs read
	// every file that way.
	Shadow string

	PID uint32
	// Created is when that process started (a FILETIME), where the watcher
	// knows it (0 otherwise): a program that has exited by the time the
	// engine looks is still traced back through ABA's record of what
	// started what, and its PID, perhaps someone else's by then, is never
	// touched.
	Created int64
	// Exited: the watcher knows the process had exited already (where it
	// can't say when it started): its PID may be someone else's by now, and
	// is never touched.
	Exited bool
	// Image is the program's executable as the watcher reported it ("" if it
	// didn't). While the process is alive the engine asks the operating
	// system which file is really running, and goes by that.
	Image string
	// User is the account it ran as, for display. UserID is the same account
	// in the form procinfo.ServiceAccount takes (a SID on Windows): once the
	// process is gone, that's what tells a person's program from a service.
	User   string
	UserID string

	// Helpers are processes the operating system ran to do this program's
	// work for it (on macOS: Finder's helper copying a file a script asked
	// Finder to copy). They're frozen with the program when it's frozen as a
	// stealer, and left alone otherwise.
	// For OpPassword, the processes behind the window or the check that are
	// its own (a stealer's shell lines, the stealer itself): frozen with it.
	Helpers []uint32

	Swap     *Swap     // OpSwap only
	Mine     *Mine     // OpMine only
	Password *Password // OpPassword only
	Blind    *Blind    // OpBlind only
	Inject   *Inject   // OpInject only
	Elevate  *Elevate  // OpElevate only
}
