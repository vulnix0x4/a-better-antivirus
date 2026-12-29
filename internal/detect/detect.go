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

import (
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/cmdline"
)

// Op is what was done to the bait.
type Op int

const (
	// OpRead: opened to get at its contents (reading, or mapping or executing
	// it, which reads without asking for read access).
	OpRead Op = iota + 1
	// OpDelete: deleted, or renamed away.
	OpDelete
	// OpSwap: replaced the wallet address ABA put on the clipboard with
	// another one: a clipper. Path is empty and Swap
	// says what happened.
	OpSwap
	// OpWrite: opened to change its contents without reading them (overwrite,
	// truncate, append). Nothing has a reason to rewrite a bait; ransomware
	// and wipers rewrite everything.
	OpWrite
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
	// for into a browser's install folder. Path is
	// empty and Blind says what it did.
	OpBlind
	// OpInject: rewrote the startup file of an app on this computer to run
	// code of its own in it (Discord's discord_desktop_core index.js: see
	// the client). Path is that file and Inject says what it holds.
	OpInject
	// OpElevate: went to get administrator rights without the prompt, the
	// way only malware does: wrote a command where a
	// part of Windows that skips the prompt reads what to run, or tried to
	// make the look-alike Windows folder ABA keeps. Path says where;
	// Elevate says what.
	OpElevate
	// OpDesktop: put a browser, Explorer or another app you'd use on a
	// desktop of its own in your session, one you can't see: hidden remote
	// control (see desktop visibility). The real, signed browser does the
	// reading there, with your logins, so no bait is ever opened. Path is
	// empty and Desk says what ran where.
	OpDesktop
	// OpStrike: a program ABA only warned about (or noted) for opening a
	// bait went on, minutes later at most, to contact a place stealers send
	// what they take to (see the engine's strike.go). Not a watcher's
	// report: the engine makes it from the network's. Path is the bait it
	// opened; Strike says what it contacted.
	OpStrike
	// OpOnline: a program from a folder the person marked untrusted (or
	// something it started) went online while that folder's internet is
	// blocked (see package untrusted): the attempt itself is what it did.
	// Path is empty and Online says where to.
	OpOnline
	// OpAutostart: a program from a folder the person marked untrusted (or
	// something it started) added something that starts by itself (a Run
	// key, the Startup folder, a scheduled task, a service; a LaunchAgent,
	// a Login Item; a systemd unit, an autostart file). Path is where it's
	// registered and Autostart says what.
	OpAutostart
	// OpDNSBlock: this program requested an address blocked by the malware list.
	OpDNSBlock
	// OpHoney: looked up (or connected to) one of the made-up servers only
	// ABA's decoys name (see package baits' honey.go): what read a decoy
	// going to use what it found there. Path is a file of the decoy that
	// names it; Honey says what was looked up, and how.
	OpHoney
)

// Honey is what a program caught by OpHoney looked up.
type Honey struct {
	Host string // the name it looked up
	Bait string // the decoy that names it (its bait ID)
	How  string
	// Driver: for a browser, who was driving it when it did ("" when ABA
	// knows of nobody: then it's never a catch).
	Driver string
}

// Strike is what a program caught by OpStrike contacted, after which bait.
type Strike struct {
	Bait   string    // the bait's ID
	ReadAt time.Time // when it opened it
	// Place is the upload place's ID, Kind its kind (baits.Upload*), Name
	// it in English words; Host the name or address used.
	Place, Kind, Name, Host string
	// By is the program that did the contacting, when it isn't the one
	// that opened the bait (a program that one started): its file name.
	By string
}

// Online is where a program caught by OpOnline went.
type Online struct {
	Remote string // the address it went to (host:port)
	Proto  string // tcp or udp
	// Through is the program that went online when it isn't the untrusted
	// program itself (a system tool it started: powershell.exe, curl).
	Through string
	// How is how ABA saw it ("the network record", "its connections").
	How string
}

// Autostart is what a program caught by OpAutostart added.
type Autostart struct {
	ID      string // the Startup screen's ID for it (startup entry.ID)
	Kind    string // startup kind*
	Source  string // run, startup, task, service, launchagent, loginitem, systemd, autostart…
	Name    string
	Where   string // the exact place it's registered
	Command string // what it runs
	// Off: ABA switched it off (it's still listed on the Startup screen,
	// where it can be switched back on or deleted). OffErr: why it couldn't.
	Off    bool
	OffErr string
}

// Desk is what a program caught by OpDesktop put on an invisible desktop.
type Desk struct {
	// Desktop is the desktop, as Windows names it (WinSta0\<name>). On
	// macOS and Linux, where the app runs out of sight (desktop location).
	Desktop string
	// Kind is how it's out of sight on macOS and Linux: "screen" (a screen
	// no monitor shows), "headless" (no window) or "debug" (a port another
	// program drives it through); "" on Windows (an invisible desktop).
	// Where says it in words ("on a screen you can't see (:99, Xvfb)").
	Kind  string
	Where string
	// Keep: the app may be the window you're using (a browser with remote
	// debugging that shows its window): never frozen or ended.
	Keep bool
	// App is the app it ran there, in words ("Chrome"); AppImage its
	// program; AppPIDs its running processes there (the first is the one
	// ABA saw start), frozen with the program behind it.
	App      string
	AppImage string
	AppPIDs  []uint32
	// Opened is what it had the app open: web addresses, folders, files,
	// its profile folder (from the app's command line), in words.
	Opened []string
	// CommandLine is the app's command line there, as it was started.
	CommandLine string
	// Placer is the program that put it there: the first one up the
	// app's chain on another desktop (the person's). Exited: it has, and
	// its PID may be someone else's by now. "" when ABA couldn't tell.
	PlacerPID     uint32
	PlacerCreated int64
	PlacerImage   string
	PlacerExited  bool
	// Behind is the program that started the placer, when that's one of
	// Windows' shells running a script (PowerShell): the one behind it.
	BehindPID     uint32
	BehindCreated int64
	BehindImage   string
	BehindExited  bool
	// Inside: the placer is one of Windows' own programs (the Explorer you
	// see): code inside it did this, so it's never frozen itself.
	Inside bool
	// Sure: nothing vouches for what put it there: critical. Otherwise
	// (a signed program ABA doesn't know does this, or ABA couldn't tell
	// which program it was) it's said and never frozen.
	Sure bool
	// Reasons are why, from who is behind it.
	Reasons []string
}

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
}

// MockFolder is Elevate.Point for the look-alike Windows folder
// ("C:\Windows \", with a space).
const MockFolder = "mock-folder"

type Swap struct {
	// Only for the active bait launched by a particular restoration.
	IncidentID  string
	Restoration string
	Coin        string // the kind of address the bait imitated
	Bait        string // the fake address ABA put on the clipboard
	Replacement string // what the program put there instead: the attacker's address ("" if it only wiped it)
	How         string // how the program was pinned down
	LatencyMS   int64  // how quickly it swapped
	Keyed       bool   // the bait was a real address whose key ABA holds
}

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

type Blind struct {
	Kind string // Setting: "exclusion", "protection", "abe", "browser-file"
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
	// WriterUnsure: the program named as making it (the Access's PID and
	// Image) comes from a report ABA couldn't tie to the Windows service
	// that writes such reports: only named, never acted on (see
	// uncertain attribution).
	WriterUnsure bool
	// How says how ABA knows which program did it ("" when it doesn't).
	How string
	// Undo puts the change back as it was, and says what it did. Nil when
	// there's nothing to undo (Tamper Protection blocked it).
	Restore func() (string, error)
	// Also (Kind "flood") is the other processes of the same flood, frozen
	// with it when it's frozen.
	Also []uint32
	// Proven (Kind "flood"): what a flood that was let off has been shown
	// to hide since (a bait read unseen during it): critical then.
	Proven string
	// Done is what ABA did about it already, whatever the verdict ("ABA
	// started it again": the Event Log, which ABA itself needs), said in the
	// alert. "" for none.
	Done string
}

// Inject is what a program caught by OpInject wrote into an app.
type Inject struct {
	Client string // the app ("Discord")
	// Code: it wrote code of its own there (else it only made the app load
	// another file, a "loader": see the loader).
	Code  bool
	Loads []string // the files a loader loads
	// NewMod names the known client mod whose own file came with the
	// change (new module): told like a loader, in its words.
	NewMod string
	Links  []string // web addresses in the code
	// Restored: ABA put the app's own file back already; Evidence is the
	// copy of what the program wrote, and Problem why it wasn't put back.
	Restored bool
	Evidence string
	Problem  string
	// Wallet: the app is a wallet (wallet software), and the program
	// changed its own code: Files are the code files it changed or added,
	// Site where to reinstall it from.
	Wallet bool
	Files  []string
	Site   string
	// Hidden: after it wrote there, the file was made so that ABA won't read
	// it (a link, a second name, another owner): why. Code or not, that's
	// hiding what it wrote.
	Hidden string
	// Plugin: it put a plugin into the plugins folder of this client mod
	// ("BetterDiscord"), which runs it inside Discord (the client's
	// plugins.go); Path is the plugin. A warning: people add plugins too,
	// though not that way.
	Plugin string
}

// Access is one program touching one bait.
type Access struct {
	Time time.Time // when it happened
	// FrozeAt: when the instant path's freeze of it was done (zero: not
	// frozen that way). "Froze it 0.1 s later" is FrozeAt - Time, never
	// when the alert was put together (test 2026-12-10, R4: 107 ms said as
	// 0.62 s).
	FrozeAt time.Time
	Op      Op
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

	// Opener is the program that really opened the bait when it had
	// exited before the watcher heard of it, and the open was put down to
	// what started it (macOS: cat, run by bash grab.sh, is done in
	// milliseconds): PID and Image are that one's. Shown in the "ran
	// inside" chain only; nothing is done to it.
	Opener string
	// OpenerPID is that program's process (0 when there's no Opener).
	// Only a typed copy ABA looked at while it ran is matched by it (see
	// the engine's typedtwice.go); nothing is done to it.
	OpenerPID uint32
	// OpenerCreated is when that process started (procinfo.CreateTime's
	// unit; 0 not known): the report of what it took looks at it, from
	// then, never at what started it (see the engine's scopeToOpener).
	OpenerCreated int64
	// Relaunch, when set, says the program that read (it had ended before
	// its read was heard) has the fingerprint of one you ended or said
	// wasn't yours: the alert says so first.
	Relaunch string

	// Real is set for a read of one of your real stores (not a bait),
	// passed on only while "Protect my real data" is on (OpRead).
	Real *RealStore

	Swap      *Swap      // OpSwap only
	Mine      *Mine      // OpMine only
	Password  *Password  // OpPassword only
	Blind     *Blind     // OpBlind only
	Inject    *Inject    // OpInject only
	Elevate   *Elevate   // OpElevate only
	Desk      *Desk      // OpDesktop only
	Strike    *Strike    // OpStrike only
	Online    *Online    // OpOnline only
	Autostart *Autostart // OpAutostart only
	Domain    string     // OpDNSBlock only
	Honey     *Honey     // OpHoney only
}

// CommandProgram is the program a Windows command runs: its first word,
// which may be in quotes, or a path with blanks up to where it ends like a
// program (Windows tries it that way too: cmdline.Program).
func CommandProgram(cmd string) string {
	p, _, _ := cmdline.Program(strings.TrimSpace(cmd))
	return p
}

// RealStore is the real store a read was of (baits.Store, in short).
type RealStore struct {
	ID   string // the store's ID (baits.Store.ID)
	Name string // "your Chrome"
	Kind string // baits.StoreBrowser…
	// Dev is the kind of developer secret the store holds (engine's
	// DevKind: "ssh", "aws", "gcloud"…), "" for a browser's, wallet's,
	// chat app's or the system's password store.
	Dev string
	// First is what the read is known by for the engine's RealFirst. As is
	// the name the file was opened by when that isn't the store's own (a hard
	// link, renamed since), and FileDev and FileIno which file it was,
	// whatever its name (0: not known).
	First            string
	As               string
	FileDev, FileIno uint64
	// In is the browser a wallet add-on's data is in ("Chrome"): then Name
	// is the wallet ("your Phantom wallet") and Kind a wallet's, though the
	// files are the browser's (ID). "" for everything else.
	In string
	// Before are the other apps' stores the same program read just
	// before (the standard level's rule: two or more apps' secrets in a
	// short time; developer keys: three kinds, or two and an app's);
	// empty at the "every read" level.
	Before []RealStore
	// Budget is the engine's budget decision about the read (budget.go):
	// "look" the one warned look, else why it's held; "" not decided there.
	// Lineage and Who are what it's counted under; BudgetRead what it
	// read today (the held one last) and BudgetTool the tool's kind, for a
	// held read's alert.
	Budget, Lineage, Who string
	BudgetRead           []string
	BudgetTool           string
	BudgetUnits          []string
	BudgetProg           string // the program as an allowance knows it
	// AddOnHost: the login keychain read by the part of a coding agent's
	// own app that runs add-on code (VS Code's Code Helper (Plugin), an
	// agent app's helper that hosts tool servers): the agent's name. Not
	// the keychain pass its main program gets, and not critical for the
	// agent alone: the daily allowance (engine addOnLook).
	AddOnHost string
	// CountAs and CountAsWho: the lineage a read is counted under instead
	// of the reader's own (an owner known by a record, counted under the
	// typed session or app that started it: the engine's ownerstart.go).
	CountAs, CountAsWho string
	// Owner: the store's own tool using it (not copying it: the engine's
	// devowner.go), judged because of what started it; never taken for a
	// tool that sends or copies what it reads.
	Owner bool
	// Ask, AskName, AskWhere, AskProg: the read was counted under
	// something the person set up (a typed command, a scheduled job, an
	// installed app: the engine's starterask.go), and is told as its one
	// question (classify.BudgetMark.Ask); AskProg is what Always allow on
	// it allows.
	Ask, AskName, AskWhere, AskProg string
	// Had is when the program had them all: the time of the read (by the
	// system's own clock for it, never when ABA got to it) that made it
	// more than one app's (the standard level's rule), or of the read
	// itself (every read). Zero: not known.
	Had time.Time
	// Heard is when ABA heard of the read (the system's report of it came
	// in): how late that was is in the service log, for every system.
	Heard time.Time
	// ForRemote: handed to the judge only because someone is connected in
	// with the keyboard at the remote end (engine's RemoteKeysLive): it's
	// acted on only if the remote-session rule takes it, else only noted.
	ForRemote bool
	// Via is the watch that told ABA ("the Security log", "fast watch",
	// "fanotify", "eslogger"), for the service log.
	Via string
	// Within is how long it took, from the first of Before to this read.
	// From is where a reader of developer keys came from ("downloads",
	// "temp", "untrusted", "downloaded"): set when it was caught for them.
	Within time.Duration
	From   string
}
