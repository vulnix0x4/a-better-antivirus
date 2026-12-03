// Package appapi is what the desktop app's page is shown: one view model per
// screen (Home, Caught + Full report, History, Baits, Settings, and the
// locked view for a person without administrator rights), built from ABA's
// own files (config, state, alerts and their autopsies), and the actions the
// page may ask for (Act), which run the installed CLI.
//
// It's plain Go with no Windows in it except how a child process is started,
// so it's tested on every system against the fixtures in testdata/, which
// are also the contract with the page (see CONTRACT.md).
//
// Everything that's a string here may come from a caught program (its file
// name, its command line, the webhook it sends to, the names in its zip): the
// page shows it as text, never as HTML.
package appapi

import (
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/undo"
)

// Schema is the version of the shapes below. It changes when a field is
// removed or changes meaning (adding a field doesn't change it).
const Schema = 1

// Things the app has no data for: a model lists the ones its screen would
// show in Absent, so the page hides them instead of showing zeros.
const (
	// AbsentTouchChart: Home's "Bait touches, last 30 days" has no data
	// yet (the service hasn't started its activity log: an older service,
	// or not running since the update).
	AbsentTouchChart     = "touchChart"
	AbsentBlockedSends   = "blockedSends"   // Full report: "3 sends blocked", "194 KB never left"
	AbsentProgramSize    = "programSize"    // Full report: the program's size (not recorded)
	AbsentHeartbeatTrace = "heartbeatTrace" // Baits: the bait's health over time (the heartbeat line)
)

// ---- Home ----

// Snapshot is the Home screen, and what every screen's frame shows (the
// title bar's state, the version in the corner).
type Snapshot struct {
	Schema     int          `json:"schema"`
	Mode       string       `json:"mode"` // always "full" (the locked view is Locked)
	Version    string       `json:"version"`
	Now        time.Time    `json:"now"`
	Protection Protection   `json:"protection"`
	Baits      BaitsSummary `json:"baits"`
	// QuietDays is how many whole days since the last catch (or since ABA
	// was installed, when nothing was ever caught). -1 when unknown.
	QuietDays int        `json:"quietDays"`
	LastCatch *time.Time `json:"lastCatch,omitempty"`
	Preset    PresetView `json:"preset"`
	Traps     Traps      `json:"traps"`
	Update    UpdateView `json:"update"`
	// Waiting are the alerts waiting for an answer, newest first: what's
	// frozen (or was cut off) and needs "Kill it", "Unfreeze once" or "It's
	// mine". The first one is what the Caught screen shows when the app
	// opens without --alert.
	Waiting []AlertRow `json:"waiting"`
	// Frozen is what ABA holds frozen right now.
	Frozen []FrozenItem `json:"frozen"`
	// RecentQuiet are the latest harmless touches ABA only noted (signed
	// programs like Windows Search), newest first, at most 10.
	RecentQuiet []AlertRow `json:"recentQuiet"`
	// Touches is "Bait touches, last 30 days" (absent: AbsentTouchChart).
	Touches *TouchChart `json:"touches,omitempty"`
	Absent  []string    `json:"absent"`
}

// TouchChart is Home's "Bait touches, last 30 days": every day's touches
// (package activity: counts only), with the catches marked.
type TouchChart struct {
	// Days are the last 30 days, oldest first, today last.
	Days []TouchDay `json:"days"`
	// From is the first day there's anything to count from (the day ABA
	// was installed, when that's within the 30 days): days before it are
	// before ABA, not quiet days.
	From string `json:"from,omitempty"`
	// Catches are the catches in these days, oldest first (markers).
	Catches []TouchCatch `json:"catches"`
	Total   int          `json:"total"` // touches in the 30 days
	Quiet   int          `json:"quiet"` // of which harmless (noted, nothing done)
}

// TouchDay is one day of the chart.
type TouchDay struct {
	Date   string `json:"date"`   // 2006-01-02, local
	Quiet  int    `json:"quiet"`  // harmless: noted quietly, or a program ABA trusts
	Alerts int    `json:"alerts"` // that made (or added to) an alert
}

// TouchCatch is a catch on the chart: "Nov 19, Hidden miner frozen".
type TouchCatch struct {
	AlertID string    `json:"alertId"`
	Date    string    `json:"date"`
	Time    time.Time `json:"time"`
	Label   string    `json:"label"` // "Hidden miner frozen"
	Icon    string    `json:"icon"`  // stealer | miner | clipper | system
}

// Protection is the one-word state at the top of Home and in the title bar.
type Protection struct {
	// State is one of:
	//   "protected" - running, baits in place, nothing waiting
	//   "frozen"    - something is frozen (or cut off) and waits for an answer
	//   "isolated"  - the whole PC is cut off from the network (Strict)
	//   "attention" - running, but something's wrong (a bait missing, a check failing)
	//   "stopped"   - the service isn't running (or hasn't checked in for 5 minutes)
	State string `json:"state"`
	// Headline is the state in a few words ("Protected", "Something is frozen").
	Headline string `json:"headline"`
	// Problems are what's wrong, in words, when State is "attention" or "stopped".
	Problems       []string     `json:"problems"`
	ServiceRunning bool         `json:"serviceRunning"`
	Heartbeat      *time.Time   `json:"heartbeat,omitempty"` // the service's last check-in
	Health         []HealthItem `json:"health"`              // the service's own checks
	IsolatedSince  *time.Time   `json:"isolatedSince,omitempty"`
	// Learning: ABA is in learning mode until LearningUntil (only alerts
	// below critical are held back).
	Learning      bool       `json:"learning"`
	LearningUntil *time.Time `json:"learningUntil,omitempty"`
}

// HealthItem is one of the service's checks ("Instant freeze armed").
type HealthItem struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// BaitsSummary is the bait count on Home and the bait tags in its scene.
type BaitsSummary struct {
	Total     int         `json:"total"`   // planted (not retired)
	Healthy   int         `json:"healthy"` // of those, in place and armed
	LastCheck *time.Time  `json:"lastCheck,omitempty"`
	ByKind    []KindCount `json:"byKind"` // by category, in the catalog's order
	Tags      []BaitTag   `json:"tags"`   // one per planted bait, most tempting first
}

// KindCount is how many baits of one category there are.
type KindCount struct {
	Category string `json:"category"` // Files, Browsers, Wallets, Apps, Credentials, Custom
	Total    int    `json:"total"`
	Healthy  int    `json:"healthy"`
}

// BaitTag is a bait as a label in the scene.
type BaitTag struct {
	ID     string `json:"id"`
	Label  string `json:"label"`  // short: "Discord login"
	Icon   string `json:"icon"`   // see CONTRACT.md for the set
	Health string `json:"health"` // ok | missing | error
}

// PresetView is the protection level.
type PresetView struct {
	ID   string `json:"id"`   // alert | balanced | strict | custom
	Name string `json:"name"` // "Balanced"
	Says string `json:"says"` // "On a catch: freeze it, cut its internet"
}

// Traps are the traps' cards on Home.
type Traps struct {
	Baits     int              `json:"baits"`
	Instant   bool             `json:"instant"`
	Recorder  bool             `json:"recorder"`
	Clipboard Switchable       `json:"clipboard"`
	Miners    Switchable       `json:"miners"`
	NetShield NetShieldSummary `json:"netshield"`
	// Undo is ransomware undo (Settings has the rest).
	Undo Switchable `json:"undo"`
}

// Switchable is a trap that may not exist on this system.
type Switchable struct {
	On        bool `json:"on"`
	Supported bool `json:"supported"`
}

// TrayView is ABA in the taskbar's corner (On, the icon; on unless
// switched off) and OpenAtStartup (its window opens as someone signs in;
// off unless switched on). Supported: this system has them (Windows).
type TrayView struct {
	Supported     bool `json:"supported"`
	On            bool `json:"on"`
	OpenAtStartup bool `json:"openAtStartup"`
}

// UpdateView is the version and what the updater last did.
type UpdateView struct {
	Version    string     `json:"version"`
	Latest     string     `json:"latest,omitempty"` // newest release seen
	Available  bool       `json:"available"`        // Latest is newer than Version
	Auto       bool       `json:"auto"`             // updates install themselves
	Beta       bool       `json:"beta"`             // on the beta channel: betas too, a few days early
	Updatable  bool       `json:"updatable"`        // a release build (a dev build never updates)
	LastCheck  *time.Time `json:"lastCheck,omitempty"`
	LastResult string     `json:"lastResult,omitempty"`
	UpdatedAt  *time.Time `json:"updatedAt,omitempty"`
}

// FrozenItem is one program ABA holds frozen.
type FrozenItem struct {
	AlertID string    `json:"alertId"`
	Program string    `json:"program"` // file name
	PID     uint32    `json:"pid"`
	Since   time.Time `json:"since"`
}

// ---- History ----

// History is every alert, newest first.
type History struct {
	Schema int           `json:"schema"`
	Counts HistoryCounts `json:"counts"`
	Items  []AlertRow    `json:"items"`
	Absent []string      `json:"absent"`
}

// HistoryCounts are the History screen's three tiles and more.
type HistoryCounts struct {
	Total   int `json:"total"`
	Caught  int `json:"caught"` // frozen, cut off or killed by ABA (Outcome frozen/killed/resumed/stopped/cut-off)
	Frozen  int `json:"frozen"` // frozen right now
	Killed  int `json:"killed"`
	Trusted int `json:"trusted"` // you said "It's mine"
	Quiet   int `json:"quiet"`   // harmless touches, noted quietly
	Tests   int `json:"tests"`
}

// AlertRow is an alert in a list.
type AlertRow struct {
	ID       string    `json:"id"`
	ShortID  string    `json:"shortId"` // what `aba kill` takes
	Time     time.Time `json:"time"`
	Category string    `json:"category"` // see Category*
	Tier     string    `json:"tier"`     // info | warn | critical
	Outcome  string    `json:"outcome"`  // see Outcome*
	Program  string    `json:"program"`  // file name, "" for alerts about ABA itself
	Title    string    `json:"title"`
	// Line is one short sentence for the row ("Opened the Discord bait.").
	Line string `json:"line"`
	Bait string `json:"bait,omitempty"` // the first bait's label
	// Access is what was done to the first bait (read | delete | write |
	// swap | mine): the page writes Line in the app's language from it.
	Access string `json:"access,omitempty"`
	Icon   string `json:"icon"` // stealer | miner | clipper | trusted | quiet | test | system
	Test   bool   `json:"test"`
	// Notice: no program was caught; ABA tells you something about itself
	// (Notice). The page says "Heads up.", not "Caught."
	Notice bool `json:"notice,omitempty"`
}

// What an alert was about.
const (
	CategoryStealer = "stealer" // a program opened, changed or deleted a bait
	CategoryMiner   = "miner"   // logged in at the miner trap's fake pool
	CategoryClipper = "clipper" // swapped the bait wallet address on the clipboard
	CategoryTamper  = "tamper"  // tried to switch part of ABA off
	// CategoryDefender: blinded Defender or a browser's own protection (an
	// exclusion, Defender switched off, App-Bound Encryption off, a file
	// in a browser's install folder).
	CategoryDefender = "defender"
	CategoryBait     = "bait" // a bait went missing, lost its tripwire, was retired
	CategoryTest     = "test" // `aba test`
)

// How an alert ended (or stands).
const (
	OutcomeFrozen   = "frozen"   // frozen now, waiting for an answer
	OutcomeCutOff   = "cut-off"  // its internet is cut (not frozen), waiting for an answer
	OutcomeKilled   = "killed"   // ended by you ("Kill it")
	OutcomeTrusted  = "trusted"  // you said it's yours
	OutcomeResumed  = "resumed"  // let run again once by you, nothing trusted
	OutcomeStopped  = "stopped"  // was frozen, has ended since (or was released)
	OutcomeAlerted  = "alerted"  // told you, did nothing (Alert only, or not critical)
	OutcomeNoted    = "noted"    // harmless touch, noted quietly
	OutcomeAnswered = "answered" // answered some other way (see the alert's note)
)

// ---- Caught + Full report ----

// Alert is the Caught screen and the Full report of one alert.
type Alert struct {
	Schema   int       `json:"schema"`
	ID       string    `json:"id"`
	ShortID  string    `json:"shortId"`
	Time     time.Time `json:"time"`
	Category string    `json:"category"`
	Tier     string    `json:"tier"`
	Outcome  string    `json:"outcome"`
	Status   string    `json:"status"` // open | resolved | noted
	Note     string    `json:"note,omitempty"`
	Title    string    `json:"title"`
	Summary  string    `json:"summary,omitempty"`
	Test     bool      `json:"test"`
	Learning bool      `json:"learning"`
	Notice   bool      `json:"notice,omitempty"` // as AlertRow.Notice

	// KeptRunning: it's the browser you're using, left running (its internet
	// cut instead); FrozenNow is then about Injectors, the programs frozen for
	// putting their code into it, never the browser.
	KeptRunning bool     `json:"keptRunning,omitempty"`
	Injectors   []string `json:"injectors,omitempty"`
	// InjectorStarters: frozen with them for starting a copy of the browser
	// they put their code in through.
	InjectorStarters []string `json:"injectorStarters,omitempty"`
	// OtherAccess: programs that also have access to that browser, left
	// alone as usually normal (signed ones).
	OtherAccess []string `json:"otherAccess,omitempty"`
	// OnScreen: a browser with a window on your screen frozen whole because
	// an untrusted program or script started it (StartedBy, in StartedWhere:
	// "downloads", "desktop", "temp" or a folder's path).
	// Browser: the browser's name ("Chrome") for an alert about a genuine
	// browser going through its fake profile.
	Browser      string `json:"browser,omitempty"`
	OnScreen     bool   `json:"onScreen,omitempty"`
	StartedBy    string `json:"startedBy,omitempty"`
	StartedWhere string `json:"startedWhere,omitempty"`
	// FrozenNow: ABA holds it frozen right now; FrozenSince since when.
	FrozenNow   bool       `json:"frozenNow"`
	FrozenSince *time.Time `json:"frozenSince,omitempty"`
	// CutOff: its internet is cut right now (a block for its file).
	CutOff bool `json:"cutOff"`
	// Isolated: the whole PC was cut off for this alert and still is.
	Isolated bool `json:"isolated"`
	// Instant: caught the moment it opened the bait (instant freeze).
	Instant bool `json:"instant"`
	// LatencyMS is how long after the bait was opened ABA stopped it
	// (0: unknown, or nothing was stopped).
	LatencyMS int64 `json:"latencyMs"`

	Program *Program  `json:"program,omitempty"` // nil for an alert about ABA itself
	Baits   []BaitHit `json:"baits"`
	Reasons []string  `json:"reasons"` // why ABA rated it as it did

	// Did is what ABA did, in words ("Froze it", "Cut its internet").
	Did []Done `json:"did"`
	// Buttons are the answers this alert takes, in order (see Button*).
	// Empty when it's answered or there's nothing to answer.
	Buttons []string `json:"buttons"`
	// TrustForGood: "It's mine" trusts it from now on (for the baits it read);
	// else it lets it run this once and trusts nothing (see package trust).
	TrustForGood bool `json:"trustForGood"`
	// Checklist is what to do after a catch, in words (no tick state).
	Checklist []string `json:"checklist"`
	// Todo is the "Do these now" the report shows, with what's ticked off:
	// the finished report's steps, or else the checklist (absent: nothing
	// to do). Ticks are Act step-done / step-undo with a step's ID.
	Todo *Todo `json:"todo,omitempty"`

	// Mine is what a caught miner asked the fake pool for.
	Mine *Mine `json:"mine,omitempty"`
	// Clipper is the wallet a caught clipper swapped in.
	Clipper *Clipper `json:"clipper,omitempty"`

	// Report is the full report: nil when ABA didn't (or couldn't) look into
	// the program (an alert about ABA itself, an old alert, Alert only).
	Report *Report `json:"report,omitempty"`
	// Undo: a critical catch of a program that went at files (ransomware
	// mostly reads before it rewrites, so it's often caught as a reader):
	// "Undo the damage", or for a reader "Did it change your files?" (the
	// plan itself is the undo-preview action's details).
	Undo   *AlertUndo `json:"undo,omitempty"`
	Absent []string   `json:"absent"`
}

// AlertUndo is what ransomware undo can do about a catch.
type AlertUndo struct {
	// Ransomware: it went to overwrite or delete baits (else it read one).
	// Supported: this system has it; On: it's on; Copies: ABA's copies from
	// before the catch (the system may hold more: the preview looks).
	Ransomware bool `json:"ransomware"`
	Supported  bool `json:"supported"`
	On         bool `json:"on"`
	Copies     int  `json:"copies"`
	// Restored: a restore was done for this catch (when).
	Restored *time.Time `json:"restored,omitempty"`
}

// Todo is "Do these now".
type Todo struct {
	Urgent bool       `json:"urgent"` // "Do these now" (else "To be safe")
	Steps  []TodoStep `json:"steps"`
	Done   int        `json:"done"` // "1 of 3 done"
}

// TodoStep is one step.
type TodoStep struct {
	ID   string `json:"id"` // for step-done / step-undo (it stays the step's while its words do)
	Text string `json:"text"`
	Done bool   `json:"done"`
}

// The answers a Caught screen offers.
const (
	ButtonKill    = "kill"    // "Kill it": end it, keep the evidence (it stays cut off)
	ButtonResume  = "resume"  // "Unfreeze once": let it run again, trust nothing
	ButtonTrust   = "trust"   // "It's mine": undo everything, stop alerting about it
	ButtonRelease = "release" // "Reconnect this PC" (it was isolated)
)

// Program is the caught program.
type Program struct {
	Name string `json:"name"` // file name
	Path string `json:"path"`
	PID  uint32 `json:"pid"`
	// Signed: someone vouches for it (the system checked the signature).
	Signed bool   `json:"signed"`
	Signer string `json:"signer,omitempty"`
	// Signature is the signature in words ("None. Nobody vouches for this file.").
	Signature string `json:"signature"`
	SHA256    string `json:"sha256,omitempty"`
	// Folder is where it ran from, in words ("your Downloads folder"); ""
	// when it's not one of the usual places.
	Folder      string `json:"folder,omitempty"`
	StartedBy   string `json:"startedBy,omitempty"` // file name of what started it, or "a program that has ended since"
	CommandLine string `json:"commandLine,omitempty"`
	User        string `json:"user,omitempty"`
	Exited      bool   `json:"exited"` // it had already ended when ABA looked
	// Origin is where it was downloaded from, as the browser marked the file
	// (the program could have written that mark itself: a lead, not proof).
	Origin *Origin `json:"origin,omitempty"`
	// StartChain is what started it, oldest first and ending with it
	// ("explorer.exe → avscanner.exe (pid 812) → rundll32.exe"); "" unless
	// more than one program led to it (StartedBy says the one).
	StartChain string `json:"startChain,omitempty"`
	// StartSteps is StartChain step by step, for the page to say in its
	// language ("a program that has ended (pid 3)").
	StartSteps []ChainStep `json:"startSteps,omitempty"`
	// Payload is what a Windows host program (rundll32, regsvr32, mshta, a
	// script host, PowerShell) was told to run: the DLL, script or code
	// really at work. Its own file is Windows' and says nothing.
	Payload *Payload `json:"payload,omitempty"`
	// Modules are the add-ons (DLLs) it had loaded that aren't Windows' own
	// (nor its own maker's), unsigned first, listed while it was frozen;
	// ModulesMore counts the ones left out.
	Modules     []LoadedModule `json:"modules,omitempty"`
	ModulesMore int            `json:"modulesMore,omitempty"`
	// ModulesIncomplete says, when it's not "", that the list couldn't be
	// finished (a sentence).
	ModulesIncomplete string `json:"modulesIncomplete,omitempty"`
	// Security says plainly when a security company (an antivirus maker)
	// vouches for it, what it ran or what started it: for the person to
	// judge. ABA trusts nothing for it.
	Security []string `json:"security,omitempty"`
	// SecurityNotes are the same, as facts (who vouches for what), for the
	// page to say in its language; alerts.SecurityJudge goes after them.
	SecurityNotes []SecurityNote `json:"securityNotes,omitempty"`
}

// ChainStep is one program in what started a caught one (oldest first):
// its file's name, its pid when that's worth saying, whether it has ended
// (then it's known by its pid alone).
type ChainStep struct {
	Name  string `json:"name,omitempty"`
	PID   uint32 `json:"pid,omitempty"`
	Ended bool   `json:"ended,omitempty"`
}

// SecurityNote is one thing a security company vouches for in a catch:
// the program itself (of "program"), what it ran ("payload"; noun "dll",
// "script" or "file") or a program that started it ("parent", by name).
type SecurityNote struct {
	Of     string `json:"of"` // program | payload | parent
	Noun   string `json:"noun,omitempty"`
	Name   string `json:"name,omitempty"`
	Signer string `json:"signer"`
	Vendor string `json:"vendor"` // the company's short name: "ESET"
}

// Payload is what a host program was told to run.
type Payload struct {
	Kind  string `json:"kind"`  // dll | cpl | script | file | code | url | com
	Label string `json:"label"` // what it did with it: "Ran this DLL"
	Line  string `json:"line"`  // all of it in one line, in words
	Path  string `json:"path,omitempty"`
	Entry string `json:"entry,omitempty"` // the function rundll32 called
	Code  string `json:"code,omitempty"`  // code written into the command line (kind code)
	CLSID string `json:"clsid,omitempty"` // the COM object it ran (kind com)
	// Note says why ABA didn't look at the file ("on another computer…",
	// "it's reached through a link…"), or that it's one of ABA's baits; ""
	// when it did.
	Note string `json:"note,omitempty"`
	// LinkedBefore is a folder Windows searches before the one it was found
	// in that's a link ABA didn't follow: the DLL Windows ran may be one
	// there instead (the app says so in its own words).
	LinkedBefore string `json:"linkedBefore,omitempty"`
	// Unchecked: from the command line alone so far (ABA looks for the file
	// a moment after the alert; the alert is read again then).
	Unchecked bool   `json:"unchecked,omitempty"`
	Signed    bool   `json:"signed"`
	Signer    string `json:"signer,omitempty"`
	// Signature in a few words ("not signed", "signed by …"); "" when it
	// wasn't checked.
	Signature string  `json:"signature,omitempty"`
	SHA256    string  `json:"sha256,omitempty"`
	Origin    *Origin `json:"origin,omitempty"`
}

// LoadedModule is an add-on (DLL) a caught program had loaded.
type LoadedModule struct {
	Path      string `json:"path"`
	Signed    bool   `json:"signed"`
	Signer    string `json:"signer,omitempty"`
	Signature string `json:"signature"` // "not signed", "signed by …", or "not looked at: <why>"
	SHA256    string `json:"sha256,omitempty"`
	// Skip says why ABA didn't look at it ("it's reached through a link, so
	// ABA didn't follow it"); "" when it did.
	Skip string `json:"skip,omitempty"`
}

// Origin is a file's download mark.
type Origin struct {
	URL      string `json:"url,omitempty"`
	Referrer string `json:"referrer,omitempty"`
	Via      string `json:"via,omitempty"`
	Line     string `json:"line"` // in words
}

// BaitHit is a bait the alert is about.
type BaitHit struct {
	ID     string    `json:"id"`
	Label  string    `json:"label"`
	Icon   string    `json:"icon"`
	Name   string    `json:"name"` // the bait's long name ("Discord token store")
	Path   string    `json:"path"`
	Access string    `json:"access"` // read | delete | write | swap | mine
	Time   time.Time `json:"time"`
}

// Done is one thing ABA did.
type Done struct {
	Action string    `json:"action"` // freeze | block-program | kill | isolate | disable-adapters | left-running
	OK     bool      `json:"ok"`
	Words  string    `json:"words"` // "Froze it", or "Couldn't kill it: …"
	Time   time.Time `json:"time"`
}

// Mine is a caught miner's login.
type Mine struct {
	Pool   string `json:"pool,omitempty"`
	Wallet string `json:"wallet,omitempty"`
	Agent  string `json:"agent,omitempty"`
}

// Clipper is what a caught clipper swapped in.
type Clipper struct {
	Wallet string `json:"wallet"`
	Note   string `json:"note"`
}

// Report is the full report (from the autopsy).
type Report struct {
	// Pending: ABA is still looking (the autopsy started, not finished).
	Pending  bool       `json:"pending"`
	Started  time.Time  `json:"started"`
	Finished *time.Time `json:"finished,omitempty"`

	// Answer to "did it take my real data?": read | no-sign | cannot-tell.
	Answer string `json:"answer"`
	// Tone: bad (it read real data and may have sent it), warn (read but
	// nothing left, or can't tell), good (no sign it read anything of yours).
	Tone     string   `json:"tone"`
	Headline string   `json:"headline"`
	Summary  []string `json:"summary"`
	// Steps are what to do now (the "Do these now" list), in words.
	Steps []string `json:"steps"`
	// StepsUrgent: Steps are "Do this now, from another device" (it read
	// your data), else "To be safe".
	StepsUrgent bool     `json:"stepsUrgent"`
	Unsure      []string `json:"unsure"` // why ABA can't be sure
	Leads       []string `json:"leads"`  // things that point to a theft without proving it

	// DataLeft answers "did anything leave this PC before the freeze?":
	// "sent" | "nothing" | "cannot-tell" | "" (not looked at).
	DataLeft    string   `json:"dataLeft"`
	DataLeftWhy []string `json:"dataLeftWhy"` // why ABA can't tell, when it can't

	// BaitAt is when it opened the bait: the timeline's zero.
	BaitAt       *time.Time `json:"baitAt,omitempty"`
	ProcessStart *time.Time `json:"processStart,omitempty"`
	FrozenAt     *time.Time `json:"frozenAt,omitempty"`
	// Timeline is "the seconds that mattered", in time order.
	Timeline []TimelineEvent `json:"timeline"`

	Reads     []Read     `json:"reads"`
	Sends     []Send     `json:"sends"`
	Addresses []Address  `json:"addresses"`
	Staged    []Staged   `json:"staged"`
	Unpacked  []Unpacked `json:"unpacked"`
	Watched   []Watched  `json:"watched"`
	OpenFiles []OpenFile `json:"openFiles"`
	Left      []string   `json:"left"` // what will start it again, in words

	AttackerWallet string `json:"attackerWallet,omitempty"`
	WalletNote     string `json:"walletNote,omitempty"`

	Evidence Evidence `json:"evidence"`
	Notes    []string `json:"notes"` // what couldn't be looked at

	// Sections are the whole report as text, section by section (what
	// `aba autopsy` prints): for "Copy", and for anything above the page
	// doesn't lay out.
	Sections []Section `json:"sections"`
}

// TimelineEvent is one moment of the timeline.
type TimelineEvent struct {
	At time.Time `json:"at"`
	// OffsetMS is At minus the moment it opened the bait (negative: before).
	OffsetMS int64  `json:"offsetMs"`
	Kind     string `json:"kind"` // start | read | send | bait | frozen
	Label    string `json:"label"`
	Detail   string `json:"detail,omitempty"`
	// Bad: this is the part that hurts (it read real data; data got out).
	Bad bool `json:"bad"`
	// What Label is made of, for the page to say it in the app's language:
	// read: Who ("Chrome") and What (cookies | passwords | key | wallet |
	// data); send: Bytes and Host; bait: Bait (its label); frozen: What
	// (frozen | cut | killed).
	What  string `json:"what,omitempty"`
	Who   string `json:"who,omitempty"`
	Bytes int64  `json:"bytes,omitempty"`
	Host  string `json:"host,omitempty"`
	Bait  string `json:"bait,omitempty"`
}

// Read is a real store's file it opened, for certain.
type Read struct {
	Store    string    `json:"store"`
	Name     string    `json:"name"` // "your Chrome"
	Kind     string    `json:"kind"`
	Path     string    `json:"path"`
	At       time.Time `json:"at"`
	OffsetMS int64     `json:"offsetMs"`
	Count    int       `json:"count"`
	PID      uint32    `json:"pid"`
	Image    string    `json:"image,omitempty"`
	How      string    `json:"how"` // how ABA knows
}

// Send is what one of its processes sent to one address.
type Send struct {
	To         string    `json:"to"`             // address:port ("" for more than ABA keeps apart)
	Host       string    `json:"host,omitempty"` // the name it looked up, when known
	Bytes      int64     `json:"bytes"`
	BytesAfter int64     `json:"bytesAfter"`
	After      bool      `json:"after"` // some of it after it opened your data
	First      time.Time `json:"first"`
	Last       time.Time `json:"last"`
	OffsetMS   int64     `json:"offsetMs"` // First minus the bait time
	Conns      int       `json:"conns"`
	LAN        bool      `json:"lan"`
	UDP        bool      `json:"udp"`
	PID        uint32    `json:"pid"`
	Image      string    `json:"image,omitempty"`
	Via        string    `json:"via,omitempty"` // "started by pid 812"
}

// Address is somewhere it may have been sending to.
type Address struct {
	Kind  string `json:"kind"`  // telegram-bot | discord-webhook | url | connection
	Label string `json:"label"` // "Discord webhook"
	Value string `json:"value"`
	Where string `json:"where"` // memory | file | memory+file | connection
	// Shareable: it's safe to share (not just a string from its memory that
	// may be your own data it collected).
	Shareable bool `json:"shareable"`
	// N is its number (from 1) in the alert: what webhook-delete and
	// bot-report take. The page never sends an address back.
	N int `json:"n"`
	// Action is what can be done about it: "shutdown" (a Discord webhook:
	// "Shut down this webhook"), "report" (a Telegram bot: "Report this
	// bot"), or "".
	Action string `json:"action,omitempty"`
	// Takedown is what came of shutting it down (nil: not tried).
	Takedown *Takedown `json:"takedown,omitempty"`
}

// Takedown is what came of "Shut down this webhook".
type Takedown struct {
	// State: deleted | already-gone (done: nothing more to do), failed |
	// rate-limited (it may still work: the button stays, as "Try again").
	State   string     `json:"state"`
	Words   string     `json:"words"`
	Time    time.Time  `json:"time"`
	RetryAt *time.Time `json:"retryAt,omitempty"` // rate-limited: not before then
}

// Staged is a file that appeared while it ran.
type Staged struct {
	Path     string        `json:"path"`
	Name     string        `json:"name"` // file name, hidden characters shown as ‹U+200B›
	Folder   string        `json:"folder"`
	Size     int64         `json:"size"`
	Appeared time.Time     `json:"appeared"`
	HeldOpen bool          `json:"heldOpen"` // it has it open: certainly its
	What     string        `json:"what,omitempty"`
	Archive  string        `json:"archive,omitempty"`
	Entries  []StagedEntry `json:"entries"`
	More     int           `json:"more"`
	Saved    bool          `json:"saved"` // a copy is in the evidence folder
	Baits    int           `json:"baits"` // entries that are baits
	Real     int           `json:"real"`  // entries that are copies of your real files
}

// StagedEntry is one file inside a staged archive.
type StagedEntry struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	// Tag: "bait" (a bait: fake, nothing lost), "real-copy" (the same bytes
	// as one of your real files), "named-like" (named like a bait or a real
	// file, contents don't match), "" (nothing ABA knows).
	Tag  string `json:"tag"`
	What string `json:"what,omitempty"`
}

// Unpacked is a folder of its own code that appeared while it ran.
type Unpacked struct {
	Dir   string `json:"dir"`
	Files int    `json:"files"`
	Size  int64  `json:"size"`
}

// Watched is how well one real store was watched while it ran.
type Watched struct {
	Name  string     `json:"name"`
	State string     `json:"state"` // watched | absent | not-seen
	Why   string     `json:"why,omitempty"`
	Since *time.Time `json:"since,omitempty"`
}

// OpenFile is a file it has open.
type OpenFile struct {
	Path string `json:"path"`
	PID  uint32 `json:"pid"`
	What string `json:"what,omitempty"`
}

// Evidence is what was kept.
type Evidence struct {
	Saved         bool   `json:"saved"`
	Folder        string `json:"folder,omitempty"` // admin-only
	MemoryImage   bool   `json:"memoryImage"`
	MemoryScanned int64  `json:"memoryScanned"` // bytes of its memory looked through
}

// Section is one section of the report as text.
type Section struct {
	Key   string   `json:"key"`
	Title string   `json:"title"`
	Lines []string `json:"lines"`
}

// ---- Baits ----

// Baits is the Baits screen.
type Baits struct {
	Schema         int          `json:"schema"`
	Total          int          `json:"total"`
	Healthy        int          `json:"healthy"`
	LastCheck      *time.Time   `json:"lastCheck,omitempty"`
	Items          []Bait       `json:"items"`
	Checks         []HealthItem `json:"checks"` // the service's checks, for "Instant freeze armed…"
	ServiceRunning bool         `json:"serviceRunning"`
	Absent         []string     `json:"absent"`
}

// Bait is one planted bait.
type Bait struct {
	ID          string     `json:"id"`
	Label       string     `json:"label"` // "Discord login"
	Icon        string     `json:"icon"`
	Name        string     `json:"name"`        // the catalog's name
	Description string     `json:"description"` // the catalog's description ("Fake token, next to the real one")
	Category    string     `json:"category"`
	Kind        string     `json:"kind"`   // file | decoy | canary
	Health      string     `json:"health"` // ok | missing | error
	HealthNote  string     `json:"healthNote,omitempty"`
	Custom      bool       `json:"custom"` // you made it a bait
	CreatedAt   *time.Time `json:"createdAt,omitempty"`
	LastCheck   *time.Time `json:"lastCheck,omitempty"`
	Files       []BaitFile `json:"files"`
	// HasText: "See what's inside" has something to show (Act "bait-show").
	HasText bool `json:"hasText"`
	// TouchedBy are the alerts about this bait, newest first.
	TouchedBy []Touch `json:"touchedBy"`
	// Replant: "Replant" can plant it again with fresh fake content (Act
	// bait-replant); ReplantWhy says why not when it can't.
	Replant    bool   `json:"replant"`
	ReplantWhy string `json:"replantWhy,omitempty"`
}

// BaitFile is one file of a bait.
type BaitFile struct {
	Path     string `json:"path"`
	Tripwire bool   `json:"tripwire"` // watched (the others are there to make it look real)
	Size     int64  `json:"size"`
}

// Touch is an alert about a bait.
type Touch struct {
	AlertID string    `json:"alertId"`
	Program string    `json:"program"`
	Time    time.Time `json:"time"`
	Outcome string    `json:"outcome"`
	Access  string    `json:"access"`
}

// ---- Settings ----

// Settings is the Settings screen.
type Settings struct {
	Schema    int            `json:"schema"`
	Preset    string         `json:"preset"` // alert | balanced | strict | custom
	Presets   []PresetOption `json:"presets"`
	Instant   bool           `json:"instant"`
	Recorder  bool           `json:"recorder"`
	Clipboard Switchable     `json:"clipboard"`
	Miners    Switchable     `json:"miners"`
	NetShield NetShieldView  `json:"netshield"`
	Phone     Phone          `json:"phone"`
	Update    UpdateView     `json:"update"`
	Learning  bool           `json:"learning"`
	Absent    []string       `json:"absent"`

	// The rest of `aba configure` (PARITY.md).

	// LearningUntil is when learning mode ends (absent when it's off);
	// LearningMatters: it changes anything with these responses (only when
	// suspicious readers get more than an alert, as with Strict).
	LearningUntil   *time.Time `json:"learningUntil,omitempty"`
	LearningMatters bool       `json:"learningMatters"`
	// Responses are what each tier gets now (the preset's, or your own
	// with preset "custom"); Actions are the ones a custom response can
	// use, in order.
	Responses Responses      `json:"responses"`
	Actions   []ActionOption `json:"actions"`
	// CleanRecent: ABA takes baits out of Windows' Recent files.
	CleanRecent bool   `json:"cleanRecent"`
	Canary      Canary `json:"canary"`
	// Undo is ransomware undo (docs/ransomware-undo.md): its settings, its
	// copies and any problem, from ABA's files (undo.Status).
	Undo undo.Status `json:"undo"`
	// Tray is ABA in the taskbar's corner and its window at sign-in
	// (Windows, docs/tray.md): Act tray and open-at-startup.
	Tray TrayView `json:"tray"`
}

// Responses are the actions per tier (each a config action ID:
// freeze | block-program | kill | isolate | disable-adapters). Every tier
// alerts too; an empty list means "only tell me".
type Responses struct {
	Info     []string `json:"info"`
	Warn     []string `json:"warn"`
	Critical []string `json:"critical"`
}

// ActionOption is one action a response can take.
type ActionOption struct {
	ID   string `json:"id"`   // freeze
	Says string `json:"says"` // "Freeze the process (and its children) so it can't upload"
}

// Canary is the canary tokens: fake AWS keys and a link in the baits that
// email you when someone uses them, even from another computer. (Their
// management links stay in the secrets file.)
type Canary struct {
	On     bool          `json:"on"`
	Email  string        `json:"email,omitempty"` // where canarytokens.org writes
	Tokens []CanaryToken `json:"tokens"`
}

// CanaryToken is one token.
type CanaryToken struct {
	Kind  string `json:"kind"`  // aws_keys | web
	Bait  string `json:"bait"`  // the bait it's in (aws, passwords)
	Label string `json:"label"` // "Fake AWS keys"
}

// PresetOption is one stop of the protection level slider.
type PresetOption struct {
	ID   string `json:"id"`
	Name string `json:"name"` // "Alert only"
	Says string `json:"says"` // "Tells you. Stops nothing."
	// Does are what it does on a catch, as icons: alert | freeze | cut | offline.
	Does []string `json:"does"`
}

// Phone is phone alerts. No secret comes back to the page: not the ntfy
// topic (masked; the app shows it whole in a window of its own, Act
// phone-reveal), its token, the Discord webhook, Pushover's keys or the
// SMTP password. What isn't secret is here so the page can show the form
// filled in.
type Phone struct {
	On  bool   `json:"on"`
	Via string `json:"via,omitempty"` // ntfy | discord | pushover | email
	// Describe is it in a few words: "ntfy (https://ntfy.sh/ab******cd)".
	Describe string `json:"describe,omitempty"`
	// MinTier: which alerts reach the phone (info = everything, warn =
	// suspicious and critical, critical = critical only).
	MinTier  string         `json:"minTier"`
	Ntfy     *PhoneNtfy     `json:"ntfy,omitempty"`
	Discord  *PhoneDiscord  `json:"discord,omitempty"`
	Pushover *PhonePushover `json:"pushover,omitempty"`
	Email    *PhoneEmail    `json:"email,omitempty"`
	// Problem: why alerts aren't sent as set up ("" when nothing stops
	// them), e.g. an ntfy server on plain http:// over the internet.
	Problem string `json:"problem,omitempty"`
	// Weekly: the weekly summary is on (Act weekly-summary; it goes only
	// while phone alerts are on).
	Weekly bool `json:"weekly"`
}

// PhoneNtfy is ntfy's settings.
type PhoneNtfy struct {
	Server   string `json:"server"`
	Topic    string `json:"topic"` // masked: "ab******cd"
	HasToken bool   `json:"hasToken"`
}

// PhoneDiscord is Discord's (the webhook is a password: only that it's set).
type PhoneDiscord struct {
	Host string `json:"host"` // discord.com
}

// PhonePushover is Pushover's (both keys are secret).
type PhonePushover struct {
	Set bool `json:"set"`
}

// PhoneEmail is email's.
type PhoneEmail struct {
	Host        string `json:"host"`
	Port        int    `json:"port"`
	ImplicitTLS bool   `json:"implicitTls"` // TLS from the start (465); else STARTTLS (587)
	Username    string `json:"username"`
	HasPassword bool   `json:"hasPassword"`
	From        string `json:"from,omitempty"`
	To          string `json:"to"`
}

// ---- Bait catalog ----

// Catalog is every bait ABA knows, whether it fits this PC and which are
// planted: the "Add a bait" list (`aba bait catalog`).
type Catalog struct {
	Schema     int           `json:"schema"`
	Categories []string      `json:"categories"` // in order
	Items      []CatalogItem `json:"items"`      // by category, then as the catalog lists them
}

// CatalogItem is one bait of the catalog.
type CatalogItem struct {
	ID          string `json:"id"` // what Act bait-add takes
	Label       string `json:"label"`
	Icon        string `json:"icon"`
	Name        string `json:"name"`
	Category    string `json:"category"`
	Kind        string `json:"kind"` // file | decoy | canary
	Description string `json:"description"`
	// Caveat: why it's opt-in ("" for most). Synced: its folder syncs to a
	// cloud (a sentence, "" when not).
	Caveat      string `json:"caveat,omitempty"`
	Synced      string `json:"synced,omitempty"`
	Recommended bool   `json:"recommended"`
	Planted     bool   `json:"planted"`
	// Available: it fits this PC (a planted one always does); Reason says
	// why not ("you have it installed (…)").
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
	// Health of a planted one (ok | missing | error), "" otherwise.
	Health string `json:"health,omitempty"`
}

// ---- Trusted programs ----

// Trusted is the programs ABA leaves alone (`aba ignore list`), the ones
// it suggests trusting (`aba learn`), and learning mode.
type Trusted struct {
	Schema      int               `json:"schema"`
	Rules       []TrustRule       `json:"rules"`
	Suggestions []TrustSuggestion `json:"suggestions"`
	Learning    Learning          `json:"learning"`
	// Builtin says what's trusted without a rule.
	Builtin string `json:"builtin"`
}

// TrustRule is one ignore rule. All of its non-empty fields must match.
type TrustRule struct {
	ID          string    `json:"id"` // what Act ignore-remove takes
	Path        string    `json:"path,omitempty"`
	Signer      string    `json:"signer,omitempty"`
	SHA256      string    `json:"sha256,omitempty"`
	CommandLine string    `json:"commandLine,omitempty"`
	Dir         string    `json:"dir,omitempty"`
	Baits       []BaitRef `json:"baits"` // empty: every bait
	Tricks      bool      `json:"tricks"`
	Note        string    `json:"note,omitempty"`
	Says        string    `json:"says"` // in plain words, as `aba ignore list` says it
}

// BaitRef names a bait.
type BaitRef struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// TrustSuggestion is a program that touched baits and could be trusted for
// good (every alert about it folded into one narrow rule).
type TrustSuggestion struct {
	ID          string    `json:"id"` // what Act learn-trust takes
	Program     string    `json:"program"`
	Path        string    `json:"path"`
	Signer      string    `json:"signer,omitempty"` // "" = unsigned
	Tier        string    `json:"tier"`             // the highest of its alerts
	Count       int       `json:"count"`
	Last        time.Time `json:"last"`
	Baits       []BaitRef `json:"baits"`
	Says        string    `json:"says"`
	Recommended bool      `json:"recommended"` // tick it to start with
	Alerts      []string  `json:"alerts"`      // newest first
}

// Learning is learning mode.
type Learning struct {
	On      bool       `json:"on"`
	Until   *time.Time `json:"until,omitempty"`
	Matters bool       `json:"matters"`
}

// ---- Locked ----

// Locked is all a person without administrator rights is shown: what
// config.Public allows (no paths, bait or program names, alert contents, or
// how ABA responds).
type Locked struct {
	Schema  int    `json:"schema"`
	Mode    string `json:"mode"` // always "locked"
	Version string `json:"version"`
	// State: protected | frozen | isolated | attention | stopped (see Protection).
	State    string `json:"state"`
	Headline string `json:"headline"`
	// SomethingFrozen: something is frozen or cut off and an administrator
	// needs to decide.
	SomethingFrozen bool         `json:"somethingFrozen"`
	Isolated        bool         `json:"isolated"`
	Baits           int          `json:"baits"`
	BaitsHealthy    int          `json:"baitsHealthy"`
	OpenAlerts      int          `json:"openAlerts"`
	Heartbeat       *time.Time   `json:"heartbeat,omitempty"`
	Health          []HealthItem `json:"health"`
	// Alert: the app was opened for an alert (its ID only; the alert itself
	// is for administrators).
	Alert string `json:"alert,omitempty"`
}

// ---- Actions ----

// Result is what an action did.
type Result struct {
	OK      bool   `json:"ok"`
	Message string `json:"message"`
	// Details are the action's own (see CONTRACT.md): the bait's contents
	// for bait-show, the version for update-check, the alert for test.
	Details any `json:"details,omitempty"`
	// Private is what only the app's own window may show, never the page
	// (a bait wallet's private key, the ntfy topic): see PARITY.md.
	Private *Private `json:"-"`
}

// Private is a secret the app shows in a native window of its own.
type Private struct {
	Title string
	Text  string
}

// Event is a progress line of a long action (test, update).
type Event struct {
	Event string    `json:"event"` // step | done
	Text  string    `json:"text"`
	Time  time.Time `json:"time"`
}
