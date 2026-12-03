// Package alerts defines detections and stores them as JSON files in the data dir.
package alerts

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/origin"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Kinds of alert.
const (
	KindRead          = "read"           // a bait was read
	KindDelete        = "delete"         // a bait was deleted or renamed
	KindWrite         = "write"          // a bait was opened to be changed (overwritten), not read
	KindBaitMissing   = "bait-missing"   // a bait vanished without a delete event
	KindAuditRemoved  = "audit-removed"  // a bait's audit rule was stripped
	KindAuditDisabled = "audit-disabled" // file auditing was switched off system-wide
	KindDecoyRetired  = "decoy-retired"  // the real app got installed; decoy removed
	KindTamper        = "tamper"         // something tried to switch part of ABA off
	KindTest          = "test"
	KindClipper       = "clipper" // a program swapped the wallet address ABA put on the clipboard
	KindMiner         = "miner"   // a program logged in to mine at the miner trap's fake pool
	// KindPassword: a window asking for your password that isn't the
	// system's, or a stealer checking or using the password (macOS).
	KindPassword = "password"
	// KindDefender: a program blinded Defender (an exclusion, its protection
	// off) or a browser's own protection (App-Bound Encryption off, a file
	// in its install folder): package defblind.
	KindDefender = "defender"
	// KindElevate: a program went around the administrator prompt, at one
	// of the admin prompt traps (Windows).
	KindElevate = "elevate"
)

// StatusNoted is the status of an alert ABA noted quietly: a read by a program
// that looks legitimate, about which nothing was done. It's in the history,
// but no popup or phone alert went out and nothing waits for an answer.
// ("open" waits for one; "resolved" got one.)
const StatusNoted = "noted"

// Mine is a caught miner's login: what the popup and phone alert show.
type Mine struct {
	Pool   string `json:"pool,omitempty"`
	Wallet string `json:"wallet,omitempty"`
	Agent  string `json:"agent,omitempty"`
}

// Lines are the miner's details, one fact per line.
func (m *Mine) Lines() []string {
	if m == nil {
		return nil
	}
	var out []string
	if m.Wallet != "" {
		out = append(out, "Wallet it mines for: "+m.Wallet)
	}
	if m.Agent != "" {
		out = append(out, "Miner: "+m.Agent)
	}
	return out
}

type BaitHit struct {
	ID     string    `json:"id"`
	Name   string    `json:"name"`
	Path   string    `json:"path"`
	Access string    `json:"access"` // read | delete | write | swap | mine
	Time   time.Time `json:"time"`
}

type Process struct {
	PID         uint32            `json:"pid"`
	Image       string            `json:"image"`
	CommandLine string            `json:"commandLine,omitempty"`
	Dir         string            `json:"dir,omitempty"` // the folder it ran in, where the system shows that
	User        string            `json:"user,omitempty"`
	SHA256      string            `json:"sha256,omitempty"`
	Signature   provenance.Result `json:"signature"`
	// TooBig: its file was too big for its signature to be checked before
	// the alert (Signature may show it checked afterwards). Every run is
	// judged that way, so it can't be trusted for good: only let go once.
	TooBig      bool              `json:"tooBig,omitempty"`
	Parents     []procinfo.Parent `json:"parents,omitempty"`
	Connections []procinfo.Conn   `json:"connections,omitempty"`
	TreePIDs    []uint32          `json:"treePids,omitempty"`
	Exited      bool              `json:"exited,omitempty"`
	// Origin is where it was downloaded from, as the browser marked the file
	// (or the script it ran, or what started it). The program could have
	// written that mark itself: it's a lead, not proof.
	Origin *origin.Origin `json:"origin,omitempty"`
	// Hosted is what a Windows host program (rundll32, regsvr32, mshta, a
	// script host, PowerShell) was told to run: the DLL, script or code that
	// was really at work. Its own file is Windows' and says nothing.
	Hosted *Hosted `json:"hosted,omitempty"`
	// Modules are the add-ons (DLLs) loaded in it that aren't the system's
	// own (outside the Windows folder, and not signed by Microsoft), listed
	// while it was frozen: unsigned ones first, at most MaxModules.
	// ModulesMore counts the ones left out.
	Modules     []Module `json:"modules,omitempty"`
	ModulesMore int      `json:"modulesMore,omitempty"`
	// ModulesIncomplete: ABA couldn't finish listing what it had loaded
	// (it ran out of time, or there was too much): the list isn't all.
	ModulesIncomplete bool `json:"modulesIncomplete,omitempty"`
}

// MaxModules is how many loaded add-ons an alert lists.
const MaxModules = 20

// Hosted is the payload of a host program (see package hosted).
type Hosted struct {
	Kind  string `json:"kind"`            // one of the hosted.Kind* values: dll, cpl, script, file, code, url, com
	Path  string `json:"path,omitempty"`  // the file as Windows would find it, or the URL (kind url)
	Entry string `json:"entry,omitempty"` // the function rundll32 called ("Start", "#1")
	Via   string `json:"via,omitempty"`   // the Windows DLL that ran or opened it ("shell32.dll,Control_RunDLL")
	Code  string `json:"code,omitempty"`  // code written into its command line (kind code), shortened
	CLSID string `json:"clsid,omitempty"` // the COM object (kind com)
	// Remote: on another computer, or not a plain path on a drive: ABA
	// didn't look at it. Missing: not where Windows would look.
	Remote  bool `json:"remote,omitempty"`
	Missing bool `json:"missing,omitempty"`
	// Bait: it's one of ABA's baits (its ID, matched by file, not by name):
	// not read or checked.
	Bait string `json:"bait,omitempty"`
	// Skip says, in words, why ABA didn't look at the file though it's on
	// this computer ("it's reached through a link", "another program is
	// holding it"); "" when it did, or hasn't yet.
	Skip string `json:"skip,omitempty"`
	// LinkedBefore is a folder Windows searches before the one the file
	// was found in, that's a link ABA didn't follow: the file Windows ran
	// may be one there instead (LinkedBeforeWord).
	LinkedBefore string `json:"linkedBefore,omitempty"`
	// Unchecked: worked out from the command line only (the alert went out
	// before ABA looked for the file; it fills the rest in afterwards).
	Unchecked bool               `json:"unchecked,omitempty"`
	SHA256    string             `json:"sha256,omitempty"`
	Signature *provenance.Result `json:"signature,omitempty"` // nil: not checked
	Origin    *origin.Origin     `json:"origin,omitempty"`
	// Cwd and UserSID are what the program ran in and as, for looking for
	// the file once the alert is out (kept in memory only).
	Cwd     string `json:"-"`
	UserSID string `json:"-"`
}

// File reports whether h names a file on this computer that ABA looked at.
func (h *Hosted) File() bool {
	return h != nil && h.Path != "" && !h.Remote && !h.Missing && !h.Unchecked && h.Skip == "" && h.Bait == "" && h.Kind != "url" && h.Kind != "code"
}

// Module is one add-on (DLL) loaded in a caught program, named by Windows
// itself (the file mapped into its memory, not the program's own list).
type Module struct {
	Path      string            `json:"path"`
	Skip      string            `json:"skip,omitempty"` // why ABA didn't look at it (see Hosted.Skip)
	SHA256    string            `json:"sha256,omitempty"`
	Signature provenance.Result `json:"signature"`
}

type ActionResult struct {
	Action config.Action `json:"action"`
	OK     bool          `json:"ok"`
	Detail string        `json:"detail,omitempty"`
	Time   time.Time     `json:"time"`
}

type Alert struct {
	ID         string           `json:"id"`
	Time       time.Time        `json:"time"`
	Kind       string           `json:"kind"`
	Tier       config.Tier      `json:"tier"`
	Title      string           `json:"title"`
	Summary    string           `json:"summary,omitempty"`
	Learning   bool             `json:"learning,omitempty"`
	Test       bool             `json:"test,omitempty"`
	Baits      []BaitHit        `json:"baits,omitempty"`
	Process    *Process         `json:"process,omitempty"`
	Verdict    classify.Verdict `json:"verdict"`
	Actions    []ActionResult   `json:"actions,omitempty"`
	LatencyMS  int64            `json:"latencyMs,omitempty"`  // event logged -> first response
	DeliveryMS int64            `json:"deliveryMs,omitempty"` // event logged -> ABA received it
	Instant    bool             `json:"instant,omitempty"`    // caught the moment it opened the bait (instant freeze), not via the event log
	Status     string           `json:"status"`               // open | resolved
	Note       string           `json:"note,omitempty"`
	// Autopsy is what ABA found out about the caught program while it was
	// frozen: what real things it had opened, what it staged, where it was
	// sending. Filled in a moment after the alert went out (see package autopsy).
	Autopsy *Autopsy `json:"autopsy,omitempty"`
	// Mine is what a program caught by the miner trap asked for.
	Mine *Mine `json:"mine,omitempty"`
	// Undone: when the files it changed were restored (ransomware undo,
	// through the CLI).
	Undone time.Time `json:"undone,omitzero"`

	// Ticks are the steps of "Do these now" (the autopsy's steps, or the
	// checklist) the person ticked off, by StepKey. Only the CLI writes them
	// (`aba alerts done`), never the service (see Merge).
	Ticks []string `json:"ticks,omitempty"`
	// Takedowns are what happened when the person shut down an address it
	// was sending to (`aba ioc webhook-delete`), the latest try per address.
	// Only the CLI writes them.
	Takedowns []Takedown `json:"takedowns,omitempty"`
}

// Takedown is one try at shutting down an address a caught program sent to.
type Takedown struct {
	Kind  string    `json:"kind"`  // discord-webhook
	Value string    `json:"value"` // the address, as in Autopsy.Addresses
	State string    `json:"state"` // one of the Takedown* states
	Words string    `json:"words"` // what happened, in a sentence
	Time  time.Time `json:"time"`
	// RetryAt: rate-limited; the service it was asked of said to wait until then.
	RetryAt time.Time `json:"retryAt,omitzero"`
}

// Takedown states.
const (
	TakedownDeleted = "deleted"      // it's gone: deleted now
	TakedownGone    = "already-gone" // it was gone already (deleted by someone, or its token no longer works)
	TakedownFailed  = "failed"       // it couldn't be done (no answer, an error): it may still work
	TakedownLimited = "rate-limited" // asked to wait: try again after RetryAt
)

// Done reports whether the takedown is over for good (nothing to try again).
func (t Takedown) Done() bool { return t.State == TakedownDeleted || t.State == TakedownGone }

// TakedownOf is the latest takedown of address value (nil: never tried).
func (a *Alert) TakedownOf(value string) *Takedown {
	for i := range a.Takedowns {
		if a.Takedowns[i].Value == value {
			return &a.Takedowns[i]
		}
	}
	return nil
}

// SetTakedown records t as the latest takedown of its address.
func (a *Alert) SetTakedown(t Takedown) {
	for i := range a.Takedowns {
		if a.Takedowns[i].Value == t.Value {
			a.Takedowns[i] = t
			return
		}
	}
	a.Takedowns = append(a.Takedowns, t)
}

// StepKey identifies a step of "Do these now" by its words: a tick stays on
// the step it was given to, even when the list is made again (a report
// redone with "Look again") and steps come and go around it.
func StepKey(step string) string {
	h := sha256.Sum256([]byte(strings.TrimSpace(step)))
	return hex.EncodeToString(h[:6])
}

// Todo is the "Do these now" list the app shows: the finished autopsy's
// steps when it has any, else the checklist of a critical catch (urgent:
// the steps of a report that found something read, or that checklist).
func Todo(a *Alert) (steps []string, urgent bool) {
	if ap := a.Autopsy; ap != nil && !ap.Finished.IsZero() && len(ap.Steps) > 0 {
		return ap.Steps, ap.Answer == AnswerRead
	}
	if a.Tier != config.TierCritical || a.Test || a.Process == nil {
		return nil, false
	}
	return Checklist(a), true
}

// Ticked reports whether the step with key k is ticked off.
func (a *Alert) Ticked(k string) bool {
	for _, t := range a.Ticks {
		if t == k {
			return true
		}
	}
	return false
}

// SetTick ticks the step with key k off (on) or not.
func (a *Alert) SetTick(k string, on bool) {
	out := a.Ticks[:0:0]
	for _, t := range a.Ticks {
		if t != k {
			out = append(out, t)
		}
	}
	if on {
		out = append(out, k)
	}
	a.Ticks = out
}

// The three answers an autopsy gives to "did it take my real data?".
const (
	AnswerRead    = "read"        // it opened real things: here they are, act now
	AnswerNoSign  = "no-sign"     // no sign it did, over everything ABA was watching
	AnswerUnknown = "cannot-tell" // ABA can't tell, and says why
)

// The three answers to "did anything leave this PC before it was frozen?",
// from ABA's network record.
const (
	SentNothing = "nothing"     // the record proves nothing it ran sent anything once it had your data
	SentSome    = "sent"        // it (or something it started) connected out after opening your data
	SentUnknown = "cannot-tell" // ABA can't tell, and says why
)

// Autopsy is what ABA found out about a caught program while it was frozen.
// Everything in it is something ABA saw; where it couldn't see, it says so.
type Autopsy struct {
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished,omitempty"`

	Answer   string   `json:"answer"`
	Headline string   `json:"headline"`
	Summary  []string `json:"summary,omitempty"` // a few lines that explain the answer
	Steps    []string `json:"steps,omitempty"`   // what to do about what it read (or may have)
	Unsure   []string `json:"unsure,omitempty"`  // why ABA can't tell, when it can't
	Leads    []string `json:"leads,omitempty"`   // things that point to a theft without proving it
	// Sent answers whether anything left this PC before the freeze (one of
	// the Sent* constants; "" when it wasn't looked at), SentWhy why ABA
	// can't tell when it can't, and Sends what the network record saw it
	// send.
	Sent    string    `json:"sent,omitempty"`
	SentWhy []string  `json:"sentWhy,omitempty"`
	Sends   []NetSend `json:"sends,omitempty"`

	ProcessStart time.Time    `json:"processStart,omitempty"` // when the first of its processes started
	BaitAt       time.Time    `json:"baitAt,omitempty"`
	Reads        []StoreRead  `json:"reads,omitempty"`
	Watched      []StoreWatch `json:"watched,omitempty"`
	OpenFiles    []FileSeen   `json:"openFiles,omitempty"`
	Staged       []Staged     `json:"staged,omitempty"`
	StagedWhere  []string     `json:"stagedWhere,omitempty"` // the folders looked through for staged files
	// Unpacked are folders of the program's own code that appeared while it
	// ran (a self-unpacking program's libraries): counted, not listed.
	Unpacked []Unpacked `json:"unpacked,omitempty"`
	// Left is what it left behind that will start it again (a copy of itself
	// in a startup folder…), in words.
	Left      []string  `json:"left,omitempty"`
	Addresses []Address `json:"addresses,omitempty"`

	MemoryScanned  int64    `json:"memoryScanned,omitempty"` // bytes of its memory looked through
	AttackerWallet string   `json:"attackerWallet,omitempty"`
	WalletNote     string   `json:"walletNote,omitempty"`  // what the wallet is ("" means a clipper's swapped-in one)
	Evidence       string   `json:"evidence,omitempty"`    // the folder the evidence was saved to
	MemoryImage    bool     `json:"memoryImage,omitempty"` // the evidence includes a copy of its memory
	Notes          []string `json:"notes,omitempty"`       // what couldn't be looked at, and why
	// Clients are Discord apps it changed to go on stealing (see package
	// clientfix), and what ABA did about each.
	Clients []ClientFix `json:"clients,omitempty"`
}

// StoreRead is a real store's file the program opened, for certain.
type StoreRead struct {
	Store string    `json:"store"`
	Name  string    `json:"name"` // "your Chrome"
	Kind  string    `json:"kind"`
	Path  string    `json:"path"`
	At    time.Time `json:"at"`
	Count int       `json:"count,omitempty"`
	PID   uint32    `json:"pid,omitempty"`
	Image string    `json:"image,omitempty"`
	How   string    `json:"how"` // how ABA knows: "the flight recorder saw it open it", "it has it open"
}

// NetSend is what one of the program's processes sent to one address.
type NetSend struct {
	PID   uint32    `json:"pid"`
	Image string    `json:"image,omitempty"`
	Via   string    `json:"via,omitempty"` // "started by pid 812": a program it started
	To    string    `json:"to"`            // address:port; "" for more addresses than ABA keeps apart
	Name  string    `json:"name,omitempty"`
	LAN   bool      `json:"lan,omitempty"` // on the local network
	UDP   bool      `json:"udp,omitempty"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
	Bytes int64     `json:"bytes"`
	Conns int       `json:"conns,omitempty"`
	// After: some of it was sent after it opened your data (or, when ABA
	// doesn't know when that was, while it ran), roughly BytesAfter bytes.
	After      bool  `json:"after"`
	BytesAfter int64 `json:"bytesAfter,omitempty"`
	// Since: it was already sending (from Since) when it opened your data,
	// and went on; First is then when it opened your data. The record can't
	// part the bytes of one burst, so Bytes covers the whole of it.
	Since time.Time `json:"since,omitempty"`
}

// StoreWatch is how well one real store was watched while the program ran.
type StoreWatch struct {
	Store   string    `json:"store"`
	Name    string    `json:"name"`
	Kind    string    `json:"kind,omitempty"`
	Watched bool      `json:"watched"`
	Absent  bool      `json:"absent,omitempty"`
	Since   time.Time `json:"since,omitempty"`
	Why     string    `json:"why,omitempty"`
}

// FileSeen is a file the program has open.
type FileSeen struct {
	Path string `json:"path"`
	PID  uint32 `json:"pid"`
	What string `json:"what,omitempty"` // "a bait", "your real Chrome's file"
}

// Staged is a file that appeared while the program ran, where stealers put
// what they collect.
type Staged struct {
	Path     string         `json:"path"`
	Size     int64          `json:"size"`
	Appeared time.Time      `json:"appeared"`
	HeldOpen bool           `json:"heldOpen,omitempty"` // the program has it open: certainly its
	What     string         `json:"what,omitempty"`
	Archive  string         `json:"archive,omitempty"` // zip, tar…
	Entries  []ArchiveEntry `json:"entries,omitempty"`
	More     int            `json:"more,omitempty"`  // entries not listed
	Saved    string         `json:"saved,omitempty"` // its copy in the evidence folder
}

// Unpacked is a folder of a program's own code that appeared while it ran.
type Unpacked struct {
	Dir   string `json:"dir"`
	Files int    `json:"files"`
	Size  int64  `json:"size"`
}

// ArchiveEntry is one file inside a staged archive.
type ArchiveEntry struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	What string `json:"what,omitempty"`
}

// Address is somewhere the program may have been sending to.
type Address struct {
	Kind  string `json:"kind"` // telegram-bot, discord-webhook, url, connection
	Value string `json:"value"`
	Where string `json:"where"` // memory, file, memory+file, connection
}

// NewID returns a sortable, unique alert ID.
func NewID(t time.Time) string {
	b := make([]byte, 2)
	rand.Read(b)
	return t.Format("20060102-150405") + "-" + hex.EncodeToString(b)
}

func (a *Alert) Did(act config.Action) bool {
	for _, r := range a.Actions {
		if r.Action == act && r.OK {
			return true
		}
	}
	return false
}

func (a *Alert) AddAction(act config.Action, err error, detail string) {
	r := ActionResult{Action: act, OK: err == nil, Detail: detail, Time: time.Now()}
	if err != nil {
		r.Detail = strings.TrimSpace(detail + " " + err.Error())
	}
	a.Actions = append(a.Actions, r)
}

// ExeName is the reader's file name, or a placeholder. An alert without a
// process is one ABA raises itself (a decoy retired, a bait put back).
func (a *Alert) ExeName() string {
	if a.Process == nil {
		return "ABA"
	}
	if a.Process.Image == "" {
		if a.Process != nil && a.Process.PID == 4 {
			return "System (kernel / network share)"
		}
		return "unknown process"
	}
	return procinfo.BaseName(a.Process.Image)
}

// BrowserName is what people call the browser whose executable is image
// ("Chrome" for chrome.exe), or else the executable's name. image may be a
// Windows path on any system (an alert shown elsewhere, a test), so both
// separators count: no browser's file name has either.
func BrowserName(image string) string {
	base := image
	if i := strings.LastIndexAny(base, `\/`); i >= 0 {
		base = base[i+1:]
	}
	switch strings.TrimSuffix(strings.ToLower(base), ".exe") {
	case "chrome", "google-chrome", "google chrome":
		return "Chrome"
	case "msedge", "microsoft-edge", "microsoft edge":
		return "Edge"
	case "brave", "brave-browser", "brave browser":
		return "Brave"
	case "firefox", "firefox-bin", "firefox-esr":
		return "Firefox"
	}
	return base
}

func file(id string) string { return filepath.Join(paths.AlertsDir(), id+".json") }

// SaveFromService is how the service saves an alert, every time, including
// again later (an autopsy finished, more of what the program did): it keeps
// what was written to the alert's file meanwhile by you, through the CLI
// (`aba resume`, `kill`, `release`, `trust`, a popup's answer). See Merge.
func SaveFromService(a *Alert) error {
	// Read, merge and write under the alerts lock: the CLI's Update can't
	// land in between and be written over. (Saved even without the lock:
	// the alert matters more.)
	if unlock, err := config.LockAlerts(); err == nil {
		defer unlock()
	}
	if b, err := os.ReadFile(file(a.ID)); err == nil {
		var disk Alert
		if json.Unmarshal(b, &disk) == nil {
			return Save(Merge(&disk, a))
		}
	}
	return Save(a)
}

// Merge is the service's copy of an alert (svc) saved over the one on disk:
// the service's copy, plus what the CLI wrote to the file meanwhile. The
// service adds to an alert (what it found, did and saw), the CLI resolves it.
// So:
//   - a resolution on disk (status "resolved" and its note) stays, and so
//     does a note on disk the service's copy doesn't have;
//   - the actions are both lists together (the CLI adds "killed by you");
//   - the bait hits are both lists together;
//   - an autopsy only on disk stays, and the evidence folder the CLI saved
//     (see respond.Preserve) is kept in the service's autopsy;
//   - the ticks and takedowns are the file's (only the CLI writes them),
//     and so is the time its files were restored (undone);
//
// and everything else is the service's.
func Merge(disk, svc *Alert) *Alert {
	if disk == nil {
		return svc
	}
	out := *svc
	if disk.Status == "resolved" && out.Status != "resolved" {
		out.Status, out.Note = disk.Status, disk.Note
	}
	if out.Note == "" {
		out.Note = disk.Note // (what the CLI said while leaving it open: a kill that left the browser cut off)
	}
	if out.Undone.IsZero() {
		out.Undone = disk.Undone
	}
	out.Actions = append([]ActionResult(nil), svc.Actions...)
	for _, d := range disk.Actions {
		seen := false
		for _, s := range svc.Actions {
			seen = seen || (s.Action == d.Action && s.OK == d.OK && s.Detail == d.Detail && s.Time.Equal(d.Time))
		}
		if !seen {
			out.Actions = append(out.Actions, d)
		}
	}
	out.Baits = append([]BaitHit(nil), svc.Baits...)
	for _, d := range disk.Baits {
		seen := false
		for _, s := range svc.Baits {
			seen = seen || (strings.EqualFold(s.Path, d.Path) && s.Access == d.Access)
		}
		if !seen {
			out.Baits = append(out.Baits, d)
		}
	}
	// The person's ticks and takedowns are the CLI's alone: the file's.
	out.Ticks, out.Takedowns = disk.Ticks, disk.Takedowns
	switch {
	case out.Autopsy == nil:
		out.Autopsy = disk.Autopsy
	case disk.Autopsy != nil && out.Autopsy.Evidence == "" && disk.Autopsy.Evidence != "":
		ap := *out.Autopsy
		ap.Evidence, ap.MemoryImage = disk.Autopsy.Evidence, disk.Autopsy.MemoryImage
		out.Autopsy = &ap
	}
	return &out
}

// Save writes the alert (admin only).
func Save(a *Alert) error {
	if err := os.MkdirAll(paths.AlertsDir(), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	tmp := file(a.ID) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, file(a.ID))
}

// Load reads an alert by full ID or unique prefix/suffix.
func Load(id string) (*Alert, error) {
	b, err := os.ReadFile(file(id))
	if errors.Is(err, os.ErrNotExist) {
		all, _ := ids()
		var matches []string
		for _, x := range all {
			if strings.HasPrefix(x, id) || strings.HasSuffix(x, id) {
				matches = append(matches, x)
			}
		}
		switch len(matches) {
		case 0:
			return nil, fmt.Errorf("no alert %q", id)
		case 1:
			b, err = os.ReadFile(file(matches[0]))
		default:
			return nil, fmt.Errorf("%q matches %d alerts; be more specific", id, len(matches))
		}
	}
	if err != nil {
		return nil, err
	}
	a := &Alert{}
	return a, json.Unmarshal(b, a)
}

func ids() ([]string, error) {
	entries, err := os.ReadDir(paths.AlertsDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if n := e.Name(); strings.HasSuffix(n, ".json") {
			out = append(out, strings.TrimSuffix(n, ".json"))
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(out)))
	return out, nil
}

// List returns up to limit alerts, newest first (limit <= 0: all).
func List(limit int) ([]*Alert, error) {
	all, err := ids()
	if err != nil {
		return nil, err
	}
	var out []*Alert
	for _, id := range all {
		if limit > 0 && len(out) >= limit {
			break
		}
		if a, err := Load(id); err == nil {
			out = append(out, a)
		}
	}
	return out, nil
}

// Window is how many of the newest alerts the app's screens read, and the
// counts in the status file anyone may read (the locked view) look at: the
// same ones, so the two say the same. History's twelve weeks, many times over.
const Window = 500

// Counts returns how many alerts there are, and how many of the newest
// (Window) are still open.
func Counts() (total, open int) {
	total, open, _, _ = CountsIn(nil)
	return total, open
}

// CountsIn is Counts, how many of those open alerts wait for an answer
// (see Answers), and how many have their program cut off in st now (see
// CutOff); both 0 when st is nil.
func CountsIn(st *config.State) (total, open, waiting, cutOff int) {
	total, open, waiting, cutOff, _ = Summary(st)
	return total, open, waiting, cutOff
}

// Summary is CountsIn and the newest alert that wasn't only noted (see
// Latest), from one read of the alerts.
func Summary(st *config.State) (total, open, waiting, cutOff int, latest *Alert) {
	all, _ := ids()
	list, _ := List(Window)
	open, waiting, cutOff = CountsOf(list, st)
	return len(all), open, waiting, cutOff, Latest(list)
}

// CountsOf is CountsIn's counts of the alerts in list.
func CountsOf(list []*Alert, st *config.State) (open, waiting, cutOff int) {
	for _, a := range list {
		if a.Status != "open" {
			continue
		}
		open++
		if st != nil && CutOff(a, st) {
			cutOff++
		}
		if st != nil && len(Answers(a, st)) > 0 {
			waiting++
		}
	}
	return open, waiting, cutOff
}

// Latest is the newest alert in list (newest first, as List gives them)
// that wasn't only noted: a catch, a warning or ABA's safe test, what the
// person was told about. nil: none.
func Latest(list []*Alert) *Alert {
	for _, a := range list {
		if a != nil && a.Status != StatusNoted {
			return a
		}
	}
	return nil
}

// Answers are the answers alert a waits for, in order (the popup's and the
// app's buttons): "kill", "resume", "trust", "release". None: it waits for
// nothing (answered, a test, or nothing of it is held any more).
func Answers(a *Alert, st *config.State) []string {
	out := []string{}
	if a.Status != "open" || a.Test || a.Process == nil {
		return out
	}
	held := st.IsFrozen(a.ID)
	for _, b := range st.Blocked {
		held = held || b.AlertID == a.ID
	}
	isolated := st.Isolation != nil && st.Isolation.AlertID == a.ID
	switch {
	case a.Verdict.KeepRunning:
		// The browser itself is never killed; the program that put its
		// code in it, frozen, can be (see InjectorNames).
		if st.IsFrozen(a.ID) {
			out = append(out, "kill")
		}
		if held {
			out = append(out, "resume")
		}
	case a.Verdict.Host, a.Kind == KindMiner, a.Kind == KindPassword, a.Kind == KindElevate:
		// (Never "trust": what's caught is the system's own osascript or
		// dscl, doing what a stealer told it to; going around the admin
		// prompt is never trusted from an alert.)
		if held {
			out = append(out, "kill", "resume")
		}
	case a.Kind == KindRead || a.Kind == KindClipper || a.Kind == KindWrite || a.Kind == KindDelete || a.Kind == KindDefender:
		if a.Process == nil || a.Process.Image == "" {
			break
		}
		if held {
			out = append(out, "kill", "resume")
		}
		out = append(out, "trust")
	}
	if isolated {
		out = append(out, "release")
	}
	return out
}

// CutOff reports whether a is waiting for an answer while its program's
// internet is cut (it isn't frozen, but it's held: "Something is frozen").
// The app's Home and its locked view both decide by this, so they agree. A
// test is never waiting; a program you killed stays cut off for good, but
// its alert is answered.
func CutOff(a *Alert, st *config.State) bool {
	return a.Status == "open" && !a.Test && a.Process != nil && a.Process.Image != "" && st.IsBlocked(a.Process.Image)
}

// Update loads, modifies and saves an alert, under the alerts lock (see
// SaveFromService).
func Update(id string, fn func(*Alert)) (*Alert, error) {
	unlock, err := config.LockAlerts()
	if err != nil {
		return nil, err
	}
	defer unlock()
	a, err := Load(id)
	if err != nil {
		return nil, err
	}
	fn(a)
	return a, Save(a)
}

// Checklist is what to do after a critical detection.
func Checklist(a *Alert) []string {
	var steps []string
	if a.Kind == KindDefender {
		// It hid from Defender or opened the browser's passwords to other
		// programs: what it came for is usually a stealer's job.
		steps = []string{
			"Kill it unless you know exactly what it is (Yes in the alert, or `aba kill` with the alert's number).",
			"Open Windows Security > Virus & threat protection > Manage settings: check that real-time protection is on and that Exclusions lists nothing you don't recognise. ABA put back what it saw changed; look anyway.",
			"Run a full Microsoft Defender scan, and an offline scan (Windows Security > Scan options > Microsoft Defender Offline scan): what the program hid may still be on this " + platform.PC + ".",
			"From another device (your phone), change your passwords: email first, then banking and anything saved in this " + platform.PC + "'s browsers. Then use 'Sign out of all devices' where you can.",
			platform.CleanupStep,
		}
	} else if a.Kind == KindMiner {
		// A miner costs you electricity and speed, not data; but what
		// brought it often brought a stealer too, and it comes back by
		// itself if what starts it stays.
		steps = []string{
			"If you didn't start a miner yourself: kill it (Yes in the alert, or `aba kill` with the alert's number).",
			"Miners come back by themselves. Look in Task Scheduler and in Settings > Apps > Startup for anything you don't recognise, and in the alert for where the program came from.",
			"What brings a miner (a cracked game, a cheat, a \"free\" tool) often brings a stealer too. From another device, change your important passwords, email first.",
			"You can report the wallet in the alert to the mining pool it wanted: pools block wallets that malware mines for.",
			platform.CleanupStep,
		}
	} else if a.Kind == KindElevate {
		// Going around the prompt is the step before the damage: what
		// ran as administrator can switch protection off and make itself
		// start again.
		steps = []string{
			"Kill the program (Yes in the alert, or `aba kill` with the alert's number) if it's still frozen.",
			"Something that tries to get administrator rights without asking you usually came with a download (a crack, a cheat, a \"free\" tool): think back to what you ran just before, and delete it.",
			"It may have made itself start again: look in Task Scheduler and in Settings > Apps > Startup for anything you don't recognise.",
			"Check that Windows Security is still on (real-time protection, no exclusions you didn't add).",
			"From another device, change your important passwords, email first, if anything ran as administrator before ABA stopped it.",
			platform.CleanupStep,
		}
	} else if a.Kind == KindPassword {
		// What it was after is the login password, and with it the
		// keychain: the passwords saved on this Mac.
		steps = []string{
			"If a window asking for your password is still on the screen, don't type in it: it's the stealer's. Kill the program (Yes in the alert, or `aba kill` with the alert's number) and the window goes with it.",
			"If you typed your password into a window like that before ABA caught it: from another device, change your Mac's login password first, then your Apple Account and email passwords. Your keychain and your browsers' saved passwords may have been read: change those that matter, and log out everywhere.",
			"Crypto: if a wallet app is on this Mac, move funds to a NEW wallet created on a clean device.",
			"Think back to what you ran just before (a download, a disk image, a command you pasted into Terminal from a web page): that's where it came from. Delete it.",
			platform.CleanupStep,
		}
	} else if a.Kind == KindClipper {
		// A clipper changes what you paste; it doesn't need to read files.
		// What it costs you is a payment sent to the wrong wallet.
		steps = []string{
			"Don't send crypto from this " + platform.PC + " until it's cleaned. Anywhere you must paste an address, compare every character with the real one on another device.",
			"From another device, check your recent crypto transfers. One sent to an address you don't recognise went to the attacker: contact the exchange's or wallet's support right away.",
			"Clippers often come with a stealer. From another device (your phone), change your passwords, email first, and move crypto to a NEW wallet created on a clean device.",
			platform.CleanupStep,
		}
	} else {
		steps = []string{
			"Keep this " + platform.PC + " offline. Don't log in to anything from it until it's cleaned.",
			"From another device (your phone), change your passwords: email first (it resets everything else), then banking, then anything saved in this " + platform.PC + "'s browsers.",
			"Log out everywhere: stolen browser cookies keep sessions alive after a password change. Use 'Sign out of all devices' for Google, Microsoft, Discord, Steam, Telegram (Settings > Devices > Terminate all), social media.",
			"Crypto: move funds to a NEW wallet created on a clean device. Treat every seed phrase this " + platform.PC + " has ever seen as burned.",
			"Turn on 2FA with an authenticator app (not SMS) for important accounts.",
			platform.CleanupStep,
		}
	}
	switch p := a.Process; {
	case p != nil && p.Hosted.File() && p.Hosted.SHA256 != "":
		// A host program's own file is Windows': what it ran is the one to look up.
		n := p.Hosted.Noun()
		if n != "DLL" {
			n = strings.ToLower(n)
		}
		steps = append(steps, "Look the "+n+" it ran up on VirusTotal from another device: https://www.virustotal.com/gui/file/"+p.Hosted.SHA256)
	case p != nil && p.SHA256 != "":
		steps = append(steps, "Look the file up on VirusTotal from another device: https://www.virustotal.com/gui/file/"+p.SHA256)
	}
	return steps
}

// ShortID is the last part of an alert's ID: what commands about it are
// typed with (Load finds the alert from it).
func ShortID(id string) string {
	if i := strings.LastIndex(id, "-"); i > 0 {
		return id[i+1:]
	}
	return id
}

// NextSteps are the commands that answer an alert that's still open, each
// with what it does, in the order they're offered: the same list the
// terminal (`aba alerts show`) and the full report page show. None for an
// alert that's answered, a test, or one that isn't about a program reading.
func NextSteps(a *Alert) [][2]string {
	if a.Status == "resolved" || a.Process == nil || a.Test || a.Kind != KindRead {
		return nil
	}
	id := ShortID(a.ID)
	held := a.Did(config.ActionFreeze) || a.Did(config.ActionBlockProgram)
	var rows [][2]string
	switch {
	case a.Verdict.KeepRunning:
		// The browser you're using: never killed, and never trusted for a
		// fake profile. The program that put its code in it can be killed.
		b := BrowserName(a.ExeName())
		inj := InjectorNames(a)
		if len(inj) > 0 && !a.Did(config.ActionKill) {
			rows = append(rows, [2]string{"aba kill " + id, "end " + strings.Join(inj, ", ") + ", the program that put its code into " + b + " (" + b + " keeps running, still cut off)"})
		}
		switch {
		case len(inj) > 0 && !a.Did(config.ActionKill):
			rows = append(rows, [2]string{"aba resume " + id, "not sure: let " + strings.Join(inj, ", ") + " run again and give " + b + " its internet back (nothing gets trusted)"})
		case a.Did(config.ActionBlockProgram):
			rows = append(rows, [2]string{"aba resume " + id, "give " + b + " its internet back (nothing gets trusted)"})
		}
	case a.Verdict.Host:
		if held {
			rows = append(rows, [2]string{"aba kill " + id, "end that browser and what started it"},
				[2]string{"aba resume " + id, "not sure: let them run again, without trusting them"})
		}
	default:
		if held {
			rows = append(rows, [2]string{"aba kill " + id, "it's malware: end it (it stays cut off)"})
		}
		rows = append(rows, [2]string{"aba trust " + id, "it's yours: undo everything and stop alerting about it"})
		if held {
			rows = append(rows, [2]string{"aba resume " + id, "not sure: let it run again, without trusting it"})
		}
	}
	if a.Did(config.ActionIsolate) {
		rows = append(rows, [2]string{"aba release", "reconnect the " + platform.PC + " when it's safe"})
	}
	return rows
}

// InjectorNames are the programs ABA froze for having their hands in the
// browser you're using (a KeepRunning alert): "ghost.exe (pid 900)".
func InjectorNames(a *Alert) []string {
	for _, x := range a.Actions {
		if x.Action != config.ActionFreeze || !x.OK {
			continue
		}
		if rest, ok := strings.CutPrefix(x.Detail, config.InjectorFrozen); ok {
			rest, _, _ = strings.Cut(rest, "; ")
			return strings.Split(rest, ", ")
		}
	}
	return nil
}

// OtherAccess are the programs named in a browser-you're-using alert as
// also having access to the browser, left alone as usually normal
// ("Discord.exe (pid 3000)"): see the engine's injector search.
func OtherAccess(a *Alert) []string {
	var out []string
	prefix := "also has access to this " + BrowserName(a.ExeName()) + ": "
	for _, r := range a.Verdict.Reasons {
		if rest, ok := strings.CutPrefix(r, prefix); ok {
			name, _, _ := strings.Cut(strings.TrimSuffix(rest, " (usually normal: left alone)"), ", ")
			out = append(out, name) // its name and pid: the rest is English, for the reasons list
		}
	}
	return out
}

// InjectorStarters are the programs ABA froze with a copy of the browser for
// starting it, in a browser-you're-using alert ("hijacktest.exe (pid 900)").
func InjectorStarters(a *Alert) []string {
	for _, x := range a.Actions {
		if x.Action != config.ActionFreeze || !x.OK || !strings.HasPrefix(x.Detail, config.InjectorFrozen) {
			continue
		}
		for _, part := range strings.Split(x.Detail, "; ") {
			if rest, ok := strings.CutPrefix(part, config.InjectorStarters); ok {
				return strings.Split(rest, ", ")
			}
		}
	}
	return nil
}
