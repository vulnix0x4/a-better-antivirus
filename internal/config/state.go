package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// State is runtime state owned by the service, also updated by the elevated
// CLI (release/kill/resume). Always modify it through UpdateState.
type State struct {
	Baits         map[string]*BaitState `json:"baits"`
	AuditOriginal *uint32               `json:"auditOriginal,omitempty"` // File System audit flags before install
	// RegistryAuditOriginal: the Registry audit flags before the Defender
	// watch turned success auditing on (Windows), for uninstall.
	RegistryAuditOriginal *uint32          `json:"registryAuditOriginal,omitempty"`
	Bookmark              string           `json:"bookmark,omitempty"` // event log position
	Isolation             *Isolation       `json:"isolation,omitempty"`
	Blocked               []BlockedProgram `json:"blocked,omitempty"`
	Frozen                []FrozenProcess  `json:"frozen,omitempty"`
	// Pending: processes frozen while ABA still decides about them (a long
	// signature check), no alert yet. A service that stops meanwhile lets
	// them go when it starts again (no verdict, nothing to hold them for).
	Pending          []FrozenProcess     `json:"pending,omitempty"`
	DisabledAdapters []string            `json:"disabledAdapters,omitempty"`
	DialCache        map[string][]string `json:"dialCache,omitempty"` // host -> IPs, for alerts while isolated
	Heartbeat        time.Time           `json:"heartbeat"`
	ServiceVersion   string              `json:"serviceVersion,omitempty"`
	Health           []HealthItem        `json:"health,omitempty"`
	Persona          map[string]string   `json:"persona,omitempty"` // fake identity shared by all baits
	Update           *UpdateStatus       `json:"update,omitempty"`
	LearningNotice   time.Time           `json:"learningNotice,omitempty"` // LearningUntil we already announced the end of
	// RecorderDirs are the folders ABA put a flight recorder audit rule on
	// (Windows only), so that it can take them off again whatever happens to
	// the list of stores.
	RecorderDirs []string `json:"recorderDirs,omitempty"`
	// ClientDirs are the Discord modules folders ABA put its audit rule on
	// (Windows; see service/clients_windows.go), with whose they are, so
	// uninstalling takes it off whatever happened to the settings.
	ClientDirs []ClientDir `json:"clientRules,omitempty"`
	// BaitOwners are the people ABA has planted baits for (by SID, see
	// BaitState.Owner), with their folders as they were then: whatever
	// happens to the settings, every bait on record can still be put right
	// or taken away through its own person's folders (see OwnerOf).
	BaitOwners map[string]UserInfo `json:"baitOwners,omitempty"`
	// FormerFileIDs are baits that were moved away (Windows file ID -> the
	// bait's path): the moved file is still the bait as far as reading it
	// goes, wherever it is now (the Recycle Bin, another folder), so reading
	// it later is caught like reading the bait. Capped (see KeepFormerID).
	FormerFileIDs map[string]string `json:"formerFileIds,omitempty"`
	// Protected is whom this install protects (a SID; a user ID on Linux and
	// macOS), set by setup: on a first install and when protection is moved
	// to someone else on purpose. Empty on installs from before it was kept
	// (see install.Person).
	Protected string `json:"protected,omitempty"`
	// AppNews is the one notification after an update brought the desktop
	// app to a PC that didn't have it: AppNewsOwed (since AppNewsSince)
	// until the service has shown it (AppNewsSent), or it's no longer worth
	// showing (AppNewsDropped: an install was run by hand, the app was left
	// out, or it couldn't run for two weeks).
	AppNews      string    `json:"appNews,omitempty"`
	AppNewsSince time.Time `json:"appNewsSince,omitempty"`
	// AppRefreshed is the version the service last refreshed ABA's entries
	// for (Installed apps, Start menu, the notifications' name): an update
	// by hand from v0.10.x ran the old version's code, which knew none of
	// the new ones.
	AppRefreshed string `json:"appRefreshed,omitempty"`
	// WhatsNewBase: a first install of this version couldn't write the
	// "What's new" list (whatsnew.MarkFresh); the service tries again.
	WhatsNewBase string `json:"whatsNewBase,omitempty"`
	// Weekly is what the service keeps about the weekly phone summary
	// (package weekly).
	Weekly WeeklyState `json:"weekly,omitzero"`
	// Undo is ransomware undo's record (docs/ransomware-undo.md): the copies
	// ABA made (only those are ever deleted), what it changed in Windows'
	// shadow storage limits, and the copies held for a catch.
	Undo *UndoState `json:"undo,omitempty"`
	// Waiting are the baits macOS or Windows didn't let ABA plant yet, by ID
	// (macOS's privacy protection refused their folder; Windows' Controlled
	// folder access refused their file, or their Documents folder isn't
	// there: see baits.Refused). They aren't baits yet, so nothing counts
	// them as planted or watched; the service plants them by itself once it
	// may (see baits.PlantWaiting).
	Waiting map[string]*WaitingBait `json:"waiting,omitempty"`
}

// WaitingBait is a bait macOS or Windows refused to let ABA plant
// (State.Waiting).
type WaitingBait struct {
	Name  string    `json:"name"`
	Owner string    `json:"owner,omitempty"` // whose folders it goes in (a user ID)
	Since time.Time `json:"since"`
	Tried time.Time `json:"tried"` // the last time ABA tried
	Why   string    `json:"why,omitempty"`
}

// UndoState is what ransomware undo keeps (see package undo).
type UndoState struct {
	Copies []UndoCopy `json:"copies,omitempty"`
	// Storage: Windows' shadow storage limits ABA set, with what they were.
	Storage []UndoStorage `json:"storage,omitempty"`
	// LastTry, LastError: the last time a copy was due, and why it failed
	// ("" if it worked or was skipped for a reason in LastSkip).
	LastTry   time.Time `json:"lastTry,omitzero"`
	LastError string    `json:"lastError,omitempty"`
	LastSkip  string    `json:"lastSkip,omitempty"`
	// LastCatchCopy: the last copy taken because of a catch (at most one an hour).
	LastCatchCopy time.Time `json:"lastCatchCopy,omitzero"`
	// Vanished: ABA's copies that disappeared without ABA (already told).
	Vanished []UndoCopy `json:"vanished,omitempty"`
	// Disks: each disk's room as the service last saw it.
	Disks []UndoDisk `json:"disks,omitempty"`
	// WasOn: undo was on when the service last looked (it tells you when
	// it goes off).
	WasOn bool `json:"wasOn,omitempty"`
	// Baselines: what everyone else's copies (System Restore's) held on
	// each disk when ABA had none there: ABA's cap counts only what's above.
	Baselines map[string]int64 `json:"baselines,omitempty"`
}

// UndoDisk is a disk's room, and its copies' share of it (Used, Max: Windows'
// shadow storage; Max -1 unlimited, 0 none; Known false elsewhere).
type UndoDisk struct {
	Volume string    `json:"volume"`
	Total  int64     `json:"total"`
	Free   int64     `json:"free"`
	Known  bool      `json:"known,omitempty"`
	Used   int64     `json:"used,omitempty"`
	Max    int64     `json:"max,omitempty"`
	At     time.Time `json:"at"`
}

// UndoCopy is one copy ABA made.
type UndoCopy struct {
	ID      string    `json:"id"`               // Windows: the shadow copy's GUID; macOS: the snapshot's date
	Volume  string    `json:"volume"`           // Windows: \\?\Volume{...}\; macOS: /
	Device  string    `json:"device,omitempty"` // Windows: the shadow copy's device
	Created time.Time `json:"created"`
	// Held: kept beyond the keep setting until then, for a ransomware catch
	// (HeldFor) whose files it can bring back.
	Held    time.Time `json:"held,omitzero"`
	HeldFor []string  `json:"heldFor,omitempty"`
}

// UndoStorage is a Windows shadow storage limit ABA changed.
type UndoStorage struct {
	Volume string `json:"volume"`
	// Before: the maximum it had (-1 unlimited); Created: there was no shadow
	// storage on that volume before ABA's first copy.
	Before  int64 `json:"before"`
	Created bool  `json:"created,omitempty"`
	Set     int64 `json:"set"` // what ABA set it to (or found, if it left it alone)
	// Theirs: someone changed it since ABA set it (or saw it): ABA leaves
	// it alone from then on, and doesn't put it back.
	Theirs bool `json:"theirs,omitempty"`
}

// WeeklyState: when the weekly phone summary last went out, and was tried.
type WeeklyState struct {
	Sent  time.Time `json:"sent,omitzero"`
	Tried time.Time `json:"tried,omitzero"`
	Tries int       `json:"tries,omitempty"`
}

// State.AppNews.
const (
	AppNewsOwed    = "owed"
	AppNewsSent    = "sent"
	AppNewsDropped = "dropped"
)

// UpdateStatus records what the auto-updater last did.
type UpdateStatus struct {
	LastCheck  time.Time `json:"lastCheck,omitempty"`
	Latest     string    `json:"latest,omitempty"`     // newest release seen
	LastResult string    `json:"lastResult,omitempty"` // human-readable outcome of the last check/apply
	UpdatedAt  time.Time `json:"updatedAt,omitempty"`
	UpdatedTo  string    `json:"updatedTo,omitempty"`
}

type BaitState struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Kind        string     `json:"kind"` // "file" | "decoy" | "canary"
	Files       []BaitFile `json:"files"`
	CreatedDirs []string   `json:"createdDirs,omitempty"` // dirs ABA created (removed on uninstall/retire)
	Status      string     `json:"status"`                // ok | missing | retired | error
	StatusNote  string     `json:"statusNote,omitempty"`
	RetiredAt   time.Time  `json:"retiredAt,omitempty"`
	CreatedAt   time.Time  `json:"createdAt"`
	LastCheck   time.Time  `json:"lastCheck,omitempty"`
	// Owner is the person whose folders the bait is in (their SID; a user ID
	// on Linux and macOS). Empty on baits planted before it was recorded:
	// see OwnerOf.
	Owner string `json:"owner,omitempty"`
}

// OwnerOf is the person bait bs belongs to, to work on its files as: cur
// (the protected person) when it's theirs or isn't marked, otherwise its
// owner as recorded in BaitOwners. An owner with no record gets their ID
// and cur's bait names, and nothing else (the operating system's list of
// profiles has the rest: see baits.newFS).
func (st *State) OwnerOf(bs *BaitState, cur UserInfo) UserInfo {
	if bs == nil || bs.Owner == "" || bs.Owner == cur.SID {
		return cur
	}
	if o, ok := st.BaitOwners[bs.Owner]; ok && o.SID == bs.Owner {
		return o
	}
	return UserInfo{SID: bs.Owner, Variant: cur.Variant, Embedded: cur.Embedded, Names: cur.Names, DecoyBrowser: cur.DecoyBrowser}
}

// RecordOwner keeps u's folders on record as a bait owner, and forgets
// owners no bait belongs to any more.
func (st *State) RecordOwner(u UserInfo) {
	if u.SID == "" {
		return
	}
	if st.BaitOwners == nil {
		st.BaitOwners = map[string]UserInfo{}
	}
	st.BaitOwners[u.SID] = u
	used := map[string]bool{u.SID: true}
	for _, bs := range st.Baits {
		used[bs.Owner] = true
	}
	for sid := range st.BaitOwners {
		if !used[sid] {
			delete(st.BaitOwners, sid)
		}
	}
}

// maxFormerIDs is how many moved-away bait files are remembered.
const maxFormerIDs = 256

// KeepFormerID remembers a moved-away bait file (see FormerFileIDs).
func (st *State) KeepFormerID(id, baitPath string) {
	if st.FormerFileIDs == nil {
		st.FormerFileIDs = map[string]string{}
	}
	for k := range st.FormerFileIDs {
		if len(st.FormerFileIDs) < maxFormerIDs {
			break
		}
		delete(st.FormerFileIDs, k)
	}
	st.FormerFileIDs[id] = baitPath
}

type BaitFile struct {
	Path    string    `json:"path"`
	Audit   bool      `json:"audit"`          // has the read/delete audit rule
	Text    string    `json:"text,omitempty"` // content for `bait show` (text baits only), so viewing never reads the file
	Size    int64     `json:"size"`
	ModTime time.Time `json:"modTime"`
	Created bool      `json:"created"` // ABA created it (vs adopted an existing file)
}

type Isolation struct {
	Since   time.Time `json:"since"`
	AlertID string    `json:"alertId"`
	Method  string    `json:"method"` // "wfp" | "adapters"
}

type BlockedProgram struct {
	Path    string    `json:"path"`
	AlertID string    `json:"alertId"`
	Since   time.Time `json:"since"`
}

type FrozenProcess struct {
	PID        uint32    `json:"pid"`
	CreateTime int64     `json:"createTime"` // FILETIME as int64; guards against PID reuse
	Image      string    `json:"image"`
	AlertID    string    `json:"alertId"`
	Since      time.Time `json:"since"`
}

type HealthItem struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

func NewState() *State {
	return &State{Baits: map[string]*BaitState{}, DialCache: map[string][]string{}}
}

// LoadState reads state without locking (safe: writes are atomic renames).
// A state file that isn't JSON at all (before v0.12.0 a power cut could
// leave it full of zeros: issue #139) is read from the backup copy
// UpdateState keeps, or as a fresh state when there's none: the service
// starts and Setup repairs, instead of both stopping at "parse state" for
// good. (UpdateState then moves the damaged file aside: see recoverState.)
func LoadState() (*State, error) {
	s, _, err := loadState()
	return s, err
}

// loadState is LoadState, plus what was wrong with the state file if it
// had to be recovered ("" when it was fine).
func loadState() (*State, string, error) {
	return loadStateAt(paths.StateFile(), stateBackup())
}

func loadStateAt(main, backup string) (*State, string, error) {
	s, err := readState(main, true)
	if err == nil || !damaged(err) {
		return s, "", err
	}
	why := err.Error()
	if b, berr := readState(backup, false); berr == nil {
		return b, why + "; read the backup copy instead", nil
	}
	return NewState(), why + "; no usable backup copy, started fresh", nil
}

// readState reads one state file; missingOK: a file that isn't there is a
// fresh state (the main file before the first save).
func readState(path string, missingOK bool) (*State, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) && missingOK {
		return NewState(), nil
	}
	if err != nil {
		return nil, err
	}
	s := NewState()
	if err := json.Unmarshal(b, s); err != nil {
		return nil, fmt.Errorf("parse state: %w", err)
	}
	if s.Baits == nil {
		s.Baits = map[string]*BaitState{}
	}
	if s.DialCache == nil {
		s.DialCache = map[string][]string{}
	}
	return s, nil
}

// damaged: the state file isn't JSON at all (zeros, cut short, empty). A
// file that is JSON but doesn't fit (written by a newer ABA) isn't damaged
// and is never replaced.
func damaged(err error) bool {
	var syn *json.SyntaxError
	return errors.As(err, &syn) || errors.Is(err, io.ErrUnexpectedEOF) || strings.Contains(err.Error(), "unexpected end of JSON input")
}

func stateBackup() string { return paths.StateFile() + ".bak" }

// StateRecovered, if set, is told when a damaged state file was recovered
// (the service logs it).
var StateRecovered func(why string)

// recoverState moves a damaged state file aside (kept, next to it, for a
// bug report) so the fresh or backed-up state can be saved in its place.
func recoverState(why string) {
	p := paths.StateFile()
	os.Rename(p, p+".damaged-"+time.Now().UTC().Format("20060102-150405"))
	if StateRecovered != nil {
		StateRecovered(why)
	}
}

// backupEvery: how often UpdateState refreshes the backup copy of the state
// (and at once whenever what ABA would have to undo changes: undoKey), so a
// damaged file costs little.
const backupEvery = 10 * time.Minute

var lastBackup struct {
	sync.Mutex
	at  time.Time
	key string
}

func backupState(s *State) { backupStateAt(stateBackup(), s) }

func backupStateAt(path string, s *State) {
	key := undoKey(s)
	lastBackup.Lock()
	defer lastBackup.Unlock()
	if time.Since(lastBackup.at) < backupEvery && key == lastBackup.key {
		return
	}
	if writeJSONAtomic(path, s) == nil {
		lastBackup.at, lastBackup.key = time.Now(), key
	}
}

// undoKey sums up what the backup copy must never lag behind: everything ABA
// needs to take back what it did. The baits and whose they are; an
// isolation and the network adapters it turned off (only the state knows
// which, so only it can turn them back on); the programs it froze, is still
// deciding about, or blocked; the audit rules it added and the audit
// settings from before. A state file damaged right after an incident then
// never leaves a PC offline, or a program blocked, with nothing on record to
// undo it. None of it changes on its own, so this costs no extra writes in
// between.
func undoKey(s *State) string {
	ids := make([]string, 0, len(s.Baits))
	for id := range s.Baits {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	b, _ := json.Marshal(struct {
		Baits                 []string
		BaitOwners            map[string]UserInfo
		Isolation             *Isolation
		DisabledAdapters      []string
		Frozen, Pending       []FrozenProcess
		Blocked               []BlockedProgram
		RecorderDirs          []string
		ClientDirs            []ClientDir
		AuditOriginal         *uint32
		RegistryAuditOriginal *uint32
	}{ids, s.BaitOwners, s.Isolation, s.DisabledAdapters, s.Frozen, s.Pending, s.Blocked,
		s.RecorderDirs, s.ClientDirs, s.AuditOriginal, s.RegistryAuditOriginal})
	return string(b)
}

// UpdateState runs fn on the current state under a machine-wide lock (shared
// by the service and the CLI: lockState, in protect_<os>.go) and saves the
// result. Requires admin (the data dir is admin-write-only).
// SlowLock, if set, is told whenever the state lock is held for more than 2 s
// (the service logs it). Long holds block `aba release` and friends.
var SlowLock func(held time.Duration, caller string)

// LockAlerts holds the lock on the alert files, between the service (which
// adds to an alert: alerts.SaveFromService) and the CLI (which answers one,
// ticks its steps, keeps what came of a takedown: alerts.Update), so neither
// writes over what the other wrote in between. Call the function it returns
// to let go. Never take the state lock while holding it.
func LockAlerts() (func(), error) { return lockAlerts() }

func UpdateState(fn func(*State) error) error {
	unlock, err := lockState()
	if err != nil {
		return err
	}
	start := time.Now()
	defer func() {
		unlock()
		if d := time.Since(start); d > 2*time.Second && SlowLock != nil {
			_, file, line, _ := runtime.Caller(2)
			SlowLock(d, fmt.Sprintf("%s:%d", filepath.Base(file), line))
		}
	}()
	s, why, err := loadState()
	if err != nil {
		return err
	}
	if why != "" {
		recoverState(why)
	}
	if err := fn(s); err != nil {
		return err
	}
	if err := writeJSONAtomic(paths.StateFile(), s); err != nil {
		return err
	}
	backupState(s)
	return nil
}

func (s *State) IsFrozen(alertID string) bool {
	for _, f := range s.Frozen {
		if f.AlertID == alertID {
			return true
		}
	}
	return false
}

func (s *State) IsBlocked(path string) bool {
	for _, b := range s.Blocked {
		if paths.Same(b.Path, path) {
			return true
		}
	}
	return false
}

// ClientDir is a Discord modules folder with ABA's audit rule on it, and the
// SID of the person whose folder it is.
type ClientDir struct {
	Path string `json:"path"`
	SID  string `json:"sid,omitempty"`
}
