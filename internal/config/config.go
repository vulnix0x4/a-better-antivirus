// Package config defines ABA's persistent configuration, runtime state and
// secrets, and how they are read and written safely by the service (SYSTEM) and
// the elevated CLI at the same time.
package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// Tier is how suspicious a reader is.
type Tier string

const (
	TierInfo     Tier = "info"     // known, signed software (Defender-like scanners, Copilot, Edge import…)
	TierWarn     Tier = "warn"     // plausible but unusual (runtimes, signed apps in user folders, SMB)
	TierCritical Tier = "critical" // unsigned code from user-writable folders, script hosts, LOLBins
)

var Tiers = []Tier{TierInfo, TierWarn, TierCritical}

func (t Tier) Rank() int {
	switch t {
	case TierInfo:
		return 1
	case TierWarn:
		return 2
	case TierCritical:
		return 3
	}
	return 0
}

// Action is something the service does in response to a bait read.
type Action string

const (
	ActionFreeze          Action = "freeze"           // suspend the reader + its children
	ActionBlockProgram    Action = "block-program"    // WFP block for that executable
	ActionKill            Action = "kill"             // terminate the reader tree
	ActionIsolate         Action = "isolate"          // WFP block everything (except ABA's own alerts)
	ActionDisableAdapters Action = "disable-adapters" // fallback isolation: turn adapters off
)

var AllActions = []Action{ActionFreeze, ActionBlockProgram, ActionKill, ActionIsolate, ActionDisableAdapters}

// ActionLeftRunning isn't a response you choose: it's on record when ABA
// would have frozen a program but didn't, because it's the browser you're
// using (its internet is cut instead, where that's configured).
const ActionLeftRunning Action = "left-running"

// ActionPutBack isn't a response you choose either: it's on record when ABA
// undid what a program it caught changed (a Defender exclusion it added, a
// browser protection it switched off, a file it put in a browser's
// folder: package defblind). The detail says what was put back.
const ActionPutBack Action = "put-back"

// StarterBlocked starts the detail of a block-program action that cut off
// what started a browser a stealer ran its code in, not the browser itself.
const StarterBlocked = "what started it: "

// InjectorFrozen starts the detail of a freeze action that froze the program
// holding its hands in the browser you're using (the browser itself keeps
// running).
const InjectorFrozen = "the program that put its code in: "

// InjectorStarters starts the part of that detail that names what started
// a copy of the browser the code was put in through ("started by: ").
const InjectorStarters = "started by: "

// AlsoBlocked starts the detail of a block-program action that cut off other
// programs besides the one the alert is about (the program that put its code
// into the browser you're using, the others in a split-up sweep).
const AlsoBlocked = "also: "

func (a Action) Describe() string {
	switch a {
	case ActionFreeze:
		return "Freeze the process (and its children) so it can't upload"
	case ActionBlockProgram:
		return "Block that program's internet access"
	case ActionKill:
		return "Kill the process tree"
	case ActionIsolate:
		return "Isolate the " + platform.PC + " from the network (ABA alerts still get out)"
	case ActionDisableAdapters:
		return "Disable network adapters (blunt fallback)"
	case ActionLeftRunning:
		return "Left it running: it's the browser you're using"
	case ActionPutBack:
		return "Put back what it changed"
	}
	return string(a)
}

// Presets bundle per-tier responses. Every tier always notifies.
type Preset struct {
	ID          string
	Name        string
	Description string
	Responses   map[Tier][]Action
}

var Presets = []Preset{
	{
		ID: "alert", Name: "Alert only",
		Description: "Notify you, never touch processes or the network.",
		Responses:   map[Tier][]Action{},
	},
	{
		ID: "balanced", Name: "Balanced (recommended)",
		Description: "Critical readers get frozen and cut off from the internet. Your internet stays on.",
		Responses: map[Tier][]Action{
			TierCritical: {ActionFreeze, ActionBlockProgram},
		},
	},
	{
		ID: "strict", Name: "Strict",
		Description: "Critical readers get frozen and the whole " + platform.PC + " is isolated. Suspicious ones get frozen.",
		Responses: map[Tier][]Action{
			TierWarn:     {ActionFreeze},
			TierCritical: {ActionFreeze, ActionBlockProgram, ActionIsolate},
		},
	},
}

func PresetByID(id string) (Preset, bool) {
	for _, p := range Presets {
		if p.ID == id {
			return p, true
		}
	}
	return Preset{}, false
}

// UserInfo is the protected user's identity and folders, resolved at install
// time (the service runs as SYSTEM and can't ask the shell for them).
type UserInfo struct {
	SID            string `json:"sid"`
	Name           string `json:"name"`
	Profile        string `json:"profile"`
	Desktop        string `json:"desktop"`
	Documents      string `json:"documents"`
	Downloads      string `json:"downloads"`
	LocalAppData   string `json:"localAppData"`
	RoamingAppData string `json:"roamingAppData"`
	DecoyBrowser   string `json:"decoyBrowser,omitempty"` // fake browser hosting MetaMask etc.
	// Variant makes this install's bait file names its own (see package baits).
	// Random, fixed at install time. Empty on installs from before it existed.
	Variant string `json:"variant,omitempty"`
	// Embedded is where each bait that lives inside a real app's data was put
	// (bait ID -> folder name, e.g. "Profile 23" inside Chrome's User Data).
	Embedded map[string]string `json:"embedded,omitempty"`
	// Names are bait file names that aren't this install's usual pick, because
	// a file of yours already had that name when the bait was planted (what
	// the name is for -> the name; see baits.Settle).
	Names map[string]string `json:"names,omitempty"`
}

// BaitConfig selects a bait from the catalog, or defines a custom file bait.
type BaitConfig struct {
	ID   string `json:"id"`
	Path string `json:"path,omitempty"` // custom baits only
}

// IgnoreRule suppresses alerts for a reader. All non-empty fields must match.
type IgnoreRule struct {
	Path   string `json:"path,omitempty"`   // glob on full image path, case-insensitive ('*' matches within a segment, '**' across)
	Signer string `json:"signer,omitempty"` // substring of the Authenticode signer, case-insensitive
	// SHA256 pins the exact file (used for unsigned programs, whose path alone
	// could be reused by anything dropped there later).
	SHA256 string `json:"sha256,omitempty"`
	// CommandLine pins a script host / runtime to one exact command line, so
	// trusting `python.exe my_tool.py` doesn't trust every Python script.
	CommandLine string `json:"commandLine,omitempty"`
	// Dir pins such a command to the folder it runs in (Linux, for a backup
	// trusted with every bait: `tar czf b.tgz .` packs whatever folder it's
	// run in).
	Dir string `json:"dir,omitempty"`
	// Baits limits the rule to these bait IDs (empty: all baits). Trusting an
	// app from an alert covers only what it was seen reading, so code injected
	// into it that goes after other baits still gets caught.
	Baits []string `json:"baits,omitempty"`
	// Tricks: the rule also covers reads that look like evasion (an open that
	// refuses to be paused, a read through a hard link), for the rare backup or
	// security tool that really works that way. Only an administrator's
	// `aba ignore add --allow-tricks` sets it; trusting an alert never does.
	Tricks bool   `json:"tricks,omitempty"`
	Note   string `json:"note,omitempty"`
}

// CoversBait reports whether the rule applies to bait id.
func (r IgnoreRule) CoversBait(id string) bool {
	if len(r.Baits) == 0 {
		return true
	}
	for _, b := range r.Baits {
		if strings.EqualFold(b, id) {
			return true
		}
	}
	return false
}

// ID names the rule for `aba ignore remove <id>` and the app: the first 12
// hex digits of a hash of everything it matches on (not its note). Unlike
// the number `aba ignore list` shows, it can't come to mean another rule
// when one before it is removed.
func (r IgnoreRule) ID() string {
	bs := make([]string, len(r.Baits))
	for i, b := range r.Baits {
		bs[i] = strings.ToLower(b)
	}
	sort.Strings(bs)
	key := strings.ToLower(r.Path+"\x00"+r.Signer+"\x00"+r.SHA256+"\x00"+r.CommandLine) + "\x00" + r.Dir + "\x00" + strings.Join(bs, ",") + "\x00" + fmt.Sprint(r.Tricks)
	h := sha256.Sum256([]byte(key))
	return hex.EncodeToString(h[:6])
}

// SameProgram reports whether two rules describe the same program (they may
// cover different baits).
func (r IgnoreRule) SameProgram(o IgnoreRule) bool {
	return strings.EqualFold(r.Path, o.Path) && strings.EqualFold(r.Signer, o.Signer) &&
		strings.EqualFold(r.SHA256, o.SHA256) && strings.EqualFold(r.CommandLine, o.CommandLine) && r.Dir == o.Dir
}

type Config struct {
	Version       int               `json:"version"`
	User          UserInfo          `json:"user"`
	Baits         []BaitConfig      `json:"baits"`
	Preset        string            `json:"preset"`
	Responses     map[Tier][]Action `json:"responses"`
	LearningUntil time.Time         `json:"learningUntil,omitempty"`
	Ignore        []IgnoreRule      `json:"ignore"`
	PhoneMinTier  Tier              `json:"phoneMinTier"`
	CleanRecent   bool              `json:"cleanRecent"`
	CanaryEnabled bool              `json:"canaryEnabled"`
	InstantFreeze bool              `json:"instantFreeze"` // freeze readers mid-open, before they read (oplocks)
	AutoUpdate    bool              `json:"autoUpdate"`    // install signed releases automatically (config v2+)
	// UpdateChannel is "beta" to also take pre-releases (betas), a few days
	// before everyone else; "" (or "stable") for releases only. Both are
	// signed and checked the same way (package update, docs/beta.md).
	UpdateChannel string         `json:"updateChannel,omitempty"`
	InstalledAt   time.Time      `json:"installedAt"`
	Extra         map[string]any `json:"extra,omitempty"`

	// ClipboardBait puts a fake wallet address on the clipboard now and then,
	// while nobody is using the PC, to catch clippers (package clipbait).
	// Off unless switched on: it touches the clipboard.
	ClipboardBait bool `json:"clipboardBait,omitempty"`
	// MinerTrap points the names of public mining pools at a fake pool on
	// this PC, and catches any program that logs in there to mine (package
	// minertrap). Off unless switched on.
	MinerTrap bool `json:"minerTrap,omitempty"`
	// NetShield is the DNS filter (package netshield): off unless switched on.
	NetShield NetShield `json:"netShield,omitzero"`

	// Undo is ransomware undo (package undo): off unless switched on.
	Undo Undo `json:"undo,omitzero"`

	// NoRecorder switches the flight recorder off (package recorder): ABA
	// then doesn't note who opens your real passwords, cookies and keys, and
	// after a catch can't say whether the program had been at them. On
	// unless switched off.
	NoRecorder bool `json:"noRecorder,omitempty"`
	// NoMemoryImage leaves the copy of a caught program's memory out of its
	// evidence folder (see package autopsy). It's taken unless switched off.
	NoMemoryImage bool `json:"noMemoryImage,omitempty"`
	// WeeklySummary sends one short summary a week to the phone alerts set
	// up (package weekly), since WeeklySince. Off unless switched on.
	WeeklySummary bool      `json:"weeklySummary,omitempty"`
	WeeklySince   time.Time `json:"weeklySince,omitzero"`

	// TrayOff takes ABA out of the taskbar's corner (Windows: the
	// notification area, see docs/tray.md). The icon is there unless
	// switched off: a first install and an update from before it both get
	// it, since a config without the field has it on.
	TrayOff bool `json:"trayOff,omitempty"`
	// OpenAtStartup opens ABA's window as someone signs in to Windows (the
	// usual way: Windows asks for administrator rights). Off unless
	// switched on.
	OpenAtStartup bool `json:"openAtStartup,omitempty"`
}

// TrayOn reports whether ABA shows in the taskbar's corner (see TrayOff).
func (c *Config) TrayOn() bool { return c != nil && !c.TrayOff }

// CurrentConfigVersion 2 added AutoUpdate. Configs written by v1 have no
// opinion on updates, so they load with AutoUpdate=false and setup asks.
// Version 3 added baits inside real browsers (see baits.Spec.Since): setup
// offers those to installs that were configured before they existed.
// Version 4 added the Firefox profile bait on Windows and macOS, and saved git
// passwords on Windows.
// Version 5 added the miner trap, and setup started asking about it and the
// clipboard bait: a re-run of setup asks installs from before once.
// Version 6 added NetShield, which setup asks about the same way.
// Version 7 added ransomware undo, which setup asked about the same way
// until 2026-12-01; since then nothing asks (it's turned on in Settings ›
// Undo or with `aba undo on`), and the version stays 7.
const CurrentConfigVersion = 7

// NetShieldAskedSince is the config version from which setup has asked
// about NetShield.
const NetShieldAskedSince = 6

// NetShield is NetShield's settings.
type NetShield struct {
	On bool `json:"on,omitempty"`
	// Categories is which block lists are on (netshield.Categories' IDs).
	Categories []string `json:"categories,omitempty"`
	// Allow is the sites the person unblocked: each name and every name
	// under it (at most MaxAllow).
	Allow []string `json:"allow,omitempty"`
	// PausedUntil: nothing is blocked until then ("pause for an hour").
	PausedUntil time.Time `json:"pausedUntil,omitzero"`
}

// Undo is ransomware undo's settings (docs/ransomware-undo.md). Zero
// values mean the defaults.
type Undo struct {
	On         bool `json:"on,omitempty"`
	EveryHours int  `json:"everyHours,omitempty"` // a copy every (UndoEvery)
	KeepDays   int  `json:"keepDays,omitempty"`   // copies kept for (UndoKeep)
	CapPercent int  `json:"capPercent,omitempty"` // ABA's copies at most this % of the disk, Windows (UndoCap)
	// OnSince: when it was last turned on.
	OnSince time.Time `json:"onSince,omitzero"`
}

// Since is when it was turned on.
func (u Undo) Since() time.Time { return u.OnSince }

// The choices for each undo setting; the first is the default.
var (
	UndoEvery = []int{4, 2, 8, 24}
	UndoKeep  = []int{3, 1, 7}
	UndoCap   = []int{3, 2, 5}
)

// undoCapEarlier is the caps offered before 2026-12-01 (10 % was the
// default; the owner found it far too much): no longer offered, but a
// config that chose one keeps it. A config that chose none (0) has the
// default, 3 %, from then on.
var undoCapEarlier = []int{10, 15, 20}

func pick(v int, choices []int) int {
	for _, c := range choices {
		if v == c {
			return v
		}
	}
	return choices[0]
}

// Every is how often a copy is taken.
func (u Undo) Every() time.Duration { return time.Duration(pick(u.EveryHours, UndoEvery)) * time.Hour }

// Keep is how long copies are kept.
func (u Undo) Keep() time.Duration {
	return time.Duration(pick(u.KeepDays, UndoKeep)) * 24 * time.Hour
}

// Cap is the most of a disk ABA's copies may take, in percent (Windows: a
// Mac has no cap of ABA's, macOS thins its snapshots itself).
func (u Undo) Cap() int {
	if slices.Contains(undoCapEarlier, u.CapPercent) {
		return u.CapPercent
	}
	return pick(u.CapPercent, UndoCap)
}

// MaxAllow is the most sites NetShield's allowlist holds.
const MaxAllow = 500

// Paused reports whether NetShield is paused at t.
func (n NetShield) Paused(t time.Time) bool {
	return !n.PausedUntil.IsZero() && t.Before(n.PausedUntil)
}

// TrapsAskedSince is the config version from which setup has asked about the
// clipboard bait and the miner trap.
const TrapsAskedSince = 5

func Default() *Config {
	p, _ := PresetByID("balanced")
	return &Config{
		Version:       CurrentConfigVersion,
		AutoUpdate:    true,
		Preset:        p.ID,
		Responses:     cloneResponses(p.Responses),
		PhoneMinTier:  TierWarn,
		CleanRecent:   true,
		InstantFreeze: true,
	}
}

func cloneResponses(in map[Tier][]Action) map[Tier][]Action {
	out := map[Tier][]Action{}
	for k, v := range in {
		out[k] = append([]Action(nil), v...)
	}
	return out
}

// ApplyPreset replaces the responses with a preset's.
func (c *Config) ApplyPreset(id string) error {
	p, ok := PresetByID(id)
	if !ok {
		return fmt.Errorf("unknown preset %q", id)
	}
	c.Preset = p.ID
	c.Responses = cloneResponses(p.Responses)
	return nil
}

// Learning reports whether learning mode is active at t.
func (c *Config) Learning(t time.Time) bool {
	return !c.LearningUntil.IsZero() && t.Before(c.LearningUntil)
}

// ActionsFor returns the configured actions for a tier at time t. Learning
// mode only holds back responses below critical: unsigned programs from user
// folders and script hosts are almost never legit, so they're stopped from
// minute one, and a mistake is one click to undo ("It's mine").
func (c *Config) ActionsFor(t Tier, now time.Time) []Action {
	if c.Learning(now) && t != TierCritical {
		return nil
	}
	return c.Responses[t]
}

// LearningMatters reports whether learning mode changes anything with the
// current responses (only when non-critical readers have actions, e.g. Strict).
func (c *Config) LearningMatters() bool {
	for t, acts := range c.Responses {
		if t != TierCritical && len(acts) > 0 {
			return true
		}
	}
	return false
}

func Has(actions []Action, a Action) bool {
	for _, x := range actions {
		if x == a {
			return true
		}
	}
	return false
}

func (c *Config) PresetName() string {
	if p, ok := PresetByID(c.Preset); ok {
		return p.Name
	}
	return "Custom"
}

// SortedIgnore returns ignore rules in a stable order for display.
func (c *Config) SortedIgnore() []IgnoreRule {
	out := append([]IgnoreRule(nil), c.Ignore...)
	sort.SliceStable(out, func(i, j int) bool { return strings.ToLower(out[i].Path) < strings.ToLower(out[j].Path) })
	return out
}

func LoadConfig() (*Config, error) { return loadConfigFrom(paths.ConfigFile()) }

func loadConfigFrom(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotInstalled
		}
		return nil, err
	}
	c := Default()
	c.AutoUpdate = false // never switch updates on for a config that didn't choose them
	// The responses are the file's own when it has them: decoded over the
	// defaults, a map is merged into, not replaced, so "Alert only"'s empty
	// list came back with Balanced's freeze + internet cut for critical
	// readers. Only a file that doesn't say keeps the default preset's.
	defaults := c.Responses
	c.Responses = nil
	if err := json.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if c.Responses == nil {
		var has struct {
			Responses json.RawMessage `json:"responses"`
		}
		if json.Unmarshal(b, &has) == nil && len(has.Responses) == 0 {
			c.Responses = defaults // not in the file at all
		} else {
			c.Responses = map[Tier][]Action{} // "responses": null
		}
	}
	return c, nil
}

func SaveConfig(c *Config) error { return writeJSONAtomic(paths.ConfigFile(), c) }

var ErrNotInstalled = errors.New("ABA is not installed (run `aba install`)")

// writeJSONAtomic writes v to path via a temp file + rename so readers never
// see a half-written file.
func writeJSONAtomic(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, b)
}

func writeFileAtomic(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	// On disk before the rename: without it, a power cut right after can
	// leave the renamed file full of zeros (seen on Windows: the service
	// then wouldn't start, "parse state: invalid character '\x00'").
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

// Verb is the bare action ("freeze it"), for "Couldn't …" messages.
func (a Action) Verb() string {
	switch a {
	case ActionFreeze:
		return "freeze it"
	case ActionBlockProgram:
		return "cut its internet"
	case ActionKill:
		return "kill it"
	case ActionIsolate:
		return "isolate this " + platform.PC
	case ActionDisableAdapters:
		return "turn off the network adapters"
	case ActionLeftRunning:
		return "leave it running"
	case ActionPutBack:
		return "put back what it changed"
	}
	return string(a)
}

// Done describes a completed action in plain words, e.g. "Froze it (2 processes)".
func (a Action) Done(detail string) string {
	switch a {
	case ActionFreeze:
		if rest, ok := strings.CutPrefix(detail, InjectorFrozen); ok {
			names, more, _ := strings.Cut(rest, "; ")
			if more != "" {
				return "Froze the program that put its code in: " + names + " (" + more + ")"
			}
			return "Froze the program that put its code in: " + names
		}
		if i := strings.Index(detail, " frozen: "); i >= 0 {
			return "Froze " + detail[i+len(" frozen: "):] // what exactly, in the engine's words
		}
		n := 0
		fmt.Sscanf(detail, "%d", &n)
		if _, with, ok := strings.Cut(detail, "; with it: "); ok {
			// The engine names what it froze besides the program's own
			// tree (what started it, a helper): those aren't "processes it
			// started", so they're named, and only the rest are counted.
			s := "Froze it"
			if kids := n - 1 - strings.Count(with, "(pid "); kids > 0 {
				s += fmt.Sprintf(" and %d process(es) it started", kids)
			}
			return s + "; with it: " + with
		}
		if n > 1 {
			return fmt.Sprintf("Froze it and %d process(es) it started", n-1)
		}
		return "Froze it"
	case ActionBlockProgram:
		if rest, ok := strings.CutPrefix(detail, StarterBlocked); ok {
			var names []string
			for _, p := range strings.Split(rest, ", ") {
				if i := strings.LastIndexAny(p, `\/`); i >= 0 {
					p = p[i+1:]
				}
				names = append(names, p)
			}
			return "Cut the internet of what started it (" + strings.Join(names, ", ") + ")"
		}
		if rest, ok := strings.CutPrefix(detail, AlsoBlocked); ok {
			var names []string
			for _, p := range strings.Split(rest, ", ") {
				if i := strings.LastIndexAny(p, `\/`); i >= 0 {
					p = p[i+1:]
				}
				names = append(names, p)
			}
			return "Also cut the internet of " + strings.Join(names, ", ")
		}
		return "Cut its internet"
	case ActionKill:
		return "Killed it"
	case ActionIsolate:
		return "Isolated this " + platform.PC + " from the network (ABA's own alerts still get out)"
	case ActionDisableAdapters:
		if detail != "" {
			return "Turned off network adapters: " + detail
		}
		return "Turned off network adapters"
	case ActionLeftRunning:
		if detail != "" {
			return "Left it running: " + detail
		}
		return "Left it running: it's the browser you're using"
	case ActionPutBack:
		if detail != "" {
			return "Put it back: " + detail
		}
		return "Put back what it changed"
	}
	return string(a)
}
