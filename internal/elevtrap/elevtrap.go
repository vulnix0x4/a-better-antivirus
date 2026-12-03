// Package elevtrap is ABA's traps for the ways around Windows' administrator
// prompt (UAC) that malware takes, and its record of the scheduled tasks
// such programs make.
//
//   - The places in each person's registry that a program Windows runs as
//     administrator without asking reads what to run from (classify's
//     HijackPoints: fodhelper.exe's ms-settings, sdclt.exe's Folder…). Each
//     carries an audit rule, so Windows logs who writes there (4657). A
//     command written there is taken out at once, and whoever wrote it is
//     caught; for a while after, what got its rights through that place is
//     linked back to it (Armed).
//   - The look-alike Windows folder ("C:\Windows \", with a space): ABA
//     keeps it, locked, so Windows can't be tricked into trusting a copy
//     of its own programs there; an attempt to write in it is logged (4656)
//     and refused.
//   - Scheduled tasks (4698): a task made by a program caught as malware,
//     or by one running as administrator through such a trick, is on record
//     (Store), so what it starts after a restart is judged like its maker.
//
// This file is what doesn't need Windows: reading the events, judging them,
// and the record.
package elevtrap

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
)

// Hit is a value written at one of the hijack points, as Windows' audit
// log reports it.
type Hit struct {
	SID   string // whose registry (their SID)
	Point classify.HijackPoint
	Key   string // the key, under HKEY_USERS
	Value string // the value's name ("" for the key's default value)
	Data  string // what was written
	// Deleted: the value was deleted, not written (Data is empty then).
	Deleted bool
}

const userRoot = `\registry\user\`

// FromRegistry reads a registry audit event's object (the key, as Windows
// names it: \REGISTRY\USER\<SID>_Classes\…, or …\<SID>\Software\Classes\…,
// or …\<SID>\Environment) and value name. ok is false for any place other
// than a hijack point.
func FromRegistry(object, value, data string) (Hit, bool) {
	o := strings.TrimRight(object, `\`)
	if !strings.HasPrefix(strings.ToLower(o), userRoot) {
		return Hit{}, false
	}
	key := o[len(userRoot):]
	sid, rest, _ := strings.Cut(key, `\`)
	lsid, lrest := strings.ToLower(sid), strings.ToLower(rest)
	classes := ""
	switch {
	case strings.HasSuffix(lsid, "_classes"):
		sid, classes = sid[:len(sid)-len("_classes")], lrest
	case strings.HasPrefix(lrest, `software\classes\`):
		classes = lrest[len(`software\classes\`):]
	}
	if !realUser(sid) {
		return Hit{}, false
	}
	for _, h := range classify.HijackPoints {
		if h.Classes {
			if classes != "" && classes == strings.ToLower(h.Key) {
				return Hit{SID: sid, Point: h, Key: key, Value: value, Data: data}, true
			}
			continue
		}
		if classes == "" && lrest == strings.ToLower(h.Key) && strings.EqualFold(value, h.Value) {
			return Hit{SID: sid, Point: h, Key: key, Value: value, Data: data}, true
		}
	}
	return Hit{}, false
}

// Top is a key made right under a person's file types (HKEY_USERS\<SID>_Classes)
// that is where hijack points start (ms-settings, exefile, Folder…): ABA's
// rule on the file types logs each key made under such a key (4663), and
// the hijack point's path is made that way.
type Top struct {
	SID string
	// Root is the person's file types, under HKEY_USERS (<SID>_Classes, or
	// <SID>\Software\Classes as the event may name it); Key the top key.
	Root, Key string
	// Points are the hijack points under it.
	Points []classify.HijackPoint
}

// PointKey is where under HKEY_USERS hijack point h of the top t is.
func (t Top) PointKey(h classify.HijackPoint) string { return t.Root + `\` + h.Key }

// Sure reports whether making this top's keys is the trick on its own (the
// keys of the protocols fodhelper.exe and slui.exe go by: nothing else has
// a reason to make them for a person), even when what was put there is
// gone again. Other tops (exefile, Folder, mscfile, a Store app's) are
// made by installers and apps too: only a command found there counts.
func (t Top) Sure() bool {
	for _, h := range t.Points {
		if h.ID != "ms-settings" && h.ID != "launcher.systemsettings" {
			return false
		}
	}
	return len(t.Points) > 0
}

// TopFromRegistry reads a registry audit event's object (a key made under
// the person's file types got a key made under it): ok is true only where
// that key is the top of hijack points.
func TopFromRegistry(object string) (Top, bool) {
	o := strings.TrimRight(object, `\`)
	if !strings.HasPrefix(strings.ToLower(o), userRoot) {
		return Top{}, false
	}
	key := o[len(userRoot):]
	sid, rest, _ := strings.Cut(key, `\`)
	var root, name string
	switch {
	case strings.HasSuffix(strings.ToLower(sid), "_classes"):
		root, name = sid, rest
		sid = sid[:len(sid)-len("_classes")]
	case strings.HasPrefix(strings.ToLower(rest), `software\classes\`):
		root, name = sid+`\`+rest[:len(`software\classes`)], rest[len(`software\classes\`):]
	default:
		return Top{}, false
	}
	if name == "" || strings.Contains(name, `\`) || !realUser(sid) {
		return Top{}, false
	}
	t := Top{SID: sid, Root: root, Key: key}
	for _, h := range classify.HijackPoints {
		if first, _, _ := strings.Cut(h.Key, `\`); h.Classes && strings.EqualFold(first, name) {
			t.Points = append(t.Points, h)
		}
	}
	return t, len(t.Points) > 0
}

// realUser reports whether sid is a person's account (a local one, or a
// work or school account), not one of Windows' own (S-1-5-18…).
func realUser(sid string) bool {
	s := strings.ToUpper(sid)
	return strings.HasPrefix(s, "S-1-5-21-") || strings.HasPrefix(s, "S-1-12-1-")
}

// UserHive reports whether name (a key right under HKEY_USERS) is a
// person's registry, and whose: their own part (classes false) or their
// file types (<SID>_Classes).
func UserHive(name string) (sid string, classes, ok bool) {
	sid = name
	if strings.HasSuffix(strings.ToLower(name), "_classes") {
		sid, classes = name[:len(name)-len("_classes")], true
	}
	return sid, classes, realUser(sid)
}

// Program is the program a shell command runs: its first word, which may
// be in quotes, or a path with spaces up to the first ".exe" (Windows
// tries it that way too).
func Program(cmd string) string {
	c := strings.TrimSpace(cmd)
	if c == "" {
		return ""
	}
	if c[0] == '"' {
		if end := strings.IndexByte(c[1:], '"'); end >= 0 {
			return c[1 : 1+end]
		}
		return c[1:]
	}
	if i := strings.Index(strings.ToLower(c), ".exe"); i >= 0 && (i+4 == len(c) || c[i+4] == ' ') {
		return c[:i+4]
	}
	first, _, _ := strings.Cut(c, " ")
	return first
}

// explorerFolder is Explorer's own handler for opening folders (what
// Windows' Folder\shell\open\command names as its DelegateExecute).
const explorerFolder = "{11dbb47c-a525-400b-9e80-a54615a090c0}"

// Ignored reports whether a change at a hijack point is nothing to judge: a
// value deleted (ABA taking a command out; malware cleaning up after
// itself, caught already for writing it), and at the folder point or in the
// environment a value emptied, or Explorer's own folder handler put back by
// a file manager going away. (Elsewhere, an empty value is the first step:
// fodhelper.exe's trick empties DelegateExecute, so that Windows runs the
// command next to it.)
func Ignored(h Hit) bool {
	if h.Deleted {
		return true
	}
	d := strings.TrimSpace(h.Data)
	if h.Point.Folder {
		return d == "" || strings.EqualFold(d, explorerFolder)
	}
	return !h.Point.Classes && d == ""
}

// ---- Who wrote there, for a while ----

// Armed remembers, per hijack point, who last wrote a command there, for
// classify.ArmedFor: what then got administrator rights through that place
// is named with who set it up.
type Armed struct {
	mu sync.Mutex
	m  map[string]armed
}

type armed struct {
	who string
	at  time.Time
}

// Set notes that who wrote a command at the hijack point id at at.
func (a *Armed) Set(id, who string, at time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.m == nil {
		a.m = map[string]armed{}
	}
	a.m[id] = armed{who: who, at: at}
}

// Get is who wrote a command at id within classify.ArmedFor of now ("" if
// no one did).
func (a *Armed) Get(id string, now time.Time) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	w, ok := a.m[id]
	if !ok || now.Sub(w.at) > classify.ArmedFor || w.at.Sub(now) > time.Minute {
		return ""
	}
	return w.who
}

// ---- The look-alike Windows folder ----

// MockName is the look-alike Windows folder's name, at the root of the
// Windows drive: "Windows" with a space after it. Windows' own programs
// treat a program in "C:\Windows \System32" as one of theirs, and ordinary
// file names drop the space, so only a program that means to can make it.
const MockName = "Windows "

// MockPath is the look-alike folder on the drive sysDrive ("C:").
func MockPath(sysDrive string) string { return strings.TrimRight(sysDrive, `\`) + `\` + MockName }

// InMock reports whether a file event's object (a path as the audit log
// names it) is the look-alike folder sysDrive\"Windows " or inside it.
func InMock(object, sysDrive string) bool {
	root := strings.ToLower(MockPath(sysDrive))
	o := strings.ToLower(strings.TrimPrefix(object, `\\?\`))
	return o == root || strings.HasPrefix(o, root+`\`)
}

// ---- Scheduled tasks ----

// Task is what a scheduled task does, from its definition (the XML that
// Windows' 4698 event carries).
type Task struct {
	Actions []Action
	// AtLogon: it starts when someone signs in; AtBoot: when Windows starts.
	AtLogon, AtBoot bool
	// Highest: it runs with the most rights its account has (administrator,
	// for an administrator's task, without the prompt).
	Highest bool
	Hidden  bool
}

// Action is one program a task runs.
type Action struct{ Command, Args string }

type taskXML struct {
	Triggers struct {
		Logon []struct{} `xml:"LogonTrigger"`
		Boot  []struct{} `xml:"BootTrigger"`
	} `xml:"Triggers"`
	Principals struct {
		Principal []struct {
			RunLevel string `xml:"RunLevel"`
		} `xml:"Principal"`
	} `xml:"Principals"`
	Settings struct {
		Hidden string `xml:"Hidden"`
	} `xml:"Settings"`
	Actions struct {
		Exec []struct {
			Command   string `xml:"Command"`
			Arguments string `xml:"Arguments"`
		} `xml:"Exec"`
	} `xml:"Actions"`
}

// ParseTask reads a task's definition.
func ParseTask(def string) (Task, error) {
	var x taskXML
	d := xml.NewDecoder(strings.NewReader(def))
	// The event's copy says it's UTF-16, but it's text here already.
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	if err := d.Decode(&x); err != nil {
		return Task{}, err
	}
	t := Task{AtLogon: len(x.Triggers.Logon) > 0, AtBoot: len(x.Triggers.Boot) > 0,
		Hidden: strings.EqualFold(strings.TrimSpace(x.Settings.Hidden), "true")}
	for _, p := range x.Principals.Principal {
		t.Highest = t.Highest || strings.EqualFold(strings.TrimSpace(p.RunLevel), "HighestAvailable")
	}
	for _, e := range x.Actions.Exec {
		if c := strings.Trim(strings.TrimSpace(e.Command), `"`); c != "" {
			t.Actions = append(t.Actions, Action{Command: c, Args: strings.TrimSpace(e.Arguments)})
		}
	}
	return t, nil
}

// Born is a scheduled task on record: made by a program judged malware (or
// running as administrator through a way around the prompt). What it starts
// is judged like its maker (see classify's byTask), after a restart too.
type Born struct {
	Task    string    `json:"task"`    // its name (\Folder\Name)
	Command string    `json:"command"` // what it runs, as written (may hold %VARIABLES%)
	Args    string    `json:"args,omitempty"`
	Why     string    `json:"why"` // what was wrong with its maker, said of the task ("was made by …")
	At      time.Time `json:"at"`
}

// MaxTasks is how many tasks the record keeps (the oldest go first): a
// program caught making tasks by the thousand can't grow it without end.
const MaxTasks = 128

// State is what the traps keep between restarts (elevation.json in ABA's
// data folder): the tasks on record, and what ABA changed on this PC that
// uninstalling puts back.
type State struct {
	Tasks []Born `json:"tasks,omitempty"`
	// Audit holds each audit subcategory ABA turned on (by GUID) with how it
	// was before, so uninstalling restores it.
	Audit map[string]uint32 `json:"audit,omitempty"`
	// Keys are the registry keys (under HKEY_USERS) ABA put its audit rule
	// on, with whether keys made later inherit it.
	Keys map[string]bool `json:"keys,omitempty"`
	// Children are the keys (each person's file types) that carry ABA's
	// rule for the keys made right under them from then on (see
	// winsec.SetKeyAuditChildren).
	Children map[string]bool `json:"children,omitempty"`
	// Mock: ABA made the look-alike Windows folder (and so removes it).
	Mock string `json:"mock,omitempty"`
}

// Store is State on disk, safe to use from several goroutines.
type Store struct {
	mu   sync.Mutex
	path string
	st   State
}

// Open reads the store at path (a missing or damaged file is an empty one).
func Open(path string) *Store {
	s := &Store{path: path}
	if b, err := os.ReadFile(path); err == nil {
		json.Unmarshal(b, &s.st)
	}
	return s
}

// Read gives a copy of the state.
func (s *Store) Read() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.st
	c.Tasks = append([]Born(nil), s.st.Tasks...)
	c.Audit = map[string]uint32{}
	for k, v := range s.st.Audit {
		c.Audit[k] = v
	}
	c.Keys = map[string]bool{}
	for k, v := range s.st.Keys {
		c.Keys[k] = v
	}
	c.Children = map[string]bool{}
	for k, v := range s.st.Children {
		c.Children[k] = v
	}
	return c
}

// Update changes the state with fn and saves it.
func (s *Store) Update(fn func(*State)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(&s.st)
	if len(s.st.Tasks) > MaxTasks {
		sort.SliceStable(s.st.Tasks, func(i, j int) bool { return s.st.Tasks[i].At.Before(s.st.Tasks[j].At) })
		s.st.Tasks = s.st.Tasks[len(s.st.Tasks)-MaxTasks:]
	}
	b, err := json.MarshalIndent(&s.st, "", "  ")
	if err != nil {
		return err
	}
	os.MkdirAll(filepath.Dir(s.path), 0o755)
	tmp := s.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync() // (a power cut after the rename can't leave zeros)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, s.path)
}

// AddTask puts a task's actions on record (one per program it runs, all of
// the same task): what was on record for a task by that name goes (the
// task was made again).
func (s *Store) AddTask(bs ...Born) error {
	if len(bs) == 0 {
		return nil
	}
	return s.Update(func(st *State) {
		out := st.Tasks[:0]
		for _, t := range st.Tasks {
			if !strings.EqualFold(t.Task, bs[0].Task) {
				out = append(out, t)
			}
		}
		st.Tasks = append(out, bs...)
	})
}

// RemoveTask takes a deleted task off the record.
func (s *Store) RemoveTask(name string) error {
	s.mu.Lock()
	found := false
	for _, t := range s.st.Tasks {
		found = found || strings.EqualFold(t.Task, name)
	}
	s.mu.Unlock()
	if !found {
		return nil
	}
	return s.Update(func(st *State) {
		out := st.Tasks[:0]
		for _, t := range st.Tasks {
			if !strings.EqualFold(t.Task, name) {
				out = append(out, t)
			}
		}
		st.Tasks = out
	})
}

// Match finds the task on record that runs image (the program's full path)
// with cmdline. expand fills in a command's %VARIABLES% (those it can't, it
// leaves: then the part after them must match the end of image).
func (s *Store) Match(image, cmdline string, expand func(string) string) (Born, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.st.Tasks) - 1; i >= 0; i-- {
		if t := s.st.Tasks[i]; Runs(t.Command, t.Args, image, cmdline, expand) {
			return t, true
		}
	}
	return Born{}, false
}

// Runs reports whether a task action (command, args) started the process
// image with cmdline.
func Runs(command, args, image, cmdline string, expand func(string) string) bool {
	if expand == nil {
		expand = func(s string) string { return s }
	}
	cmd := strings.ToLower(strings.Trim(strings.TrimSpace(expand(command)), `"`))
	img := strings.ToLower(image)
	if cmd == "" || img == "" {
		return false
	}
	if i := strings.LastIndexByte(cmd, '%'); i >= 0 {
		cmd = cmd[i+1:] // what couldn't be filled in: the rest must match
		if !strings.HasSuffix(img, cmd) || cmd == "" {
			return false
		}
	} else if strings.ContainsAny(cmd, `\/`) {
		if !samePath(cmd, img) {
			return false
		}
	} else {
		// A bare name ("javaw.exe"), found on the PATH.
		name := cmd
		if !strings.HasSuffix(name, ".exe") {
			name += ".exe"
		}
		if !strings.EqualFold(base(img), name) {
			return false
		}
	}
	a := squash(strings.ToLower(expand(args)))
	return a == "" || strings.Contains(squash(strings.ToLower(cmdline)), a)
}

func samePath(a, b string) bool {
	clean := func(p string) string {
		p = strings.ReplaceAll(p, "/", `\`)
		p = strings.TrimPrefix(p, `\\?\`)
		for strings.Contains(p, `\\`) {
			p = strings.ReplaceAll(p, `\\`, `\`)
		}
		return p
	}
	return strings.EqualFold(clean(a), clean(b))
}

func base(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// squash: quotes dropped and runs of spaces made one, so how a command line
// was quoted doesn't matter.
func squash(s string) string {
	s = strings.ReplaceAll(s, `"`, "")
	return string(bytes.Join(bytes.Fields([]byte(s)), []byte(" ")))
}
