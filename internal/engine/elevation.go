package engine

// Programs that get administrator rights without the prompt (see classify's
// elevation_windows.go and package elevtrap): what the engine does
// differently for them, and the alert about a program caught setting such
// a trick up.

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/elevtrap"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/sysenv"
)

// ElevationTrap is the bait ID of the places in the registry that a way
// around the administrator prompt writes to (package elevtrap watches
// them), MockFolderTrap that of the look-alike Windows folder ABA keeps.
// Like the clipboard bait, neither is a file ABA planted.
const (
	ElevationTrap  = "admin-prompt"
	MockFolderTrap = "windows-lookalike"
)

const (
	elevationTrapName  = "Admin prompt shortcut (a trap)"
	mockFolderTrapName = "Look-alike Windows folder (a trap)"
)

// elevatedNow reports whether pid runs as administrator now (one that has
// exited: not known, so no).
func (e *Engine) elevatedNow(pid uint32) bool {
	return e.Ops.CreateTime(pid) != 0 && e.Ops.Elevated(pid)
}

// tricked reports whether pid runs as administrator because something
// went around the prompt for it (classify.ElevatedByTrick).
func (e *Engine) tricked(pid uint32) bool {
	e.mu.Lock()
	cls := e.classifier
	e.mu.Unlock()
	if cls == nil {
		return false
	}
	img, err := e.Ops.ImagePath(pid)
	if err != nil {
		img = ""
	}
	return e.trickedImage(cls, pid, img)
}

func (e *Engine) trickedImage(cls *classify.Classifier, pid uint32, image string) bool {
	_, ok := cls.ElevatedByTrick(pid, image)
	return ok
}

// withCommandLines fills in the command lines that say what a process up
// a chain was started for, while it still runs (one that has exited has it
// from ABA's record of process starts, if at all): a COM surrogate's,
// which says which part of Windows it hosts (classify.Surrogate), and
// what a service started (Task Scheduler's tasks: their command line is
// what ties them to the task, see classify's byTask, and what Windows'
// SilentCleanup task ran with %windir% changed). Kept only if the process
// is still the one listed after the read (never someone else's that got
// its PID).
func (e *Engine) withCommandLines(chain []procinfo.Ancestor) []procinfo.Ancestor {
	for i := range chain {
		a := &chain[i]
		if a.Exited || a.CmdLine != "" || a.CreateTime == 0 {
			continue
		}
		byService := i+1 < len(chain) && strings.EqualFold(filepath.Base(chain[i+1].Image), "svchost.exe")
		if !classify.Surrogate(a.Image) && !byService {
			continue
		}
		if cl := e.Ops.CommandLine(a.PID); cl != "" && e.Ops.CreateTime(a.PID) == a.CreateTime {
			a.CmdLine = cl
		}
	}
	return chain
}

// TaskMadeBy judges the program that made a scheduled task (pid, created
// at createTime, running image: what Windows' report of the new task
// names), for the task's record: see classify's TaskCreator. Where it has
// exited, ABA's record of process starts says what it was and what
// started it.
func (e *Engine) TaskMadeBy(pid uint32, createTime int64, image string, highest bool) (why string, bad bool) {
	e.mu.Lock()
	cls := e.classifier
	e.mu.Unlock()
	if cls == nil || pid == 0 || image == "" {
		return "", false
	}
	chain := e.Chain(pid, createTime, image)
	for _, a := range chain {
		if e.Ops.IsSelf(a.Image) {
			return "", false // ABA's own task (its "check" task), made by its setup
		}
	}
	return cls.TaskCreator(chain, highest)
}

// WindowsFront reports whether image is a part of Windows (where Windows
// keeps its programs, signed by Microsoft) that doesn't run what it's
// given: Explorer, a service, the SSH server. A console or reg.exe started
// from one is the person's (or Windows'), not a program's behind it.
// Script hosts (mshta, rundll32, wscript…) aren't: malware runs as them.
func (e *Engine) WindowsFront(image string) bool {
	e.mu.Lock()
	cls := e.classifier
	e.mu.Unlock()
	if cls == nil || image == "" || !cls.SystemBinary(image) || classify.ScriptHost(filepath.Base(image)) {
		return false
	}
	return classify.OSVendorSigned(e.Ops.Verify(image))
}

// Chain is the process pid (created at createTime, running image) and what
// started it, running or not: see ancestors. One that has exited is known
// from ABA's record of process starts (createTime says which it was), as
// far as that goes; without createTime, only itself.
func (e *Engine) Chain(pid uint32, createTime int64, image string) []procinfo.Ancestor {
	self := procinfo.Ancestor{PID: pid, Image: image, CreateTime: createTime}
	if createTime != 0 && e.Ops.CreateTime(pid) == createTime {
		return append([]procinfo.Ancestor{self}, e.ancestors(pid)...)
	}
	self.Exited = true
	chain := []procinfo.Ancestor{self}
	if createTime == 0 {
		return chain
	}
	for _, a := range e.Ops.Lineage(pid, createTime) {
		a.Exited = a.Exited || a.CreateTime == 0 || e.Ops.CreateTime(a.PID) != a.CreateTime
		chain = append(chain, a)
	}
	return e.withCommandLines(chain)
}

// elevateVerdict: a program went to get administrator rights without the
// prompt (see detect.Elevate). Only malware does that, whatever the
// program is and whoever signed it: it's critical, and a trick (no rule
// covers it, none is offered from the alert). A file manager making itself
// the program folders open in is only told.
func elevateVerdict(el *detect.Elevate) classify.Verdict {
	if el == nil {
		el = &detect.Elevate{}
	}
	var reasons []string
	if el.Point == detect.MockFolder {
		reasons = append(reasons, "it tried to write in "+el.Where+" (\"Windows\" with a space after it): a look-alike of the Windows folder that tricks Windows into running a program as administrator without asking you. Only malware does that. ABA keeps that folder, locked, so the trick can't work")
		if el.Data != "" && !strings.EqualFold(strings.TrimRight(el.Data, `\`), strings.TrimRight(el.Where, `\`)) {
			reasons = append(reasons, "what it went for: "+el.Data)
		}
		if el.Refused {
			reasons = append(reasons, "Windows refused it: nothing was made there")
		}
	} else {
		h, _ := classify.HijackPointByID(el.Point)
		hosts := strings.Join(h.Hosts, " and ")
		switch {
		case el.Warn:
			reasons = append(reasons, "it made itself the program that opens your folders ("+el.Where+"). File managers that replace Explorer do that, and so does malware, to have Windows' backup tool (sdclt.exe) run it as administrator without asking you. If you just installed or set up a file manager, this is it")
		case el.Gone && el.Data == "":
			reasons = append(reasons, "it made the keys of "+el.Where+", where "+hosts+" (part of Windows, run as administrator without asking you) look for what to run: a way around the administrator prompt that only malware takes",
				"what it put there was gone again by the time ABA looked: malware cleans up once the trick has worked")
		default:
			reasons = append(reasons, "it wrote a command into "+el.Where+", where "+hosts+" (part of Windows, run as administrator without asking you) look for what to run: a way around the administrator prompt that only malware takes")
		}
		if el.Data != "" {
			reasons = append(reasons, "the command it put there: "+el.Data)
		}
		if el.Why != "" {
			reasons = append(reasons, el.Why)
		}
	}
	if el.Writer != "" {
		reasons = append(reasons, "it did it through "+el.Writer)
	}
	if el.Removed {
		reasons = append(reasons, "ABA took it out again")
	}
	if el.Warn {
		return classify.Verdict{Tier: config.TierWarn, Reasons: reasons}
	}
	return classify.Verdict{Tier: config.TierCritical, Evasion: true, Elevation: el.Point, Reasons: reasons}
}

// statProgram looks for a command's program on disk (tests replace it).
var statProgram = os.Stat

// FolderCommandBad judges a command a program made the one that opens
// folders (the folder hijack point: sdclt.exe runs it as administrator
// without asking). File managers that replace Explorer put their own
// program there: a program on disk, not a script host. A script host or a
// system tool running what it's given, a program that isn't there or no
// program at all is the trick, and why says what's wrong. An unsigned
// program is a file manager still (some are), with why saying so.
//
// vars are the %VARIABLES% Windows fills in for the person whose command
// it is (a command saved as "%ProgramFiles%\..." is a program on disk too).
func (e *Engine) FolderCommandBad(cmd string, vars map[string]string) (bad bool, why string) {
	prog := elevtrap.Program(cmd)
	if prog == "" {
		return true, "the command names no program"
	}
	if strings.Contains(prog, "%") {
		x, ok := sysenv.Expand(prog, vars)
		if !ok {
			return true, "the command names " + prog + ", by a variable that isn't one of Windows' own"
		}
		prog = x
	}
	name := filepath.Base(prog)
	if classify.ScriptHost(name) {
		return true, "the command runs " + name + ", which runs whatever it's given"
	}
	if !filepath.IsAbs(prog) {
		if strings.EqualFold(name, "explorer.exe") || strings.EqualFold(name, "explorer") {
			return false, ""
		}
		return true, "the command names " + name + " without saying where it is"
	}
	if _, err := statProgram(prog); err != nil {
		return true, "the command names " + prog + ", which isn't there"
	}
	if sig := e.Ops.Verify(prog); !sig.Valid {
		// Some file managers aren't signed (7-Zip's isn't): told, with
		// this said, not stopped. A program started through it as
		// administrator that reads a bait is caught on its own.
		return false, name + " isn't signed by anyone Windows vouches for"
	}
	return false, ""
}

// trickStarted lists what a way around the prompt (oa, a hijack point's
// write) has already started: the program its command names, running as
// administrator, started since a moment before the write. Not where the
// command runs a script host or a part of Windows (cmd, PowerShell…): which
// of those is the trick's can't be told from its file, and one that opens
// a bait is caught on its own (classify.ElevatedByTrick).
func (e *Engine) trickStarted(oa *detect.Access) (prog string, pids []uint32) {
	el := oa.Elevate
	if el == nil || el.Point == detect.MockFolder || el.Warn {
		return "", nil
	}
	e.mu.Lock()
	cls := e.classifier
	e.mu.Unlock()
	prog = el.Program
	if prog == "" {
		prog = elevtrap.Program(el.Data)
	}
	if prog == "" && el.Gone {
		// What it put there is gone: malware that cleans up has Windows
		// start a copy of itself, as Blank Grabber does.
		prog = oa.Image
	}
	if cls == nil || prog == "" || !filepath.IsAbs(prog) || classify.ScriptHost(filepath.Base(prog)) || cls.SystemBinary(prog) || e.Ops.IsSelf(prog) {
		return prog, nil
	}
	since := oa.Time.Add(-2 * time.Second)
	for _, p := range e.Ops.RunningImage(prog) {
		ct := e.Ops.CreateTime(p)
		if ct == 0 || fileTime(ct).Before(since) || !e.Ops.Elevated(p) || !e.touchable(p, prog) || e.isFrozen(p, ct) {
			continue
		}
		pids = append(pids, p)
	}
	// Oldest first: the copy the trick started before the copies it started.
	sort.Slice(pids, func(i, j int) bool { return e.Ops.CreateTime(pids[i]) < e.Ops.CreateTime(pids[j]) })
	return prog, pids
}

// elevateBait is the bait an elevation attempt is about, and its name.
func elevateBait(el *detect.Elevate) (id, name string) {
	if el != nil && el.Point == detect.MockFolder {
		return MockFolderTrap, mockFolderTrapName
	}
	return ElevationTrap, elevationTrapName
}
