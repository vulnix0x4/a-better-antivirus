package classify

// Ways around the administrator prompt (UAC bypasses). Windows lets a few of
// its own programs run as administrator without asking you, and some of
// those then run whatever your part of the registry tells them to: put a
// command in the right place and start the program, and the command runs
// as administrator, no prompt. Stealers do that to read browsers' keys,
// switch Defender off or set themselves up to start as administrator at
// every sign-in (Blank Grabber through ComputerDefaults.exe, KuinaExtractor
// through fodhelper.exe and later SilentCleanup, BigoApp through CMSTPLUA:
// issue #101). UACMe (github.com/hfiref0x/UACME) lists them.
//
// A program that got its rights that way is judged as what it is, a
// stealer at work, and gets none of the passes ABA gives administrators'
// own programs (see Classifier.ElevatedByTrick and the engine): an
// administrator's tools are started by them, through the prompt, never
// through one of these.

import (
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// autoElevate are the parts of Windows that run as administrator without
// asking and run what your part of the registry tells them to (each by its
// file name, in System32 or SysWOW64, signed by Microsoft):
//
//   - what they're tricked into through (Via, a hijack point: see
//     HijackPoints), for the alert;
//   - what they start themselves in normal use (Starts, Windows' own
//     programs in System32): anything else they start was put there.
//
// fodhelper.exe and ComputerDefaults.exe open a Settings page, which
// Windows starts through COM, not as their child; sdclt.exe opens the old
// Backup and Restore panel (control.exe) or restarts itself as
// administrator; eventvwr.exe and CompMgmtLauncher.exe open their console
// in mmc.exe; cmstp.exe (Connection Manager's profile installer) runs its
// own helpers. A Windows program they start that way reading a bait is
// judged as before. Relays are those of its own programs that run the
// hijacked command for it (sdclt.exe's control.exe opens a folder, which
// runs the folder command): what they start that isn't a program of
// Windows' own, or is a script host, was put there.
var autoElevate = map[string]struct {
	Via    []string // hijack point IDs (see HijackPoints)
	Starts []string // its own programs it starts in normal use
	Relays []string // of those, the ones that run the hijacked command
}{
	"fodhelper.exe":        {Via: []string{"ms-settings"}},
	"computerdefaults.exe": {Via: []string{"ms-settings"}},
	"sdclt.exe":            {Via: []string{"folder", "exefile"}, Starts: []string{"control.exe", "sdclt.exe"}, Relays: []string{"control.exe"}},
	"slui.exe":             {Via: []string{"launcher.systemsettings", "exefile"}, Starts: []string{"slui.exe"}},
	"changepk.exe":         {Via: []string{"launcher.systemsettings"}},
	"eventvwr.exe":         {Via: []string{"mscfile"}, Starts: []string{"mmc.exe"}},
	"compmgmtlauncher.exe": {Via: []string{"mscfile"}, Starts: []string{"mmc.exe"}},
	"wsreset.exe":          {Via: []string{"wsreset"}},
	"cmstp.exe":            {Starts: []string{"cmmon32.exe", "cmdl32.exe", "cmstp.exe"}},
}

// silentCleanup is what Windows' SilentCleanup task runs (as administrator,
// for anyone who signs in, with no prompt even at "Always notify"):
// %windir%\system32\cleanmgr.exe /autoclean /d %systemdrive%. %windir% is
// read from your own environment first, so setting it to a command of your
// own (and "&REM " to cut off the rest) runs that instead (UACMe 34).
const silentCleanup = `\system32\cleanmgr.exe /autoclean`

// ElevatedByTrick reports whether pid (running image) runs as administrator because
// something went around the prompt for it (see autoElevate, skipPrompt
// and silentCleanup): somewhere up the chain of processes that started it
// is one of those, made to start something it doesn't in normal use.
// Only for a program running as administrator (Elevated), and only where
// the chain says so for sure; nothing is assumed where it can't be seen.
func (c *Classifier) ElevatedByTrick(pid uint32, image string) (Trick, bool) {
	if pid == 0 || c.Elevated == nil || c.Ancestors == nil || c.Verify == nil || !c.Elevated(pid) {
		return Trick{}, false
	}
	return c.trickIn(image, pid, c.Ancestors(pid))
}

// trickIn looks for a way around the prompt in chain, the processes that
// started pid (whose program is image, "" if not known yet), parent first.
func (c *Classifier) trickIn(image string, pid uint32, chain []procinfo.Ancestor) (Trick, bool) {
	name := ""
	if image != "" {
		name = filepath.Base(image)
	}
	if c.CommandLine != nil {
		if t, ok := c.silentCleanupMark(name, image, c.CommandLine(pid)); ok {
			return t, true
		}
	}
	var through []string
	childImg, belowImg := image, ""
	for i, a := range chain {
		if i >= ancestorWalk || a.Image == "" || !strings.Contains(a.Image, `\`) {
			break
		}
		n := strings.ToLower(filepath.Base(a.Image))
		switch {
		case n == "dllhost.exe" && c.windowsOwn(a.Image):
			if what := skipPrompt[surrogateHosts(a.CmdLine)]; what != "" {
				return Trick{Route: what, Why: c.trickWhy(name, what, through,
					"a part of Windows that malware uses to get administrator rights without the prompt (dllhost.exe /Processid:"+surrogateHosts(a.CmdLine)+")")}, true
			}
		case autoElevateHost(n) && c.windowsOwn(a.Image):
			if childImg == "" || !strings.Contains(childImg, `\`) {
				// What it started isn't known (its file couldn't be read):
				// nothing is concluded from that.
				return Trick{}, false
			}
			if !c.startsItself(n, childImg) || c.relayed(n, childImg, belowImg) {
				return Trick{Route: filepath.Base(a.Image), Why: c.trickWhy(name, filepath.Base(a.Image), through,
					"a part of Windows that runs as administrator without asking you, which malware tricks into starting its own programs ("+c.hijackedBy(n)+")")}, true
			}
		}
		if t, ok := c.silentCleanupMark(name, a.Image, a.CmdLine); ok {
			return t, true
		}
		through = append(through, n)
		childImg, belowImg = a.Image, childImg
	}
	return Trick{}, false
}

// relayed reports whether relay, one of the auto-elevating program n's own
// programs that runs a hijacked command for it, started child that way:
// child is a script host, or not a program of Windows' own.
func (c *Classifier) relayed(n, relay, child string) bool {
	if child == "" || !strings.Contains(child, `\`) || !strings.Contains(relay, `\`) {
		return false
	}
	rn := strings.ToLower(filepath.Base(relay))
	for _, r := range autoElevate[n].Relays {
		if rn == r && c.windowsOwn(relay) {
			return ScriptHost(filepath.Base(child)) || !c.windowsProgram(child)
		}
	}
	return false
}

// windowsProgram is windowsOwn, and Windows' programs kept in the Windows
// folder itself (explorer.exe, which Backup and Restore's panel opens
// folders with).
func (c *Classifier) windowsProgram(image string) bool {
	if paths.Same(filepath.Dir(image), c.Env.WinDir) {
		sig := c.Verify(image)
		return sig.Valid && osVendor(sig.Signer)
	}
	return c.windowsOwn(image)
}

// ancestorWalk is how far up a chain the ways around the prompt are looked
// for: everything a tricked program started, and what that started, is
// part of it (a loader that starts a script that starts Python…).
const ancestorWalk = 8

func autoElevateHost(n string) bool { _, ok := autoElevate[n]; return ok }

// windowsOwn reports whether image is Windows' own program, where Windows
// keeps it (System32 or SysWOW64) and signed by Microsoft.
func (c *Classifier) windowsOwn(image string) bool {
	dir := filepath.Dir(image)
	if !paths.Same(dir, filepath.Join(c.Env.WinDir, "System32")) && !paths.Same(dir, filepath.Join(c.Env.WinDir, "SysWOW64")) {
		return false
	}
	sig := c.Verify(image)
	return sig.Valid && osVendor(sig.Signer)
}

// startsItself reports whether child (a program's path; "" if not known) is
// what the auto-elevating program n starts in normal use: one of its own
// programs, where Windows keeps them. Not known: not assumed to be.
func (c *Classifier) startsItself(n, child string) bool {
	if child == "" || !strings.Contains(child, `\`) {
		return false
	}
	cn := strings.ToLower(filepath.Base(child))
	for _, s := range autoElevate[n].Starts {
		if cn == s {
			return c.windowsOwn(child)
		}
	}
	return false
}

// hijackedBy names where in your registry the program n is tricked from,
// for the alert.
func (c *Classifier) hijackedBy(n string) string {
	var keys []string
	for _, id := range autoElevate[n].Via {
		if h, ok := HijackPointByID(id); ok {
			k := h.Where()
			if c.Armed != nil {
				if who := c.Armed(h.ID); who != "" {
					return "its command was put in " + k + " by " + who
				}
			}
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		if n == "cmstp.exe" {
			return "a Connection Manager profile's setup commands"
		}
		return "a command put in your part of the registry"
	}
	return "a command put in " + strings.Join(keys, " or ")
}

// silentCleanupMark reports whether a process (image, cmdline) is what the
// SilentCleanup task ran with %windir% set to something of the attacker's:
// its command line carries the rest of the task's own command, and it isn't
// Windows' Disk Cleanup. name is the reader's, for the alert.
func (c *Classifier) silentCleanupMark(name, image, cmdline string) (Trick, bool) {
	if cmdline == "" || !strings.Contains(strings.ToLower(cmdline), silentCleanup) {
		return Trick{}, false
	}
	if image != "" && paths.Same(image, filepath.Join(c.Env.WinDir, `System32\cleanmgr.exe`)) {
		return Trick{}, false
	}
	why := "Windows' SilentCleanup task, which runs as administrator for anyone, ran " + filepath.Base(image) + " instead of Disk Cleanup (" + strings.TrimSpace(cmdline) + "): someone set %windir% in your environment to a command of theirs, a way around the administrator prompt that only malware takes"
	if c.Armed != nil {
		if who := c.Armed("windir"); who != "" {
			why += "; %windir% was set by " + who
		}
	}
	n := name
	if n == "" {
		n = "it"
	}
	return Trick{Route: "the SilentCleanup task", Why: n + " got administrator rights without the prompt: " + why}, true
}

// trickWhy is the reason for a program (name) started through what (by
// way of through) that is described by how.
func (c *Classifier) trickWhy(name, what string, through []string, how string) string {
	if name == "" {
		name = "it"
	}
	by := ""
	if len(through) > 0 {
		by = " (by way of " + strings.Join(through, ", ") + ")"
	}
	return name + " got administrator rights without the prompt: it was started through " + what + by + ", " + how + ": nothing you start yourself goes that way"
}

// byTrick is the verdict on a bait's reader running as administrator
// because something went around the prompt for it: critical, and a trick
// (Evasion: no rule covers it unless made for tricks, and it's never
// trusted from an alert).
func (c *Classifier) byTrick(image string, pid uint32, sigNote string) (Verdict, bool) {
	if pid == 0 || c.Elevated == nil || c.Ancestors == nil || c.Verify == nil || !c.Elevated(pid) {
		return Verdict{}, false
	}
	t, ok := c.trickIn(image, pid, c.Ancestors(pid))
	if !ok {
		return Verdict{}, false
	}
	return Verdict{Tier: config.TierCritical, Evasion: true, Elevation: t.Route, Reasons: []string{t.Why, sigNote}}, true
}

// byTask judges a program started by Windows' Task Scheduler (its chain
// reaches svchost.exe, through Windows' consoles at most) by the scheduled
// task that started it, when ABA saw that task being made by a program that
// was a stealer at work then (see TaskBorn): a stealer that set itself up
// to start at every sign-in, and has been stopped since, is still the same
// stealer after the restart (BigoApp's App_<user> task, issue #101).
func (c *Classifier) byTask(image, name string, pid uint32, sigNote string) (Verdict, bool) {
	if c.TaskBorn == nil || c.Ancestors == nil || pid == 0 {
		return Verdict{}, false
	}
	// What the task started: the reader, or the console it went through.
	img, cmd := image, ""
	if c.CommandLine != nil {
		cmd = c.CommandLine(pid)
	}
	for i, a := range c.Ancestors(pid) {
		if i >= ancestorWalk || a.Image == "" || !strings.Contains(a.Image, `\`) {
			return Verdict{}, false
		}
		n := strings.ToLower(filepath.Base(a.Image))
		if n == "svchost.exe" && c.windowsOwn(a.Image) {
			why, ok := c.TaskBorn(img, cmd)
			if !ok {
				return Verdict{}, false
			}
			return Verdict{Tier: config.TierCritical, Reasons: []string{name + " was started by a scheduled task that " + why, sigNote}}, true
		}
		if !goBetweens[n] || c.Env.locate(a.Image, a.PID) != locSystem {
			return Verdict{}, false
		}
		img, cmd = a.Image, a.CmdLine
	}
	return Verdict{}, false
}

// TaskCreator judges the program that made a scheduled task, for the
// task's record (see TaskBorn): chain is the creator and what started it,
// creator first (Exited where it has: its PID is then not used). highest:
// the task runs with the highest rights there are, which only a program
// running as administrator may ask for.
//
// It's a stealer at work if one on the way got its rights by a trick
// (looking past the consoles and schtasks.exe it went through). Otherwise
// the first real program on the way decides: one that would be critical
// reading a bait by itself (unsigned in your Downloads...), unless it runs
// as administrator through the prompt, as installers do: an installer
// making its updater's task isn't a stealer, whatever it is.
func (c *Classifier) TaskCreator(chain []procinfo.Ancestor, highest bool) (why string, bad bool) {
	if c.Verify == nil {
		return "", false
	}
	for i, a := range chain {
		if i >= ancestorWalk || a.Image == "" || !strings.Contains(a.Image, `\`) {
			return "", false
		}
		n := strings.ToLower(filepath.Base(a.Image))
		var t Trick
		ok := false
		if !a.Exited {
			t, ok = c.ElevatedByTrick(a.PID, a.Image)
		} else {
			// (Gone: what started it, as ABA's record has it, says
			// whether a trick did.)
			t, ok = c.trickIn(a.Image, 0, chain[i+1:])
		}
		if ok {
			return "was made by " + filepath.Base(a.Image) + " while it ran as administrator without the prompt (through " + t.Route + ")", true
		}
		if (goBetweens[n] || n == "schtasks.exe") && c.Env.locate(a.Image, a.PID) == locSystem {
			continue
		}
		pid := a.PID
		if a.Exited {
			pid = 0
		}
		switch {
		case pid != 0 && c.Elevated != nil && c.Elevated(pid):
			return "", false // administrator through the prompt: an installer
		case pid == 0 && highest:
			return "", false // (only an administrator's program makes such a task)
		}
		v := c.Final(a.Image, pid, Bait{}, c.Verify(a.Image))
		if v.Ignored || v.Tier != config.TierCritical {
			return "", false
		}
		why = "was made by " + filepath.Base(a.Image)
		if len(v.Reasons) > 0 {
			why += " (" + v.Reasons[0] + ")"
		}
		return why, true
	}
	return "", false
}
