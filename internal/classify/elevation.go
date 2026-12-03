package classify

import "time"

// What the ways around Windows' administrator prompt have in common on
// every system (see elevation_windows.go): the places in the registry they
// go through, for package elevtrap, which watches them.

// HijackPoint is a place in your part of the Windows registry that one of
// the programs Windows runs as administrator without asking reads what to
// run from: writing a command there, then starting that program, is a way
// around the administrator prompt. Nothing you install writes these (the
// folder one aside: see Folder).
type HijackPoint struct {
	ID string
	// Key is under your HKEY_CURRENT_USER\Software\Classes (Classes) or,
	// for the environment, under HKEY_CURRENT_USER (Value names the one
	// value that counts there).
	Key     string
	Classes bool
	Value   string
	// Hosts are the programs it tricks (for the alert).
	Hosts []string
	// Folder: Explorer replacements make themselves the program that opens
	// folders here, legitimately (see elevtrap's judgement of a folder
	// command).
	Folder bool
}

// HijackPoints are the places ABA watches (see package elevtrap). Never
// made ahead of time as decoys: an empty key there changes how Windows
// opens Settings links.
var HijackPoints = []HijackPoint{
	{ID: "ms-settings", Key: `ms-settings\Shell\Open\command`, Classes: true, Hosts: []string{"fodhelper.exe", "ComputerDefaults.exe"}},
	{ID: "launcher.systemsettings", Key: `Launcher.SystemSettings\Shell\Open\command`, Classes: true, Hosts: []string{"slui.exe", "changepk.exe"}},
	{ID: "exefile", Key: `exefile\shell\open\command`, Classes: true, Hosts: []string{"sdclt.exe", "slui.exe"}},
	{ID: "exefile-runas", Key: `exefile\shell\runas\command`, Classes: true, Hosts: []string{"sdclt.exe"}},
	{ID: "mscfile", Key: `mscfile\shell\open\command`, Classes: true, Hosts: []string{"eventvwr.exe", "CompMgmtLauncher.exe"}},
	{ID: "folder", Key: `Folder\shell\open\command`, Classes: true, Hosts: []string{"sdclt.exe"}, Folder: true},
	{ID: "wsreset", Key: `AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2\Shell\open\command`, Classes: true, Hosts: []string{"WSReset.exe"}},
	{ID: "windir", Key: `Environment`, Value: "windir", Hosts: []string{"the SilentCleanup task"}},
	{ID: "systemroot", Key: `Environment`, Value: "systemroot", Hosts: []string{"Windows' scheduled tasks"}},
}

// HijackPointByID is the hijack point named id.
func HijackPointByID(id string) (HijackPoint, bool) {
	for _, h := range HijackPoints {
		if h.ID == id {
			return h, true
		}
	}
	return HijackPoint{}, false
}

// Where is the hijack point as people see it in the registry editor.
func (h HijackPoint) Where() string {
	if h.Classes {
		return `HKCU\Software\Classes\` + h.Key
	}
	return `HKCU\` + h.Key + ` (` + h.Value + `)`
}

// Trick is how a process got administrator rights without the prompt.
type Trick struct {
	Route string // what was tricked: "fodhelper.exe", "CMSTPLUA", "the SilentCleanup task"…
	Why   string // the reason, a sentence's worth
}

// ArmedFor is how long a hijack point someone wrote to is linked to the
// program that then got its rights through it (see Classifier.Armed).
const ArmedFor = 2 * time.Minute
