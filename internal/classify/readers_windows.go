package classify

// Which Windows programs are of a kind ABA knows (see readers.go), and how
// it tells you opened a bait yourself.
//
// A program counts only as the genuine one: its file's name, a valid
// signature from its maker, and installed where only an administrator can
// put it (Program Files, the Windows folder) or where it installs for one
// person (dirs). A "notepad.exe" in Downloads is judged as any other
// program there. (One that's genuine and signed in a folder of yours may
// still run a DLL it was given there: the engine looks for that too.)

import (
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

var readerSpecs = []readerSpec{
	// Text and document editors. (Notepad is in the Windows folder on
	// Windows 10, an app in Program Files\WindowsApps on Windows 11.)
	{readerEditor, "Notepad", []string{"notepad.exe"}, "Microsoft", nil},
	{readerEditor, "WordPad", []string{"wordpad.exe"}, "Microsoft", nil},
	{readerEditor, "Word", []string{"winword.exe"}, "Microsoft", nil},
	{readerEditor, "VS Code", []string{"code.exe", "code - insiders.exe"}, "Microsoft", []string{`\appdata\local\programs\microsoft vs code`}},
	{readerEditor, "Notepad++", []string{"notepad++.exe"}, "Notepad++", nil},
	{readerEditor, "Sublime Text", []string{"sublime_text.exe"}, "Sublime HQ", nil},

	// Web browsers (the same as the catalog's browser baits).
	{readerBrowser, "Chrome", []string{"chrome.exe"}, "Google", []string{`\appdata\local\google\chrome\application`}},
	{readerBrowser, "Edge", []string{"msedge.exe"}, "Microsoft", nil},
	{readerBrowser, "Brave", []string{"brave.exe"}, "Brave Software", []string{`\appdata\local\bravesoftware\brave-browser\application`}},
	{readerBrowser, "Firefox", []string{"firefox.exe"}, "Mozilla", []string{`\appdata\local\mozilla firefox`}},
	{readerBrowser, "Opera", []string{"opera.exe"}, "Opera Norway", []string{`\appdata\local\programs\opera`}},
	{readerBrowser, "Vivaldi", []string{"vivaldi.exe"}, "Vivaldi Technologies", []string{`\appdata\local\vivaldi\application`}},

	// Chat apps.
	{readerChat, "Discord", []string{"discord.exe", "discordptb.exe", "discordcanary.exe"}, "Discord",
		[]string{`\appdata\local\discord`, `\appdata\local\discordptb`, `\appdata\local\discordcanary`}},
	{readerChat, "Telegram", []string{"telegram.exe"}, "Telegram", []string{`\appdata\roaming\telegram desktop`}},
	{readerChat, "Slack", []string{"slack.exe"}, "Slack Technologies", []string{`\appdata\local\slack`}},
	{readerChat, "Signal", []string{"signal.exe"}, "Signal Messenger", []string{`\appdata\local\programs\signal-desktop`}},

	// Cloud drives that keep your folders in sync.
	{readerSync, "OneDrive", []string{"onedrive.exe"}, "Microsoft", []string{`\appdata\local\microsoft\onedrive`}},
	{readerSync, "Dropbox", []string{"dropbox.exe"}, "Dropbox", []string{`\appdata\roaming\dropbox\bin`}},
	{readerSync, "Google Drive", []string{"googledrivefs.exe"}, "Google", nil},
}

// backupVendors are the exact names backup companies sign their programs
// with (as securityVendors), with the name to show: every program of
// theirs, installed in Program Files, is a backup tool. (Security
// companies' programs there, SecurityVendor, are antivirus tools.) Most of
// them run as a service, outside your session, whose reads are never a
// sweep anyway; these are for the parts that run as you.
var backupVendors = map[string]string{
	"acronis international gmbh": "Acronis",
	"paramount software uk ltd":  "Macrium Reflect",
	"veeam software group gmbh":  "Veeam",
	"backblaze, inc.":            "Backblaze", "backblaze inc": "Backblaze",
}

// readerOf is the program of a kind that image is, if it's the genuine one.
func (c *Classifier) readerOf(image string, pid uint32, sig *provenance.Result) reader {
	if sig == nil || !sig.Valid || image == "" {
		return reader{}
	}
	loc := c.Env.locate(image, 1)
	adminOnly := loc == locSystem || loc == locProgramFiles
	exe := strings.ToLower(filepath.Base(image))
	signer := strings.ToLower(sig.Signer)
	for _, r := range readerSpecs {
		if !contains(r.exes, exe) || !strings.Contains(signer, strings.ToLower(r.signer)) {
			continue
		}
		if adminOnly || installedFor(image, r.dirs) {
			return reader{kind: r.kind, name: r.name}
		}
	}
	if !adminOnly {
		return reader{}
	}
	if v := SecurityVendor(*sig); v != "" {
		return reader{kind: readerBackup, name: v}
	}
	if v := backupVendors[strings.Join(strings.Fields(signer), " ")]; v != "" {
		return reader{kind: readerBackup, name: v}
	}
	return reader{}
}

// installedFor reports whether image is in one of dirs (lower case parts
// of a path: `\appdata\local\discord`), inside a user's folder.
func installedFor(image string, dirs []string) bool {
	p := strings.ToLower(filepath.Dir(image)) + `\`
	if !strings.Contains(p, `\users\`) {
		return false
	}
	for _, d := range dirs {
		if strings.Contains(p, d+`\`) {
			return true
		}
	}
	return false
}

// shellOpeners are what may stand between File Explorer and the program it
// opened a file in: Windows' "Open with" window.
var shellOpeners = set("openwith.exe")

// openedByYou reports whether you opened the bait yourself: its file is on
// the program's command line, and File Explorer started it (when you
// double-click a file, or pick "Open with"). Through Windows' own "Open
// with" window, or a stand-in of the program's own name in the Windows
// folder (Windows 11's notepad.exe there starts the Notepad app), but
// nothing else.
func (c *Classifier) openedByYou(image string, pid uint32, bait Bait, r reader) (how string, sure int) {
	if bait.Path == "" || c.CommandLine == nil || c.Ancestors == nil {
		return "", notYou
	}
	cmd := strings.ToLower(strings.ReplaceAll(c.CommandLine(pid), "/", `\`))
	if !strings.Contains(cmd, strings.ToLower(bait.Path)) {
		return "", notYou
	}
	exe := strings.ToLower(filepath.Base(image))
	for i, a := range c.Ancestors(pid) {
		if i == 3 || a.Image == "" || a.Unconfirmed || a.Claimed != "" {
			break // (Explorer only named as the parent, not seen starting it: not you)
		}
		if c.FileManager(a.Image) {
			return "from File Explorer", surelyYou
		}
		n := strings.ToLower(filepath.Base(a.Image))
		if c.Env.locate(a.Image, 1) != locSystem || !(shellOpeners[n] || n == exe) {
			break
		}
	}
	return "", notYou
}

// webNetworkProcess: macOS only (Safari's WebKit network process).
func webNetworkProcess(string, provenance.Result) bool { return false }

// KeychainClient is macOS's (readers_darwin.go), whose login keychain is
// opened by every program that keeps a password in it, and Linux's
// (readers_linux.go), for the keyring's own daemons. Not here.
func (c *Classifier) KeychainClient(image string, pid uint32, sig provenance.Result, path string) string {
	return ""
}

// agentOwnApp is macOS's (readers_darwin.go): the keychain is a Mac store.
func agentOwnApp(string, provenance.Result, string) bool { return false }

// agentAddOnHost is macOS's (readers_darwin.go).
func agentAddOnHost(string, provenance.Result, string) bool { return false }

// addOnHostAgent is macOS's (readers_darwin.go).
func addOnHostAgent(string, provenance.Result) string { return "" }

// ownAppAgent is macOS's (readers_darwin.go).
func ownAppAgent(string, provenance.Result) string { return "" }
