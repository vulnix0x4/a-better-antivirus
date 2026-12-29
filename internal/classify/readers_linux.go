package classify

// Which Linux programs are of a kind ABA knows (see readers.go), and how it
// tells you opened a bait yourself.
//
// Linux has no signatures: a program counts as the genuine one when a
// package owns it, in a folder only root can write to (see package
// provenance). A "gedit" in your home folder is judged as any other
// program there. Backup, sync and antivirus tools are judged in
// rules_linux.go already (backupTools, indexers).

import (
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

var readerSpecs = []readerSpec{
	// Text and document editors with a window. (vim, nano and emacs in a
	// terminal are judged by who started them: rules_linux.go.)
	{readerEditor, "Text Editor", []string{"gedit", "gnome-text-editor"}, "", nil},
	{readerEditor, "Kate", []string{"kate", "kwrite"}, "", nil},
	{readerEditor, "Mousepad", []string{"mousepad"}, "", nil},
	{readerEditor, "Xed", []string{"xed", "pluma"}, "", nil},
	{readerEditor, "Geany", []string{"geany"}, "", nil},
	{readerEditor, "LibreOffice", []string{"soffice.bin"}, "", nil},
	{readerEditor, "VS Code", []string{"code", "code-insiders"}, "", nil},
	{readerEditor, "Sublime Text", []string{"sublime_text"}, "", nil},

	// Web browsers.
	{readerBrowser, "Firefox", []string{"firefox", "firefox-bin", "firefox-esr"}, "", nil},
	{readerBrowser, "Chrome", []string{"chrome"}, "", nil},
	{readerBrowser, "Chromium", []string{"chromium", "chromium-browser"}, "", nil},
	{readerBrowser, "Edge", []string{"msedge"}, "", nil},
	{readerBrowser, "Brave", []string{"brave"}, "", nil},
	{readerBrowser, "Opera", []string{"opera"}, "", nil},
	{readerBrowser, "Vivaldi", []string{"vivaldi-bin"}, "", nil},

	// Chat apps.
	{readerChat, "Discord", []string{"Discord", "DiscordPTB", "DiscordCanary"}, "", nil},
	{readerChat, "Telegram", []string{"telegram-desktop", "Telegram"}, "", nil},
	{readerChat, "Slack", []string{"slack"}, "", nil},
	{readerChat, "Signal", []string{"signal-desktop"}, "", nil},
}

// readerOf is the program of a kind that image is, if it's the genuine one.
func (c *Classifier) readerOf(image string, pid uint32, sig *provenance.Result) reader {
	if sig == nil || !sig.Valid || image == "" || c.Env.locate(image, pid) == locUserWritable {
		return reader{}
	}
	name := filepath.Base(image)
	for _, r := range readerSpecs {
		if containsExact(r.exes, name) {
			return reader{kind: r.kind, name: r.name}
		}
	}
	return reader{}
}

// openers are what a file manager opens a file through, which pass it on
// to the program on their command line (xdg-open is a shell script).
var openers = set("xdg-open", "gio", "gio-launch-desktop", "kde-open", "kde-open5", "kde-open6", "exo-open")

// openedByYou reports whether you opened the bait yourself: its file is on
// the program's command line, and the file manager you use started it
// (when you double-click a file, or pick "Open with"), maybe through
// xdg-open and the like with the file on theirs too. A file manager that
// isn't a package's own, or anything else on the way, and it isn't sure.
// (An editor that's started for the desktop over D-Bus gets the file in a
// message, as on macOS: then ABA can't tell.)
func (c *Classifier) openedByYou(image string, pid uint32, bait Bait, r reader) (how string, sure int) {
	if bait.Path == "" || pid == 0 || !strings.Contains(strings.Join(view.Args(pid), " "), bait.Path) {
		return "", notYou
	}
	cur := view.Parent(pid)
	for depth := 0; depth < 4 && cur > 1; depth++ {
		img := view.Image(cur)
		if img == "" || !view.Verify(img).Valid {
			break
		}
		name := toolName(filepath.Base(img))
		if fileManagers[name] {
			return "from " + name + ", your file manager", surelyYou
		}
		args := view.Args(cur)
		via := openers[name]
		if kinds[name] == kindShell && len(args) > 1 {
			via = openers[filepath.Base(args[1])] // sh /usr/bin/xdg-open <file>
		}
		if !via || !strings.Contains(strings.Join(args, " "), bait.Path) {
			break
		}
		cur = view.Parent(cur)
	}
	return "", notYou
}

// webNetworkProcess: macOS only (Safari's WebKit network process).
func webNetworkProcess(string, provenance.Result) bool { return false }

// KeychainClient recognizes only the packaged daemon reading its own
// files. Other tools in the same package (kwallet-query) are ordinary readers.
func (c *Classifier) KeychainClient(image string, pid uint32, sig provenance.Result, path string) string {
	if !sig.Valid {
		return ""
	}
	switch image {
	case "/usr/bin/gnome-keyring-daemon":
		if sig.Signer == "gnome-keyring" && filepath.Ext(path) == ".keyring" {
			return "GNOME Keyring"
		}
	case "/usr/bin/kwalletd5":
		if (sig.Signer == "libkf5wallet-bin" || sig.Signer == "kf5-kwallet" || sig.Signer == "kwallet5" || sig.Signer == "kwalletd5") && filepath.Ext(path) == ".kwl" {
			return "KWallet"
		}
	case "/usr/bin/kwalletd6", "/usr/bin/ksecretd":
		if (sig.Signer == "kwallet" || sig.Signer == "kwallet6" || sig.Signer == "kf6-kwallet" || sig.Signer == "kwalletd6") && filepath.Ext(path) == ".kwl" {
			return "KWallet"
		}
	}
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
