package classify

// Which macOS apps are of a kind ABA knows (see readers.go), and how it
// tells you most likely opened a bait yourself.
//
// An app counts only as the genuine one: its name, a valid signature from
// its maker (Apple's own for Apple's apps, a Developer ID whose name Apple
// checked for everyone else), and installed in Applications or the
// system, not run from where downloads land. Its helpers (Google Chrome
// Helper, Discord Helper) are inside its bundle and count as the app.
// Backup, sync and antivirus tools are judged in rules_darwin.go already
// (backupTools, scanners).

import (
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Signers: "(TEAMID)", the developer's team, or "^Legal Name (", the
// exact legal name on its certificate (provenance.SignedBy). Where the team
// is only known from others' pages, the legal name is accepted as well;
// docs/test-runs/2026-12-14-running-code.md lists each one's source.
var readerSpecs = []readerSpec{
	// Text and document editors ("" signer: Apple's own).
	{readerEditor, "TextEdit", []string{"TextEdit"}, "", nil},
	{readerEditor, "Word", []string{"Microsoft Word"}, "(UBF8T346G9)|^Microsoft Corporation (", nil},
	{readerEditor, "VS Code", []string{"Visual Studio Code", "Visual Studio Code - Insiders"}, "(UBF8T346G9)|^Microsoft Corporation (", nil},
	{readerEditor, "Sublime Text", []string{"Sublime Text"}, "(Z6D26JE4Y4)|^Sublime HQ Pty Ltd (", nil},
	{readerEditor, "BBEdit", []string{"BBEdit"}, "(W52GZAXT98)|^Bare Bones Software, Inc. (", nil},

	// Web browsers.
	{readerBrowser, "Safari", []string{"Safari"}, "", nil},
	{readerBrowser, "Chrome", []string{"Google Chrome"}, "(EQHXZ8M8AV)", nil},
	{readerBrowser, "Edge", []string{"Microsoft Edge"}, "(UBF8T346G9)|^Microsoft Corporation (", nil},
	{readerBrowser, "Firefox", []string{"Firefox"}, "(43AQ936H96)", nil},
	{readerBrowser, "Brave", []string{"Brave Browser"}, "(KL8N8XSYF4)", nil},
	{readerBrowser, "Opera", []string{"Opera"}, "(A2P9LX4JPN)|^Opera Software AS (|^Opera Norway AS (", nil},
	{readerBrowser, "Vivaldi", []string{"Vivaldi"}, "(4XF3XNRN6Y)", nil},

	// Chat apps. (Discord's own installer keeps the app it runs in your
	// Application Support folder, one folder per version, app-0.0.427:
	// the final Mac run, 2026-12-15. Only its signature makes it Discord.)
	{readerChat, "Discord", []string{"Discord", "Discord PTB", "Discord Canary"}, "(53Q6R32WPB)|^Discord, Inc. (",
		[]string{"/library/application support/discord/app-", "/library/application support/discordptb/app-", "/library/application support/discordcanary/app-"}},
	{readerChat, "Telegram", []string{"Telegram", "Telegram Desktop"}, "(6N38VWS5BX)|(C67CF9S4VU)|^Telegram FZ-LLC (", nil},
	{readerChat, "Slack", []string{"Slack"}, "(BQR82RBBHL)|^SLACK TECHNOLOGIES L.L.C. (", nil},
	{readerChat, "Signal", []string{"Signal"}, "(U68MSDN6DR)", nil},
}

// webNetworkProcess: Safari's network process (and any web view's), Apple's
// com.apple.WebKit.Networking. It isn't inside Safari.app (launchd starts it
// from WebKit), so readerOf never took it for the browser, and Safari's
// lookups were judged as a system program's: a honey host Safari was driven
// to during a Screen Sharing session was noted quietly and the session went
// on (test 2026-12-14).
func webNetworkProcess(image string, sig provenance.Result) bool {
	return sig.Valid && osVendor(sig.Signer) && inSystem(image) &&
		strings.Contains(image, "/WebKit.framework/") && filepath.Base(image) == "com.apple.WebKit.Networking"
}

// outerApp is the name of the app bundle image is in, the outermost one
// ("Google Chrome" for its helpers too); "" if none.
func outerApp(image string) string {
	i := strings.Index(image, ".app/")
	if i < 0 {
		return ""
	}
	return filepath.Base(image[:i])
}

// installedApp reports whether image is in an app installed in
// Applications (yours or everyone's) or in the system.
func installedApp(image string) bool {
	if inSystem(image) || strings.HasPrefix(image, "/Applications/") {
		return true
	}
	// ~/Applications
	parts := strings.Split(image, "/")
	return len(parts) > 4 && parts[1] == "Users" && parts[3] == "Applications"
}

// ownInstall reports whether image is in an app under one of dirs (lower
// case parts of a path) in a person's own folder: where that app's own
// installer keeps it.
func ownInstall(image string, dirs []string) bool {
	parts := strings.Split(image, "/")
	if len(parts) < 4 || parts[1] != "Users" {
		return false
	}
	low := strings.ToLower(image)
	for _, d := range dirs {
		if i := strings.Index(low, d); i > 0 && strings.Count(low[:i], "/") == 2 {
			return true // (~/Library/…: right under the person's home)
		}
	}
	return false
}

// KeychainClient says why a read of your login keychain by pid (image,
// whose running code is signed as sig) is an app keeping its own passwords
// there, through the system's keychain ("" when it isn't): on macOS every
// program that saves a password opens the keychain's file itself, and
// what's in it stays locked to each item's own app. By the code that runs,
// never by a name or a folder alone:
//   - part of macOS: Apple's own code in the system's folders (the signed
//     system volume);
//   - an installed app: code signed with a signature Apple issued (a
//     Developer ID, the App Store, Apple's), inside an app bundle in
//     Applications (everyone's or yours), or where a known app's own
//     installer keeps it (Discord's app-* folder: readerOf).
//
// Never a shell, an interpreter, a script host or a tool that reads,
// copies, packs or sends what it's told to (security, sqlite3, cat, cp,
// python3, node, osascript, curl…), however it's signed and wherever it
// is: they run someone else's wishes. Never from where downloads land (a
// download folder, a disk image, a translocated copy, a temporary folder).
// The caller still judges the chain: a read made critical by what started
// it is never let go for this. The owner, 2026-12-15: a warning a day per
// app for what every Mac app does is what ABA must not do.
func (c *Classifier) KeychainClient(image string, pid uint32, sig provenance.Result, path string) string {
	if image == "" || !sig.Valid {
		return ""
	}
	name := filepath.Base(image)
	if _, kind := kinds[toolName(name)]; kind || runtimes[name] || runtimes[toolName(name)] || keychainNever[name] || keychainNever[outerApp(image)] {
		return ""
	}
	if osVendor(sig.Signer) && inSystem(image) {
		return "part of macOS (Apple's own program, in the system)"
	}
	if downloaded(image) {
		return ""
	}
	if r := c.readerOf(image, pid, &sig); r.kind != readerNone {
		return "the genuine " + r.name + " (signed by " + sig.Signer + ")"
	}
	if app := outerApp(image); app != "" && installedApp(image) && !inSystem(image) && !knownAppName(app) {
		// (A known app's name with another maker's signature isn't that
		// app: readerOf said no.)
		return "the installed app " + app + " (signed by " + sig.Signer + ")"
	}
	return ""
}

// keychainNever are programs and apps that read, pack, convert or run
// what they're told to, beyond the tool kinds (rules_darwin.go): never let
// go for the keychain, however they're signed and wherever they are (an
// app's name stands for every program inside it). Xcode's own git and
// swift-frontend run your projects' code and hooks.
var keychainNever = set("Script Editor", "Automator", "automator", "Automator Application Stub", "Automator Runner",
	"shortcuts", "Shortcuts", "WorkflowKit", "xar", "compression_tool", "uuencode", "uudecode", "iconv", "rev",
	"zcat", "gzcat", "bzcat", "xzcat", "xmllint", "xsltproc", "PlistBuddy", "ex", "pkgbuild", "productbuild", "mail",
	"git", "git-remote-http", "git-remote-https", "swift-frontend", "swiftc", "clang", "ld", "lldb-rpc-server",
	"osascript", "osacompile", "applet")

// knownAppName reports whether app is the name of an app ABA knows by its
// maker (readerSpecs).
func knownAppName(app string) bool {
	for _, r := range readerSpecs {
		if containsExact(r.exes, app) {
			return true
		}
	}
	return false
}

// readerOf is the app of a kind that image is, if it's the genuine one.
func (c *Classifier) readerOf(image string, pid uint32, sig *provenance.Result) reader {
	if sig == nil || !sig.Valid || downloaded(image) {
		return reader{}
	}
	app := outerApp(image)
	if app == "" {
		return reader{}
	}
	installed := installedApp(image)
	apple := osVendor(sig.Signer)
	for _, r := range readerSpecs {
		if !containsExact(r.exes, app) || !installed && !ownInstall(image, r.dirs) {
			continue
		}
		if (r.signer == "" && apple) || (r.signer != "" && !apple && provenance.SignedBy(sig.Signer, r.signer)) {
			return reader{kind: r.kind, name: r.name}
		}
	}
	return reader{}
}

// openedByYou: on macOS a file you open in Finder (or by dropping it on an
// app in the Dock) goes to the app in a message, not on its command line,
// and the app is started by launchd for whoever asked. So all ABA can see
// is an app the system started, as it starts the apps you open, with
// nothing on its command line: most likely you, never sure. (A program
// that starts the app itself is its parent; one that has launchd start it
// as a background job gives it a command line of its own.) byReader takes
// it as you for what the app is for only.
func (c *Classifier) openedByYou(image string, pid uint32, bait Bait, r reader) (how string, sure int) {
	if r.kind == readerNone || pid == 0 || view.Parent(pid) != 1 || outerApp(image) == "" {
		return "", notYou
	}
	args := view.Args(pid)
	if len(args) == 0 {
		return "", notYou // (it has exited, unseen)
	}
	for _, a := range args[1:] {
		if !strings.HasPrefix(a, "-psn_") {
			return "", notYou
		}
	}
	return "opened from Finder or the Dock", likelyYou
}

// agentOwnApp reports whether image, running code signed as sig, is the
// coding agent named agent's own app (not its command-line program) and a
// part of it that runs no add-on code: its main program, or for an editor
// whose extensions run in a helper of their own (noAddOnHelpers) the other
// helpers (Code Helper, Code Helper (Renderer), Code Helper (GPU)). Never
// the extension host (Code Helper (Plugin)), and no helper at all of an
// agent app whose helpers host tool servers (Claude, Codex, T3 Code):
// those are agentAddOnHost. See KeychainFinal.
func agentOwnApp(image string, sig provenance.Result, agent string) bool {
	part, ok := agentAppPart(image, sig, agent)
	return ok && (part == "" || noAddOnHelpers[agent] && helperRunsNoAddOns[strings.ToLower(part)])
}

// agentAddOnHost reports whether image is a part of the coding agent
// agent's own app that runs add-on code: a helper agentOwnApp refuses.
func agentAddOnHost(image string, sig provenance.Result, agent string) bool {
	part, ok := agentAppPart(image, sig, agent)
	return ok && part != "" && !agentOwnApp(image, sig, agent)
}

// addOnHostAgent names the coding agent whose own app's add-on part image
// is (agentAddOnHost: VS Code's Code Helper (Plugin), by its signing
// identifier and team, installed), "" when it isn't one. Only by the code
// that runs, never by the verdict's agent: KeychainFinal.
func addOnHostAgent(image string, sig provenance.Result) string {
	a, ok := agentOf(&link{kind: kindApp, image: image, name: filepath.Base(image), sig: sig})
	if !ok || a.cli || !agentAddOnHost(image, sig, a.name) {
		return ""
	}
	return a.name
}

// ownAppAgent names the coding agent whose own app's main program or
// add-on-free helper image is (agentOwnApp, by its own code), "" when it
// isn't one.
func ownAppAgent(image string, sig provenance.Result) string {
	a, ok := agentOf(&link{kind: kindApp, image: image, name: filepath.Base(image), sig: sig})
	if !ok || a.cli || !agentOwnApp(image, sig, a.name) {
		return ""
	}
	return a.name
}

// noAddOnHelpers: agents whose app runs its extensions in a helper of its
// own (Electron's Plugin helper), so the app's other helpers run only the
// app's code. Not Claude, Codex or T3 Code: their helpers also start tool
// servers with the app's built-in Node.
var noAddOnHelpers = map[string]bool{"VS Code": true, "Cursor": true, "Windsurf": true, "Antigravity": true, "OpenCode": true}

// helperRunsNoAddOns: Electron's helper identifiers, after the app's own,
// that run only the app's code (lower case).
var helperRunsNoAddOns = map[string]bool{".helper": true, ".helper.gpu": true, ".helper.renderer": true}

// agentAppPart says which part of the coding agent agent's own app image
// is: "" its main program, else what its signing identifier has after the
// app's (".helper.Plugin"). ok: it is that app's code at all (that agent's
// team and one of its identifiers, by agentOf), inside an app bundle
// installed in Applications (everyone's or yours), not the system's and not
// from where downloads land.
func agentAppPart(image string, sig provenance.Result, agent string) (part string, ok bool) {
	if agent == "" || !sig.Valid || installRoot(image) == "" || !installedApp(image) || inSystem(image) || downloaded(image) {
		return "", false
	}
	a, found := agentOf(&link{kind: kindApp, image: image, name: filepath.Base(image), sig: sig})
	if !found || a.cli || a.name != agent {
		return "", false
	}
	id := sig.ID
	for _, m := range macAgents {
		if m.name != agent || m.cli {
			continue
		}
		for _, app := range m.ids {
			if strings.HasSuffix(app, "*") || strings.Contains(strings.ToLower(app), ".helper") {
				continue
			}
			if id == app {
				return "", true
			}
			if rest, cut := strings.CutPrefix(id, app); cut && strings.HasPrefix(strings.ToLower(rest), ".helper") {
				if strings.EqualFold(rest, ".helper") {
					// (One identifier for every helper: VS Code 1.150 signs
					// Code Helper, (GPU), (Renderer) and (Plugin) all as
					// com.microsoft.VSCode.helper. Which one it is, is where
					// it sits in the app: the Mac look on 4h, Code Helper
					// (Plugin) had the full pass as plain Code Helper.)
					return helperByPlace(image), true
				}
				return rest, true
			}
		}
	}
	return "?", true // (its code, but not a part ABA can name: never the pass)
}

// helperByPlace is the part a helper sharing its app's one helper
// identifier is, by where it sits: <app>/Contents/Frameworks/<Name>
// Helper.app (".helper"), <Name> Helper (GPU).app (".helper.gpu"),
// (Renderer) (".helper.renderer"), (Plugin) (".helper.plugin"), its
// program right in that helper's Contents/MacOS; "?" for anything else
// (never the pass). The helpers are inside the app's signed bundle, the
// code running there verified as the agent maker's (agentAppPart's sig).
func helperByPlace(image string) string {
	root := installRoot(image)
	rest, ok := strings.CutPrefix(image, root+"/Contents/Frameworks/")
	if !ok {
		return "?"
	}
	app, prog, ok := strings.Cut(rest, "/Contents/MacOS/")
	if !ok || strings.Contains(app, "/") || prog == "" || strings.Contains(prog, "/") || !strings.HasSuffix(app, ".app") {
		return "?"
	}
	app = strings.TrimSuffix(app, ".app")
	for _, k := range []struct{ suffix, part string }{
		{" Helper (GPU)", ".helper.gpu"}, {" Helper (Renderer)", ".helper.renderer"}, {" Helper (Plugin)", ".helper.plugin"}, {" Helper", ".helper"},
	} {
		if strings.HasSuffix(app, k.suffix) && len(app) > len(k.suffix) && prog == app {
			return k.part
		}
	}
	return "?"
}

// WhereDownloadsLand reports whether p is somewhere downloads, disk images,
// translocated copies and temporary files land (see downloaded): never an
// installed place.
func WhereDownloadsLand(p string) bool { return downloaded(p) }
