package classify

// The final Mac run, 2026-12-15: who keeps passwords in the login keychain
// (KeychainClient), Spotlight's writer (mdwrite), and the real Discord in
// the folder its own installer keeps it in.

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

const (
	discordHome = "/Users/a/Library/Application Support/discord/app-0.0.427/Discord.app/Contents/MacOS/Discord"
	chrome      = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
	discordTeam = "Discord, Inc. (53Q6R32WPB)"
	googleTeam  = "Google LLC (EQHXZ8M8AV)"
)

var (
	apple   = provenance.Result{Signed: true, Valid: true, Signer: provenance.AppleSigner}
	adhoc   = provenance.Result{Signed: true, Error: "ad-hoc signature (no developer)"}
	selfDev = provenance.Result{Signed: true, Error: "signed with a certificate Apple didn't issue"}
)

func devID(signer string) provenance.Result {
	return provenance.Result{Signed: true, Valid: true, Signer: signer}
}

func TestKeychainClientIsMacOSOrAnInstalledSignedApp(t *testing.T) {
	world(t, session())
	c := &Classifier{}
	for _, tc := range []struct {
		image string
		sig   provenance.Result
		want  bool
	}{
		// Apple's own services on a fresh Mac.
		{"/usr/libexec/searchpartyuseragent", apple, true},
		{"/usr/libexec/networkserviceproxy", apple, true},
		{"/System/Library/CoreServices/talagentd", apple, true},
		{"/System/Library/Frameworks/Security.framework/Versions/A/XPCServices/XPCKeychainSandboxCheck.xpc/Contents/MacOS/XPCKeychainSandboxCheck", apple, true},
		{"/System/Library/PrivateFrameworks/AccountsDaemon.framework/Support/accountsd", apple, true},
		{"/usr/libexec/sharingd", apple, true},
		// Genuine browsers and chat apps, where they install.
		{chrome, devID(googleTeam), true},
		{"/Applications/Safari.app/Contents/MacOS/Safari", apple, true},
		{"/Applications/Discord.app/Contents/MacOS/Discord", devID(discordTeam), true},
		{discordHome, devID(discordTeam), true},

		// The keychain's own tool, shells, interpreters and file tools
		// read what they're told to: never.
		{"/usr/bin/security", apple, false},
		{"/bin/cat", apple, false},
		{"/bin/zsh", apple, false},
		{"/usr/bin/osascript", apple, false},
		{"/usr/bin/python3", apple, false},
		{"/usr/bin/sqlite3", apple, false},
		{"/bin/cp", apple, false},
		// Apple's name, not Apple's code, or not where macOS keeps it.
		{"/usr/libexec/searchpartyuseragent", adhoc, false},
		{"/Users/a/Library/searchpartyuseragent", apple, false},
		{"/usr/local/bin/searchpartyuseragent", apple, false},
		// A browser's or chat app's name on other code.
		{chrome, devID("Some Developer (ABCDE12345)"), false},
		{chrome, adhoc, false},
		{chrome, selfDev, false},
		{discordHome, devID("Some Developer (ABCDE12345)"), false},
		{discordHome, adhoc, false},
		// The genuine one, run from where downloads land, or copied
		// somewhere else in your folders.
		{"/Users/a/Downloads/Google Chrome.app/Contents/MacOS/Google Chrome", devID(googleTeam), false},
		{"/Users/a/Library/Application Support/x/Discord.app/Contents/MacOS/Discord", devID(discordTeam), false},
		{"/Users/a/Downloads/discord/app-0.0.427/Discord.app/Contents/MacOS/Discord", devID(discordTeam), false},
		{"/private/tmp/Library/Application Support/discord/app-1/Discord.app/Contents/MacOS/Discord", devID(discordTeam), false},
		// Any other installed app signed with a signature Apple issued
		// (the owner, 2026-12-15), its helpers too: Apple's apps outside
		// the system, Developer ID apps in Applications, yours or everyone's.
		{"/Applications/Pages.app/Contents/MacOS/Pages", apple, true},
		{"/Applications/Slack.app/Contents/MacOS/Slack", devID("Slack Technologies, Inc. (BQR82RBBHL)"), true},
		{"/Applications/Notion.app/Contents/Frameworks/Notion Helper.app/Contents/MacOS/Notion Helper", devID("Notion Labs, Inc (LBQJ96FQ8D)"), true},
		{"/Users/a/Applications/Zoom.app/Contents/MacOS/zoom.us", devID("Zoom Video Communications, Inc. (BJ4HAAB9B3)"), true},
		// ...but not one nobody signed, ad hoc, a certificate Apple didn't
		// issue, from where downloads land, or outside an app in
		// Applications, nor an interpreter, a shell or a tool shipped
		// inside a signed app.
		{"/Applications/Slack.app/Contents/MacOS/Slack", adhoc, false},
		{"/Applications/Slack.app/Contents/MacOS/Slack", selfDev, false},
		{"/Applications/Slack.app/Contents/MacOS/Slack", provenance.Result{}, false},
		{"/Users/a/Downloads/Slack.app/Contents/MacOS/Slack", devID("Slack Technologies, Inc. (BQR82RBBHL)"), false},
		{"/Volumes/Slack/Slack.app/Contents/MacOS/Slack", devID("Slack Technologies, Inc. (BQR82RBBHL)"), false},
		{"/private/var/folders/x/T/AppTranslocation/1/d/Slack.app/Contents/MacOS/Slack", devID("Slack Technologies, Inc. (BQR82RBBHL)"), false},
		{"/Users/a/Library/Slack.app/Contents/MacOS/Slack", devID("Slack Technologies, Inc. (BQR82RBBHL)"), false},
		{"/usr/local/bin/tool", devID("Good Developer (ABCDE12345)"), false},
		{"/Applications/Signed.app/Contents/Resources/python3", devID("Good Developer (ABCDE12345)"), false},
		{"/Applications/Signed.app/Contents/Resources/node", devID("Good Developer (ABCDE12345)"), false},
		{"/Applications/Signed.app/Contents/MacOS/bash", devID("Good Developer (ABCDE12345)"), false},
		{"/Applications/Signed.app/Contents/MacOS/curl", devID("Good Developer (ABCDE12345)"), false},
		{"/Applications/Tool.app/Contents/MacOS/Tool", adhoc, false},
		// Apple's and others' programs that read, pack, convert or run what
		// they're told to (the re-check's list), and Xcode's git and Swift.
		{"/System/Applications/Utilities/Script Editor.app/Contents/MacOS/Script Editor", apple, false},
		{"/System/Applications/Automator.app/Contents/MacOS/Automator", apple, false},
		{"/System/Library/CoreServices/Automator Application Stub.app/Contents/MacOS/Automator Application Stub", apple, false},
		{"/usr/bin/automator", apple, false},
		{"/usr/bin/shortcuts", apple, false},
		{"/usr/bin/xar", apple, false},
		{"/usr/bin/compression_tool", apple, false},
		{"/usr/bin/uuencode", apple, false},
		{"/usr/bin/iconv", apple, false},
		{"/usr/bin/zcat", apple, false},
		{"/usr/bin/xmllint", apple, false},
		{"/usr/libexec/PlistBuddy", apple, false},
		{"/Applications/Xcode.app/Contents/Developer/usr/bin/git", apple, false},
		{"/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/swift-frontend", apple, false},
		{"/Applications/Xcode.app/Contents/MacOS/Xcode", apple, true},
	} {
		got := c.KeychainClient(tc.image, 0, tc.sig, "")
		if (got != "") != tc.want {
			t.Errorf("%s signed %q: KeychainClient %q, want %v", tc.image, tc.sig.Signer+tc.sig.Error, got, tc.want)
		}
	}
}

// Spotlight's writer notes a file's last use when an app opens it: it read
// the SSH key bait right after TextEdit opened it, during a Screen Sharing
// session, and was frozen as a stealer. Like Spotlight's others, never
// reported (which also keeps the remote-session rule off it), but only
// Apple's own in the system.
func TestSpotlightsWriterIsNeverReported(t *testing.T) {
	const mdwrite = "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/mdwrite"
	world(t, map[uint32]proc{1: {image: "/sbin/launchd"}, 70: {parent: 1, image: mdwrite}})
	v, _ := verdict(70, mdwrite)
	if !v.Ignored || !v.Builtin || v.Tier != config.TierInfo {
		t.Fatalf("mdwrite: %+v", v)
	}
	// Its name on a program in your folders is nothing of Apple's.
	fake := "/Users/a/Library/mdwrite"
	world(t, map[uint32]proc{1: {image: "/sbin/launchd"}, 71: {parent: 1, image: fake}})
	if v, _ := verdict(71, fake); v.Ignored || v.Tier != config.TierCritical {
		t.Fatalf("a program named mdwrite in your folders: %+v", v)
	}
}

// The real Discord, run from the folder its own installer keeps it in,
// reading the decoy planted where Discord keeps its token store: the
// genuine app's own data, so the decoy is retired, never a stealer.
func TestTheGenuineDiscordInItsOwnFolderReadsItsDecoyAsItsOwner(t *testing.T) {
	world(t, map[uint32]proc{1: {image: "/sbin/launchd"}, 80: {parent: 1, image: discordHome}})
	c := &Classifier{}
	bait := Bait{ID: "discord", OwnerExes: []string{"discord", "discord helper"}, OwnerSigner: "(53Q6R32WPB)",
		OwnerDirs: []string{"/Applications", "/Users/a/Applications", "/Users/a/Library/Application Support/discord"}}
	v := c.Final(discordHome, 80, bait, devID(discordTeam))
	if !v.DecoyOwner || v.Tier == config.TierCritical {
		t.Fatalf("the genuine Discord reading its decoy: %+v", v)
	}
	// Discord's name in that folder on other code: not its owner.
	for _, sig := range []provenance.Result{adhoc, selfDev, devID("Some Developer (ABCDE12345)")} {
		v := c.Final(discordHome, 80, bait, sig)
		if v.DecoyOwner {
			t.Fatalf("Discord's name signed %q taken for the genuine app: %+v", sig.Signer+sig.Error, v)
		}
		if !sig.Valid && v.Tier != config.TierCritical {
			t.Errorf("Discord's name with %q: %s, want critical (%s)", sig.Error, v.Tier, strings.Join(v.Reasons, "; "))
		}
	}
}

// Mac re-check 2026-12-15, row b2+: CoreServicesUIAgent and Safari's
// import service are Apple's background readers (never reported), only as
// Apple's own in the system; their names elsewhere are nothing of Apple's,
// and a platform tool a script drives (cat) is still judged by its starter.
func TestAppleOpenCheckAndSafariImportAreBuiltIn(t *testing.T) {
	const (
		agent    = "/System/Library/CoreServices/CoreServicesUIAgent.app/Contents/MacOS/CoreServicesUIAgent"
		importer = "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/XPCServices/com.apple.Safari.BrowserDataImportingService.xpc/Contents/MacOS/com.apple.Safari.BrowserDataImportingService"
	)
	for pid, img := range map[uint32]string{90: agent, 91: importer} {
		world(t, map[uint32]proc{1: {image: "/sbin/launchd"}, pid: {parent: 1, image: img}})
		if v, _ := verdict(pid, img); !v.Ignored || !v.Builtin || v.Tier != config.TierInfo {
			t.Fatalf("%s: %+v", img, v)
		}
	}
	for pid, img := range map[uint32]string{92: "/Users/a/Library/CoreServicesUIAgent", 93: "/Users/a/Downloads/com.apple.Safari.BrowserDataImportingService"} {
		world(t, map[uint32]proc{1: {image: "/sbin/launchd"}, pid: {parent: 1, image: img}})
		if v, _ := verdict(pid, img); v.Ignored || v.Tier != config.TierCritical {
			t.Fatalf("Apple's name on a program in your folders (%s): %+v", img, v)
		}
	}
}

// Mac look 3 on 4i, 2026-12-15, row A2: macOS's own Quick Look thumbnail
// and preview extensions, which Finder asks for every file in a folder it
// shows, are built-in readers (never reported), only as Apple's own in the
// sealed system's folders; a copy elsewhere, one on the data volume, and
// another app's thumbnail extension are judged as before.
func TestAppleThumbnailExtensionsAreBuiltIn(t *testing.T) {
	for i, img := range []string{
		"/System/Library/ExtensionKit/Extensions/TextThumbnailExtension.appex/Contents/MacOS/TextThumbnailExtension",
		"/System/Library/ExtensionKit/Extensions/ImageThumbnailExtension.appex/Contents/MacOS/ImageThumbnailExtension",
		"/System/Library/Frameworks/QuickLookUI.framework/Versions/A/PlugIns/QLPreviewGenerationExtension.appex/Contents/MacOS/QLPreviewGenerationExtension",
		"/System/Applications/Shortcuts.app/Contents/PlugIns/ThumbnailExtension.appex/Contents/MacOS/ThumbnailExtension",
	} {
		pid := uint32(90 + i)
		world(t, map[uint32]proc{1: {image: "/sbin/launchd"}, pid: {parent: 1, image: img}})
		if v, _ := verdict(pid, img); !v.Ignored || !v.Builtin || v.Tier != config.TierInfo {
			t.Fatalf("%s: %+v", img, v)
		}
	}
	for i, img := range []string{
		"/Users/a/Library/TextThumbnailExtension.appex/Contents/MacOS/TextThumbnailExtension",
		"/System/Volumes/Data/Users/a/TextThumbnailExtension.appex/Contents/MacOS/TextThumbnailExtension",
		"/Applications/Signed.app/Contents/PlugIns/ThumbnailExtension.appex/Contents/MacOS/ThumbnailExtension",
		"/System/Library/ExtensionKit/Extensions/TextThumbnailExtension.appex/Contents/MacOS/sub/x",
		"/System/Library/CoreServices/Thumbnailer.app/Contents/MacOS/Thumbnailer",
	} {
		pid := uint32(100 + i)
		world(t, map[uint32]proc{1: {image: "/sbin/launchd"}, pid: {parent: 1, image: img}})
		if v, _ := verdict(pid, img); v.Ignored {
			t.Fatalf("not one of macOS's own thumbnail extensions (%s): %+v", img, v)
		}
	}
}
