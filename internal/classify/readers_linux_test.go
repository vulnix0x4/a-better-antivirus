package classify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

const (
	gedit       = "/usr/bin/gedit"
	nautilus    = "/usr/bin/nautilus"
	linFirefox  = "/usr/lib/firefox/firefox"
	linDiscord  = "/usr/share/discord/Discord"
	linPassword = "/home/u/Desktop/passwords.txt"
)

// What a program is for and what it touched, on Linux.
func TestLinuxReaderKinds(t *testing.T) {
	bait := func(secret, path string) Bait { return Bait{ID: "x", Secret: secret, Path: path} }
	wallet := bait(SecretWallet, "/home/u/.config/Exodus/exodus.wallet/seed.seco")
	files := bait(SecretFiles, linPassword)
	desk := map[uint32]proc{40: {parent: 1, image: nautilus, args: []string{"nautilus", "--gapplication-service"}}}
	with := func(more map[uint32]proc) map[uint32]proc {
		m := map[uint32]proc{}
		for k, v := range desk {
			m[k] = v
		}
		for k, v := range more {
			m[k] = v
		}
		return m
	}
	cases := []struct {
		name    string
		procs   map[uint32]proc // added to session()
		pid     uint32
		bait    Bait
		tier    config.Tier
		yours   bool
		unusual bool
		reason  string // in the first reason
	}{
		{name: "gedit opened from the file manager, the password list",
			procs: with(map[uint32]proc{50: {parent: 40, image: gedit, args: []string{"gedit", linPassword}}}),
			pid:   50, bait: files, tier: config.TierInfo, yours: true,
			reason: "You opened passwords.txt in Text Editor yourself (from nautilus, your file manager). That's fine: it's a fake file ABA keeps as a trap"},
		{name: "gedit through xdg-open from the file manager",
			procs: with(map[uint32]proc{
				45: {parent: 40, image: "/usr/bin/dash", args: []string{"/bin/sh", "/usr/bin/xdg-open", linPassword}},
				50: {parent: 45, image: gedit, args: []string{"gedit", linPassword}}}),
			pid: 50, bait: files, tier: config.TierInfo, yours: true, reason: "from nautilus, your file manager"},
		{name: "gedit started by a program, the password list",
			procs: map[uint32]proc{50: {parent: 20, image: gedit, args: []string{"gedit", linPassword}, tty: 34819}},
			pid:   50, bait: files, tier: config.TierInfo, reason: "Text Editor is a text editor"},
		{name: "gedit opened from the file manager, a wallet",
			procs: with(map[uint32]proc{50: {parent: 40, image: gedit, args: []string{"gedit", wallet.Path}}}),
			pid:   50, bait: wallet, tier: config.TierWarn, unusual: true, reason: "it looks like you opened seed.seco yourself"},
		{name: "gedit, Discord's login",
			procs: with(map[uint32]proc{50: {parent: 40, image: gedit, args: []string{"gedit"}}}),
			pid:   50, bait: bait(SecretChat, "/home/u/.config/discord/Local Storage/leveldb/000005.ldb"),
			tier: config.TierWarn, unusual: true, reason: "Text Editor opened a chat app's login. Text Editor has no reason to"},
		{name: "Firefox, the password list",
			procs: map[uint32]proc{60: {parent: 1, image: linFirefox, args: []string{linFirefox}}},
			pid:   60, bait: files, tier: config.TierInfo, reason: "Firefox is a web browser"},
		{name: "Firefox, another browser's data (an import)",
			procs: map[uint32]proc{60: {parent: 1, image: linFirefox, args: []string{linFirefox}}},
			pid:   60, bait: bait(SecretBrowser, "/home/u/.config/google-chrome/Default/Login Data"),
			tier: config.TierInfo, reason: "another browser's data"},
		{name: "Firefox, a wallet",
			procs: map[uint32]proc{60: {parent: 1, image: linFirefox, args: []string{linFirefox}}},
			pid:   60, bait: wallet, tier: config.TierWarn, unusual: true, reason: "Firefox opened a crypto wallet"},
		{name: "Discord, the password list",
			procs: map[uint32]proc{70: {parent: 1, image: linDiscord, args: []string{linDiscord}}},
			pid:   70, bait: files, tier: config.TierWarn, reason: "Discord is a chat app"},
		{name: "a gedit in your home folder is no editor ABA knows",
			procs: map[uint32]proc{80: {parent: 20, image: "/home/u/.local/bin/gedit", args: []string{"gedit", linPassword}, tty: 34819}},
			pid:   80, bait: files, tier: config.TierCritical},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			procs := session()
			for k, v := range tc.procs {
				procs[k] = v
			}
			world(t, procs)
			c := &Classifier{}
			img := procs[tc.pid].image
			v := c.Final(img, tc.pid, tc.bait, view.Verify(img))
			if v.Tier != tc.tier || v.Yours != tc.yours || v.Unusual != tc.unusual {
				t.Errorf("tier %s yours %v unusual %v, want %s %v %v: %q", v.Tier, v.Yours, v.Unusual, tc.tier, tc.yours, tc.unusual, v.Reasons)
			}
			if tc.reason != "" && (len(v.Reasons) == 0 || !strings.Contains(v.Reasons[0], tc.reason)) {
				t.Errorf("reason %q doesn't say %q", v.Reasons, tc.reason)
			}
		})
	}
}

// An opener that doesn't pass the bait on, or a file manager in your home
// folder: not "you opened it".
func TestLinuxOpenedByYouNeedsTheWholeWay(t *testing.T) {
	for name, procs := range map[string]map[uint32]proc{
		"the file isn't on the opener's command line": {
			40: {parent: 1, image: nautilus, args: []string{"nautilus"}},
			45: {parent: 40, image: "/usr/bin/dash", args: []string{"/bin/sh", "/usr/bin/xdg-open", "/home/u/other.txt"}},
			50: {parent: 45, image: gedit, args: []string{"gedit", linPassword}}},
		"a shell that isn't an opener": {
			40: {parent: 1, image: nautilus, args: []string{"nautilus"}},
			45: {parent: 40, image: "/usr/bin/dash", args: []string{"/bin/sh", "/tmp/x.sh", linPassword}},
			50: {parent: 45, image: gedit, args: []string{"gedit", linPassword}}},
		"a file manager no package owns": {
			40: {parent: 1, image: "/home/u/.local/bin/nautilus", args: []string{"nautilus"}},
			50: {parent: 40, image: gedit, args: []string{"gedit", linPassword}}},
	} {
		t.Run(name, func(t *testing.T) {
			p := session()
			for k, v := range procs {
				p[k] = v
			}
			world(t, p)
			c := &Classifier{}
			sig := view.Verify(gedit)
			v := c.Final(gedit, 50, Bait{ID: "x", Secret: SecretFiles, Path: linPassword}, sig)
			if v.Yours {
				t.Fatalf("%q", v.Reasons)
			}
		})
	}
}

// What a sweep of kinds counts on Linux.
func TestLinuxSweepCounts(t *testing.T) {
	world(t, session())
	c := &Classifier{}
	ge, ff, home := view.Verify(gedit), view.Verify(linFirefox), view.Verify("/home/u/.local/bin/gedit")
	for _, x := range []struct {
		image  string
		sig    *provenance.Result
		secret string
		counts bool
	}{
		{gedit, &ge, SecretFiles, false},
		{gedit, &ge, SecretWallet, true},
		{linFirefox, &ff, SecretBrowser, false},
		{linFirefox, &ff, SecretChat, true},
		{"/home/u/.local/bin/gedit", &home, SecretFiles, true},
	} {
		if got := c.SweepCounts(x.image, 1, x.sig, x.secret); got != x.counts {
			t.Errorf("%s, %q: counts %v", x.image, x.secret, got)
		}
	}
}

// The second strike's way out (see strike.go): a packaged browser and the
// packaged Discord app are who they say; the same names in your home
// folder aren't.
func TestLinuxStrikeExempt(t *testing.T) {
	procs := session()
	procs[60] = proc{parent: 1, image: linFirefox, args: []string{linFirefox}}
	procs[70] = proc{parent: 1, image: linDiscord, args: []string{linDiscord}}
	procs[80] = proc{parent: 1, image: "/home/u/.local/bin/firefox", args: []string{"firefox"}}
	world(t, procs)
	c := &Classifier{}
	if !c.WebBrowser(linFirefox, 60, view.Verify(linFirefox)) {
		t.Error("packaged Firefox isn't a browser")
	}
	if c.WebBrowser("/home/u/.local/bin/firefox", 80, view.Verify("/home/u/.local/bin/firefox")) {
		t.Error("a firefox in your home folder is a browser")
	}
	// (A real Discord package says "part of the discord package"; this
	// test's world calls every package "pkg".)
	discord := Bait{ID: "discord", OwnerExes: []string{"discord"}, OwnerSigner: "pkg"}
	if c.WebBrowser(linDiscord, 70, view.Verify(linDiscord)) {
		t.Error("Discord is a browser")
	}
	if !c.GenuineApp(linDiscord, discord, view.Verify(linDiscord)) {
		t.Errorf("packaged Discord isn't the genuine app (%+v)", view.Verify(linDiscord))
	}
	if c.GenuineApp(linFirefox, discord, view.Verify(linFirefox)) {
		t.Error("Firefox is Discord")
	}
}

func TestKeyringDaemon(t *testing.T) {
	const gnome = "/usr/bin/gnome-keyring-daemon"
	const ring, wallet = "login.keyring", "kdewallet.kwl"
	c := &Classifier{}
	if got := c.KeychainClient(gnome, 1, provenance.Result{Signer: "gnome-keyring"}, ring); got != "" {
		t.Errorf("unverified daemon recognized as %q", got)
	}
	for _, tc := range []struct {
		image, pkg, file string
		want             bool
	}{
		{gnome, "gnome-keyring", ring, true},
		{"/usr/bin/kwalletd5", "libkf5wallet-bin", wallet, true},
		{"/usr/bin/kwalletd5", "kf5-kwallet", wallet, true},
		{"/usr/bin/kwalletd5", "kwallet5", wallet, true},
		{"/usr/bin/kwalletd5", "kwalletd5", wallet, true},
		{"/usr/bin/kwalletd6", "kwallet", wallet, true},
		{"/usr/bin/kwalletd6", "kwallet6", wallet, true},
		{"/usr/bin/kwalletd6", "kwalletd6", wallet, true},
		{"/usr/bin/ksecretd", "kf6-kwallet", wallet, true},
		{"/usr/bin/ksecretd", "kwallet", wallet, true},
		{"/usr/bin/ksecretd", "kwalletd6", wallet, true},
		{gnome, "", ring, false},
		{gnome, "gnome-keyring-tools", ring, false},
		{gnome, "kwallet", ring, false},
		{gnome, "gnome-keyring", wallet, false},
		{"/usr/bin/ksecretd", "kwallet", ring, false},
		{"/usr/bin/kwallet-query", "kwallet", wallet, false},
		{"/usr/local/bin/gnome-keyring-daemon", "gnome-keyring", ring, false},
	} {
		sig := provenance.Result{Signed: tc.pkg != "", Valid: tc.pkg != "", Signer: tc.pkg}
		if got := c.KeychainClient(tc.image, 1, sig, tc.file); (got != "") != tc.want {
			t.Errorf("%s (%q) reading %s: got %q, want recognized %v", tc.image, tc.pkg, tc.file, got, tc.want)
		}
	}
}
