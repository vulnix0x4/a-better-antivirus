package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

const discordStart = `C:\Users\bob\AppData\Local\Discord\app-1.0.9271\modules\discord_desktop_core-1\discord_desktop_core\index.js`

func inject(pid uint32, image string, in *detect.Inject) *detect.Access {
	return &detect.Access{PID: pid, Image: image, Op: detect.OpInject, Path: discordStart, Time: time.Now(), Inject: in}
}

// A stealer wrote its code into Discord's startup file: caught and frozen,
// with what ABA did about the file and what to do now.
func TestInjectIntoDiscordIsCaught(t *testing.T) {
	e, f := setup("balanced")
	img := `C:\Users\bob\Downloads\NitroGen.exe`
	e.HandleAccess(inject(700, img, &detect.Inject{Client: "Discord", Code: true, Restored: true,
		Links: []string{"https://lab-sink.example.invalid/api/hook"}, Evidence: `C:\ProgramData\FileAccessMonitor\evidence\discord-x`}))
	a := only(f)
	if a == nil {
		t.Fatal("no alert")
	}
	if a.Tier != config.TierCritical || !a.Did(config.ActionFreeze) || !hasPID(f.suspended, 700) {
		t.Fatalf("want critical and frozen: tier %s suspended %v", a.Tier, f.suspended)
	}
	if a.Kind != alerts.KindRead {
		t.Errorf("kind %q: a stealer", a.Kind)
	}
	if a.Title != "Stealer caught: NitroGen.exe changed Discord to steal your Discord login" {
		t.Errorf("title %q", a.Title)
	}
	if len(a.Baits) != 1 || a.Baits[0].ID != ClientTrap || a.Baits[0].Access != "inject" || a.Baits[0].Path != discordStart {
		t.Errorf("hit %+v", a.Baits)
	}
	why := strings.Join(a.Verdict.Reasons, " | ")
	for _, want := range []string{"wrote code of its own", "lab-sink.example.invalid", "put Discord's own file back", `evidence\discord-x`, "change your Discord password"} {
		if !strings.Contains(why, want) {
			t.Errorf("reasons should say %q: %s", want, why)
		}
	}
}

// Signed, or trusted by a rule: still caught. Nothing legitimate writes code
// into Discord's startup file.
func TestInjectBySignedTrustedProgramIsStillCaught(t *testing.T) {
	e, f := setup("balanced")
	img := `C:\Users\bob\AppData\Local\Programs\tool\tool.exe`
	signed(f, img, "Some Publisher")
	e.cfg.Ignore = []config.IgnoreRule{{Path: img}, {Signer: "Some Publisher"}}
	e.Configure(e.cfg, stateWithAll())
	e.HandleAccess(inject(701, img, &detect.Inject{Client: "Discord", Code: true, Problem: "access denied"}))
	a := only(f)
	if a == nil || a.Tier != config.TierCritical || !hasPID(f.suspended, 701) {
		t.Fatalf("a trusted program's injection wasn't caught: %+v suspended %v", a, f.suspended)
	}
	if !strings.Contains(strings.Join(a.Verdict.Reasons, " "), "couldn't put Discord's own file back (access denied): reinstall Discord") {
		t.Errorf("reasons %v", a.Verdict.Reasons)
	}
}

// Only a loader of an unknown file: a warning, not frozen.
func TestInjectLoaderIsAWarning(t *testing.T) {
	e, f := setup("balanced")
	img := `C:\Users\bob\Downloads\modinstaller.exe`
	e.HandleAccess(inject(702, img, &detect.Inject{Client: "Discord", Loads: []string{`C:\mods\x.asar`}}))
	a := only(f)
	if a == nil || a.Tier != config.TierWarn {
		t.Fatalf("want a warning: %+v", a)
	}
	if hasPID(f.suspended, 702) {
		t.Errorf("a loader was frozen")
	}
	if !strings.Contains(a.Title, "changed Discord to load something ABA doesn't know") || a.Baits[0].Access != AccessInjectLoad {
		t.Errorf("title %q access %q", a.Title, a.Baits[0].Access)
	}
}

// Written, then made so that ABA can't read it: frozen, and said so.
func TestInjectHiddenIsCaught(t *testing.T) {
	e, f := setup("balanced")
	img := `C:\Users\bob\Downloads\FreeSkins.exe`
	e.HandleAccess(inject(704, img, &detect.Inject{Client: "Discord", Hidden: "the file was given a second name (a hard link)"}))
	a := only(f)
	if a == nil || a.Tier != config.TierCritical || !hasPID(f.suspended, 704) {
		t.Fatalf("not caught: %+v", a)
	}
	if a.Title != "Stealer caught: FreeSkins.exe hid what it wrote into Discord" || a.Baits[0].Access != AccessInjectHide {
		t.Errorf("title %q access %q", a.Title, a.Baits[0].Access)
	}
}

func TestInjectWithoutDetailsIsIgnored(t *testing.T) {
	e, f := setup("balanced")
	e.HandleAccess(&detect.Access{PID: 703, Image: `C:\x.exe`, Op: detect.OpInject, Path: discordStart, Time: time.Now()})
	if len(f.saved) != 0 {
		t.Fatal("an inject report without details raised an alert")
	}
}
