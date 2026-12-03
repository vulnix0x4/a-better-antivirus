package engine

import (
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

// ClientTrap is the bait ID of the watch on Discord's startup file (package
// clientfix): a program that writes its own code into it is caught like
// one that reads a bait. Like the clipboard bait, it's no bait file of ABA's.
const ClientTrap = "client-code"

// ClientTrapName is the "bait" a program caught writing into app's startup
// file touched.
func ClientTrapName(app string) string {
	if app == "" {
		app = "Discord"
	}
	return app + " (the file it starts from)"
}

// What a program did to an app's startup file, as its alert's bait access
// says it (alerts.BaitHit.Access): wrote code there; made it load a file ABA
// doesn't know; made the file so that ABA can't read it.
const (
	AccessInject     = "inject"
	AccessInjectLoad = "inject-load"
	AccessInjectHide = "inject-hide"
)

// InjectAccess is the access for what in says was done.
func InjectAccess(in *detect.Inject) string {
	switch {
	case in == nil, in.Code:
		return AccessInject
	case in.Hidden != "":
		return AccessInjectHide
	}
	return AccessInjectLoad
}

func clientTrapName(in *detect.Inject) string {
	if in == nil {
		return ClientTrapName("")
	}
	return ClientTrapName(in.Client)
}

// injectVerdict: a program wrote into an app's startup file. Code of its
// own there is what stealers do to keep stealing from inside the app (your
// Discord login, password changes, payment details), after they themselves
// are gone: critical, whatever the program is and whoever signed it; no
// rule makes it otherwise. Only making the app load another file (a mod ABA
// doesn't know) is a warning.
func injectVerdict(in *detect.Inject, image, path string) classify.Verdict {
	if in == nil {
		in = &detect.Inject{}
	}
	app := in.Client
	if app == "" {
		app = "Discord"
	}
	name := filepath.Base(image)
	if name == "." || name == "" {
		name = "it"
	}
	if in.Hidden != "" {
		return classify.Verdict{Tier: config.TierCritical, Reasons: []string{
			"it wrote into " + app + "'s startup file, and then " + in.Hidden + ", so that ABA can't look at what it wrote: Discord never does that, a stealer hiding the code it put there does",
			"reinstall " + app + " before you log in to it again, and change your Discord password from another device; then log out all other sessions (User Settings › Devices)",
			"the file: " + path,
			"changing Discord yourself (a mod of your own)? Then answer this alert \"It's mine\", or `aba resume` with its number",
		}}
	}
	if !in.Code {
		return classify.Verdict{Tier: config.TierWarn, Reasons: []string{
			"it changed " + app + "'s startup file to load " + strings.Join(in.Loads, ", ") + ", which isn't a Discord mod ABA knows (BetterDiscord, Vencord and OpenAsar don't touch that file)",
			"if you didn't just install a Discord mod: put Discord's own file back by reinstalling Discord, and change your Discord password",
			"the file: " + path,
		}}
	}
	reasons := []string{"it wrote code of its own into " + app + "'s startup file: that's how stealers keep taking your Discord login, password changes and payment details from inside Discord, after they're gone"}
	if len(in.Links) > 0 {
		reasons = append(reasons, "web addresses in what it wrote (where it most likely sends what it takes): "+strings.Join(in.Links, ", "))
	}
	switch {
	case in.Restored && in.Evidence != "":
		reasons = append(reasons, "ABA put Discord's own file back; what "+name+" wrote is kept as evidence: "+in.Evidence)
	case in.Restored:
		reasons = append(reasons, "ABA put Discord's own file back")
	case in.Problem != "":
		reasons = append(reasons, "ABA couldn't put Discord's own file back ("+in.Problem+"): reinstall "+app+" before you log in to it")
	}
	reasons = append(reasons,
		"change your Discord password from another device, and log out all other sessions (User Settings › Devices)",
		"the file: "+path,
		"changing Discord yourself (a mod of your own)? Then answer this alert \"It's mine\", or `aba resume` with its number")
	return classify.Verdict{Tier: config.TierCritical, Reasons: reasons}
}
