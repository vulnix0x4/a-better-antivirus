package baits

import (
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/sysenv"
)

// DirOwner is the person whose folder d is (an app's folder ABA put a rule
// on, see config.ClientDir), to reach it the guarded way (HoldDir): the one
// of people with its SID, or whose profile holds it; else the account with
// that SID, or the one whose profile holds it in Windows' list of profiles
// (a person no longer in ABA's settings is still reached through their own
// profile, never through a zero UserInfo that reaches nothing).
func DirOwner(d config.ClientDir, people []config.UserInfo) config.UserInfo {
	under := func(prof string) bool {
		return prof != "" && strings.HasPrefix(strings.ToLower(d.Path), strings.ToLower(strings.TrimRight(prof, `\`))+`\`)
	}
	for _, p := range people {
		if d.SID != "" && strings.EqualFold(p.SID, d.SID) {
			return p
		}
	}
	for _, p := range people {
		if p.SID != "" && under(p.Profile) {
			return p
		}
	}
	if d.SID != "" {
		return config.UserInfo{SID: d.SID, Profile: sysenv.ProfileDir(d.SID)}
	}
	for sid, prof := range sysenv.Profiles() {
		if under(prof) {
			return config.UserInfo{SID: sid, Profile: prof}
		}
	}
	return config.UserInfo{}
}
