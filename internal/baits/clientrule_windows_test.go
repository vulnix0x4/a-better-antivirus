package baits

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestDirOwner(t *testing.T) {
	ann := config.UserInfo{SID: "S-1-5-21-1-2-3-1001", Profile: `C:\Users\ann`}
	bob := config.UserInfo{SID: "S-1-5-21-1-2-3-1002", Profile: `C:\Users\bob`}
	mods := `C:\Users\ann\AppData\Local\Discord\app-1.0.9271\modules`
	if u := DirOwner(config.ClientDir{Path: mods, SID: ann.SID}, []config.UserInfo{bob, ann}); u.SID != ann.SID {
		t.Errorf("by SID: %+v", u)
	}
	if u := DirOwner(config.ClientDir{Path: mods}, []config.UserInfo{bob, ann}); u.SID != ann.SID {
		t.Errorf("by profile: %+v", u)
	}
	// Not in the settings any more: still theirs, by SID (never nobody's).
	if u := DirOwner(config.ClientDir{Path: mods, SID: ann.SID}, nil); u.SID != ann.SID {
		t.Errorf("SID only: %+v", u)
	}
	// "C:\Users\an" isn't ann's profile.
	if u := DirOwner(config.ClientDir{Path: mods}, []config.UserInfo{{SID: "S-1-5-21-9", Profile: `C:\Users\an`}}); u.SID == "S-1-5-21-9" {
		t.Errorf("a profile that's a prefix of the name: %+v", u)
	}
}
