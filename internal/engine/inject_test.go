package engine

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

// Writing into Discord's startup file and then making it so ABA can't read
// it (a second name, another owner) is hiding the code: critical.
func TestInjectVerdictHidden(t *testing.T) {
	v := injectVerdict(&detect.Inject{Client: "Discord", Hidden: "the file was given a second name (a hard link)"}, `C:\x\a.exe`, `C:\d\index.js`)
	if v.Tier != config.TierCritical || !strings.Contains(strings.Join(v.Reasons, " "), "and then the file was given a second name (a hard link), so that ABA can't look") {
		t.Fatalf("%+v", v)
	}
	if v := injectVerdict(&detect.Inject{Client: "Discord", Loads: []string{`C:\x.js`}}, "a.exe", "p"); v.Tier != config.TierWarn {
		t.Fatalf("a loader: %+v", v)
	}
}
