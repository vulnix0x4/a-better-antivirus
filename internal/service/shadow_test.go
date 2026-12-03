package service

import (
	"strings"
	"testing"
)

func TestShadowRest(t *testing.T) {
	for _, c := range []struct{ in, dev, rest string }{
		{`\Device\HarddiskVolumeShadowCopy1\Users\bob\AppData\Roaming\Exodus\exodus.wallet\seed.seco`, "HarddiskVolumeShadowCopy1", `Users\bob\AppData\Roaming\Exodus\exodus.wallet\seed.seco`},
		{`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy12\Users\bob\x.txt`, "HarddiskVolumeShadowCopy12", `Users\bob\x.txt`},
		{`\\.\GLOBALROOT\Device\harddiskvolumeshadowcopy3\\Users\x`, "harddiskvolumeshadowcopy3", `Users\x`},
		{`\Device\HarddiskVolume3\Users\bob\x.txt`, "", ""},
		{`\Device\HarddiskVolumeShadowCopy\Users\x`, "", ""},
		{`\Device\HarddiskVolumeShadowCopy4`, "", ""},
		{`\Device\HarddiskVolumeShadowCopy4\`, "", ""},
		{`\Device\HarddiskVolumeShadowCopy4x\Users`, "", ""},
		{`C:\Users\bob\x.txt`, "", ""},
		{``, "", ""},
	} {
		dev, rest, ok := shadowRest(c.in)
		if ok != (c.dev != "") || dev != c.dev || rest != c.rest {
			t.Errorf("%q: %q %q %v", c.in, dev, rest, ok)
		}
	}
}

func TestFromShadow(t *testing.T) {
	baits := map[string]bool{`c:\users\bob\appdata\roaming\exodus\exodus.wallet\seed.seco`: true, `d:\data\keys.txt`: true}
	known := func(p string) bool { return baits[strings.ToLower(p)] }
	for _, c := range []struct{ in, want string }{
		{`\Device\HarddiskVolumeShadowCopy1\Users\bob\AppData\Roaming\Exodus\exodus.wallet\seed.seco`, `C:\Users\bob\AppData\Roaming\Exodus\exodus.wallet\seed.seco`},
		{`\Device\HarddiskVolumeShadowCopy2\Data\keys.txt`, `D:\Data\keys.txt`},
		{`\Device\HarddiskVolumeShadowCopy1\Users\bob\Documents\letter.docx`, ""},
		{`\Device\HarddiskVolumeShadowCopy1\Users\bob\..\bob\AppData\Roaming\Exodus\exodus.wallet\seed.seco`, ""},
		{`C:\Users\bob\AppData\Roaming\Exodus\exodus.wallet\seed.seco`, ""},
	} {
		got, ok := fromShadow(c.in, known)
		if ok != (c.want != "") || got != c.want {
			t.Errorf("%q: %q %v", c.in, got, ok)
		}
	}
}
