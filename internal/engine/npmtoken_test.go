package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

func TestNpmrcPlain(t *testing.T) {
	for _, s := range []string{
		"",
		"# Skip versions published less than a day ago (unit: days).\nmin-release-age=1\n",
		"prefix=/home/bob/.npm-global\r\nsave-exact = true\r\n",
		"registry=https://registry.npmjs.org/\n@acme:registry=https://npm.acme.example/\n",
		"; mine\nomit[]=dev\nfund\nsave-prefix=\"\"\n",
		"https-proxy=http://proxy.example:8080\n#save-exact=true\n",
	} {
		if !npmrcPlain([]byte(s)) {
			t.Errorf("taken for a credential: %q", s)
		}
	}
	for _, s := range []string{
		"//registry.npmjs.org/:_authToken=abc",
		"//registry.npmjs.org/:_AUTHTOKEN = abc",
		"//registry.npmjs.org/:_authToken=${NPM_TOKEN}",
		"# //registry.npmjs.org/:_authToken=abc",
		"_auth=Ym9iOnB3",
		"//npm.acme.example/:username=bob\n//npm.acme.example/:_password=cHc=",
		"//npm.acme.example/:keyfile=/home/bob/k.pem",
		"key=abc", "cert=abc", "otp=123456",
		"registry=https://bob:pw@npm.acme.example/",
		"https-proxy=http://bob@proxy.example:8080",
		"registry=https://npm.acme.example/?t=abc",
		"registry=https://npm.fury.io/abcdefghij0123456789/acme/",
		`"_\u0061uth"=abc`,
		"https-proxy=http:bob:pw@proxy.example:8080",
		"proxy=bob:pw@proxy.example:8080",
		"# proxy=http:bob:pw@proxy.example:8080",
		"# bob:pw@proxy.example",
		"note=hunter2", "# note=hunter2", "fund=hunter2-hunter2-hunter2",
		"prefix=hunter2", "init-author-email=bob@example.com",
		"# https://docs.npmjs.com/cli/v12",
		"note=0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f",
		"fund=false\nnpm_abc",
		"[section]", "a line of something else",
		"prefix=/home/b\xc3\xb6b", "fund=false\x00",
		"#" + strings.Repeat(" ", npmrcMost),
	} {
		if npmrcPlain([]byte(s)) {
			t.Errorf("taken for no credential: %q", s)
		}
	}
}

// A look that hangs, or that says no, is no pass.
func TestNpmrcLookThatHangs(t *testing.T) {
	oa := &detect.Access{Real: &detect.RealStore{}}
	stop := make(chan struct{})
	defer close(stop)
	began := time.Now()
	if npmrcWithin(oa, func(*detect.Access) bool { <-stop; return true }) {
		t.Error("a look given up on was believed")
	}
	if d := time.Since(began); d > 10*npmrcWait {
		t.Errorf("waited %v", d)
	}
	if npmrcWithin(oa, func(*detect.Access) bool { return false }) || !npmrcWithin(oa, func(*detect.Access) bool { return true }) {
		t.Error("the look's answer was changed")
	}
}
