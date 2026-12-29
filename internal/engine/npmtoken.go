package engine

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

// .npmrc is npm's settings file, and holds a registry token only for people
// who signed in to a registry. Many developer tools read it for a setting
// (update-notifier, which web-ext and others load at every start, looks for
// prefix=). With no credential in it, there is nothing of yours to take.
//
// Any doubt counts as a credential, and the read is judged as before.

// npmrcMost is the largest .npmrc looked into.
const npmrcMost = 64 << 10

// npmrcSettled is how long before a read the file must have been left alone
// for what it holds now to be what was read: a program could take the token
// and then remove it, before ABA looks. Long, as Linux doesn't say when a file
// was opened: a read's time there is when ABA heard of it.
const npmrcSettled = 10 * time.Minute

// npmrcWait is how long the look may take (a home folder on a network drive
// that doesn't answer): the read is judged then.
const npmrcWait = time.Second

// npmrcWords are found where .npmrc holds, or points to, a credential: also
// in a comment (a token switched off is still one). A backslash may spell any
// of them another way, and "${" takes a value from the environment.
var npmrcWords = []string{"_auth", "token", "password", "passwd", "secret", "credential", "username", "cert", "key", "otp", "npm_", "bearer", "\\", "${"}

// The settings known to hold no credential, by what their value may be: a word
// or a number (npmrcWord), a folder (npmrcFolder), or the address of a server
// and nothing else (npmrcServer: no sign-in, path or query). Any other setting,
// or value, counts as a credential.
var (
	npmrcWordy = set("access", "audit", "audit-level", "auto-install-peers", "bin-links", "color", "dedupe-peer-dependents",
		"engine-strict", "enable-pre-post-scripts", "fetch-retries", "fetch-retry-factor", "fetch-retry-maxtimeout", "fetch-retry-mintimeout",
		"fetch-timeout", "foreground-scripts", "fund", "git-tag-version", "global", "hoist", "ignore-scripts", "include", "init-license",
		"init-version", "install-links", "install-strategy", "legacy-peer-deps", "link-workspace-packages", "lockfile", "lockfile-version",
		"loglevel", "maxsockets", "min-release-age", "minimum-release-age", "node-linker", "offline", "omit", "optional", "package-lock",
		"prefer-dedupe", "prefer-offline", "prefer-online", "prefer-workspace-packages", "production", "progress", "resolution-mode",
		"save", "save-dev", "save-exact", "save-optional", "save-peer", "save-prefix", "save-prod", "save-workspace-protocol",
		"shamefully-hoist", "side-effects-cache", "strict-peer-dependencies", "strict-peer-deps", "strict-ssl", "tag-version-prefix",
		"timing", "unicode", "update-notifier", "workspaces", "workspaces-update")
	npmrcFolders = set("cache", "global-bin-dir", "global-dir", "prefix", "state-dir", "store-dir", "virtual-store-dir")
	npmrcServers = set("https-proxy", "proxy", "registry")

	npmrcWord   = regexp.MustCompile(`^("")?[A-Za-z0-9.^~=<>*-]{0,16}$`)
	npmrcFolder = regexp.MustCompile(`^~?/[A-Za-z0-9 _./+-]*$`)
	npmrcServer = regexp.MustCompile(`^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?/?$`)
	npmrcScope  = regexp.MustCompile(`^@[A-Za-z0-9._-]+:registry$`)
	npmrcLong   = regexp.MustCompile(`[A-Za-z0-9_+-]{32,}`) // (as long as a token)
)

// npmrcPlain reports whether b, a whole .npmrc, certainly holds no credential.
func npmrcPlain(b []byte) bool {
	if len(b) > npmrcMost {
		return false
	}
	for _, c := range b {
		if c >= 0x7f || (c < 0x20 && c != '\n' && c != '\r' && c != '\t') {
			return false
		}
	}
	text := string(b)
	low := strings.ToLower(text)
	for _, w := range npmrcWords {
		if strings.Contains(low, w) {
			return false
		}
	}
	if npmrcLong.MatchString(text) {
		return false
	}
	for _, l := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' }) {
		l = strings.TrimSpace(l)
		if c := strings.TrimSpace(strings.TrimLeft(l, "#;")); c != l {
			// (Words only: a setting switched off is held to the same as one
			// that isn't, and so is an address.)
			if !strings.ContainsAny(c, "=@") && !strings.Contains(c, "://") {
				continue
			}
			l = c
		}
		if l != "" && !npmrcSetting(l) {
			return false
		}
	}
	return true
}

// npmrcSetting reports whether l, a line of .npmrc, is a setting known to hold
// no credential, with a value of its kind.
func npmrcSetting(l string) bool {
	name, val, _ := strings.Cut(l, "=")
	name, val = strings.TrimSpace(name), strings.TrimSpace(val)
	switch {
	case npmrcWordy[strings.TrimSuffix(name, "[]")]:
		return npmrcWord.MatchString(val)
	case npmrcFolders[name]:
		return npmrcFolder.MatchString(val)
	case npmrcServers[name], npmrcScope.MatchString(name):
		return npmrcServer.MatchString(val)
	}
	return false
}

// npmrcWithin is look at the read oa, false when it takes too long. (On a copy:
// one given up on may still be looking while oa is judged.)
func npmrcWithin(oa *detect.Access, look func(*detect.Access) bool) bool {
	cp, real := *oa, *oa.Real
	cp.Real = &real
	yes, done := withinValue(npmrcWait, func() bool { return look(&cp) })
	return done && yes
}

// NpmrcFirst is what a read of the .npmrc that is the file dev and ino is known
// by for RealFirst: each file apart. One with a token, moved away and still the
// store's, isn't taken for the plain one in its place, read just before.
func NpmrcFirst(first string, dev, ino uint64) string {
	return fmt.Sprintf("%s#%d:%d", first, dev, ino)
}

// realForget makes the next read of store (as RealFirst was told it) by pid its
// first again: a file that held nothing at this read may hold a token at the
// next. (Whatever start the process was seen with: asked again now, it may not
// be told, or be that of another process with its number.)
func (e *Engine) realForget(pid uint32, store string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for k := range e.realSeen {
		if k.pid == pid && k.store == store {
			delete(e.realSeen, k)
		}
	}
}
