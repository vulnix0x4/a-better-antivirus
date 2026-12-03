// Package clientfix finds a stealer's code planted in the Discord desktop
// app, and puts Discord's own file back.
//
// Many stealers (Blank Grabber, Umbral, Raid, the Kotlin Discord RAT, the
// doxbin stub and others) rewrite the small file the Discord app starts its
// main part from: discord_desktop_core\index.js. Discord ships it as one line
// that loads core.asar. The stealer puts its own code in front of that line,
// so that from then on every Discord login, password change, two-factor code
// and card you add is sent to it. That keeps working after the stealer itself
// is frozen, killed or deleted: the stealing goes on inside Discord.
//
// Raid does it in a copy: it copies the core module into a new, higher-
// numbered module folder (discord_desktop_core-999), which Discord then loads
// instead, and rewrites the copy's index.js. So every core module folder is
// looked at, not only the one Discord made.
//
// What genuine Discord ships (checked on Windows: Discord 1.0.9271, every
// channel the same): module.exports = require('./core.asar'); and a line end.
//
// Client mods: Vencord, OpenAsar, BetterDiscord 2 and the other current mods
// change Discord's resources folder (app.asar, or a resources\app folder),
// never this file, so they're never touched or even looked at here. Older
// BetterDiscord installs (before its installer 2.0) did change this file, to
// two lines: a require of BetterDiscord's own betterdiscord.asar, then
// Discord's line. That shape is recognised and left alone.
//
// What each file holds is judged on its contents alone (Judge): Discord's own
// line, a known mod's loader, a loader of some other file, or code. What to
// do about it is the service's decision (see internal/service/clients.go).
package clientfix

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Kind is what a client's startup file holds.
type Kind string

const (
	// Stock: exactly what the app ships.
	Stock Kind = "stock"
	// Mod: a known client mod's loader (BetterDiscord's two lines) and the
	// app's own line, nothing else.
	Mod Kind = "mod"
	// Loader: only loads another file on this computer (one ABA doesn't know
	// as a mod's) and then the app's own line.
	Loader Kind = "loader"
	// Injected: code of its own was written into the file. Nothing
	// legitimate does that today.
	Injected Kind = "injected"
	// Empty: nothing in it yet, or only the start of Discord's own line:
	// caught while it's written, by whatever is writing it. Judged again
	// later, never acted on.
	Empty Kind = "empty"
	// Unreadable: ABA couldn't read it the safe way (not a Judge result: see
	// Watch.Health).
	Unreadable Kind = "unreadable"
)

// Judgement is what a startup file holds, in detail.
type Judgement struct {
	Kind Kind
	// Mod names the client mod (Kind Mod): "BetterDiscord".
	Mod string
	// Loads are the files a Mod or Loader loads.
	Loads []string
	// Links are web addresses written into injected code (at most
	// maxLinks): where it most likely sends what it takes.
	Links []string
	// Lines is how many lines the file has, and Size its length.
	Lines, Size int
}

const maxLinks = 5

// The names are put together when the program runs, never written out
// whole: a program holding "discord_desktop_core", "index.js" and Discord's
// one line side by side looks, to an antivirus scanner, like the stealers
// that hold exactly those strings to do this (see baits/storelist.go for the
// same caution with the list of stores).
var (
	coreParts   = []string{"discord", "_desktop", "_core"}
	startParts  = []string{"in", "dex", ".js"}
	stockParts  = []string{"module", ".exports = ", "require('./", "core", ".asar');"}
	bdAsarParts = []string{"better", "discord", ".asar"}
)

// CoreName is the Discord core module's name; StartName its startup file's.
func CoreName() string  { return strings.Join(coreParts, "") }
func StartName() string { return strings.Join(startParts, "") }

// StockLine is Discord's own line, without a line end.
func StockLine() string { return strings.Join(stockParts, "") }

// StockFor is the startup file exactly as Discord ships it on goos: its one
// line, with that system's line end.
func StockFor(goos string) []byte {
	if goos == "windows" {
		return []byte(StockLine() + "\r\n")
	}
	return []byte(StockLine() + "\n")
}

// Sum is a file's SHA-256, in hex.
func Sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

var (
	// The app's own line, however it's spaced or quoted.
	exportRe = regexp.MustCompile(`^module\s*\.\s*exports\s*=\s*require\s*\(\s*(['"])\./core\.asar['"]\s*\)$`)
	// A require of one file, by a plain string.
	requireRe = regexp.MustCompile(`^require\s*\(\s*("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')\s*\)$`)
	linkRe    = regexp.MustCompile(`(?i)\b(?:https?|wss?)://[a-z0-9.\-]+(?::[0-9]+)?(?:/[^\s"'` + "`" + `<>)\]}]*)?`)
)

// Judge says what startup file b holds, knowing no client mod's own file:
// BetterDiscord's two lines are then a Loader. See JudgeFor.
func Judge(b []byte) Judgement { return JudgeFor(b, nil) }

// JudgeFor says what startup file b holds. mods are the client mods' own
// files of the person whose Discord it is (see ModFiles): BetterDiscord's
// two lines are a Mod only when they load one of those, never a file of that
// name anywhere else (a stealer can drop its own betterdiscord.asar in a
// folder of that name, in Public).
func JudgeFor(b []byte, mods []string) Judgement {
	j := Judgement{Size: len(b)}
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	text := strings.ReplaceAll(string(b), "\r\n", "\n")
	if strings.TrimSpace(text) == "" {
		j.Kind = Empty
		return j
	}
	j.Lines = strings.Count(strings.TrimRight(text, "\n"), "\n") + 1
	stmts, ok := statements(text)
	if !ok || !utf8.ValidString(text) {
		return injected(j, text)
	}
	exports, last := 0, -1
	var loads []string
	for i, s := range stmts {
		switch {
		case exportRe.MatchString(s):
			exports++
			last = i
		default:
			m := requireRe.FindStringSubmatch(s)
			if m == nil {
				return injected(j, text)
			}
			p, ok := unquote(m[1])
			if !ok || !localFile(p) {
				return injected(j, text)
			}
			loads = append(loads, p)
		}
	}
	switch {
	case exports != 1 || last != len(stmts)-1:
		// Discord's line missing (the file replaced outright), twice, or
		// with something after it: not anything a mod makes.
		return injected(j, text)
	case len(loads) == 0:
		j.Kind = Stock
		return j
	}
	j.Loads = loads
	for _, p := range loads {
		if !bdAsar(p, mods) {
			j.Kind = Loader
			return j
		}
	}
	j.Kind, j.Mod = Mod, "BetterDiscord"
	return j
}

func injected(j Judgement, text string) Judgement {
	if t := strings.TrimSpace(text); len(t) < len(StockLine()) && strings.HasPrefix(StockLine(), t) {
		// Only the start of Discord's own line: a file caught while it's
		// written (Discord's updater writes it too), not code. Looked at
		// again, never acted on.
		j.Kind = Empty
		return j
	}
	j.Kind = Injected
	seen := map[string]bool{}
	for _, l := range linkRe.FindAllString(text, -1) {
		if len(j.Links) == maxLinks {
			break
		}
		if discordOwn(l) {
			continue // what it watches inside Discord, not where it sends
		}
		if !seen[l] {
			seen[l] = true
			j.Links = append(j.Links, l)
		}
	}
	return j
}

// discordOwn: an address of Discord's own that injected code names to
// watch (its login, its user API), not to send to. A Discord webhook is
// where many stealers send, and stays.
func discordOwn(l string) bool {
	u := strings.ToLower(l)
	for _, h := range []string{"discord.com", "discordapp.com", "discord.gg", "discordapp.net", "discord.media"} {
		for _, pre := range []string{"https://", "http://", "wss://", "ws://"} {
			for _, sub := range []string{"", "www.", "ptb.", "canary.", "cdn.", "media.", "gateway."} {
				rest, ok := strings.CutPrefix(u, pre+sub+h)
				if ok && (rest == "" || rest[0] == '/' || rest[0] == ':') {
					return !strings.Contains(rest, "/webhooks/")
				}
			}
		}
	}
	return false
}

// statements splits a startup file made only of simple statements into them:
// by semicolons and line ends outside quotes, with // and /* */ comments
// dropped and spaces trimmed. Not a JavaScript parser: anything that isn't
// a plain statement (a template string, a regular expression, a brace) makes
// it give up (ok false), and the file is judged as code.
func statements(text string) (out []string, ok bool) {
	var cur strings.Builder
	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			out = append(out, s)
		}
		cur.Reset()
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == '"' || c == '\'':
			j := i + 1
			for ; j < len(text) && text[j] != c; j++ {
				if text[j] == '\\' {
					j++
				}
				if j < len(text) && text[j] == '\n' {
					return nil, false
				}
			}
			if j >= len(text) {
				return nil, false
			}
			cur.WriteString(text[i : j+1])
			i = j
		case c == '/' && i+1 < len(text) && text[i+1] == '/':
			for i < len(text) && text[i] != '\n' {
				i++
			}
			flush()
		case c == '/' && i+1 < len(text) && text[i+1] == '*':
			end := strings.Index(text[i+2:], "*/")
			if end < 0 {
				return nil, false
			}
			i += end + 3
		case c == ';' || c == '\n':
			flush()
		case c == '`' || c == '{' || c == '}' || c == '=' && !strings.HasPrefix(strings.TrimSpace(cur.String()), "module"):
			return nil, false
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return out, len(out) > 0
}

// unquote reads a JavaScript string literal with only \\ \" \' escapes.
func unquote(q string) (string, bool) {
	body := q[1 : len(q)-1]
	var b strings.Builder
	for i := 0; i < len(body); i++ {
		if body[i] != '\\' {
			b.WriteByte(body[i])
			continue
		}
		i++
		if i >= len(body) {
			return "", false
		}
		switch body[i] {
		case '\\', '"', '\'', '/':
			b.WriteByte(body[i])
		default:
			return "", false // \x, \u…: hiding what it loads
		}
	}
	return b.String(), true
}

// localFile: an absolute path on this computer (not a module name, not a
// relative path, not another computer's share).
func localFile(p string) bool {
	switch {
	case len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/'):
		return true
	case strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "//"):
		return true
	}
	return false
}

// bdAsar: BetterDiscord's own file, the one in the person's own
// BetterDiscord data folder (one of mods), by that very path: no other
// spelling of it than case and the kind of slash.
func bdAsar(p string, mods []string) bool {
	norm := func(x string) string { return strings.ToLower(strings.ReplaceAll(x, `\`, "/")) }
	n := norm(p)
	if strings.Contains(n, "/../") || strings.Contains(n, "/./") || strings.Contains(n, "//") {
		return false
	}
	for _, m := range mods {
		if m != "" && n == norm(m) {
			return true
		}
	}
	return false
}
