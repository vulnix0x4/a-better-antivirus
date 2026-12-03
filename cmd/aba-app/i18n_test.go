package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
)

// The page's message catalogs (frontend/js/i18n/<lang>.js): English is the
// source; every other language has exactly its keys, the same values to
// fill in, and a whole sentence for every plural and select. Every key the
// page asks for is there, and every key there is asked for.

var catalogLangs = []string{"en", "es", "pt-BR", "fr", "de"}

func loadCatalog(t *testing.T, lang string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("frontend", "js", "i18n", lang+".js"))
	if err != nil {
		t.Fatal(err)
	}
	s := strings.TrimSpace(string(b))
	if !strings.HasPrefix(s, "export default ") || !strings.HasSuffix(s, ";") {
		t.Fatalf("%s.js: not `export default {…};`", lang)
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(strings.TrimSuffix(strings.TrimPrefix(s, "export default "), ";")), &m); err != nil {
		t.Fatalf("%s.js: %v", lang, err)
	}
	return m
}

// msgArgs is what a message fills in: its {values} and, for each plural or
// select, the branches it has.
func msgArgs(msg string) (args []string, branches map[string][]string, err string) {
	branches = map[string][]string{}
	head := regexp.MustCompile(`^\{\s*([\w-]+)\s*(?:\}|,\s*(plural|select)\s*,)`)
	add := func(a string) {
		if !slices.Contains(args, a) {
			args = append(args, a)
		}
	}
	// text parses msg[i:] up to an unmatched } (or the end); it returns where it stopped.
	var text func(i int) int
	text = func(i int) int {
		for i < len(msg) {
			switch msg[i] {
			case '}':
				return i
			case '{':
				m := head.FindStringSubmatch(msg[i:])
				if m == nil {
					err = "a { that isn't a value: " + msg[i:]
					return len(msg)
				}
				add(m[1])
				i += len(m[0])
				if m[2] == "" {
					continue
				}
				var keys []string
				for {
					for i < len(msg) && msg[i] == ' ' {
						i++
					}
					if i >= len(msg) {
						err = "unclosed " + m[1]
						return i
					}
					if msg[i] == '}' {
						i++
						break
					}
					k := i
					for i < len(msg) && msg[i] != '{' && msg[i] != ' ' {
						i++
					}
					keys = append(keys, msg[k:i])
					for i < len(msg) && msg[i] == ' ' {
						i++
					}
					if i >= len(msg) || msg[i] != '{' {
						err = "branch without text in " + m[1]
						return len(msg)
					}
					i = text(i + 1)
					if i >= len(msg) || msg[i] != '}' {
						err = "unclosed branch in " + m[1]
						return len(msg)
					}
					i++
				}
				sort.Strings(keys)
				branches[m[1]] = append(branches[m[1]], strings.Join(keys, " "))
				if !slices.Contains(keys, "other") {
					err = m[1] + " has no `other` branch"
				}
			default:
				i++
			}
		}
		return i
	}
	if i := text(0); i < len(msg) && err == "" {
		err = "unbalanced }"
	}
	sort.Strings(args)
	return args, branches, err
}

func TestCatalogsHaveEveryMessageInEveryLanguage(t *testing.T) {
	en := loadCatalog(t, "en")
	for k, v := range en {
		if strings.HasPrefix(k, "go:") {
			t.Errorf("en: %q: English needs no go: messages (the English is the key)", k)
		}
		if _, _, e := msgArgs(v); e != "" {
			t.Errorf("en: %s: %s", k, e)
		}
	}
	for _, lang := range catalogLangs[1:] {
		c := loadCatalog(t, lang)
		for k := range en {
			if _, ok := c[k]; !ok {
				t.Errorf("%s: missing %s", lang, k)
			}
		}
		for k, v := range c {
			if strings.HasPrefix(k, "go:") {
				continue // checked below
			}
			ev, ok := en[k]
			if !ok {
				t.Errorf("%s: %s is not an English message", lang, k)
				continue
			}
			if strings.TrimSpace(v) == "" {
				t.Errorf("%s: %s is empty", lang, k)
			}
			ea, _, _ := msgArgs(ev)
			la, _, e := msgArgs(v)
			if e != "" {
				t.Errorf("%s: %s: %s", lang, k, e)
				continue
			}
			// Every value English shows, the language shows; it fills in
			// nothing English doesn't have (but the machine's words, and a
			// choice English needed for its grammar may be left out).
			for _, a := range ea {
				if choice := strings.Contains(ev, "{"+a+", select"); !choice && !slices.Contains(la, a) {
					t.Errorf("%s: %s leaves out {%s}", lang, k, a)
				}
			}
			for _, a := range la {
				if !slices.Contains(ea, a) && a != "os" && a != "pc" && a != "thisPc" {
					t.Errorf("%s: %s fills in {%s}, which English doesn't have", lang, k, a)
				}
			}
		}
	}
}

// Every key the page uses is in English, and every English key is used:
// written out in the code (a call or a table of keys), in index.html, or
// under a prefix the code adds to (t('state.' + p.state)).
func TestCatalogKeysAreUsedAndThere(t *testing.T) {
	en := loadCatalog(t, "en")
	var src strings.Builder
	filepath.Walk("frontend", func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() || strings.Contains(p, "vendor") || strings.Contains(p, filepath.Join("js", "i18n")+string(filepath.Separator)) {
			return nil
		}
		if strings.HasSuffix(p, ".js") || strings.HasSuffix(p, ".html") {
			b, _ := os.ReadFile(p)
			src.Write(b)
			src.WriteByte('\n')
		}
		return nil
	})
	// The icon in the taskbar's corner says its words from the same catalogs
	// (package tray decides, tray_windows.go draws).
	for _, p := range trayGoSources(t) {
		b, _ := os.ReadFile(p)
		src.Write(b)
		src.WriteByte('\n')
	}
	code := src.String()
	used := map[string]bool{}
	for _, m := range regexp.MustCompile(`['"\x60]([a-z][A-Za-z0-9]*(?:\.[A-Za-z0-9-]+)+)['"\x60]`).FindAllStringSubmatch(code, -1) {
		used[m[1]] = true
	}
	var prefixes []string
	for _, m := range regexp.MustCompile(`(?:\bt|\btx|\bhas)\('([a-z][A-Za-z0-9]*(?:\.[A-Za-z0-9-]+)*\.)' \+`).FindAllStringSubmatch(code, -1) {
		prefixes = append(prefixes, m[1])
	}
	for _, m := range regexp.MustCompile(`'([a-z][A-Za-z0-9]*\.(?:[A-Za-z0-9-]+\.)*)' \+ `).FindAllStringSubmatch(code, -1) {
		prefixes = append(prefixes, m[1])
	}
	for k := range en {
		if used[k] {
			continue
		}
		if slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(k, p) }) {
			continue
		}
		t.Errorf("en: %s is never used", k)
	}
	// every literal t('…') / tx('…') is a message
	for _, m := range regexp.MustCompile(`\bt[x]?\('([^']+)'[,)]`).FindAllStringSubmatch(code, -1) {
		if _, ok := en[m[1]]; !ok {
			t.Errorf("the page asks for %q: not in en.js", m[1])
		}
	}
	for _, m := range regexp.MustCompile(`data-i18n(?:-aria)?="([^"]+)"`).FindAllStringSubmatch(code, -1) {
		if _, ok := en[m[1]]; !ok {
			t.Errorf("index.html asks for %q: not in en.js", m[1])
		}
	}
}

// A "go:" message translates words ABA's Go code writes (a bait's name, a
// health check's, a sentence of the service's): its English must still be
// in the Go code, or the translation is never seen.
func TestGoWordsStillExist(t *testing.T) {
	var gosrc strings.Builder
	for _, dir := range []string{"../../internal", "."} {
		filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
			if err == nil && !fi.IsDir() && strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go") {
				b, _ := os.ReadFile(p)
				gosrc.Write(b)
			}
			return nil
		})
	}
	// (words that name the machine are put together with platform.PC: "Keep this " + platform.PC + " offline.")
	g := strings.NewReplacer(`" + platform.PC + "`, "PC", `" + platform.PC`, "PC\"", `platform.PC + "`, `"PC`).Replace(gosrc.String())
	for _, lang := range catalogLangs[1:] {
		for k := range loadCatalog(t, lang) {
			en, ok := strings.CutPrefix(k, "go:")
			if !ok {
				continue
			}
			lit, _ := json.Marshal(en) // as a Go string literal would say it
			if !strings.Contains(g, en) && !strings.Contains(g, strings.Trim(string(lit), `"`)) {
				t.Errorf("%s: %q isn't in the Go code any more", lang, en)
			}
		}
	}
}

// The glossary (docs/translations.md) holds across a language: a place in
// Settings is named as its tab is ("Settings › Phone alerts" when the tab
// says "Phone alerts"), the words ABA chose aren't swapped for synonyms,
// the reader is addressed one way (tú, você, vous, Sie), and French puts
// a no-break space before : ; ? and !.
func TestCatalogsKeepTheGlossary(t *testing.T) {
	settings := map[string]string{"en": "Settings", "es": "Ajustes", "pt-BR": "Configurações", "fr": "Paramètres", "de": "Einstellungen"}
	// (a word: no letter right before or after, accents included)
	w := func(x string) string { return `(?:^|[^\p{L}])` + x + `(?:[^\p{L}]|$)` }
	never := map[string][]string{
		// (synonyms of a glossary word; the other way to address the reader)
		"es":    {`señuelo`, `carnada`, w(`[Uu]sted(es)?`), w(`vosotros`), w(`ordenador`)},
		"pt-BR": {`chamariz`, `ficheiro`, `utilizador`, w(`ecrã`), w(`telemóvel`), w(`registo`)},
		"fr":    {w(`leurres?`), w(`[Tt]u`), w(`[Tt]on`), w(`[Tt]es`), w(`[Tt]oi`)},
		"de":    {`Lockvogel`, w(`[Dd]u`), w(`[Dd]ein(e|en|em|er|es)?`), w(`[Dd]ich`)},
	}
	tabs := []string{"protection", "traps", "netshield", "undo", "phone", "updates", "upkeep", "display"}
	en := loadCatalog(t, "en")
	for _, lang := range catalogLangs {
		cat := loadCatalog(t, lang)
		names := map[string]bool{}
		for _, tab := range tabs {
			names[cat["tab."+tab]] = true
		}
		ref := regexp.MustCompile(regexp.QuoteMeta(settings[lang]) + `\s*›\s*`)
		for k, v := range cat {
			for _, loc := range ref.FindAllStringIndex(v, -1) {
				rest, ok := v[loc[1]:], false
				for n := range names {
					// (the whole name: "Handy" isn't "Handy-Benachrichtigungen")
					if after, found := strings.CutPrefix(rest, n); found && (after == "" || !regexp.MustCompile(`^[\p{L}-]`).MatchString(after)) {
						ok = true
					}
				}
				if !ok {
					t.Errorf("%s %s: %q names no Settings tab (%v)", lang, k, v[loc[0]:min(len(v), loc[1]+30)], names)
				}
			}
			for _, re := range never[lang] {
				if m := regexp.MustCompile(re).FindString(v); m != "" {
					t.Errorf("%s %s: %q isn't the glossary's word or way of address: %s", lang, k, m, v)
				}
			}
			if lang == "fr" && v != en[k] { // (what stays English, such as a phone alert shown as it arrives, is English)
				if m := regexp.MustCompile(`[^\s\x{00a0}\x{202f}][:;?!](\s|$)| [:;?!]`).FindString(v); m != "" && !strings.Contains(v, "://") {
					t.Errorf("fr %s: %q wants a no-break space before the mark: %s", k, m, v)
				}
			}
		}
	}
}

// Home's learning-mode line must say what learning mode does: only
// suspicious programs are let off with a note, likely stealers are still
// frozen (the engine; README). It said ABA "only notes what touches the baits"
// (0.11 release test), as if nothing were stopped. It now ends with the very
// sentence Settings › Protection uses, in every language.
func TestHomeLearningLineSaysStealersAreStillStopped(t *testing.T) {
	for _, lang := range []string{"en", "es", "pt-BR", "fr", "de"} {
		c := loadCatalog(t, lang)
		on := c["learn.on"]
		i := strings.Index(on, ". ")
		if i < 0 {
			t.Fatalf("%s: learn.on has no second sentence: %q", lang, on)
		}
		still := on[i+2:] // "Likely stealers are still frozen."
		for _, k := range []string{"home.learning", "home.learningUntil"} {
			if !strings.HasSuffix(c[k], still) {
				t.Errorf("%s %s = %q: doesn't end with %q", lang, k, c[k], still)
			}
		}
	}
}

// trayGoSources are the Go files whose message keys the icon in the
// taskbar's corner says.
func trayGoSources(t *testing.T) []string {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join("..", "..", "internal", "tray", "*.go"))
	files = append(files, "tray_windows.go", "tray_words.go")
	var out []string
	for _, f := range files {
		if !strings.HasSuffix(f, "_test.go") {
			out = append(out, f)
		}
	}
	if len(out) < 3 {
		t.Fatalf("the tray's sources: %v", out)
	}
	return out
}

// Every message the icon in the taskbar's corner says is in English (so in
// every language: TestCatalogsHaveEveryMessageInEveryLanguage), and fills
// in nothing but {n} and {ago} (tray.Msg.Text has no plurals or selects).
func TestTrayWordsAreThere(t *testing.T) {
	en := loadCatalog(t, "en")
	n := 0
	for _, p := range trayGoSources(t) {
		b, _ := os.ReadFile(p)
		for _, m := range regexp.MustCompile(`"((?:tray|ago)\.[A-Za-z.]+)"`).FindAllStringSubmatch(string(b), -1) {
			n++
			v, ok := en[m[1]]
			if !ok {
				t.Errorf("%s says %q: not in en.js", p, m[1])
				continue
			}
			args, branches, _ := msgArgs(v)
			for _, a := range args {
				if a != "n" && a != "ago" {
					t.Errorf("%s: {%s} isn't filled in by the tray", m[1], a)
				}
			}
			if len(branches) > 0 {
				t.Errorf("%s: the tray has no plurals or selects: %s", m[1], v)
			}
		}
	}
	if n < 12 {
		t.Errorf("only %d of the tray's messages found", n)
	}
	// And the built-in catalogs read the way the icon reads them.
	for _, lang := range catalogLangs {
		w := newTrayWords(frontendFS(), lang)
		if got := w.say("tray.open"); got == "" || got == "tray.open" {
			t.Errorf("%s: tray.open is %q", lang, got)
		}
	}
	if got := newTrayWords(frontendFS(), "de").say("tray.open"); got != "ABA öffnen" {
		t.Errorf("de tray.open = %q", got)
	}
}
