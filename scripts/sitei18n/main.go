// Command sitei18n writes the website in its other languages: site/es/,
// site/pt-br/, site/fr/ and site/de/, each an index.html made from the
// English site/index.html and that language's words (scripts/sitei18n/*.json).
//
//	go run ./scripts/sitei18n
//
// Run it after changing site/index.html, a language's words, a guide
// (site/<name>/index.html) or the proof page's results
// (site/proof/results.json, proof.go), and commit what it writes: the
// proof page's results, the language pages,
// the front pages' structured data (also in site/index.html), site/sitemap.xml,
// site/llms-full.txt and scripts/sitei18n/lastmod.json (the day each page
// last changed). It also writes the version under the downloads, from
// CHANGELOG.md (version.go). The test (go test ./scripts/sitei18n) fails while a page
// is out of date, or while a language misses some of the English: the
// pages can't drift apart.
//
// A language file is a list of [English, translation] pairs. Each English
// is a piece of index.html exactly as it is written there (with its tags
// when that makes it unique); every piece must still be in the page. What
// else changes per language: <html lang>, the canonical address, og:url and
// og:locale, the language menu's current language, and links into the site
// (one folder down, so "media/x.webp" becomes "../media/x.webp").
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Lang is one of the site's other languages.
type Lang struct {
	Code   string // <html lang>, hreflang
	Dir    string // its folder in site/
	Locale string // og:locale
	Name   string // in the language menu
}

// Langs are the other languages, in the language menu's order.
var Langs = []Lang{
	{"es", "es", "es_ES", "ES"},
	{"pt-BR", "pt-br", "pt_BR", "PT"},
	{"fr", "fr", "fr_FR", "FR"},
	{"de", "de", "de_DE", "DE"},
}

const site = "https://abetterantivirus.com/"

// File is a language's words.
type File struct {
	// Pairs: [English, translation], as written in index.html.
	Pairs [][2]string `json:"pairs"`
}

// Build makes lang's page from the English page.
func Build(en []byte, l Lang, f File) ([]byte, error) {
	src := string(en)
	if len(f.Pairs) == 0 {
		return nil, fmt.Errorf("%s: no words", l.Code)
	}
	// 1. The words: every English piece, in one pass (longest first, so a
	// piece inside a longer one never wins, and a translation is never
	// translated again).
	tr := map[string]string{}
	var keys []string
	for _, p := range f.Pairs {
		if p[0] == "" || strings.TrimSpace(p[1]) == "" {
			return nil, fmt.Errorf("%s: an empty pair (%q)", l.Code, p[0])
		}
		if _, dup := tr[p[0]]; dup {
			return nil, fmt.Errorf("%s: %q is there twice", l.Code, p[0])
		}
		if !strings.Contains(src, p[0]) {
			return nil, fmt.Errorf("%s: %q isn't in index.html any more (the English changed: change the translation too)", l.Code, short(p[0]))
		}
		tr[p[0]] = p[1]
		keys = append(keys, p[0])
	}
	sort.SliceStable(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	quoted := make([]string, len(keys))
	for i, k := range keys {
		quoted[i] = regexp.QuoteMeta(k)
	}
	out := regexp.MustCompile(strings.Join(quoted, "|")).ReplaceAllStringFunc(src, func(m string) string { return tr[m] })

	// 2. The page's language and addresses.
	must := func(old, new string) error {
		if strings.Count(out, old) != 1 {
			return fmt.Errorf("%s: %q should be in index.html once", l.Code, short(old))
		}
		out = strings.Replace(out, old, new, 1)
		return nil
	}
	here := site + l.Dir + "/"
	for _, c := range [][2]string{
		{`<html lang="en">`, `<html lang="` + l.Code + `" data-root="../">`},
		{`<link rel="canonical" href="` + site + `">`, `<link rel="canonical" href="` + here + `">`},
		{`<meta property="og:url" content="` + site + `">`, `<meta property="og:url" content="` + here + `">`},
		{`<meta property="og:locale" content="en_US">`, `<meta property="og:locale" content="` + l.Locale + `">`},
		{`<meta property="og:locale:alternate" content="` + l.Locale + `">`, `<meta property="og:locale:alternate" content="en_US">`},
		{`<span>EN</span></summary>`, `<span>` + l.Name + `</span></summary>`},
		{` lang="en" aria-current="page">`, ` lang="en">`},
		{` hreflang="` + l.Code + `" lang="` + l.Code + `">`, ` hreflang="` + l.Code + `" lang="` + l.Code + `" aria-current="page">`},
	} {
		if err := must(c[0], c[1]); err != nil {
			return nil, err
		}
	}
	// 3. Links into the site, one folder down. (Absolute ones, #anchors and
	// the menu's "./" for English are left, or made "../".)
	attr := regexp.MustCompile(`\b(href|src|srcset|data-src-js|data-poster)="([^"]*)"`)
	out = attr.ReplaceAllStringFunc(out, func(m string) string {
		s := attr.FindStringSubmatch(m)
		name, v := s[1], s[2]
		if name == "srcset" {
			parts := strings.Split(v, ",")
			for i, p := range parts {
				lead := p[:len(p)-len(strings.TrimLeft(p, " "))]
				parts[i] = lead + down(strings.TrimLeft(p, " "))
			}
			return name + `="` + strings.Join(parts, ",") + `"`
		}
		return name + `="` + down(v) + `"`
	})
	out = strings.Replace(out, "<!doctype html>\n", "<!doctype html>\n<!-- Made by scripts/sitei18n from ../index.html and scripts/sitei18n/"+l.Dir+".json. Don't edit: change those and run it again. -->\n", 1)
	return []byte(out), nil
}

// down is a link into the site as seen from one folder down.
func down(v string) string {
	switch {
	case v == "./":
		return "../"
	case v == "" || strings.HasPrefix(v, "#") || strings.HasPrefix(v, "/") || strings.Contains(v, "://") || strings.HasPrefix(v, "mailto:") || strings.HasPrefix(v, "data:"):
		return v
	}
	return "../" + v
}

func short(s string) string {
	if len(s) > 70 {
		return s[:70] + "…"
	}
	return s
}

// Root is the repository's root, found from here.
func Root() (string, error) {
	dir, _ := os.Getwd()
	for {
		if _, err := os.Stat(filepath.Join(dir, "site", "index.html")); err == nil {
			return dir, nil
		}
		up := filepath.Dir(dir)
		if up == dir {
			return "", fmt.Errorf("site/index.html not found above here")
		}
		dir = up
	}
}

// All builds every language's page: folder -> page. The English page ("")
// is index.html with its structured data made again.
func All(root string) (map[string][]byte, error) {
	en, err := os.ReadFile(filepath.Join(root, "site", "index.html"))
	if err != nil {
		return nil, err
	}
	en = withoutLD(en)
	pages := map[string][]byte{}
	if pages[""], err = withLD(en); err != nil {
		return nil, fmt.Errorf("index.html: %w", err)
	}
	for _, l := range Langs {
		b, err := os.ReadFile(filepath.Join(root, "scripts", "sitei18n", l.Dir+".json"))
		if err != nil {
			return nil, err
		}
		var f File
		d := json.NewDecoder(bytes.NewReader(b))
		d.DisallowUnknownFields()
		if err := d.Decode(&f); err != nil {
			return nil, fmt.Errorf("%s.json: %w", l.Dir, err)
		}
		page, err := Build(en, l, f)
		if err != nil {
			return nil, err
		}
		if page, err = withLD(page); err != nil {
			return nil, fmt.Errorf("%s: %w", l.Dir, err)
		}
		pages[l.Dir] = page
	}
	return pages, nil
}

// write puts b in root/rel if it isn't there already.
func write(root, rel string, b []byte) error {
	p := filepath.Join(root, rel)
	if old, err := os.ReadFile(p); err == nil && bytes.Equal(old, b) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		return err
	}
	fmt.Println("wrote", rel)
	return nil
}

// ReadDates is scripts/sitei18n/lastmod.json (empty if there's none yet).
func ReadDates(root string) (Dates, error) {
	d := Dates{}
	b, err := os.ReadFile(filepath.Join(root, "scripts", "sitei18n", datesFile))
	if os.IsNotExist(err) {
		return d, nil
	} else if err != nil {
		return nil, err
	}
	return d, json.Unmarshal(b, &d)
}

func run() error {
	root, err := Root()
	if err != nil {
		return err
	}
	// The version under the downloads, from CHANGELOG.md (see version.go).
	if err := StampVersion(root); err != nil {
		return err
	}
	// The proof page's results, from site/proof/results.json (see proof.go).
	proof, err := ProofPage(root)
	if err != nil {
		return err
	}
	if err := write(root, filepath.Join("site", proofDir, "index.html"), proof); err != nil {
		return err
	}
	// The English pages first, so the translations are made from stamped ones.
	if err := Stamp(root); err != nil {
		return err
	}
	pages, err := All(root)
	if err != nil {
		return err
	}
	for dir, page := range pages {
		if err := write(root, filepath.Join("site", dir, "index.html"), page); err != nil {
			return err
		}
	}
	if err := Stamp(root); err != nil {
		return err
	}
	all, err := Pages(root, pages)
	if err != nil {
		return err
	}
	old, err := ReadDates(root)
	if err != nil {
		return err
	}
	sitemap, dates, err := Sitemap(all, old, time.Now().Format("2006-01-02"))
	if err != nil {
		return err
	}
	if err := write(root, filepath.Join("site", "sitemap.xml"), sitemap); err != nil {
		return err
	}
	llms, err := os.ReadFile(filepath.Join(root, "site", "llms.txt"))
	if err != nil {
		return err
	}
	full, err := LLMSFull(llms, all)
	if err != nil {
		return err
	}
	if err := write(root, filepath.Join("site", "llms-full.txt"), full); err != nil {
		return err
	}
	b, err := json.MarshalIndent(dates, "", " ")
	if err != nil {
		return err
	}
	return write(root, filepath.Join("scripts", "sitei18n", datesFile), append(b, '\n'))
}

func main() {
	err := run()
	if err != nil {
		fmt.Fprintln(os.Stderr, "sitei18n:", err)
		os.Exit(1)
	}
}
