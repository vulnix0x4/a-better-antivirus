package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

// The pages in site/<lang>/ are what the English page and the words make
// now: change index.html or a language's words, run `go run
// ./scripts/sitei18n`, and commit both.
func TestPagesAreUpToDate(t *testing.T) {
	root, err := Root()
	if err != nil {
		t.Fatal(err)
	}
	pages, err := All(root)
	if err != nil {
		t.Fatal(err)
	}
	for dir, want := range pages {
		got, err := os.ReadFile(filepath.Join(root, "site", dir, "index.html"))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("site/%s/index.html is out of date: go run ./scripts/sitei18n", dir)
		}
	}
}

// Words a reader sees (text, alt, title, aria-label, the description) that
// are still the English page's: a piece the language's file doesn't have.
// Names stay as they are in every language.
var same = map[string]bool{
	"A Better Antivirus": true, "GitHub": true, "Ko-fi": true, "GitHub Sponsors": true, "NetShield": true,
	"Windows": true, "macOS": true, "Linux": true, "FAQ": true, "404": true, "systemd": true, "Demo": true,
	"English": true, "Español": true, "Português (Brasil)": true, "Français": true, "Deutsch": true, "EN": true,
	"NitroGen-Free.exe": true, "0": true, "1": true, "2": true, "3": true,
	// (the term people search for; a licence's name; German "in"; French "Guides")
	"infostealers": true, "SIL Open Font License": true, "in": true, "Guides": true,
	// (French and German "Version"; the separator in the version line)
	"Version": true, "·": true,
	// (the Windows Terminal app: its menu name in every language)
	"Terminal": true,
	// (a product name)
	"Discord": true,
}

func TestEveryWordIsTranslated(t *testing.T) {
	root, err := Root()
	if err != nil {
		t.Fatal(err)
	}
	en, err := os.ReadFile(filepath.Join(root, "site", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	english := map[string]bool{}
	for _, w := range seen(t, en) {
		english[w] = true
	}
	pages, err := All(root)
	if err != nil {
		t.Fatal(err)
	}
	for dir, page := range pages {
		if dir == "" { // the English page
			continue
		}
		for _, w := range seen(t, page) {
			if english[w] && !same[w] && !code.MatchString(w) {
				t.Errorf("%s: still in English: %q", dir, w)
			}
		}
	}
}

// code: what's written the same in every language (file names, commands,
// times, sizes, paths).
var code = regexp.MustCompile(`^([\w.-]+\.(exe|txt|pkg|jar|mp4|ldb|dll)|[−+]?[\d.,]+\s?(s|ms|MB|KB)?|Chrome/[\w ]+|Discord/[\w.]+|C:\\.*|\(.*\)\.Hash|curl .*|https?://.*|[A-Z]{2,5})$`)

// seen is every piece of text a reader of the page meets.
func seen(t *testing.T, page []byte) []string {
	doc, err := html.Parse(bytes.NewReader(page))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	add := func(s string) {
		s = strings.Join(strings.Fields(s), " ")
		if s != "" {
			out = append(out, s)
		}
	}
	var walk func(n *html.Node, inCode bool)
	walk = func(n *html.Node, inCode bool) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "script", "style":
				return
			case "code", "pre":
				inCode = true
			}
			for _, a := range n.Attr {
				switch a.Key {
				case "alt", "title", "aria-label":
					add(a.Val)
				case "content":
					if attr(n, "name") == "description" || strings.HasPrefix(attr(n, "property"), "og:") && attr(n, "property") != "og:url" && attr(n, "property") != "og:image" && !strings.HasPrefix(attr(n, "property"), "og:locale") && attr(n, "property") != "og:type" && !strings.HasPrefix(attr(n, "property"), "og:image:") || attr(n, "property") == "og:image:alt" {
						add(a.Val)
					}
				}
			}
		}
		if n.Type == html.TextNode && !inCode {
			add(n.Data)
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c, inCode)
		}
	}
	walk(doc, false)
	return out
}

func attr(n *html.Node, k string) string {
	for _, a := range n.Attr {
		if a.Key == k {
			return a.Val
		}
	}
	return ""
}

// Every page has every language's address, the same on each (hreflang).
func TestEveryPageNamesEveryLanguage(t *testing.T) {
	root, err := Root()
	if err != nil {
		t.Fatal(err)
	}
	pages, err := All(root)
	if err != nil {
		t.Fatal(err)
	}
	en, _ := os.ReadFile(filepath.Join(root, "site", "index.html"))
	pages[""] = en
	alt := regexp.MustCompile(`<link rel="alternate" hreflang="[^"]+" href="[^"]+">`)
	want := strings.Join(alt.FindAllString(string(en), -1), "\n")
	for _, l := range Langs {
		if !strings.Contains(want, `hreflang="`+l.Code+`" href="`+site+l.Dir+`/"`) {
			t.Errorf("index.html: no hreflang for %s", l.Code)
		}
	}
	if !strings.Contains(want, `hreflang="x-default" href="`+site+`"`) {
		t.Error("index.html: no x-default")
	}
	for dir, page := range pages {
		if got := strings.Join(alt.FindAllString(string(page), -1), "\n"); got != want {
			t.Errorf("site/%s: its hreflang links differ from the English page's", dir)
		}
		if strings.Count(string(page), `aria-current="page"`) != 1 {
			t.Errorf("site/%s: the language menu should mark one language as this page's", dir)
		}
	}
}

// The site's pages never write out a whole Discord webhook address (see
// internal/config/avfp_test.go: antivirus engines take that for a stealer).
func TestNoWholeWebhookAddress(t *testing.T) {
	root, err := Root()
	if err != nil {
		t.Fatal(err)
	}
	err = filepath.Walk(filepath.Join(root, "site"), func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() {
			return err
		}
		if ext := filepath.Ext(p); ext != ".html" && ext != ".js" && ext != ".css" && ext != ".json" {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, host := range []string{"discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com"} {
			if bytes.Contains(b, []byte(host+"/api/"+"webhooks")) {
				t.Errorf("%s: a whole Discord webhook address (%s/api/…)", p, host)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
