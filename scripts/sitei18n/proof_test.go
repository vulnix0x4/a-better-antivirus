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

// site/proof/index.html's results are what results.json and the reports
// make now: change those, run `go run ./scripts/sitei18n`, commit both.
func TestProofPageIsUpToDate(t *testing.T) {
	root, err := Root()
	if err != nil {
		t.Fatal(err)
	}
	want, err := ProofPage(root)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(root, "site", proofDir, "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Error("site/proof/index.html is out of date: go run ./scripts/sitei18n")
	}
}

// The owner's rules for the proof page.
func TestProofPageRules(t *testing.T) {
	root, err := Root()
	if err != nil {
		t.Fatal(err)
	}
	d, err := ReadProof(root) // every row: "frozen before it sent anything", a real SHA-256, its files there
	if err != nil {
		t.Fatal(err)
	}
	page, err := os.ReadFile(filepath.Join(root, "site", proofDir, "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := html.Parse(bytes.NewReader(page))
	if err != nil {
		t.Fatal(err)
	}
	words := strings.ToLower(text(doc))

	// Several stealers read real-looking files before they reached a bait.
	for _, never := range []string{"before it read anything", "before they read anything", "before reading anything"} {
		if strings.Contains(words, never) {
			t.Errorf("site/proof/: says %q; the rows say %q", never, ProofResult)
		}
	}
	// The times were measured on an emulated PC, and the page says so next to them.
	thead := find(doc, func(n *html.Node) bool { return n.Data == "thead" && hasClass(n.Parent.Parent, "pf-sum") })
	if !strings.Contains(text(thead), "emulated") {
		t.Error("site/proof/: the results table's time column should say it was measured on an emulated PC")
	}
	if !strings.Contains(words, "full cpu emulation") {
		t.Error("site/proof/: the page should say the test PC ran under full CPU emulation")
	}
	// Samples are linked by their MalwareBazaar page, never as a file.
	page2 := regexp.MustCompile(`^https://bazaar\.abuse\.ch/sample/[0-9a-f]{64}/$`)
	samples := 0
	for _, a := range findAll(doc, func(n *html.Node) bool { return n.Data == "a" }) {
		href := getAttr(a, "href")
		switch {
		case strings.Contains(href, "abuse.ch"):
			if !page2.MatchString(href) {
				t.Errorf("site/proof/: %q: link a sample's MalwareBazaar page, never its file", href)
			}
			samples++
		case regexp.MustCompile(`(?i)\.(zip|7z|rar|exe|dll|bin|jar|scr|msi)$`).MatchString(href) && !strings.HasSuffix(href, "/releases/latest/download/ABA-Setup.exe"):
			t.Errorf("site/proof/: %q looks like a link to a program or archive", href)
		}
	}
	if samples != len(d.Rows) {
		t.Errorf("site/proof/: %d MalwareBazaar links for %d rows", samples, len(d.Rows))
	}
	// Nothing from the lab's own network: no private addresses in anything published here.
	private := regexp.MustCompile(`\b(10\.\d{1,3}|192\.168|172\.(1[6-9]|2\d|3[01])|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])|169\.254)\.\d{1,3}(\.\d{1,3})?\b`)
	err = filepath.Walk(filepath.Join(root, "site", proofDir), func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() || filepath.Ext(p) == ".webp" {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if m := private.Find(b); m != nil {
			t.Errorf("%s: a private network address (%s)", p, m)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
