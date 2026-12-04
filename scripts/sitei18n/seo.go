package main

// What search engines and AI assistants read besides the words: the
// structured data (schema.org JSON-LD) on the front page in every language,
// and sitemap.xml. Both are made from the pages themselves, so they can't
// say something the page doesn't.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/net/html"
)

const (
	repo = "https://github.com/vulnix0x4/a-better-antivirus"
	// The real demo video (site/media/demo.mp4): when it was first published
	// on the site, and how long it is. Change both if the video is replaced.
	videoUploaded = "2026-11-20T22:23:07-07:00"
	videoLength   = "PT46S"
)

// ldStart marks the structured data in a front page; everything from it to
// the end of its </script> is made here.
const ldStart = "<!-- Structured data (schema.org) for search engines and AI assistants: made by scripts/sitei18n from this page's own words. Don't edit: run it again. -->\n"

var ldBlock = regexp.MustCompile(`(?s)` + regexp.QuoteMeta(ldStart) + `<script type="application/ld\+json">.*?</script>\n`)

// withoutLD is a front page without its structured data.
func withoutLD(page []byte) []byte {
	return ldBlock.ReplaceAll(page, nil)
}

// withLD is a front page with structured data made from its own words,
// just before </body>.
func withLD(page []byte) ([]byte, error) {
	page = withoutLD(page)
	ld, err := frontLD(page)
	if err != nil {
		return nil, err
	}
	if bytes.Count(page, []byte("</body>")) != 1 {
		return nil, fmt.Errorf("the page should have one </body>")
	}
	block := ldStart + `<script type="application/ld+json">` + string(ld) + "</script>\n"
	return bytes.Replace(page, []byte("</body>"), []byte(block+"</body>"), 1), nil
}

// obj is a JSON-LD object.
type obj = map[string]any

// frontLD is the front page's structured data: the site, the project, the
// app, the source code, the recorded video and the page's questions and
// answers (the FAQ as it is on the page). No ratings or reviews: ABA has
// none to show.
func frontLD(page []byte) ([]byte, error) {
	doc, err := html.Parse(bytes.NewReader(page))
	if err != nil {
		return nil, err
	}
	p := pageInfo(doc)
	for k, v := range map[string]string{"lang": p.lang, "title": p.title, "description": p.description, "canonical": p.canonical} {
		if v == "" {
			return nil, fmt.Errorf("the page has no %s", k)
		}
	}
	var faq []any
	for _, d := range findAll(doc, func(n *html.Node) bool { return n.Data == "details" && hasClass(n.Parent, "qa") }) {
		q := find(d, func(n *html.Node) bool { return n.Data == "summary" })
		a := find(d, func(n *html.Node) bool { return n.Data == "p" })
		if q == nil || a == nil {
			return nil, fmt.Errorf("a question in the FAQ has no summary or answer")
		}
		faq = append(faq, obj{
			"@type":          "Question",
			"name":           text(q),
			"acceptedAnswer": obj{"@type": "Answer", "text": text(a)},
		})
	}
	if len(faq) < 5 {
		return nil, fmt.Errorf("found %d questions in the FAQ (.qa details): the page changed?", len(faq))
	}
	video := find(doc, func(n *html.Node) bool { return hasClass(n, "proof-copy") })
	proofText := find(doc, func(n *html.Node) bool { return getAttr(n, "id") == "proof-text" })
	if video == nil || proofText == nil {
		return nil, fmt.Errorf("no recorded video (.proof-copy, #proof-text)")
	}
	videoTitle := find(video, func(n *html.Node) bool { return n.Data == "h3" })

	project := obj{
		"@type":  "Organization",
		"@id":    site + "#project",
		"name":   "A Better Antivirus",
		"url":    site,
		"logo":   obj{"@type": "ImageObject", "url": site + "apple-touch-icon.png", "width": 180, "height": 180},
		"sameAs": []string{repo},
	}
	app := obj{
		"@type":               "SoftwareApplication",
		"@id":                 site + "#app",
		"name":                "A Better Antivirus",
		"alternateName":       "ABA",
		"description":         p.description,
		"url":                 p.canonical,
		"applicationCategory": "SecurityApplication",
		"operatingSystem":     "Windows 10, Windows 11, macOS 14 or newer, Linux",
		"inLanguage":          []string{"en", "es", "pt-BR", "fr", "de"}, // the app and Setup
		"offers":              obj{"@type": "Offer", "price": "0", "priceCurrency": "USD"},
		"isAccessibleForFree": true,
		"license":             "https://opensource.org/license/mit",
		"downloadUrl":         repo + "/releases/latest",
		"releaseNotes":        repo + "/blob/main/CHANGELOG.md",
		"image":               site + "og.jpg",
		"screenshot":          site + "media/app-frozen-1200.webp",
		"sameAs":              []string{repo},
		"publisher":           obj{"@id": site + "#project"},
	}
	source := obj{
		"@type":               "SoftwareSourceCode",
		"@id":                 repo,
		"name":                "a-better-antivirus",
		"codeRepository":      repo,
		"programmingLanguage": "Go",
		"license":             "https://opensource.org/license/mit",
		"targetProduct":       obj{"@id": site + "#app"},
	}
	webpage := obj{
		"@type":       "FAQPage",
		"@id":         p.canonical + "#page",
		"url":         p.canonical,
		"name":        p.title,
		"description": p.description,
		"inLanguage":  p.lang,
		"isPartOf":    obj{"@id": site + "#website"},
		"about":       obj{"@id": site + "#app"},
		"primaryImageOfPage": obj{
			"@type": "ImageObject", "url": site + "og.jpg", "width": 1280, "height": 640,
		},
		"mainEntity": faq,
	}
	website := obj{
		"@type":         "WebSite",
		"@id":           site + "#website",
		"url":           site,
		"name":          "A Better Antivirus",
		"alternateName": "ABA",
		"inLanguage":    []string{"en", "es", "pt-BR", "fr", "de"},
		"publisher":     obj{"@id": site + "#project"},
	}
	recorded := obj{
		"@type":        "VideoObject",
		"@id":          site + "#video",
		"name":         text(videoTitle),
		"description":  text(proofText),
		"thumbnailUrl": site + "media/demo-poster.webp",
		"contentUrl":   site + "media/demo.mp4",
		"uploadDate":   videoUploaded,
		"duration":     videoLength,
		"about":        obj{"@id": site + "#app"},
	}
	ld := obj{
		"@context": "https://schema.org",
		"@graph":   []any{website, project, webpage, app, source, recorded},
	}
	return json.Marshal(ld) // (escapes <, > and &, so nothing in it can end the script)
}

// info is what every page says about itself in its <head>.
type info struct {
	lang, title, description, canonical, ogURL, ogTitle string
	alternates                                          map[string]string // hreflang -> address
	h1                                                  int
	jsonLD                                              []string
}

func pageInfo(doc *html.Node) info {
	p := info{alternates: map[string]string{}}
	walkNodes(doc, func(n *html.Node) {
		switch n.Data {
		case "html":
			p.lang = getAttr(n, "lang")
		case "title":
			if p.title == "" {
				p.title = text(n)
			}
		case "meta":
			switch {
			case getAttr(n, "name") == "description":
				p.description = getAttr(n, "content")
			case getAttr(n, "property") == "og:url":
				p.ogURL = getAttr(n, "content")
			case getAttr(n, "property") == "og:title":
				p.ogTitle = getAttr(n, "content")
			}
		case "link":
			switch getAttr(n, "rel") {
			case "canonical":
				p.canonical = getAttr(n, "href")
			case "alternate":
				if h := getAttr(n, "hreflang"); h != "" {
					p.alternates[h] = getAttr(n, "href")
				}
			}
		case "h1":
			p.h1++
		case "script":
			if getAttr(n, "type") == "application/ld+json" && n.FirstChild != nil {
				p.jsonLD = append(p.jsonLD, n.FirstChild.Data)
			}
		}
	})
	return p
}

// ---------- sitemap.xml ----------

// Page is one address in the sitemap.
type Page struct {
	File string // under site/, e.g. "es/index.html"
	URL  string
	Body []byte
}

// Pages are every page meant to be found: the front page in every language
// and every other folder with an index.html (the guides), but not the demo
// (app/) or 404.html. pages holds the made pages (folder -> page).
func Pages(root string, pages map[string][]byte) ([]Page, error) {
	var out []Page
	langDir := map[string]bool{"": true, "app": true}
	for _, l := range Langs {
		langDir[l.Dir] = true
	}
	add := func(dir string, body []byte) {
		file, url := "index.html", site
		if dir != "" {
			file, url = dir+"/index.html", site+dir+"/"
		}
		out = append(out, Page{File: file, URL: url, Body: body})
	}
	add("", pages[""])
	for _, l := range Langs {
		add(l.Dir, pages[l.Dir])
	}
	entries, err := os.ReadDir(filepath.Join(root, "site"))
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if !e.IsDir() || langDir[e.Name()] {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, "site", e.Name(), "index.html"))
		if os.IsNotExist(err) {
			continue
		} else if err != nil {
			return nil, err
		}
		add(e.Name(), b)
	}
	return out, nil
}

// Dates is scripts/sitei18n/lastmod.json: for each page, a fingerprint of
// what it said and the day that last changed, so sitemap.xml's <lastmod>
// is only ever moved by a real change.
type Dates map[string]struct {
	SHA256 string `json:"sha256"`
	Date   string `json:"date"`
}

const datesFile = "lastmod.json"

// Sitemap is site/sitemap.xml for pages, and the dates it used. today is
// the date a changed page gets; with today "", a changed page is an error
// (the test: run the tool).
func Sitemap(pages []Page, old Dates, today string) ([]byte, Dates, error) {
	dates := Dates{}
	var stale []string
	for _, p := range pages {
		sum := sha256.Sum256(p.Body)
		h := hex.EncodeToString(sum[:])
		d, ok := old[p.File]
		if !ok || d.SHA256 != h {
			if today == "" {
				stale = append(stale, p.File)
				continue
			}
			d.SHA256, d.Date = h, today
		}
		dates[p.File] = d
	}
	if len(stale) > 0 {
		return nil, nil, fmt.Errorf("changed since sitemap.xml was made: %s (go run ./scripts/sitei18n)", strings.Join(stale, ", "))
	}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString("<!-- Made by scripts/sitei18n from the pages in site/. Don't edit: run it again. -->\n")
	b.WriteString(`<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">` + "\n")
	for _, p := range pages {
		doc, err := html.Parse(bytes.NewReader(p.Body))
		if err != nil {
			return nil, nil, err
		}
		in := pageInfo(doc)
		if in.canonical != p.URL {
			return nil, nil, fmt.Errorf("site/%s: canonical is %q, want %q", p.File, in.canonical, p.URL)
		}
		fmt.Fprintf(&b, "  <url>\n    <loc>%s</loc>\n    <lastmod>%s</lastmod>\n", p.URL, dates[p.File].Date)
		// The other languages, only for pages that have some.
		if len(in.alternates) > 2 {
			var langs []string
			for h := range in.alternates {
				langs = append(langs, h)
			}
			sort.Strings(langs)
			for _, h := range langs {
				fmt.Fprintf(&b, "    <xhtml:link rel=\"alternate\" hreflang=\"%s\" href=\"%s\"/>\n", h, in.alternates[h])
			}
		}
		b.WriteString("  </url>\n")
	}
	b.WriteString("</urlset>\n")
	return []byte(b.String()), dates, nil
}

// ---------- small HTML helpers ----------

func walkNodes(n *html.Node, f func(*html.Node)) {
	if n.Type == html.ElementNode {
		f(n)
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		walkNodes(c, f)
	}
}

func findAll(n *html.Node, ok func(*html.Node) bool) []*html.Node {
	var out []*html.Node
	walkNodes(n, func(m *html.Node) {
		if ok(m) {
			out = append(out, m)
		}
	})
	return out
}

func find(n *html.Node, ok func(*html.Node) bool) *html.Node {
	if all := findAll(n, ok); len(all) > 0 {
		return all[0]
	}
	return nil
}

func hasClass(n *html.Node, c string) bool {
	return n != nil && n.Type == html.ElementNode && strings.Contains(" "+getAttr(n, "class")+" ", " "+c+" ")
}

// text is what a reader sees in n, on one line (no-break spaces kept).
func text(n *html.Node) string {
	if n == nil {
		return ""
	}
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.TextNode {
			b.WriteString(n.Data)
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return strings.Join(strings.FieldsFunc(b.String(), func(r rune) bool { return r == ' ' || r == '\n' || r == '\t' || r == '\r' }), " ")
}

func getAttr(n *html.Node, k string) string {
	for _, a := range n.Attr {
		if a.Key == k {
			return a.Val
		}
	}
	return ""
}

// ---------- llms-full.txt ----------

// LLMSFull is site/llms-full.txt: site/llms.txt, then the front page's FAQ
// and every guide, as plain Markdown, so a language model can read
// everything the site says in one file. pages are from Pages; en is the
// English front page.
func LLMSFull(llms []byte, pages []Page) ([]byte, error) {
	var b strings.Builder
	b.WriteString("<!-- Made by scripts/sitei18n from llms.txt, the front page's FAQ and the guides. Don't edit: run it again. -->\n\n")
	b.Write(bytes.TrimSpace(llms))
	b.WriteString("\n")
	for _, p := range pages {
		doc, err := html.Parse(bytes.NewReader(p.Body))
		if err != nil {
			return nil, err
		}
		switch {
		case p.File == "index.html":
			b.WriteString("\n\n# Questions people ask (from " + p.URL + "#faq)\n")
			for _, d := range findAll(doc, func(n *html.Node) bool { return n.Data == "details" && hasClass(n.Parent, "qa") }) {
				q := find(d, func(n *html.Node) bool { return n.Data == "summary" })
				a := find(d, func(n *html.Node) bool { return n.Data == "p" })
				b.WriteString("\n## " + text(q) + "\n\n" + md(a, p.URL) + "\n")
			}
		case strings.Count(p.File, "/") == 1 && !isLangPage(p.File):
			art := find(doc, func(n *html.Node) bool { return n.Data == "article" })
			if art == nil {
				return nil, fmt.Errorf("site/%s: no <article>", p.File)
			}
			b.WriteString("\n\n---\n\nSource: " + p.URL + "\n\n")
			b.WriteString(strings.TrimSpace(mdBlocks(art, p.URL, 1)) + "\n")
		}
	}
	out := strings.ReplaceAll(b.String(), " ", " ")
	return []byte(out), nil
}

func isLangPage(file string) bool {
	for _, l := range Langs {
		if file == l.Dir+"/index.html" {
			return true
		}
	}
	return false
}

// skipped in llms-full.txt: navigation, the download box, and the proof
// page's evidence (screenshots and ABA's whole reports, linked instead).
func skipBlock(n *html.Node) bool {
	return n.Data == "nav" || n.Data == "aside" || hasClass(n, "more") || n.Data == "script" || hasClass(n, "pf-evidence")
}

// mdBlocks turns a block of a page into Markdown (headings, paragraphs,
// lists, tables, commands), with links made absolute against base.
func mdBlocks(n *html.Node, base string, depth int) string {
	var b strings.Builder
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if c.Type != html.ElementNode || skipBlock(c) {
			continue
		}
		switch c.Data {
		case "h1", "h2", "h3", "h4":
			level := int(c.Data[1] - '0')
			b.WriteString("\n" + strings.Repeat("#", level) + " " + text(c) + "\n\n")
		case "p":
			b.WriteString(md(c, base) + "\n\n")
		case "ul", "ol":
			i := 0
			for li := c.FirstChild; li != nil; li = li.NextSibling {
				if li.Type != html.ElementNode || li.Data != "li" {
					continue
				}
				i++
				mark := "- "
				if c.Data == "ol" {
					mark = fmt.Sprintf("%d. ", i)
				}
				b.WriteString(mark + md(li, base) + "\n")
			}
			b.WriteString("\n")
		case "table":
			for _, tr := range findAll(c, func(n *html.Node) bool { return n.Data == "tr" }) {
				var cells []string
				for td := tr.FirstChild; td != nil; td = td.NextSibling {
					if td.Type == html.ElementNode {
						cells = append(cells, md(td, base))
					}
				}
				b.WriteString("| " + strings.Join(cells, " | ") + " |\n")
				if tr.Parent != nil && tr.Parent.Data == "thead" {
					b.WriteString(strings.Repeat("|---", len(cells)) + "|\n")
				}
			}
			b.WriteString("\n")
		case "pre":
			b.WriteString("```\n" + strings.TrimSpace(text(c)) + "\n```\n\n")
		default: // section, div and the like
			b.WriteString(mdBlocks(c, base, depth+1))
		}
	}
	return b.String()
}

// md is the text of an inline block as Markdown: links, bold and code.
// A command (<pre>) inside it goes on its own lines.
func md(n *html.Node, base string) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		switch {
		case n.Type == html.TextNode:
			b.WriteString(n.Data)
			return
		case n.Type != html.ElementNode:
		case n.Data == "sup":
			return // footnote numbers: the sources are listed at the end
		case n.Data == "a":
			href := getAttr(n, "href")
			if href == "" || strings.HasPrefix(href, "#") {
				break
			}
			b.WriteString("[" + text(n) + "](" + absURL(base, href) + ")")
			return
		case n.Data == "strong" || n.Data == "b":
			b.WriteString("**" + text(n) + "**")
			return
		case n.Data == "code" && (n.Parent == nil || n.Parent.Data != "pre"):
			b.WriteString("`" + text(n) + "`")
			return
		case n.Data == "pre":
			b.WriteString("\n\n```\n" + strings.TrimSpace(text(n)) + "\n```\n")
			return
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	// One line, except around a command.
	var out strings.Builder
	for i, part := range strings.Split(b.String(), "```") {
		if i%2 == 0 {
			out.WriteString(strings.Join(strings.Fields(part), " "))
		} else {
			out.WriteString("\n\n```\n" + strings.TrimSpace(part) + "\n```\n\n")
		}
	}
	return strings.TrimSpace(out.String())
}

func absURL(base, href string) string {
	switch {
	case strings.Contains(href, "://"):
		return href
	case strings.HasPrefix(href, "../"):
		return site + strings.TrimPrefix(href, "../")
	case strings.HasPrefix(href, "/"):
		return site + strings.TrimPrefix(href, "/")
	}
	return base + href
}
