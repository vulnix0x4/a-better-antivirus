package main

// The proof page (site/proof/index.html) shows ABA run against real
// infostealer samples. Its results, the summary, the table and one section per
// family, are made from site/proof/results.json and the reports in
// site/proof/reports/, between marker comments in the page, so every
// number lives in one file and can be changed after a new run:
//
//	<!-- PROOF SUMMARY: START … -->   … <!-- PROOF SUMMARY: END -->
//	<!-- PROOF TABLE: START … -->     … <!-- PROOF TABLE: END -->
//	<!-- PROOF FAMILIES: START … -->  … <!-- PROOF FAMILIES: END -->
//
// Everything else on the page is written by hand.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"text/template"
	"time"
)

const proofDir = "proof"

// ProofData is site/proof/results.json.
type ProofData struct {
	About string     `json:"about"`
	Rows  []ProofRow `json:"rows"`
}

// ProofRow is one family: one real sample, one run.
type ProofRow struct {
	ID       string `json:"id"`     // the section's anchor
	Family   string `json:"family"` // as people search for it
	AKA      string `json:"aka,omitempty"`
	SHA256   string `json:"sha256"` // the sample's; linked to MalwareBazaar, never hosted
	Result   string `json:"result"`
	FreezeS  string `json:"freeze_s"`    // ABA's own measure, bait open to frozen (s, as measured)
	FrozenBy string `json:"frozen_by_s"` // the freeze as logged done (s after the bait open): an upper bound
	CaughtBy string `json:"caught_by"`
	// Bytes the sample sent once it had read anything (a real-looking file or a bait).
	SentAfterData int            `json:"sent_after_data_bytes"`
	ReadBefore    string         `json:"read_before"` // what it read before the freeze, in plain words
	Story         []string       `json:"story"`       // paragraphs; `x` is code
	Second        *ProofSecond   `json:"second,omitempty"`
	ABA           string         `json:"aba"`
	OS            string         `json:"os"`
	Date          string         `json:"date"` // YYYY-MM-DD
	Screenshot    string         `json:"screenshot"`
	ScreenshotAlt string         `json:"screenshot_alt"`
	Reports       []ProofReport  `json:"reports"`
	reports       []proofReportT // the reports' text, read from the files
}

// ProofSecond is a second process of the same sample, caught separately.
type ProofSecond struct {
	Title   string   `json:"title"`
	AlertS  string   `json:"alert_s"`
	FrozenS string   `json:"frozen_s"`
	Text    []string `json:"text"`
}

// ProofReport is ABA's own report text for a catch, lightly trimmed.
type ProofReport struct {
	File  string `json:"file"`
	Label string `json:"label"`
}

type proofReportT struct {
	ProofReport
	Text string
}

// ProofResult is the only result the page may state: several stealers
// read real-looking files before they reached a bait, so never "before it
// read anything".
const ProofResult = "frozen before it sent anything"

var (
	sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)
	proofID   = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
)

// ReadProof reads site/proof/results.json and the reports it names, and
// checks the owner's rules for the page.
func ReadProof(root string) (ProofData, error) {
	var d ProofData
	dir := filepath.Join(root, "site", proofDir)
	b, err := os.ReadFile(filepath.Join(dir, "results.json"))
	if err != nil {
		return d, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return d, fmt.Errorf("proof/results.json: %w", err)
	}
	if len(d.Rows) == 0 {
		return d, fmt.Errorf("proof/results.json: no rows")
	}
	ids := map[string]bool{}
	for i := range d.Rows {
		r := &d.Rows[i]
		where := "proof/results.json, " + r.Family
		switch {
		case !proofID.MatchString(r.ID) || ids[r.ID]:
			return d, fmt.Errorf("%s: id %q isn't lower-case letters, digits and dashes, or is used twice", where, r.ID)
		case !sha256Hex.MatchString(r.SHA256):
			return d, fmt.Errorf("%s: sha256 isn't 64 lower-case hex digits", where)
		case r.Result != ProofResult:
			return d, fmt.Errorf("%s: result is %q; the page says only %q", where, r.Result, ProofResult)
		case r.FreezeS == "" || r.FrozenBy == "" || r.ReadBefore == "" || len(r.Story) == 0:
			return d, fmt.Errorf("%s: freeze_s, frozen_by_s, read_before and story are needed", where)
		case r.ABA == "" || r.OS == "" || r.ScreenshotAlt == "" || len(r.Reports) == 0:
			return d, fmt.Errorf("%s: aba, os, screenshot_alt and reports are needed", where)
		}
		if _, err := time.Parse("2006-01-02", r.Date); err != nil {
			return d, fmt.Errorf("%s: date %q isn't YYYY-MM-DD", where, r.Date)
		}
		ids[r.ID] = true
		for _, f := range append([]string{r.Screenshot}, reportFiles(r.Reports)...) {
			if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(f))); err != nil {
				return d, fmt.Errorf("%s: %s isn't in site/proof/", where, f)
			}
		}
		for _, rep := range r.Reports {
			t, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rep.File)))
			if err != nil {
				return d, err
			}
			r.reports = append(r.reports, proofReportT{rep, strings.TrimRight(string(t), "\n")})
		}
	}
	return d, nil
}

func reportFiles(rs []ProofReport) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.File)
	}
	return out
}

// esc makes text safe in HTML text and in a double-quoted attribute
// (apostrophes and typographic quotes stay as they are, for readable source).
var esc = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace

// inline is plain text with `code` marked, as HTML.
func inline(s string) string {
	parts := strings.Split(s, "`")
	var b strings.Builder
	for i, p := range parts {
		if i%2 == 1 {
			b.WriteString("<code>" + esc(p) + "</code>")
		} else {
			b.WriteString(esc(p))
		}
	}
	return b.String()
}

func longDate(s string) string {
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		return s
	}
	return t.Format("2 January 2006")
}

func capital(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func bytesText(n int) string {
	if n == 1 {
		return "1 byte"
	}
	return fmt.Sprintf("%d bytes", n)
}

var proofFuncs = template.FuncMap{"h": esc, "inline": inline, "date": longDate, "cap": capital, "bytes": bytesText}

var proofSummary = template.Must(template.New("summary").Funcs(proofFuncs).Parse(`
<ul class="pf-band" aria-label="The results in short">
  <li><span class="pf-v">{{.Frozen}} of {{len .Rows}}</span> <span class="pf-s">families frozen before they sent anything</span></li>
  <li><span class="pf-v">{{bytes .Sent}}</span> <span class="pf-s">sent by any of them after they had data</span></li>
  <li><span class="pf-v pf-v-word">ABA {{h .ABA}}</span> <span class="pf-s">the released build, default settings</span></li>
</ul>
`))

var proofTable = template.Must(template.New("table").Funcs(proofFuncs).Parse(`
<div class="table pf-sum" tabindex="0" role="region" aria-label="Results, one row per family">
  <table>
    <thead><tr><th scope="col">Family</th><th scope="col">Result</th><th scope="col">Bait open to frozen <span class="pf-em">(measured on an emulated PC)</span></th><th scope="col">Sent after it had data</th></tr></thead>
    <tbody>
{{- range .Rows}}
      <tr><th scope="row"><a href="#{{.ID}}">{{h .Family}}</a></th><td data-label="Result">{{h (cap .Result)}}</td><td class="pf-t" data-label="Bait open to frozen (measured on an emulated PC)">{{h .FreezeS}}&nbsp;s{{if .Second}} <span class="pf-em">(second process: alert {{h .Second.AlertS}}&nbsp;s, frozen {{h .Second.FrozenS}}&nbsp;s)</span>{{end}}</td><td class="pf-t" data-label="Sent after it had data">{{bytes .SentAfterData}}</td></tr>
{{- end}}
    </tbody>
  </table>
</div>
`))

var proofFamilies = template.Must(template.New("families").Funcs(proofFuncs).Parse(`
{{- range .Rows}}
<section class="pf-row" id="{{.ID}}" aria-labelledby="{{.ID}}-h">
  <div class="pf-head">
    <h3 id="{{.ID}}-h">{{h .Family}}{{if .AKA}} <span class="pf-aka">({{h .AKA}})</span>{{end}}</h3>
    <span class="pf-badge">{{h (cap .Result)}}</span>
  </div>
  <div class="pf-stats">
    <div class="pf-stat"><span class="pf-k">Bait open to frozen</span> <span class="pf-v">{{h .FreezeS}}&nbsp;s</span> <span class="pf-s">ABA's own measure, on an emulated PC. The freeze was logged done {{h .FrozenBy}}&nbsp;s after the bait open.</span></div>
    <div class="pf-stat"><span class="pf-k">Sent after it had data</span> <span class="pf-v">{{bytes .SentAfterData}}</span> <span class="pf-s">ABA's network record and a capture taken outside the test PC.</span></div>
    <div class="pf-stat"><span class="pf-k">Caught by</span> <span class="pf-v pf-v-word">{{h .CaughtBy}}</span> <span class="pf-s">ABA {{h .ABA}}, default settings.</span></div>
  </div>
{{- range .Story}}
  <p>{{inline .}}</p>
{{- end}}
  <ul class="pf-facts">
    <li><strong>What it read before the freeze:</strong> {{inline .ReadBefore}}</li>
    <li><strong>Sample:</strong> <a href="https://bazaar.abuse.ch/sample/{{.SHA256}}/">its page on MalwareBazaar</a>, SHA-256 <code class="pf-hash">{{.SHA256}}</code></li>
    <li><strong>Tested:</strong> ABA {{h .ABA}}, {{h .OS}}, <time datetime="{{.Date}}">{{date .Date}}</time></li>
  </ul>
{{- with .Second}}
  <div class="pf-second">
    <h4>{{h .Title}}: alert after {{h .AlertS}}&nbsp;s, frozen {{h .FrozenS}}&nbsp;s after its first bait</h4>
{{- range .Text}}
    <p>{{inline .}}</p>
{{- end}}
  </div>
{{- end}}
  <details class="pf-evidence">
    <summary>Evidence: the app after the catch, and ABA's own report</summary>
    <figure>
      <img src="{{h .Screenshot}}" width="1200" height="705" loading="lazy" decoding="async" alt="{{h .ScreenshotAlt}}">
      <figcaption>The ABA app on the test PC after the catch (cropped to the app's window).</figcaption>
    </figure>
{{- range .Reports}}
    <h4>{{h .Label}}</h4>
    <p class="pf-rep-note">As ABA wrote it, lightly trimmed: the advice, the commands and the text found in its memory are left out. “Your” and “real” are ABA's words: on the test PC these were the real apps' folders, holding fake data. Times are the test PC's clock (UTC). <a href="{{h .File}}">Plain text</a></p>
    <pre class="pf-report" tabindex="0" aria-label="{{h .Label}}"><code>{{h .Text}}</code></pre>
{{- end}}
  </details>
</section>
{{- end}}
`))

// blockRe finds a made block in the page: its start comment, then
// anything, then its end comment.
func blockRe(name string) *regexp.Regexp {
	return regexp.MustCompile(`(?s)(<!-- PROOF ` + name + `: START[^>]*-->).*?(<!-- PROOF ` + name + `: END -->)`)
}

// ProofPage is site/proof/index.html with its results made again from
// results.json and the reports.
func ProofPage(root string) ([]byte, error) {
	page, err := os.ReadFile(filepath.Join(root, "site", proofDir, "index.html"))
	if err != nil {
		return nil, err
	}
	d, err := ReadProof(root)
	if err != nil {
		return nil, err
	}
	type view struct {
		Rows   []proofView
		Frozen int    // rows frozen before they sent anything
		Sent   int    // bytes sent after having data, all rows
		ABA    string // the versions tested
	}
	var v view
	var versions []string
	for _, r := range d.Rows {
		v.Rows = append(v.Rows, proofView{r, r.reports})
		if r.Result == ProofResult {
			v.Frozen++
		}
		v.Sent += r.SentAfterData
		if !strings.Contains(strings.Join(versions, "\n")+"\n", r.ABA+"\n") {
			versions = append(versions, r.ABA)
		}
	}
	v.ABA = strings.Join(versions, " and ")
	out := string(page)
	for _, blk := range []struct {
		name string
		t    *template.Template
	}{{"SUMMARY", proofSummary}, {"TABLE", proofTable}, {"FAMILIES", proofFamilies}} {
		var b strings.Builder
		if err := blk.t.Execute(&b, v); err != nil {
			return nil, err
		}
		re := blockRe(blk.name)
		if n := len(re.FindAllStringIndex(out, -1)); n != 1 {
			return nil, fmt.Errorf("site/proof/index.html: the PROOF %s block should be there once (found %d)", blk.name, n)
		}
		made := strings.TrimRight(b.String(), "\n")
		out = re.ReplaceAllStringFunc(out, func(m string) string {
			g := re.FindStringSubmatch(m)
			return g[1] + made + "\n  " + g[2]
		})
	}
	return []byte(out), nil
}

// proofView is a row as the template sees it: Reports with their text.
type proofView struct {
	ProofRow
	Reports []proofReportT
}
