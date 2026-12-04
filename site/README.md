# The website

Everything in this folder is the site, exactly as it is served. There is no build step for the page
itself; only `app/` is built (see below).

| File | What it is |
|---|---|
| `index.html` | The whole site: one page, in English. Readable and complete without JavaScript. |
| `es/`, `pt-br/`, `fr/`, `de/` | The same page in Spanish, Portuguese (Brazil), French and German. **Made, don't edit** (below). |
| `css/site.css` | The only stylesheet. Dark only, like the app. Colours are tokens at the top. |
| `js/early.js` | One line that runs before first paint (marks the page as having JavaScript). |
| `js/site.js` | Everything interactive: the live demo, copy buttons, "Your system". The page works without it. |
| `app/` | The live demo: the real desktop app's page on made-up data. **Built, don't edit** (below). |
| `fonts/` | The app's fonts (Bricolage Grotesque for headings, Geist, Geist Mono), with their licences. |
| `media/` | App pictures (`app-*.webp`), the real demo video and its poster. |
| `og.jpg` | The link-preview picture (1280 x 640). |
| `404.html` | Shown for addresses that don't exist. |
| `what-is-an-infostealer/`, `check-for-infostealers/`, `canary-files/`, `aba-vs-antivirus/` | The guides: longer pages on infostealers, in English only. Written by hand (below). |
| `proof/` | The test results: ABA against real infostealer samples, English only. Its results are **made** from `proof/results.json` (below). |
| `robots.txt` | Lets every search engine and AI crawler in (the AI ones by name), keeps them out of `app/`, points at the sitemap. |
| `sitemap.xml` | Every page, with its languages and the day it last changed. **Made, don't edit.** |
| `llms.txt` | A plain description of ABA for AI assistants ([llmstxt.org](https://llmstxt.org)). Written by hand, plain ASCII. |
| `llms-full.txt` | `llms.txt`, the FAQ and the guides in one file. **Made, don't edit.** |
| `_headers` | Security headers on Cloudflare Pages, including the Content-Security-Policy. |

## What's on the page

1. **Hero.** "Detect and freeze all infostealers." (the owner's line), the Windows download, and a picture
   of the app after a catch. "Keep Windows Defender on" stays here. Don't remove it.
2. **How it works.** Three plain steps (fake data where stealers look, a stealer reads one, ABA freezes it),
   then one line on NetShield.
3. **See it catch a stealer.** A made-up stealer ("NitroGen-Free.exe", a fake free-Nitro program) opens the
   Discord login bait and is frozen; visitors can kill it and read the report. Labelled "Simulation ·
   made-up data". Then the real video (a real stealer, frozen in 158 ms), and a link to the test results
   (`proof/`).
4. **Install.** Windows first, macOS and Linux beside it.
5. **FAQ.** Short answers; the honest limits link to the README's full list. The questions are the ones people
   type into a search box or an AI chat ("What is an infostealer?", "Does it catch Discord token stealers…?").
6. **Guides.** Links to the four guide pages.
7. **Support ABA.** Ko-fi and GitHub Sponsors.

**Wording:** plain and a little technical. No metaphors or slogans ("set the trap", "something bites"),
no stacked adjectives, no promise ABA can't keep (it catches stealers that open a bait, not "all" of them).

Everything the page says follows the README. If ABA's behaviour changes, update `index.html` to match.

## The live demo (`app/`)

`app/` is `cmd/aba-app/frontend` on the mock bridge the app's tests use, built by
`cmd/aba-app/uitest/site-demo.mjs`:

```
cd cmd/aba-app/uitest && npm ci && node site-demo.mjs
```

Run it again whenever the app's page or its fixtures change, and commit what it writes. The scenario is
`alert-frozen-nothing-sent.json` (as `alert-site-demo`); `window.__demoCatch()` in the frame stamps it
"just now" and the page passes it to the app's own `present()`, which plays the crawl, the freeze and the
Caught screen.

**Phones and tablets (under 980 px)** don't get the frame: the app at that size is unreadable. They get
`media/catch.mp4` and `media/kill.mp4`, the same catch recorded frame by frame from `app/` with the app's
text hidden and a tall crop that follows the camera, plus the verdict written out in `index.html`
(`.demo-phone`). If the scenario's words change, change both. Stills: `catch-poster.webp` (before),
`catch-frozen.webp` (no JavaScript, reduced motion), `catch-killed.webp`. The script
bundles and minifies the JavaScript (three.js included), so the demo needs no import map and no inline
script. `js/site.js` loads it into a frame only when the demo comes near the screen (not at all with
Save-Data until the button is pressed), draws it at the app's own size (1440 x 900) scaled to fit, and
keeps its 3D scene moving only while it's on screen. The demo must never set `overscroll-behavior` on its page: that stops the
wheel and swipes over the frame from scrolling the site. Until it's ready, `media/app-home-*.webp` stands in.

## The test results (`proof/`)

`proof/index.html` shows ABA run against real samples of infostealer families, one section per family. The
results table and the family sections are made by `scripts/sitei18n` (`proof.go`) from `proof/results.json`
and ABA's reports in `proof/reports/`; the rest of the page is written by hand. After a new test run, change
the numbers in `results.json` (and the reports and the app pictures in `proof/media/`), then run
`go run ./scripts/sitei18n`. The test fails while the page is out of date or breaks one of these rules:

- Every row says **"frozen before it sent anything"**, never "before it read anything": several stealers read
  real-looking files before they reached a bait.
- Samples whose servers were dead, or that did nothing, aren't on the page at all.
- A sample is linked by its MalwareBazaar page (`https://bazaar.abuse.ch/sample/<sha256>/`), never as a file.
- The times are shown as measured, and the page says where: so far on an emulated test PC (many times slower
  than a real one). Never put scaled or estimated numbers in `results.json`.
- Nothing from the lab's own network or the machine it ran on (no private addresses, names, accounts). The
  app pictures are cropped to the app's window.

## Other languages

`es/index.html`, `pt-br/index.html`, `fr/index.html` and `de/index.html` are made from `index.html` by
`scripts/sitei18n` (the words are in `scripts/sitei18n/<lang>.json`, as pieces of `index.html` and their
translation):

```
go run ./scripts/sitei18n
```

Change `index.html`, then the same pieces in each language's file, then run it and commit everything (it also
writes the structured data, `sitemap.xml` and `llms-full.txt`; run it after changing a guide or `llms.txt` too).
`go test ./scripts/sitei18n` fails while a page is out of date, while a language misses a piece of the
English (an English piece that changed is no longer found), or while something a reader sees is still in
English. The words `js/site.js` writes (the demo's buttons and announcements) are at its top, per
language. Every page lists every language (`hreflang`, and the language menu in the header, which works
without JavaScript); the English page offers a visitor's own language in one line, once. The demo opens
in the page's language. The rules and the glossary are in `docs/translations.md`.

## Search engines and AI assistants

What they read besides the words, and what keeps it honest:

- **Structured data** (schema.org JSON-LD, at the end of each front page): the site, the project, the app
  (`SoftwareApplication`: free, MIT, Windows/macOS/Linux), its source code, the recorded video and the FAQ
  (`FAQPage`). `scripts/sitei18n` makes it from the page's own words in every language, so it can't say
  something the page doesn't. Never add ratings or reviews (`aggregateRating`, `review`): ABA has none to show,
  and the test fails on them. If `media/demo.mp4` is replaced, change its date and length in
  `scripts/sitei18n/seo.go`.
- **The guides** carry their own structured data (`TechArticle`, `BreadcrumbList`) at the top of the file: keep
  its `headline` the same as the `<h1>`, and `dateModified` the same as the "Updated" date shown on the page.
  When you change a guide, change that date. Facts in a guide that need a source get one (numbered, listed at
  the end). A new guide is a new folder with an `index.html` (copy one); `scripts/sitei18n` finds it.
- **`sitemap.xml`**: a page's `<lastmod>` moves only when its text changes (`scripts/sitei18n/lastmod.json`
  keeps a fingerprint of each page).
- `go test ./scripts/sitei18n` also checks every page: one `<h1>`, its own title and description, canonical and
  `og:url`, `hreflang` both ways with `x-default`, `alt` on every picture, structured data that parses, links
  inside the site that go somewhere, `robots.txt` and `llms.txt`.

The Content-Security-Policy allows `connect-src 'self'` (not `'none'`) only so checkers that run inside the
page, like Lighthouse, can read `robots.txt` and `llms.txt`; the page's scripts make no requests.

## Publishing

Cloudflare Pages deploys this folder from `main`. To look at it first, serve this folder with any static
file server. Leave Cloudflare's Web Analytics switched off for the project.

## Rules

- **Nothing from other sites.** No analytics, fonts, scripts or embeds. The Content-Security-Policy in
  `_headers` blocks anything not served from here. Frames are allowed from this site only (the demo).
- **No inline scripts or styles** (`<script>…</script>`, `<style>`, `style="…"`). The policy blocks them.
  Setting `element.style` from script is fine.
- **Links inside the site are relative**, so it works on any address. `404.html` is the exception. In the
  language folders `scripts/sitei18n` puts `../` in front, and `js/site.js` takes its paths from
  `<html data-root>`.
- **No whole Discord webhook address** in any file (antivirus engines take it for a stealer; see
  `internal/config/avfp_test.go`). `go test ./scripts/sitei18n` checks every file here.
- **Text follows CONTRIBUTING.md:** plain words, short sentences. Claim nothing the README doesn't.
- **Call the threat "infostealer(s)".**
- Keep every file under 25 MB (a Cloudflare Pages limit).

## Things that will change

- **When the installer is code-signed:** delete the block in `index.html` between
  `UNSIGNED-INSTALLER BLOCK: START` and `UNSIGNED-INSTALLER BLOCK: END`, and its styles under
  "Unsigned installer" in `css/site.css`.
- **Code signing policy page:** the footer of `index.html` has a commented-out link for it.
- **The download links** never change between releases: `releases/latest/download/ABA-Setup.exe` (Windows),
  `releases/latest/download/ABA-macOS.pkg` (macOS) and `install.sh` on `main` (Linux).
- **A desktop app for macOS:** the macOS card says there isn't one yet.
- **The address** is `https://abetterantivirus.com/` (in `index.html`: `canonical`, `og:url`, `og:image`).
- **New app pictures:** they come from the demo itself, at 1440 x 900 @2x, as WebP at 1200 and 2400 wide
  (and `app-frozen-crop.webp`, the hero's phone crop).
