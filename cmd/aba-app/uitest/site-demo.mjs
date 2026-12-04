// Builds the website's live demo (site/app/) from the app's real page.
//
//   npm ci && node site-demo.mjs
//
// The demo is ../frontend on the mock bridge (mock-bridge.js + the fixtures of
// internal/appapi/testdata), so it is the real app on made-up data. What
// changes for the website:
//   - the JavaScript is bundled and minified (three.js included), so the page
//     needs no import map and so no inline script for the site's CSP to allow;
//   - demo.js stands in for what Wails injects (the mock bridge), plus a few
//     lines for the website (see DEMO_EXTRA);
//   - demo.css hides what makes no sense on a web page (the window buttons),
//     and picks out the safe test in amber so visitors try it (the app doesn't).
// Run it again after changing the app's page; commit what it writes.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as esbuild from 'esbuild';
import { FRONTEND, FIXTURES } from './server.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const OUT = path.join(HERE, '..', '..', '..', 'site', 'app');
fs.rmSync(OUT, { recursive: true, force: true });
fs.mkdirSync(path.join(OUT, 'fonts'), { recursive: true });

// 1. JavaScript: app.js and everything it imports, three.js from vendor/.
const three = {
  name: 'vendored-three',
  setup(b) {
    b.onResolve({ filter: /^three(\/addons\/.*)?$/ }, a => ({
      path: a.path === 'three' ? path.join(FRONTEND, 'vendor/three/build/three.module.js') : path.join(FRONTEND, 'vendor/three', a.path.slice('three/'.length)),
    }));
  },
};
await esbuild.build({
  entryPoints: [path.join(FRONTEND, 'app.js')], outdir: OUT, bundle: true, splitting: true, format: 'esm', minify: true,
  target: 'es2022', legalComments: 'eof', chunkNames: 'chunk-[hash]', plugins: [three], logLevel: 'warning',
});

// 2. Styles: the app's stylesheet, minified, with its fonts beside it.
let css = fs.readFileSync(path.join(FRONTEND, 'style.css'), 'utf8');
const fonts = [...css.matchAll(/url\(["']?(vendor\/fonts\/[^"')]+)["']?\)/g)].map(m => m[1]);
if (!fonts.length) throw new Error('style.css: no fonts found (has the path changed?)');
for (const f of new Set(fonts)) { fs.copyFileSync(path.join(FRONTEND, f), path.join(OUT, 'fonts', path.basename(f))); css = css.split(f).join('fonts/' + path.basename(f)); }
for (const l of fs.readdirSync(path.join(FRONTEND, 'vendor/fonts'))) if (l.startsWith('LICENSE')) fs.copyFileSync(path.join(FRONTEND, 'vendor/fonts', l), path.join(OUT, 'fonts', l + '.txt'));
fs.copyFileSync(path.join(FRONTEND, 'vendor/three/LICENSE'), path.join(OUT, 'LICENSE-three.txt'));
for (const f of ['logo.svg', 'logo-big.svg']) fs.copyFileSync(path.join(FRONTEND, f), path.join(OUT, f)); // the title bar's and locked screen's logo (style.css)
fs.writeFileSync(path.join(OUT, 'style.css'), (await esbuild.transform(css, { loader: 'css', minify: true })).code);
fs.writeFileSync(path.join(OUT, 'demo.css'), [
  '/* The website demo: no window buttons. (No overscroll-behavior: the page must scroll through the frame.) */',
  '#wc{display:none!important}',
  '/* The safe test picked out in amber, so visitors see what to try. Only here: in the app it is a plain panel. */',
  '.h-test{background:linear-gradient(160deg,rgb(var(--c255-207-102)/.13),rgb(var(--c255-207-102)/.03) 45%,rgb(var(--c20-24-22)/.7));',
  '  box-shadow:inset 0 0 0 1px rgb(var(--c255-207-102)/.42),inset 0 1px 0 rgb(var(--c255-207-102)/.3),0 0 34px -8px rgb(var(--c255-207-102)/.32),0 22px 40px -20px rgb(var(--sh)/var(--sha))}',
  '.h-test .play{color:#2b1e00;background:linear-gradient(160deg,#fff1c8,var(--amber) 55%,#e0a93a);box-shadow:inset 0 1px 0 #fff8e0,0 14px 26px -6px rgba(255,207,102,.6)}',
  '',
].join('\n'));

// 3. The bridge: the mock bridge and its fixtures, plus the demo's own lines.
const fixtures = {};
for (const f of fs.readdirSync(FIXTURES)) if (f.endsWith('.json')) fixtures[f.replace(/\.json$/, '')] = JSON.parse(fs.readFileSync(path.join(FIXTURES, f), 'utf8'));
delete fixtures['alert-hostile']; // (a test of hostile strings: not for visitors)
// The safe test in the demo happens "now", and freezes the fake stealer the way the real test does.
{
  const t = fixtures['alert-test'], now = fixtures['home-protected'].now;
  Object.assign(t, { time: now, latencyMs: 110, instant: true });
  for (const x of [...t.baits, ...t.did]) x.time = now;
}
// The website's scenario: a fake "free Nitro" stealer from Downloads (alert-frozen-nothing-sent: made-up
// names, placeholder webhook and IDs). It isn't in the history until the visitor watches it get caught.
fixtures['alert-site-demo'] = fixtures['alert-frozen-nothing-sent'];
delete fixtures['alert-frozen-nothing-sent']; delete fixtures['alert-frozen-sent']; // (same ID: one story only)
{
  const h = fixtures.history, i = h.items.findIndex(x => x.id === fixtures['alert-site-demo'].id);
  if (i < 0) throw new Error('history.json: no row for the demo alert');
  fixtures.__demoRow = h.items.splice(i, 1)[0];
  h.counts.total--; h.counts.caught--; h.counts.frozen--;
}
let bridge = fs.readFileSync(path.join(HERE, 'mock-bridge.js'), 'utf8');
const catchLine = "const a = clone(F['alert-' + name]); alerts[a.id] = a;";
if (!bridge.includes(catchLine)) throw new Error('mock-bridge.js: catchNow changed; update site-demo.mjs');
bridge = bridge.replace(catchLine, catchLine + " if (F.__demoRow && !history.items.some(x => x.id === a.id)) { history.items.unshift(clone(F.__demoRow)); for (const k of ['total', 'caught', 'frozen']) history.counts[k]++; }");
// The mock's bait contents carry a test string for the markup checks; visitors see a plain fake list.
const testLine = "<img src=x onerror=alert(9)> <script>alert(10)</script>\\n";
if (!bridge.includes(testLine)) throw new Error('mock-bridge.js: the bait-show test line moved; update site-demo.mjs');
bridge = bridge.replace(testLine, 'paypal     sam.wright@outlook.com      Spring-Lantern-41\\n');
const DEMO_EXTRA = `
// ---- website demo ----
// The page draws at the size the visitor actually sees (the frame is scaled down).
(() => {
  const pr = Number(new URLSearchParams(location.search).get('pr'));
  if (pr > 0 && pr <= 3) try { Object.defineProperty(window, 'devicePixelRatio', { get: () => pr, configurable: true }); } catch {}
  window.__abaErrors = window.__abaErrors || [];
  // The app moves focus to each screen's heading. In a page's frame that would pull the visitor's
  // keyboard focus out of the page, so it waits until they've clicked or typed inside the demo.
  const focus = HTMLElement.prototype.focus;
  HTMLElement.prototype.focus = function (o) { if (navigator.userActivation && !navigator.userActivation.hasBeenActive) return; return focus.call(this, o); };

  // The demo's clock runs on from the fixtures' "now", and the catch always happens just now.
  const F = window.__FIXTURES, API = window.go.main.API, dev = window.__abaDev;
  const base = Date.parse(F['home-protected'].now), t0 = Date.now();
  const demoNow = () => base + (Date.now() - t0), iso = ms => new Date(ms).toISOString();
  const snapshot = API.Snapshot;
  API.Snapshot = async () => { const s = await snapshot(); s.now = iso(demoNow()); return s; };
  const clock = (h, m, s, d) => new Date(Date.UTC(2000, 0, 1, +h, +m, +s) + d).toISOString().slice(11, 19);
  const shift = (v, d) => {
    if (typeof v === 'string') return /^\\d{4}-\\d\\d-\\d\\dT[\\d:.]+Z$/.test(v) ? iso(Date.parse(v) + d) : v.replace(/\\b(\\d\\d):(\\d\\d):(\\d\\d)\\b/g, (_, h, m, s) => clock(h, m, s, d));
    if (Array.isArray(v)) return v.map(x => shift(x, d));
    if (v && typeof v === 'object') { const o = {}; for (const k in v) o[k] = shift(v[k], d); return o; }
    return v;
  };
  const orig = { alert: F['alert-site-demo'], home: F['home-frozen'], row: F.__demoRow };
  const frozenAt = Date.parse(orig.alert.report.frozenAt);
  // Called by the website: a stealer is caught now. Returns the alert's ID for __aba.present().
  window.__demoCatch = () => {
    const d = demoNow() - 300 - frozenAt;
    F['alert-site-demo'] = shift(orig.alert, d); F['home-frozen'] = shift(orig.home, d); F.__demoRow = shift(orig.row, d);
    dev.catchNow('site-demo');
    return orig.alert.id;
  };
})();
`;
// The fixtures pin the app tests to v0.10.2 (and an update to v0.10.3); visitors see the current release.
const SITE_VERSION = 'v0.11.2', SITE_NEXT = 'v0.11.3';
const fixturesJSON = JSON.stringify(fixtures).replaceAll('"v0.10.2"', JSON.stringify(SITE_VERSION)).replaceAll('"v0.10.3"', JSON.stringify(SITE_NEXT));
const minBridge = (await esbuild.transform('window.__FIXTURES = ' + fixturesJSON + ';\n' + bridge + DEMO_EXTRA, { loader: 'js', minify: true, target: 'es2022' })).code;
// The fixtures' placeholder webhook is never written out whole (see
// internal/config/avfp_test.go: antivirus engines take a whole Discord
// webhook address for a stealer): inside the strings, \x68 is the same h.
const split = minBridge.replace(/(discord(?:app)?\.com\/api\/web)hooks/g, '$1\\x68ooks');
if (/discord(app)?\.com\/api\/webhooks/.test(split)) throw new Error('demo.js: a whole webhook address is left');
fs.writeFileSync(path.join(OUT, 'demo.js'), split);

// 4. The page: the app's index.html without its import map (the bundle needs none).
let html = fs.readFileSync(path.join(FRONTEND, 'index.html'), 'utf8');
const map = /<script type="importmap">[\s\S]*?<\/script>\n?/;
if (!map.test(html)) throw new Error('index.html: no import map (has the page changed?)');
html = html.replace(map, '')
  .replace('<script src="boot.js"></script>', '<script src="demo.js"></script>')
  .replace('<link rel="stylesheet" href="style.css">', '<link rel="stylesheet" href="style.css">\n<link rel="stylesheet" href="demo.css">\n<meta name="robots" content="noindex">')
  .replace('<title>ABA</title>', '<title>ABA (demo)</title>\n<link rel="icon" href="../logo.svg" type="image/svg+xml">');
if (!html.includes('demo.js') || !html.includes('demo.css')) throw new Error('index.html: the head has changed; update site-demo.mjs');
fs.writeFileSync(path.join(OUT, 'index.html'), '<!-- Built by cmd/aba-app/uitest/site-demo.mjs from cmd/aba-app/frontend. Don\'t edit: run it again. -->\n' + html);

let total = 0; const list = [];
for (const f of fs.readdirSync(OUT, { recursive: true })) { const p = path.join(OUT, f); if (fs.statSync(p).isFile()) { total += fs.statSync(p).size; list.push(f + ' ' + fs.statSync(p).size); } }
console.log(list.join('\n') + '\nsite/app: ' + (total / 1024).toFixed(0) + ' KB');
