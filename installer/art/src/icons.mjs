// Renders ABA's icon files from logo.mjs (see ../README.md):
//   node icons.mjs
// Needs Google Chrome and ImageMagick (`magick`). Sizes of 32 px and under use
// the small logo, larger ones the full one.
import { chromium } from 'playwright';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { logo } from './logo.mjs';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../../..');
const at = p => path.join(ROOT, p);
const browser = await chromium.launch({ channel: 'chrome' });
const page = await browser.newPage({ deviceScaleFactor: 1 });
async function png(svg, px, out, { opaque = false } = {}) {
  await page.setViewportSize({ width: px, height: px });
  await page.setContent(`<style>html,body{margin:0;background:transparent}</style><img width="${px}" height="${px}" src="data:image/svg+xml;base64,${Buffer.from(svg).toString('base64')}">`);
  await page.waitForFunction(() => document.images[0].complete);
  fs.mkdirSync(path.dirname(out), { recursive: true });
  await page.screenshot({ path: out, omitBackground: !opaque, clip: { x: 0, y: 0, width: px, height: px } });
}
const pick = (px, o = {}) => logo({ size: px <= 32 ? 'small' : 'full', ...o });

// The programs' icons (Windows resources, the Linux and macOS app, the toast)
for (const p of ['cmd/aba/winres/icon.png', 'cmd/aba-app/winres/icon.png', 'internal/install/appicon.png']) await png(pick(256), 256, at(p));
await png(pick(64), 64, at('internal/install/toast-icon.png'));

// .ico files: each size drawn for itself, not shrunk from 256
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aba-icons-'));
const icoSizes = [16, 20, 24, 32, 40, 48, 64, 256], parts = [];
for (const s of icoSizes) { const f = path.join(tmp, `${s}.png`); await png(pick(s), s, f); parts.push(f); }
for (const out of ['installer/art/aba-setup.ico', 'cmd/aba/winres/icon.ico', 'cmd/aba-app/winres/icon.ico']) execFileSync('magick', [...parts, at(out)]);

// Setup's top-right corner: the logo without its tile
for (const s of [58, 77, 97, 116, 159]) await png(pick(s, { tile: false }), s, at(`installer/art/header-${s}.png`));

// The app's title bar and locked screen, and the website
fs.writeFileSync(at('cmd/aba-app/frontend/logo.svg'), logo({ size: 'small', tile: false }) + '\n');
fs.writeFileSync(at('cmd/aba-app/frontend/logo-big.svg'), logo({ tile: false }) + '\n');
fs.writeFileSync(at('site/logo.svg'), logo({ size: 'small' }) + '\n');
await png(logo({ size: 'small' }), 48, at('site/favicon.png'));
// Apple rounds the corners itself: a square, no transparency
await png(logo({ square: true }), 180, at('site/apple-touch-icon.png'), { opaque: true });

await browser.close();
fs.rmSync(tmp, { recursive: true });
console.log('icons written');
