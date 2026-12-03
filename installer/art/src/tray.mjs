// Renders the icons of ABA's icon in the taskbar's corner (docs/tray.md) from
// logo.mjs: cmd/aba-app/winres/tray-<state>.ico, each size drawn for itself.
//   node tray.mjs
// Needs Google Chrome and ImageMagick (`magick`), like icons.mjs. Then run
// `go run ./scripts/winres`.
//
//   protected  ABA's own icon: all is well
//   caught     a red mark with "!": something was caught, is frozen or waits
//   look       an amber mark with "!": something needs a look
//   off        grey: ABA isn't running
import { chromium } from 'playwright';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { logo } from './logo.mjs';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../../..');
const DARK = '#0a0d0b';
// The mark: a disc in the bottom-right corner, ringed in the tile's dark so
// it stands off the web, with an exclamation mark.
const mark = (fill, ink) =>
  `<circle cx="73" cy="73" r="27" fill="${DARK}"/><circle cx="73" cy="73" r="22" fill="${fill}"/>` +
  `<rect x="68.5" y="58" width="9" height="20" rx="4.5" fill="${ink}"/><circle cx="73" cy="86" r="5" fill="${ink}"/>`;
const wrap = (inner, extra = '') => `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100">${inner}${extra}</svg>`;
const icons = {
  protected: () => wrap(logo({ size: 'small' })),
  caught: () => wrap(logo({ size: 'small' }), mark('#ff3b3b', '#ffffff')),
  look: () => wrap(logo({ size: 'small' }), mark('#ffb52e', DARK)),
  off: () => wrap(`<g filter="url(#grey)" opacity=".7">${logo({ size: 'small' })}</g>`,
    `<defs><filter id="grey"><feColorMatrix type="saturate" values="0"/></filter></defs>`),
};

const browser = await chromium.launch({ channel: 'chrome' });
const page = await browser.newPage({ deviceScaleFactor: 1 });
async function png(svg, px, out) {
  await page.setViewportSize({ width: px, height: px });
  await page.setContent(`<style>html,body{margin:0;background:transparent}</style><img width="${px}" height="${px}" src="data:image/svg+xml;base64,${Buffer.from(svg).toString('base64')}">`);
  await page.waitForFunction(() => document.images[0].complete);
  await page.screenshot({ path: out, omitBackground: true, clip: { x: 0, y: 0, width: px, height: px } });
}
// The taskbar's sizes from 100% to 250% scaling (and 48 for the big ones).
const sizes = [16, 20, 24, 32, 40, 48];
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aba-tray-'));
for (const [name, svg] of Object.entries(icons)) {
  const parts = [];
  for (const s of sizes) { const f = path.join(tmp, `${name}-${s}.png`); await png(svg(), s, f); parts.push(f); }
  execFileSync('magick', [...parts, path.join(ROOT, `cmd/aba-app/winres/tray-${name}.ico`)]);
  if (process.env.PREVIEW) { // a big one to look at
    await png(svg(), 128, path.join(process.env.PREVIEW, `tray-${name}.png`));
    for (const s of [16, 24, 32]) fs.copyFileSync(path.join(tmp, `${name}-${s}.png`), path.join(process.env.PREVIEW, `tray-${name}-${s}.png`));
  }
}
await browser.close();
fs.rmSync(tmp, { recursive: true });
console.log('tray icons written');
