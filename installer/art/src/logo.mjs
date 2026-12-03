// ABA's logo: a tilted pentagon web (ABA's traps) with a red virus caught on
// it, on ABA's near-black tile. Picked 2026-12-02 from 30+ concepts.
//
//   logo({ size: 'full' | 'small', tile: true | false })
//
// 'full' is for 48 px and up; 'small' (one ring, thicker threads, a bigger
// virus with fewer spikes) for 32 px and under, where the full web blurs.
// tile: false leaves out the tile (the installer's corner, the app's title bar);
// square: true fills the whole square (Apple rounds the corners itself).
const GREEN_LIGHT = '#7eeaad', DARK = '#0a0d0b', RED = '#ff2d2d';
const RAD = Math.PI / 180;
const pent = (cx, cy, r) => [-90, -18, 54, 126, 198].map(a => [cx + r * Math.cos(a * RAD), cy + r * Math.sin(a * RAD)]);
const pts = p => p.map(([x, y]) => `${+x.toFixed(2)},${+y.toFixed(2)}`).join(' ');
const f = n => +n.toFixed(2);

function web(cx, cy, r, { rim, ring, rings, spokes }) {
  const o = pent(cx, cy, r);
  return o.map(([x, y]) => `<line x1="${cx}" y1="${cy}" x2="${f(x)}" y2="${f(y)}" stroke="${GREEN_LIGHT}" stroke-width="${spokes}"/>`).join('') +
    rings.map((k, i) => `<polygon points="${pts(pent(cx, cy, r * k))}" fill="none" stroke="${GREEN_LIGHT}" stroke-opacity="${1 - i * .2}" stroke-width="${f(ring - i * .8)}" stroke-linejoin="round"/>`).join('') +
    `<polygon points="${pts(o)}" fill="none" stroke="url(#aba-g)" stroke-width="${rim}" stroke-linejoin="round"/>`;
}

function virus(x, y, s, { spike, n }) {
  const sp = [...Array(n)].map((_, k) => { const a = (12 + k * 360 / n) * RAD; return [x + (s - 1) * Math.cos(a), y + (s - 1) * Math.sin(a), x + (s + spike) * Math.cos(a), y + (s + spike) * Math.sin(a)]; });
  const w = Math.max(2, s * .34);
  const spikes = (c, ww) => sp.map(([a, b, c2, d]) => `<line x1="${f(a)}" y1="${f(b)}" x2="${f(c2)}" y2="${f(d)}" stroke="${c}" stroke-width="${f(ww)}" stroke-linecap="round"/><circle cx="${f(c2)}" cy="${f(d)}" r="${f(ww / 2 + s * .11)}" fill="${c}"/>`).join('');
  return spikes(DARK, w + 2.8) + `<circle cx="${f(x)}" cy="${f(y)}" r="${f(s + 1.8)}" fill="${DARK}"/>` +
    spikes(RED, w) + `<circle cx="${f(x)}" cy="${f(y)}" r="${s}" fill="url(#aba-r)"/><circle cx="${f(x - s * .3)}" cy="${f(y - s * .32)}" r="${f(s * .26)}" fill="#ffd6d0" fill-opacity=".9"/>`;
}

export function logo({ size = 'full', tile = true, square = false } = {}) {
  const small = size === 'small';
  const tilt = -12, cx = 50, cy = small ? 52 : 53, r = small ? 38 : 36;
  const w = small ? { rim: 9, ring: 4.4, rings: [.52], spokes: 3.6 } : { rim: 7, ring: 3.2, rings: [.64, .31], spokes: 2.6 };
  // the virus sits where the second spoke crosses the middle ring, turned with the web
  const o = pent(cx, cy, r), at = small ? .56 : .64;
  const bx = cx + (o[1][0] - cx) * at, by = cy + (o[1][1] - cy) * at, a = tilt * RAD;
  const vx = cx + (bx - cx) * Math.cos(a) - (by - cy) * Math.sin(a), vy = cy + (bx - cx) * Math.sin(a) + (by - cy) * Math.cos(a);
  const v = small ? virus(vx, vy, 10.5, { spike: 5.5, n: 6 }) : virus(vx, vy, 7.5, { spike: 5.25, n: 8 });
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><title>ABA</title><defs>` +
    `<linearGradient id="aba-g" x1=".25" y1="0" x2=".75" y2="1"><stop offset="0" stop-color="#d8fbe6"/><stop offset=".45" stop-color="#6ee7a0"/><stop offset="1" stop-color="#1f9a5a"/></linearGradient>` +
    `<linearGradient id="aba-t" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#18201c"/><stop offset="1" stop-color="#070908"/></linearGradient>` +
    `<radialGradient id="aba-r" cx=".38" cy=".35" r=".7"><stop offset="0" stop-color="#ff7a6e"/><stop offset=".55" stop-color="${RED}"/><stop offset="1" stop-color="#b3000f"/></radialGradient></defs>` +
    (square ? `<rect width="100" height="100" fill="url(#aba-t)"/>` : '') +
    (tile && !square ? `<rect width="100" height="100" rx="23" fill="url(#aba-t)"/><rect x=".75" y=".75" width="98.5" height="98.5" rx="22.3" fill="none" stroke="#fff" stroke-opacity=".07" stroke-width="1.5"/>` : '') +
    `<g transform="rotate(${tilt} ${cx} ${cy})">${web(cx, cy, r, w)}</g>${v}</svg>`;
}
