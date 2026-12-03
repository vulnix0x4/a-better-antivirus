// UI tests for what the app does on top of Phase 1: everything the CLI can
// do (internal/appapi/PARITY.md) and the welcome tour. The same rules as
// ui.test.mjs: the real page, the app's CSP, the mock bridge, and any
// console error, CSP violation, dialog or request leaving the app fails.
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { chromium } from 'playwright';
import { start, FIXTURES } from './server.mjs';

const fixture = name => JSON.parse(fs.readFileSync(path.join(FIXTURES, name + '.json'), 'utf8'));
let srv, browser;
before(async () => {
  srv = await start(0);
  browser = await chromium.launch({ channel: process.env.CHANNEL || undefined, headless: true, args: ['--enable-unsafe-swiftshader', '--ignore-gpu-blocklist', '--hide-scrollbars'] });
});
after(async () => { await browser.close(); await srv.close(); });

async function open(query, { width = 1440, height = 900 } = {}) {
  const ctx = await browser.newContext({ viewport: { width, height } });
  const page = await ctx.newPage();
  const problems = [];
  page.on('console', m => { if (m.type() === 'error') problems.push('console: ' + m.text()); });
  page.on('pageerror', e => problems.push('page error: ' + e.message));
  page.on('dialog', d => { problems.push('dialog: ' + d.message()); d.dismiss(); });
  page.on('request', r => { if (!r.url().startsWith(srv.url)) problems.push('request: ' + r.url()); });
  page.on('popup', () => problems.push('popup'));
  await page.goto(srv.url + '?manual=1&fast=1&tier=light&' + query);
  await page.waitForFunction(() => window.__abaReady === true, null, { timeout: 30000 });
  await page.evaluate(() => document.fonts.ready);
  const settle = async (from = 0, to = 9) => {
    await page.evaluate(([a, b]) => { for (let t = a; t <= b; t += .25) window.__aba.frame(t); }, [from, to]);
    await page.evaluate(() => new Promise(r => requestAnimationFrame(() => setTimeout(r, 60))));
  };
  await settle();
  const done = async () => {
    const v = await page.evaluate(() => window.__aba.violations.map(x => x.directive + ' ' + x.blocked));
    const errs = await page.evaluate(() => window.__abaErrors);
    await ctx.close();
    assert.deepEqual([...problems, ...v.map(x => 'CSP: ' + x), ...errs.map(x => 'error: ' + x)], [], 'the page had problems');
  };
  const acts = () => page.evaluate(() => window.__abaDev.calls.filter(c => c[0] === 'Act').map(c => c.slice(1)));
  const tab = async t => { await page.locator(`.s-tabs button[data-tab=${t}]`).click(); await settle(9, 11); };
  return { page, settle, done, acts, tab };
}
const text = (page, sel) => page.evaluate(s => document.querySelector(s).innerText, sel);
const toast = (page, re) => page.waitForFunction(r => [...document.querySelectorAll('.toast')].some(t => new RegExp(r).test(t.textContent)), re.source);

// Nothing on screen is outside the window or lies on another panel.
const layout = page => page.evaluate(() => {
  const W = innerWidth, H = innerHeight, out = [];
  const vis = e => e.offsetParent && getComputedStyle(e).visibility !== 'hidden';
  for (const p of document.querySelectorAll('.screen.on .panel, .screen.on h1, .screen.on .s-tabs, .screen.on .cat-tabs, #rail')) {
    if (!vis(p) || p.closest('[hidden]')) continue; const r = p.getBoundingClientRect();
    if (r.left < -1 || r.top < -1 || r.right > W + 1 || r.bottom > H + 1) out.push(`outside: ${p.className} ${Math.round(r.left)},${Math.round(r.top)},${Math.round(r.right)},${Math.round(r.bottom)}`);
  }
  const P = [...document.querySelectorAll('.screen.on .panel')].filter(p => vis(p) && !p.closest('[hidden]') && !p.parentElement.closest('.panel') && !p.closest('.cat-grid')).map(p => [p, p.getBoundingClientRect()]);
  for (let i = 0; i < P.length; i++) for (let j = i + 1; j < P.length; j++) {
    const a = P[i][1], b = P[j][1]; const ox = Math.min(a.right, b.right) - Math.max(a.left, b.left), oy = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
    if (ox > 4 && oy > 4) out.push(`overlap: ${P[i][0].className} / ${P[j][0].className}`);
  }
  // every button has a name, and nothing overflows its panel sideways
  for (const b of document.querySelectorAll('.screen.on button, .screen.on [role=switch]')) if (vis(b) && !b.closest('[hidden]') && !(b.getAttribute('aria-label') || b.textContent.trim())) out.push('nameless: ' + b.className);
  for (const p of document.querySelectorAll('.screen.on .panel')) if (vis(p) && !p.closest('[hidden]') && p.scrollWidth > p.clientWidth + 2) out.push('too wide for its panel: ' + p.className);
  return out;
});

/* ---------------- Settings: every tab, every fixture, any size ---------------- */
for (const which of ['', 'custom']) {
  const st = fixture(which ? 'settings-custom' : 'settings');
  test(`settings tabs (${which || 'default'})`, async () => {
    for (const [w, hgt] of [[1440, 900], [1100, 720], [1920, 1080]]) {
      const o = await open(`home=protected&screen=settings&settings=${which}`, { width: w, height: hgt });
      for (const t of ['protection', 'traps', 'phone', 'updates', 'upkeep']) {
        await o.tab(t);
        if (t === 'upkeep') await o.page.waitForSelector('.dc-list li');
        await o.settle(11, 13);
        assert.deepEqual(await layout(o.page), [], `${t} at ${w}x${hgt}`);
        assert.equal(await o.page.locator(`#sp-${t}`).isVisible(), true);
        assert.equal(await o.page.locator('.s-pane:not([hidden])').count(), 1, 'one tab at a time');
      }
      await o.done();
    }
    const o = await open(`home=protected&screen=settings&settings=${which}`);
    let t = await text(o.page, '#sp-protection');
    for (const p of st.presets) assert.ok(t.includes(p.name));
    assert.match(t, /Your own response/);
    if (st.learningMatters) { assert.match(t, /days left/); assert.equal(await o.page.locator('.ln-step').count(), 1); }
    else { assert.match(t, /Only matters when ABA does more than tell you/); assert.equal(await o.page.locator('.ln-step').count(), 0, 'no learning control when it changes nothing'); }
    const on = (tier, id) => o.page.locator(`.cu-a[data-tier=${tier}][data-act=${id}]`).getAttribute('aria-pressed');
    for (const tier of ['warn', 'critical']) for (const a of st.actions) assert.equal(await on(tier, a.id), String(st.responses[tier].includes(a.id)), `${tier} ${a.id}`);
    await o.tab('traps'); t = await text(o.page, '#sp-traps');
    for (const w of ['Instant freeze', 'Clipboard bait', 'Miner trap', 'Flight recorder', 'Canary tokens', 'Keep baits out of Recent files', 'A bait wallet’s key']) assert.ok(t.includes(w), w);
    assert.equal(await o.page.locator('.s-recent .tog').getAttribute('aria-checked'), String(st.cleanRecent));
    if (st.canary.on) for (const tk of st.canary.tokens) assert.ok(t.includes(tk.label)); else assert.match(t, /Make canary tokens/);
    await o.tab('phone'); t = await text(o.page, '#sp-phone');
    assert.ok(t.includes('On, by ' + ({ ntfy: 'ntfy', email: 'email' })[st.phone.via]));
    assert.equal(await o.page.locator('.seg.chan button.on').getAttribute('data-v'), st.phone.via);
    assert.equal(await o.page.locator('.seg.tier button.on').getAttribute('data-v'), st.phone.minTier);
    if (st.phone.via === 'email') { assert.equal(await o.page.locator('#sp-phone input').nth(0).inputValue(), st.phone.email.host); assert.equal(await o.page.locator('#sp-phone .seg.sm button.on').getAttribute('data-v'), 'tls'); }
    // a stored secret is never in the page
    const html = await o.page.evaluate(() => document.body.innerText + [...document.querySelectorAll('input')].map(i => i.value).join('|'));
    for (const secret of ['tk_secret_never_shown', 'aba-k3m9q2x7wd', 'SECRET']) assert.ok(!html.includes(secret), 'shown: ' + secret);
    await o.tab('updates'); assert.match(await text(o.page, '#sp-updates'), /v0\.10\.2/);
    await o.done();
  });
}

test('settings: your own response, learning mode, tabs by keyboard', async () => {
  const o = await open('home=protected&screen=settings&settings=custom');
  await o.page.locator('.cu-a[data-tier=warn][data-act=freeze]').click();
  await o.page.locator('.cu-a[data-tier=critical][data-act=kill]').click(); // (off: it was on)
  assert.match(await text(o.page, '.cu-sum'), /Suspicious: freeze it, cut its internet\. Likely stealer: freeze it, cut its internet\./);
  await o.page.locator('.cu-foot .btn.primary').click(); await toast(o.page, /own response/);
  // learning mode: 7 days by default, one more, then end it
  await o.page.locator('.ln-s[aria-label="One day more"]').click();
  await o.page.locator('.ln-set .btn', { hasText: 'Set' }).click(); await toast(o.page, /8 days/);
  await o.page.locator('.ln-set .btn', { hasText: 'End it now' }).click(); await toast(o.page, /off/);
  assert.deepEqual(await o.acts(), [['responses', '', '{"warn":["freeze","block-program"],"critical":["freeze","block-program"]}'], ['learn-days', '', '8'], ['learn-days', '', '0']]);
  // the tabs: arrow keys move between them
  await o.page.locator('.s-tabs button.on').focus(); await o.page.keyboard.press('ArrowRight'); await o.page.keyboard.press('ArrowRight');
  assert.equal(await o.page.evaluate(() => document.activeElement.dataset.tab), 'netshield');
  await o.page.keyboard.press('ArrowRight');
  assert.equal(await o.page.evaluate(() => document.activeElement.dataset.tab), 'undo');
  await o.page.keyboard.press('ArrowRight');
  assert.equal(await o.page.evaluate(() => document.activeElement.dataset.tab), 'phone');
  assert.equal(await o.page.locator('#sp-phone').isVisible(), true);
  await o.page.keyboard.press('Tab'); // into the tab's own controls
  assert.ok(await o.page.evaluate(() => !!document.activeElement.closest('#sp-phone')), 'focus goes into the open tab');
  await o.done();
});

/* ---------------- Traps ---------------- */
test('traps: each test, Recent files, canary tokens, a bait wallet key', async () => {
  const o = await open('home=protected&screen=settings&settings=custom');
  await o.tab('traps');
  await o.page.locator('.trap[data-trap=clipboard] .tr-t .btn').click();
  assert.match(await text(o.page, '.trap[data-trap=clipboard] .tr-res'), /Hands off/);
  await o.page.waitForSelector('.trap[data-trap=clipboard] .tr-res[data-s=ok]');
  await o.page.locator('.trap[data-trap=miners] .tr-t .btn').click(); await o.page.waitForSelector('.trap[data-trap=miners] .tr-res[data-s=ok]');
  assert.match(await text(o.page, '.trap[data-trap=miners]'), /The trap works/);
  assert.match(await o.page.locator('.trap[data-trap=clipboard] .tr-res').getAttribute('title'), /Your clipboard is back/, 'the whole story on hover');
  // however long the CLI's words, the cards stay above the panels under them
  assert.ok(await o.page.evaluate(() => Math.max(...[...document.querySelectorAll('.trap')].map(t => t.getBoundingClientRect().bottom)) <= document.querySelector('.s-canary').getBoundingClientRect().top));
  await o.page.locator('.s-recent .tog').click(); await o.page.waitForFunction(() => document.querySelector('.s-recent .tog').getAttribute('aria-checked') === 'true');
  // canary: a bad address is caught here, a good one is asked about first
  await o.page.locator('.s-canary input').fill('not an address'); await o.page.locator('.s-canary .btn').click();
  assert.match(await text(o.page, '.s-canary .fl-msg'), /doesn’t look like an email/);
  await o.page.locator('.s-canary input').fill('sam@example.com'); await o.page.locator('.s-canary .btn').click();
  assert.match(await text(o.page, '.dlg'), /shared with canarytokens\.org/);
  await o.page.locator('.dlg .btn.primary').click(); await o.page.waitForSelector('.cn-list li');
  // a bait wallet's key: the page only asks; Go shows it in a window of its own
  await o.page.locator('.s-wkey input').fill('hello'); await o.page.locator('.s-wkey .btn').click();
  assert.match(await text(o.page, '.s-wkey .fl-msg'), /Bitcoin, Ethereum or Tron/);
  await o.page.locator('.s-wkey input').fill('bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq'); await o.page.locator('.s-wkey .btn').click();
  await toast(o.page, /window of its own/);
  assert.deepEqual(await o.acts(), [['clipboard-test', '', ''], ['miners-test', '', ''], ['recent', '', 'on'], ['canary-on', '', '{"email":"sam@example.com"}'], ['clipboard-key', 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq', '']]);
  await o.done();
  // a system without the clipboard bait has no key panel
  const n = await open('home=protected&screen=settings&nosupport=1'); await n.tab('traps');
  assert.equal(await n.page.locator('.s-wkey').isVisible(), false); assert.equal(await n.page.locator('.trap').count(), 2);
  await n.done();
});

/* ---------------- Phone alerts: secrets go one way ---------------- */
const SECRETS = { token: 'tk_typed_secret_123', webhook: 'https://discord.com/api/webhooks/123456/typed-webhook-secret', app: 'a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5', user: 'u1v2w3x4y5z6a7b8c9d0e1f2g3h4i5', pass: 'typed-smtp-password!' };
test('phone alerts: every channel, secrets only to phone-set and never shown again', async () => {
  const o = await open('home=protected&screen=settings&nophone=1');
  await o.tab('phone');
  assert.match(await text(o.page, '.s-phone'), /Not set up/);
  assert.equal(await o.page.locator('.pf-foot .btn.primary').isDisabled(), true, 'nothing to save before a way is picked');
  const pick = v => o.page.locator(`.seg.chan button[data-v=${v}]`).click();
  const save = () => o.page.locator('.pf-foot .btn.primary').click();
  const inp = label => o.page.locator('#sp-phone label.fl').filter({ has: o.page.locator('.fl-l', { hasText: new RegExp('^' + label) }) }).locator('input');
  // ntfy
  await pick('ntfy'); await inp('Topic').fill('short'); await save();
  assert.match(await text(o.page, '#sp-phone .fl.bad'), /at least 12/);
  await inp('Topic').fill('aba-my-own-topic-42'); await inp('Access token').fill(SECRETS.token); await inp('Server').fill('https://ntfy.example.org');
  await save(); await o.page.waitForSelector('.pf-status[data-s=ok]');
  assert.equal(await inp('Access token').inputValue(), '', 'the token field is cleared');
  assert.equal(await inp('Topic').inputValue(), '', 'and the topic (it is stored masked)');
  // Discord: a bad address is stopped here
  await pick('discord'); await inp('Webhook address').fill('https://example.com/hook'); await save();
  assert.match(await text(o.page, '#sp-phone .fl.bad'), /whole webhook address/);
  await inp('Webhook address').fill(SECRETS.webhook); await save(); await o.page.waitForFunction(() => document.querySelector('.s-phone .state').textContent.includes('Discord'));
  // Pushover
  await pick('pushover'); await inp('Application token').fill(SECRETS.app); await inp('User key').fill(SECRETS.user); await save();
  await o.page.waitForFunction(() => document.querySelector('.s-phone .state').textContent.includes('Pushover'));
  // email, TLS from the start
  await pick('email'); await inp('Mail server').fill('smtp.example.com'); await o.page.locator('#sp-phone .seg.sm button[data-v=tls]').click();
  assert.equal(await inp('Port').inputValue(), '465', 'the port follows the security');
  await inp('User name').fill('me@example.com'); await inp('Password').fill(SECRETS.pass); await inp('Send to').fill('me@example.com');
  await save(); await o.page.waitForFunction(() => document.querySelector('.s-phone .state').textContent.includes('email'));
  // which alerts reach the phone, a test, turning it off
  await o.page.locator('.seg.tier button[data-v=critical]').click(); await toast(o.page, /Changed which alerts/);
  await o.page.locator('.s-phone .btn', { hasText: 'Send a test' }).click(); await toast(o.page, /Check your phone/);
  await o.page.locator('.pf-foot .btn', { hasText: 'Turn phone alerts off' }).click(); await o.page.locator('.dlg .btn.primary').click();
  await o.page.waitForFunction(() => document.querySelector('.s-phone .state').textContent.includes('Not set up'));
  const calls = await o.acts();
  assert.deepEqual(calls.map(c => c[0]), ['phone-set', 'phone-set', 'phone-set', 'phone-set', 'phone-tier', 'phone-test', 'phone-off']);
  assert.deepEqual(JSON.parse(calls[0][2]), { kind: 'ntfy', minTier: 'warn', ntfy: { server: 'https://ntfy.example.org', topic: 'aba-my-own-topic-42', token: SECRETS.token } });
  assert.deepEqual(JSON.parse(calls[1][2]), { kind: 'discord', minTier: 'warn', discord: { webhookUrl: SECRETS.webhook } });
  assert.deepEqual(JSON.parse(calls[2][2]), { kind: 'pushover', minTier: 'warn', pushover: { appToken: SECRETS.app, userKey: SECRETS.user } });
  assert.deepEqual(JSON.parse(calls[3][2]), { kind: 'email', minTier: 'warn', email: { host: 'smtp.example.com', port: 465, implicitTls: true, username: 'me@example.com', password: SECRETS.pass, from: '', to: 'me@example.com' } });
  // the secrets went into phone-set only: not on screen, not in a field, not copied, not anywhere else
  const left = await o.page.evaluate(() => document.body.innerText + '|' + [...document.querySelectorAll('input')].map(i => i.value + i.placeholder + i.getAttribute('value')).join('|') + '|' + JSON.stringify(window.__abaDev.calls.filter(c => !(c[0] === 'Act' && c[1] === 'phone-set'))));
  for (const v of [...Object.values(SECRETS), 'aba-my-own-topic-42']) assert.ok(!left.includes(v), 'left behind: ' + v);
  assert.equal(await o.page.locator('#sp-phone input[type=password]').evaluateAll(es => es.filter(e => e.value).length), 0);
  await o.done();
});

test('phone alerts: saving the same way keeps stored secrets; the topic is shown only by the app; a failed test says so', async () => {
  let o = await open('home=protected&screen=settings');
  await o.tab('phone');
  assert.match(await o.page.locator('#sp-phone label.fl', { hasText: 'Access token' }).locator('input').getAttribute('placeholder'), /keep the one you have/);
  await o.page.locator('.pf-note .lnk', { hasText: 'Show my topic' }).click(); await toast(o.page, /window of its own/);
  await o.page.locator('.seg.tier button[data-v=info]').click(); await toast(o.page, /Changed/);
  await o.page.locator('.pf-foot .btn.primary').click(); await o.page.waitForSelector('.pf-status[data-s=ok]');
  const calls = await o.acts();
  assert.deepEqual(calls.slice(0, 2), [['phone-reveal', '', ''], ['phone-tier', '', 'info']]);
  assert.deepEqual(JSON.parse(calls[2][2]), { kind: 'ntfy', minTier: 'info', ntfy: { server: 'https://ntfy.sh', topic: '', token: '' } }, 'empty secrets: keep the stored ones');
  await o.done();
  o = await open('home=protected&screen=settings&nophone=1&failtest=1');
  await o.tab('phone'); await o.page.locator('.seg.chan button[data-v=ntfy]').click();
  await o.page.locator('#sp-phone label.fl', { hasText: 'Topic' }).locator('input').fill('aba-my-own-topic-42');
  await o.page.locator('.pf-foot .btn.primary').click(); await o.page.waitForSelector('.pf-status[data-s=warn]');
  assert.match(await text(o.page, '.pf-status'), /didn't arrive/);
  await o.done();
});

/* ---------------- Updates and Upkeep ---------------- */
test('updates: check, install with progress, automatic', async () => {
  const o = await open('home=protected&screen=settings&update=1');
  await o.tab('updates');
  assert.match(await text(o.page, '#sp-updates'), /v0\.10\.3 is ready/);
  await o.page.locator('#sp-updates .btn', { hasText: 'Check now' }).click(); await toast(o.page, /v0\.10\.3 is available/);
  await o.page.locator('#sp-updates .btn', { hasText: 'Install v0.10.3' }).click();
  await o.page.waitForSelector('.uh-track li.now'); await toast(o.page, /Updated to v0\.10\.3/);
  await o.page.waitForFunction(() => /The newest/.test(document.querySelector('#sp-updates').innerText));
  await o.page.locator('.uh-auto:not(.uh-beta) .tog').click(); await toast(o.page, /wait for you/);
  assert.match(await text(o.page, '.uh-beta'), /Releases only/);
  await o.page.locator('.uh-beta .tog').click(); await toast(o.page, /gets betas now/);
  await o.page.waitForFunction(() => /a few days before everyone else, signed/.test(document.querySelector('.uh-beta').innerText));
  await o.page.locator('.uh-beta .tog').click(); await toast(o.page, /Releases only/);
  assert.deepEqual((await o.acts()).map(c => c.join(' ').trim()), ['update-check', 'update', 'auto-update  off', 'update-channel  beta', 'update-channel  stable']);
  await o.done();
});

test('upkeep: health check and Fix it, let go of everything, the tour, removing ABA', async () => {
  const o = await open('home=protected&screen=settings');
  await o.tab('upkeep');
  await o.page.waitForSelector('.dc-list li'); // it checks as the tab opens
  assert.match(await text(o.page, '.s-doctor'), /2 things need a look[\s\S]*Windows auditing[\s\S]*ABA can turn it back on/);
  await o.page.locator('.s-doctor .btn.primary', { hasText: 'Fix it' }).click(); await o.page.waitForSelector('.dc-fixed li');
  assert.match(await text(o.page, '.s-doctor'), /Everything looks right[\s\S]*Turned Windows file auditing back on/);
  assert.equal(await o.page.locator('.s-doctor .btn.primary').count(), 0, 'nothing left to fix');
  await o.page.locator('.s-release .btn').click(); assert.match(await text(o.page, '.dlg'), /Nothing is trusted from now on/);
  await o.page.locator('.dlg .btn.primary').click(); await toast(o.page, /Reconnected/);
  // the danger zone: asked first, history kept unless ticked
  await o.page.locator('.s-danger .btn.kill').click(); assert.match(await text(o.page, '.dlg.danger'), /alert history is kept/);
  await o.page.keyboard.press('Escape'); assert.equal(await o.page.locator('.dlg').count(), 0);
  await o.page.locator('.dz-p .tick').click(); await o.page.locator('.s-danger .btn.kill').click();
  assert.match(await text(o.page, '.dlg.danger'), /deleted too/);
  await o.page.locator('.dlg .btn.kill').click(); await o.page.waitForSelector('#bye:not([hidden])');
  assert.match(await text(o.page, '#bye'), /ABA is removed/);
  assert.deepEqual((await o.acts()).map(c => c.join(' ').trim()), ['doctor', 'doctor-fix', 'release', 'uninstall  purge']);
  await o.done();
});

/* ---------------- Baits: the catalog, your own file, remove, rename ---------------- */
test('add a bait from the catalog, your own file, remove and rename', async () => {
  const cat = fixture('catalog');
  const o = await open('home=protected&screen=baits');
  await o.page.locator('#baits .hd-btns .btn').click(); await o.page.waitForFunction(() => document.body.dataset.screen === 'catalog');
  await o.settle(9, 12);
  assert.equal(await o.page.locator('.cc[data-bait]').count(), cat.items.length);
  assert.equal(await o.page.locator('#rail button[data-nav=baits]').getAttribute('aria-current'), 'page', 'it belongs to Baits');
  for (const it of cat.items) {
    const c = o.page.locator(`.cc[data-bait=${it.id}]`); const t = await c.innerText();
    assert.ok(t.includes(it.label) && t.includes(it.description), it.id);
    if (it.caveat) assert.ok(t.includes(it.caveat)); if (it.synced) assert.ok(t.includes(it.synced));
    assert.equal(await c.locator('.btn', { hasText: 'Add' }).count(), !it.planted && it.available ? 1 : 0, it.id + ' add');
    assert.equal(await c.locator('.btn', { hasText: 'Remove' }).count(), it.planted ? 1 : 0, it.id + ' remove');
    if (!it.available && !it.planted) assert.ok(t.includes(it.reason), 'why it does not fit');
  }
  assert.equal(await o.page.locator('.cc[data-bait]').first().getAttribute('data-bait'), cat.items.find(i => !i.planted && i.available && i.recommended)?.id || cat.items.find(i => !i.planted && i.available).id, 'what can be added comes first');
  // by kind
  await o.page.locator('.cat-tabs button[data-cat=Wallets]').click();
  assert.equal(await o.page.locator('.cc[data-bait]').count(), cat.items.filter(i => i.category === 'Wallets').length);
  // add one: planted, on the web, its gem among the others
  await o.page.locator('.cc[data-bait=atomic] .btn', { hasText: 'Add' }).click();
  await o.page.waitForSelector('.cc[data-bait=atomic].planted'); await toast(o.page, /Planted Atomic wallet/);
  await o.page.locator('.cc[data-bait=atomic] .lnk', { hasText: 'See it on the web' }).click();
  await o.page.waitForFunction(() => document.body.dataset.screen === 'baits'); await o.settle(12, 16);
  assert.match(await text(o.page, '.b-detail'), /Atomic wallet/);
  assert.match(await text(o.page, '#baits .hd'), /15 planted/);
  assert.equal(await o.page.locator('#tags .btag[data-bait=atomic]').count(), 1, 'a gem on the web');
  // remove it from its details, asked first
  await o.page.locator('.b-detail .btn', { hasText: 'Remove' }).click(); assert.match(await text(o.page, '.dlg'), /takes the fake files of this bait away/);
  await o.page.locator('.dlg .btn.primary').click(); await toast(o.page, /Removed Atomic wallet/);
  await o.page.waitForFunction(() => /14 planted/.test(document.querySelector('#baits .hd').innerText));
  // new names for every bait
  await o.page.locator('.b-health .btn', { hasText: 'New names' }).click(); await o.page.locator('.dlg .btn.primary').click(); await toast(o.page, /new file names/);
  // your own file: checked here first, then by ABA
  await o.page.locator('#baits .hd-btns .btn').click(); await o.page.waitForFunction(() => document.body.dataset.screen === 'catalog');
  await o.page.locator('.cat-tabs button[data-cat=Custom]').click();
  for (const [bad, why] of [['passwords.txt', /full path/], ['C:\\Windows\\x.txt', /Windows’/], ['\\\\server\\share\\x.txt', /not on the network/], ['C:\\a\\..\\b.txt', /“\.\.”/], ['C:\\Users\\sam\\*.txt', /wildcards/]]) {
    await o.page.locator('.cc.own input').fill(bad); await o.page.locator('.cc.own .btn').click();
    assert.match(await text(o.page, '.cc.own .fl-msg'), why, bad);
  }
  await o.page.locator('.cc.own input').fill('C:\\Users\\sam\\Desktop\\bank logins.txt'); await o.page.locator('.cc.own .btn').click();
  await o.page.waitForFunction(() => document.body.dataset.screen === 'baits'); await toast(o.page, /bank logins\.txt is a bait/);
  assert.deepEqual((await o.acts()).map(c => c.join(' ').trim()), ['bait-add atomic', 'bait-remove atomic', 'bait-rename', 'bait-add-file  C:\\Users\\sam\\Desktop\\bank logins.txt']);
  // read as it opens (twice) and after the add and the remove there: never on a timer
  assert.equal((await o.page.evaluate(() => window.__abaDev.calls.filter(c => c[0] === 'Catalog'))).length, 3);
  await o.done();
});

/* ---------------- Trusted ---------------- */
test('trusted: what each rule covers, take back, trust several, a rule of your own', async () => {
  const tr = fixture('trusted');
  const o = await open('home=protected&screen=trusted');
  let t = await text(o.page, '#trusted');
  for (const r of tr.rules) { assert.ok(t.includes(r.path)); if (r.signer) assert.ok(t.includes(r.signer)); }
  assert.match(t, /Only Recovery phrase/); assert.match(t, /Every bait/); assert.match(t, /Even when it hides how it reads/);
  assert.ok(t.includes(tr.builtin)); assert.match(t, /Learning mode is on/);
  for (const s of tr.suggestions) assert.ok(t.includes(s.program) && t.includes(s.signer));
  assert.equal(await o.page.locator('.sg .tick[aria-checked=true]').count(), tr.suggestions.filter(s => s.recommended).length, 'recommended ones start ticked');
  // untick one, trust the other
  await o.page.locator(`.sg[data-sugg="${tr.suggestions[1].id}"] .tick`).click();
  await o.page.locator('.sg-foot .btn', { hasText: 'Trust it' }).click(); await toast(o.page, /Trusted 1 program/);
  // take a rule back
  await o.page.locator(`.tr[data-rule="${tr.rules[0].id}"] .btn`).click(); await o.page.locator('.dlg .btn.primary').click(); await toast(o.page, /Taken back/);
  // a rule of your own: a pattern for everything is refused here
  await o.page.locator('#trusted .hd-btns .btn').click();
  const path = o.page.locator('.dlg label.fl', { hasText: 'The program' }).locator('input');
  for (const [bad, why] of [['backup.exe', /full path/], ['C:\\Tools\\*.exe', /Name the program/], ['C:\\Tools\\**', /Name the program/], ['C:\\a\\"b".exe', /quotes/]]) {
    await path.fill(bad); await o.page.locator('.dlg .btn.primary').click(); assert.match(await text(o.page, '.dlg .fl-msg'), why, bad);
  }
  await path.fill('C:\\Program Files\\Backup\\**\\agent*.exe');
  await o.page.locator('.dlg label.fl', { hasText: 'signed by' }).locator('input').fill('Backup Corp');
  assert.equal(await o.page.locator('.ar-warn').isVisible(), false);
  await o.page.locator('.ar-tricks .tog').click(); assert.match(await text(o.page, '.ar-warn'), /Only for a program you’re sure about/);
  await o.page.locator('.dlg .btn.primary').click(); await toast(o.page, /leaves it alone/);
  t = await text(o.page, '#trusted'); assert.ok(t.includes('agent*.exe'));
  assert.deepEqual(await o.acts(), [['learn-trust', '', tr.suggestions[0].id], ['ignore-remove', tr.rules[0].id, ''],
    ['ignore-add', '', '{"path":"C:\\\\Program Files\\\\Backup\\\\**\\\\agent*.exe","signer":"Backup Corp","note":"","allowTricks":true}']]);
  await o.done();
  // nothing to suggest, learning mode off and changing nothing: no empty boxes
  const e = await open('home=protected&screen=trusted&nosuggest=1&nolearn=1');
  assert.match(await text(e.page, '.t-sugg'), /Nothing to suggest/);
  assert.equal(await e.page.locator('.t-learn').isVisible(), false);
  assert.deepEqual(await layout(e.page), []);
  await e.done();
});

/* ---------------- the report: share it, copy it raw, look again ---------------- */
test('report: a shareable file (where it went + Copy), the raw alert, look again', async () => {
  const o = await open('home=frozen&screen=report');
  await o.page.evaluate(() => window.__aba.revealAll());
  await o.page.locator('.r-tools .btn', { hasText: 'Save a shareable file' }).click(); await o.page.waitForSelector('.ex-where');
  const p = await text(o.page, '.ex-where p'); assert.match(p, /\\Downloads\\aba-ioc-20261127-140207-7f3a\.json$/);
  await o.page.locator('.ex-where .btn').click(); await o.page.waitForFunction(() => window.__copied !== undefined);
  assert.equal(await o.page.evaluate(() => window.__copied), p);
  await o.page.keyboard.press('Escape');
  await o.page.locator('.r-tools .btn', { hasText: 'Copy raw' }).click(); await toast(o.page, /Copied the alert/);
  assert.equal(JSON.parse(await o.page.evaluate(() => window.__copied)).id, '20261127-140207-7f3a');
  await o.page.locator('.r-tools .btn', { hasText: 'Look again' }).click(); await toast(o.page, /up to date/);
  assert.deepEqual((await o.acts()).map(c => c.slice(0, 2).join(' ')), ['export-ioc 20261127-140207-7f3a', 'alert-json 20261127-140207-7f3a', 'autopsy-now 20261127-140207-7f3a']);
  await o.done();
  const q = await open('home=protected&alert=quiet&screen=report'); // not frozen: no "Look again"
  assert.equal(await q.page.locator('.r-tools .btn', { hasText: 'Look again' }).count(), 0);
  await q.done();
});

/* ---------------- the welcome tour ---------------- */
// Setup asks nothing: the tour asks what it left (the extras, off until chosen), with the
// recommended choices made, and ends with the safe test.
const calls = (o, names) => o.page.evaluate(n => window.__abaDev.calls.filter(c => n.includes(c[0])).map(c => c.slice(0, 3).filter(x => x !== undefined && x !== '').join(' ')), names);
const tourShown = o => o.page.locator('#welcome').isVisible();
const tourGone = o => o.page.waitForFunction(() => document.querySelector('#welcome').hidden);
const nextLabel = o => o.page.locator('.wl-foot .btn.primary').innerText();
// Next, and wait for the step after it (Next may first turn things on)
async function nextStep(o, sel = '.wl-foot .btn.primary') {
  const c = await text(o.page, '.wl-count');
  await o.page.locator(sel).click();
  await o.page.waitForFunction(c0 => document.querySelector('#welcome').hidden || document.querySelector('.wl-count').textContent !== c0, c);
}

test('welcome tour after Setup: six steps, recommended extras ready, Next turns them on, ends with the safe test', async () => {
  let o = await open('home=protected&welcome=1');
  assert.equal(await tourShown(o), true, 'shown the first time');
  assert.match(await text(o.page, '.wl-card'), /Welcome to ABA[\s\S]*14[\s\S]*baits planted/);
  assert.match(await text(o.page, '.wl-count'), /1 of 6/);
  assert.equal(await o.page.evaluate(() => document.querySelector('#rail').inert), true, 'nothing behind it can be used');
  for (let i = 0; i < 8; i++) { await o.page.keyboard.press('Tab'); assert.ok(await o.page.evaluate(() => !!document.activeElement.closest('.wl-card')), 'focus in the tour'); }
  const next = () => nextStep(o);
  // phone: optional, nothing pre-chosen; a quick ntfy setup
  await next(); assert.match(await text(o.page, '.wl-card'), /Alerts on your phone/);
  assert.equal(await nextLabel(o), 'Next');
  const topic = await o.page.locator('.wl-card input').inputValue(); assert.match(topic, /^aba-[a-z2-9]{14}$/, 'a topic nobody will guess');
  await o.page.locator('.wl-btns .btn').click(); await toast(o.page, /test is on its way/);
  assert.match(await text(o.page, '.wl-card'), /Phone alerts are on/);
  assert.ok(!(await o.page.evaluate(() => [...document.querySelectorAll('input')].map(i => i.value).join('|'))).includes(topic), 'the topic is cleared once sent');
  // traps: both shown on, but nothing is on until Next
  await next(); assert.match(await text(o.page, '.wl-card'), /Two more traps[\s\S]*turns on when you continue/);
  assert.deepEqual(await o.page.locator('.wl-trap .tog').evaluateAll(t => t.map(x => x.getAttribute('aria-checked'))), ['true', 'true'], 'recommended: both on');
  assert.equal(await o.page.evaluate(() => window.__abaDev.state().settings.clipboard.on || window.__abaDev.state().settings.miners.on), false, 'still off');
  assert.equal(await nextLabel(o), 'Turn on and continue');
  await o.page.locator('.wl-trap .tog').first().click(); // "not the clipboard bait"
  await o.page.waitForFunction(() => document.querySelector('.wl-trap .tog').getAttribute('aria-checked') === 'false');
  assert.deepEqual(await calls(o, ['Act']), ['Act phone-set'], 'a switch here only changes what Next does');
  await next(); assert.match(await text(o.page, '.wl-card'), /Block bad sites[\s\S]*Blocks malware[\s\S]*ads/);
  assert.equal(await o.page.evaluate(() => window.__abaDev.state().settings.miners.on && !window.__abaDev.state().settings.clipboard.on), true, 'Next turned on the miner trap only');
  // NetShield: malware and ads ready, off until Next
  assert.equal(await o.page.locator('.wl-lists li.on').count(), 2, 'malware and ads chosen');
  assert.equal(await o.page.evaluate(() => window.__abaDev.state().settings.netshield.on), false);
  assert.equal(await nextLabel(o), 'Turn on and continue');
  await next(); assert.match(await text(o.page, '.wl-card'), /Stay up to date/);
  assert.equal(await o.page.evaluate(() => window.__abaDev.state().settings.netshield.lists.filter(l => l.on).map(l => l.id).join()), 'malware,ads');
  // Back: what's decided shows as it is now (live switches)
  await nextStep(o, '.wl-foot .btn:has-text("Back")'); assert.match(await text(o.page, '.wl-card'), /Block bad sites[\s\S]*On: /);
  assert.equal(await nextLabel(o), 'Next');
  await next(); await next(); assert.match(await text(o.page, '.wl-card'), /See it work/);
  assert.equal(await o.page.evaluate(() => window.__abaDev.state().tourLeft.length), 0, 'everything asked and turned on: nothing left');
  await o.page.locator('.wl-test .play').click();
  await tourGone(o);
  await o.page.waitForFunction(() => document.body.dataset.screen === 'caught', null, { timeout: 30000 });
  assert.deepEqual(await calls(o, ['Act', 'WelcomeDone', 'SetupLeft']),
    ['Act phone-set', 'Act miners', 'Act netshield-list malware', 'Act netshield-list ads', 'SetupLeft', 'WelcomeDone', 'Act test']);
  assert.equal(JSON.parse(await o.page.evaluate(() => window.__abaDev.calls.find(c => c[1] === 'phone-set')[3])).ntfy.topic, topic);
  await o.page.locator('#rail button[data-nav=home]').click(); await o.settle(9, 11);
  assert.equal(await o.page.locator('.h-setup').count(), 0, 'no "Finish setting up" once it is');
  await o.done();
});

test('welcome tour: skipped, Home says "Finish setting up" until it is; Settings opens it too', async () => {
  let o = await open('home=protected&welcome=1');
  await o.page.locator('.wl-skip', { hasText: 'Skip for now' }).click(); await tourGone(o);
  assert.deepEqual(await calls(o, ['Act', 'WelcomeDone', 'SetupLeft']), ['WelcomeDone'], 'nothing turned on');
  assert.equal(await o.page.evaluate(() => document.querySelector('#rail').inert), false);
  await o.settle(9, 11);
  assert.match(await text(o.page, '.h-setup'), /Finish setting up[\s\S]*Phone alerts, two more traps and NetShield are still off\./);
  // Settings › Upkeep says the same
  await o.page.evaluate(() => window.__aba.go('settings', { tab: 'upkeep' })); await o.settle(9, 11);
  assert.match(await text(o.page, '.s-tour'), /Finish setting up/);
  await o.page.evaluate(() => window.__aba.go('home')); await o.settle(9, 11);
  // the nudge opens the tour, still with the recommended choices ready; Escape closes it, still owed
  await o.page.locator('.h-setup .lnk').click(); await o.page.waitForSelector('#welcome:not([hidden])');
  await o.page.keyboard.press('Escape'); await tourGone(o);
  assert.equal(await o.page.locator('.h-setup').count(), 1, 'still owed');
  // going through it, all Next: the recommended extras are on, and the nudge is gone
  await o.page.locator('.h-setup .lnk').click(); await o.page.waitForSelector('#welcome:not([hidden])');
  for (let i = 0; i < 5; i++) await nextStep(o);
  await o.page.waitForFunction(() => /See it work/.test(document.querySelector('.wl-card').innerText));
  await o.page.locator('.wl-foot .btn.primary', { hasText: 'Finish' }).click(); await tourGone(o);
  const st = await o.page.evaluate(() => window.__abaDev.state());
  assert.equal(st.settings.clipboard.on && st.settings.miners.on && st.settings.netshield.on, true, 'clipper, miner and NetShield on');
  assert.equal(st.settings.phone.on, false, 'phone alerts stay optional');
  assert.equal(st.tourLeft.length, 0);
  await o.settle(9, 11);
  assert.equal(await o.page.locator('.h-setup').count(), 0);
  await o.page.evaluate(() => window.__aba.go('settings', { tab: 'upkeep' })); await o.settle(9, 11);
  assert.match(await text(o.page, '.s-tour'), /Welcome tour[\s\S]*Show it again/);
  // "Show it again": the tour as a tour, with live switches (nothing owed)
  await o.page.locator('.s-tour .btn').click(); await o.page.waitForSelector('#welcome:not([hidden])');
  assert.match(await text(o.page, '.wl-skip'), /Skip the tour/);
  await o.page.keyboard.press('Escape'); await tourGone(o);
  await o.done();
  // seen before but not finished: no tour by itself, the nudge only
  o = await open('home=protected&tour=clipboard,miners,netshield&welcomed=1');
  assert.equal(await tourShown(o), false);
  assert.match(await text(o.page, '.h-setup'), /Two more traps and NetShield are still off/);
  await o.done();
});

test('welcome tour: what Setup was told on its command line is not asked; old installs and catches', async () => {
  // /NTFYTOPIC, /CLIPPERS, /MINERS and /AUTOUPDATE given: only NetShield is asked
  let o = await open('home=protected&tour=netshield');
  assert.equal(await tourShown(o), true);
  assert.match(await text(o.page, '.wl-count'), /1 of 3/);
  await nextStep(o); assert.match(await text(o.page, '.wl-card'), /Block bad sites/);
  await nextStep(o); assert.match(await text(o.page, '.wl-card'), /See it work/);
  assert.deepEqual(await calls(o, ['Act', 'SetupLeft']), ['Act netshield-list malware', 'Act netshield-list ads', 'SetupLeft']);
  await o.done();
  // only the traps left, one of them: just that one
  o = await open('home=protected&tour=miners');
  await nextStep(o);
  assert.match(await text(o.page, '.wl-card'), /One more trap[\s\S]*Miner trap/);
  assert.doesNotMatch(await text(o.page, '.wl-card'), /Clipboard bait/);
  await o.done();
  // installed before the tour asked anything (the old Setup's questions): no tour, no nudge
  o = await open('home=protected');
  assert.equal(await tourShown(o), false); assert.equal(await o.page.locator('.h-setup').count(), 0);
  await o.done();
  // not over a catch (that comes first; the tour waits)
  o = await open('home=frozen&welcome=1&open=1');
  assert.equal(await o.page.evaluate(() => document.body.dataset.screen), 'caught'); assert.equal(await tourShown(o), false);
  assert.equal((await calls(o, ['WelcomeDone', 'SetupLeft'])).length, 0, 'still owed');
  await o.done();
  o = await open('home=protected&alert=test&welcome=1&open=1');
  assert.equal(await o.page.evaluate(() => document.body.dataset.screen), 'caught'); assert.equal(await tourShown(o), false);
  await o.page.locator('#rail button[data-nav=home]').click();
  await o.page.waitForSelector('#welcome:not([hidden])');
  await o.done();
  // every step fits the window at any size
  for (const [w, hgt] of [[1440, 900], [1100, 720]]) {
    o = await open('home=protected&welcome=1&nophone=1', { width: w, height: hgt });
    for (let i = 0; i < 6; i++) {
      const bad = await o.page.evaluate(() => { const r = document.querySelector('.wl-card').getBoundingClientRect(); const f = document.querySelector('.wl-foot').getBoundingClientRect(); return r.top < 0 || r.bottom > innerHeight || f.bottom > r.bottom + 1 || document.querySelector('.wl-card').scrollWidth > document.querySelector('.wl-card').clientWidth + 2; });
      assert.equal(bad, false, `step ${i + 1} at ${w}x${hgt}`);
      if (i < 5) await nextStep(o);
    }
    await o.done();
  }
});

test('welcome tour: a "Turn on" that fails stays owed; phone alerts set up elsewhere leave the nudge', async () => {
  // NetShield can't be turned on (the action fails): the tour goes on, says so, and Home still asks for it
  let o = await open('home=protected&welcome=1&fail=netshield-list');
  for (let i = 0; i < 3; i++) await nextStep(o); // welcome, phone (not now), traps (turned on)
  assert.match(await text(o.page, '.wl-card'), /Block bad sites/);
  await nextStep(o); // NetShield: fails
  await toast(o.page, /access is denied/);
  await nextStep(o); // updates -> the test
  assert.match(await text(o.page, '.wl-card'), /See it work/);
  assert.deepEqual(await calls(o, ['SetupLeft']), ['SetupLeft netshield'], 'only what failed is still owed');
  assert.deepEqual(await o.page.evaluate(() => window.__abaDev.state().tourLeft), ['netshield']);
  await o.page.locator('.wl-foot .btn.primary', { hasText: 'Finish' }).click(); await tourGone(o);
  await o.settle(9, 11);
  assert.match(await text(o.page, '.h-setup'), /Finish setting up[\s\S]*NetShield is still off\./);
  assert.doesNotMatch(await text(o.page, '.h-setup'), /traps|Phone/);
  await o.done();
  // skipped, then phone alerts set up in Settings: the nudge stops naming them
  o = await open('home=protected&tour=phone,netshield&welcomed=1');
  assert.match(await text(o.page, '.h-setup'), /Phone alerts and NetShield are still off/);
  await o.done();
  o = await open('home=protected&tour=phone&welcomed=1');
  await o.page.evaluate(() => { window.__abaDev.state().settings.phone = { on: true, via: 'ntfy', describe: 'ntfy (https://ntfy.sh/********ab)', minTier: 'warn', ntfy: { server: 'https://ntfy.sh', topic: '********ab', hasToken: false } }; });
  await o.page.evaluate(() => window.__aba.go('settings', { tab: 'phone' })); await o.settle(9, 11);
  await o.page.evaluate(() => window.__aba.go('home')); await o.settle(9, 11);
  assert.equal(await o.page.locator('.h-setup').count(), 0, 'nothing left to name');
  await o.done();
  // only updates left (they're on already): no tour, no nudge
  o = await open('home=protected&tour=updates');
  assert.equal(await tourShown(o), false); assert.equal(await o.page.locator('.h-setup').count(), 0);
  await o.done();
});

/* ---------------- hostile strings on the new screens ---------------- */
test('hostile strings on the new screens render as plain text', async () => {
  for (const [q, sel, must] of [
    ['screen=trusted', '#trusted', ['<img src=x onerror=alert(1)>', '<b>bold</b>', '<script>alert(2)</script>.exe', '<iframe src=javascript:alert(3)>.exe', '‹U+202E›', 'Unsigned']],
    ['screen=catalog', '#catalog', ['<img src=x onerror=alert(1)>', '<u>under</u>', '<svg onload=alert(4)>']],
    ['screen=settings', '#settings', []],
    ['screen=baits', '#baits', []],
  ]) {
    const o = await open('home=protected&hostile=1&' + q);
    if (q.includes('settings')) { await o.tab('traps'); assert.ok((await text(o.page, '#sp-traps')).includes('<b>evil</b>@example.com')); await o.tab('phone'); assert.ok((await text(o.page, '#sp-phone')).includes('ntfy (<img src=x onerror=alert(1)>)')); }
    if (q.includes('baits')) { await o.page.evaluate(() => window.__aba.screens.baits.select(window.__abaDev.state().baits.items[0].id)); await o.settle(9, 10); assert.ok((await text(o.page, '.b-detail')).includes('<img src=x onerror=alert(5)>')); }
    const t = await text(o.page, sel);
    for (const m of must) assert.ok(t.includes(m), 'shown as text: ' + m);
    const dom = await o.page.evaluate(() => ({
      injected: document.querySelectorAll('img, iframe, textarea, object, embed, form, a[href], base, meta[http-equiv], link:not([href="style.css"]), style, script:not([src]):not([type=importmap])').length,
      handlers: [...document.querySelectorAll('*')].filter(e => [...e.attributes].some(at => /^on/i.test(at.name) || /javascript:/i.test(at.value))).length,
      marked: [...document.querySelectorAll('.screen.on b, .screen.on u')].filter(e => ['bold', 'under', 'evil'].includes(e.textContent)).length,
    }));
    assert.deepEqual(dom, { injected: 0, handlers: 0, marked: 0 }, q);
    await o.done();
  }
});

/* ---------------- the rail ---------------- */
test('the rail has Trusted; every new screen has a name for every control', async () => {
  const o = await open('home=protected&screen=home');
  assert.deepEqual(await o.page.evaluate(() => [...document.querySelectorAll('#rail button')].map(b => b.textContent.trim())), ['Home', 'History', 'Baits', 'Trusted', 'Settings']);
  for (const s of ['trusted', 'catalog']) { await o.page.evaluate(n => window.__aba.go(n), s); await o.settle(9, 11); assert.deepEqual(await layout(o.page), [], s); }
  await o.done();
});

/* ---------------- Display: ABA in the taskbar (Windows) ---------------- */
test('display: ABA in the taskbar (on) and opening at sign-in (off), Windows only', async () => {
  const o = await open('home=protected&screen=settings');
  await o.tab('display');
  const icon = o.page.locator('.dp-icon .tog'), startup = o.page.locator('.dp-startup .tog');
  assert.equal(await icon.getAttribute('aria-checked'), 'true', 'the icon is on unless switched off');
  assert.equal(await startup.getAttribute('aria-checked'), 'false', 'the window at sign-in is off unless switched on');
  assert.match(await text(o.page, '.dp-icon'), /ABA in the taskbar/);
  assert.match(await text(o.page, '.dp-startup'), /administrator rights/);
  assert.equal(await icon.getAttribute('aria-label'), 'ABA’s icon in the taskbar');
  await icon.click(); await o.page.waitForFunction(() => document.querySelector('.dp-icon .tog').getAttribute('aria-checked') === 'false');
  await toast(o.page, /No icon in the taskbar/);
  await startup.click(); await o.page.waitForFunction(() => document.querySelector('.dp-startup .tog').getAttribute('aria-checked') === 'true');
  assert.deepEqual(await o.acts(), [['tray', '', 'off'], ['open-at-startup', '', 'on']]);
  assert.deepEqual(await layout(o.page), [], 'the Display panel still fits');
  await o.done();
  // macOS and Linux have no icon in the taskbar: no rows for it
  const m = await open('home=protected&screen=settings&os=darwin'); await m.tab('display');
  assert.equal(await m.page.locator('.dp-icon').count(), 0);
  assert.equal(await m.page.locator('.dp-tray').isVisible(), false);
  await m.done();
});
