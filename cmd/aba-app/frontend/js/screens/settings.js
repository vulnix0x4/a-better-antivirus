// Settings: everything `aba configure` and the CLI's switches do, one thing
// at a time, in tabs: Protection (the knob, your own response, learning
// mode, the safe test), Traps (each trap with its own test, canary tokens,
// Recent files, a bait wallet's key), NetShield, Undo (ransomware undo:
// its copies and settings), Phone alerts, Updates, Upkeep (the health
// check, letting go of everything, the tour, removing ABA), and Display
// (the app's theme, language and text size; on Windows also ABA's icon in
// the taskbar and its window as you sign in).
//
// Secrets typed here (phone tokens, the SMTP password) go only to Act
// 'phone-set', are never shown or put back, and the fields are cleared once
// sent. Stored secrets never come back from Go at all: "Show my topic" and a
// bait wallet's key are shown by the app in a window of its own.
import { h, $, fill, ago, dayTime, now } from '../dom.js';
import { tile, line, COLORS } from '../icons.js';
import { enter, knob, toggle, button, toast, spinner, confirmDialog, field, segmented, tick, said, words } from '../ui.js';
import { createShield } from './netshield.js';
import { ex, host } from '../os.js';
import { t, tx, goT, goN, num, LANGS, NATIVE, longDay, language } from '../i18n.js';
import { presetName, presetCard } from '../words.js';

const DOES = { alert: ['bell', COLORS.amber], freeze: ['snow', COLORS.ice], cut: ['netoff', COLORS.red], offline: ['pc', COLORS.red] };
// ntfy's own server: the default, and the example of a plain address.
const NTFY = 'https://ntfy.sh';
const VIA = { ntfy: 'ntfy', pushover: 'Pushover', discord: 'Discord', email: 'via.email' };
const viaName = v => VIA[v] ? (VIA[v].startsWith('via.') ? t(VIA[v]) : VIA[v]) : v;
// your own response: what each action looks like
const ACT = { freeze: ['snow', COLORS.ice], 'block-program': ['netoff', COLORS.red], kill: ['x', COLORS.red], isolate: ['pc', COLORS.red], 'disable-adapters': ['power', COLORS.amber] };
const TIERS = ['warn', 'critical'];
const TIER_PICK = () => [
  { id: 'info', label: t('tier.info'), icon: 'eye', color: COLORS.green, title: t('tier.infoTitle') },
  { id: 'warn', label: t('tier.warn'), icon: 'warn', color: COLORS.amber },
  { id: 'critical', label: t('tier.critical'), icon: 'virus', color: COLORS.red },
];
const CHANNELS = () => [
  { id: 'ntfy', label: 'ntfy', icon: 'bell', color: COLORS.green, sub: t('ch.ntfy') },
  { id: 'discord', label: 'Discord', icon: 'discord', color: COLORS.ice, sub: t('ch.discord') },
  { id: 'pushover', label: 'Pushover', icon: 'phone', color: COLORS.amber, sub: t('ch.pushover') },
  { id: 'email', label: t('via.emailCap'), icon: 'mail', color: COLORS.teal, sub: t('ch.email') },
];
const TABS = [['protection', 'shield'], ['traps', 'hook'], ['netshield', 'netshield'], ['undo', 'history'], ['phone', 'phone'], ['updates', 'update'], ['upkeep', 'wrench'], ['display', 'eye']];

// The page's own checks, for a quick answer (ABA checks everything again).
const isEmail = v => /^[^\s@<>()",;:]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/.test(v);
export const checks = {
  email: v => !v ? t('chk.email') : isEmail(v) ? '' : t('chk.notEmail'),
  server: v => !v ? '' : /^https?:\/\/[A-Za-z0-9.-]+(:\d{1,5})?\/?$/.test(v) ? '' : t('chk.server', { example: NTFY }),
  topic: v => !v ? t('chk.topic') : /^[A-Za-z0-9_-]{1,64}$/.test(v) ? (v.length < 12 ? t('chk.topicShort') : '') : t('chk.topicChars'),
  webhook: v => /^https:\/\/(discord\.com|discordapp\.com|ptb\.discord\.com|canary\.discord\.com)\/api\/webhooks\/\d+\/[A-Za-z0-9_-]+$/.test(v) ? '' : t('chk.webhook'),
  pushKey: v => /^[A-Za-z0-9]{30}$/.test(v) ? '' : t('chk.pushKey'),
  host: v => /^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$/.test(v) ? '' : t('chk.host'),
  port: v => /^\d{1,5}$/.test(v) && +v >= 1 && +v <= 65535 ? '' : t('chk.port'),
  plain: v => /[\r\n]/.test(v) ? t('chk.oneLine') : '',
  wallet: v => /^(bc1[a-z0-9]{20,90}|[13][A-HJ-NP-Za-km-z1-9]{25,34}|0x[0-9a-fA-F]{40}|T[A-HJ-NP-Za-km-z1-9]{33})$/.test(v) ? '' : t('chk.wallet'),
};

export function createSettings(app) {
  const el = $('#settings');
  let S = null, tab = 'protection';

  /* ---------------- the tabs ---------------- */
  const tabBtns = TABS.map(([id, icon]) => h('button', { type: 'button', role: 'tab', id: 'st-' + id, 'aria-controls': 'sp-' + id, data: { tab: id } }, tile(icon, COLORS.green, 't-sm'), h('span', t('tab.' + id))));
  const tabs = h('div.s-tabs', { role: 'tablist', 'aria-label': t('nav.settings') }, tabBtns);
  tabBtns.forEach(b => {
    b.addEventListener('click', () => show(b.dataset.tab, true));
    b.addEventListener('keydown', e => {
      const vis = tabBtns.filter(x => !x.hidden); const k = vis.indexOf(b);
      const n = { ArrowLeft: vis[(k - 1 + vis.length) % vis.length], ArrowRight: vis[(k + 1) % vis.length], Home: vis[0], End: vis[vis.length - 1] }[e.key];
      if (!n) return; e.preventDefault(); n.focus(); show(n.dataset.tab, true);
    });
  });
  const panes = {};
  for (const [id] of TABS) panes[id] = h('div.s-pane', { id: 'sp-' + id, role: 'tabpanel', 'aria-labelledby': 'st-' + id, data: { pane: id } });
  const title = h('h1', t('nav.settings'));
  el.append(enter(h('div.hd', title), 'left', .1), enter(tabs, 'left', .16), ...Object.values(panes));
  // The tabs sit after the heading, however long it is in this language; when they'd run out of
  // the window they lose their icons, then their padding (s-tabs.tight / .tighter).
  function fitTabs() {
    if (!title.offsetWidth) return;
    tabs.style.left = Math.max(330, 48 + title.offsetWidth + 28) + 'px';
    tabs.classList.remove('tight', 'tighter');
    const room = () => el.clientWidth - tabs.offsetLeft - 20 - tabs.offsetWidth;
    if (room() < 0) tabs.classList.add('tight');
    if (room() < 0) tabs.classList.add('tighter');
  }
  new ResizeObserver(fitTabs).observe(el);
  function show(id, replay) {
    if (!panes[id]) id = 'protection';
    const changed = id !== tab; tab = id;
    for (const b of tabBtns) { const on = b.dataset.tab === id; b.classList.toggle('on', on); b.setAttribute('aria-selected', on ? 'true' : 'false'); b.tabIndex = on ? 0 : -1; }
    for (const [k, p] of Object.entries(panes)) { p.hidden = k !== id; p.inert = k !== id; }
    if (changed && replay) app.replay('settings');
    if (id === 'upkeep' && !doc.ran && S) runDoctor(false);
    fitTabs();
  }

  /* ================ Protection ================ */
  const k = knob({ big: true, onChange: id => app.setPreset(id) });
  const opts = h('div.lv-opts'), lvNote = h('p.lv-note');
  const level = enter(h('div.panel.s-level', h('div.ph', h('h3', t('prot.when'))), h('div.lv', h('div.lv-knob', k.el), opts), lvNote), 'up', .2);

  // your own response, per kind of catch
  let want = null; // {warn:[], critical:[]} being edited
  const custRows = h('div.cu-rows'), custSum = h('p.cu-sum');
  const useBtn = button(t('prot.use'), { icon: 'check', cls: 'primary sm', onClick: saveResponses });
  const resetBtn = button(t('prot.undo'), { cls: 'sm ghost', onClick: async () => { want = null; drawCustom(); } });
  const custom = enter(h('div.panel.s-custom', h('div.ph', h('h3', t('prot.own')), h('span.hint', t('prot.ownHint'))), custRows, h('div.cu-foot', custSum, resetBtn, useBtn)), 'up', .3);
  function drawCustom() {
    const st = S; const cur = st.responses; const w = want || { warn: [...cur.warn], critical: [...cur.critical] };
    const acts = st.actions.map(a => a.id).filter(id => ACT[id]);
    fill(custRows, TIERS.map(tr => h('div.cu-row', h('div.cu-l', h('b', t('tierName.' + tr)), h('span', t('tierSub.' + tr))),
      h('div.cu-acts', { role: 'group', 'aria-label': t('tierName.' + tr) }, acts.map(id => {
        const [ic, c] = ACT[id]; const on = w[tr].includes(id); const says = (st.actions.find(a => a.id === id) || {}).says || '';
        return h('button.cu-a', { type: 'button', 'aria-pressed': on ? 'true' : 'false', class: on ? 'on' : '', title: goT(says), data: { act: id, tier: tr },
          on: { click: () => { want = { warn: [...w.warn], critical: [...w.critical] }; const l = want[tr]; const i = l.indexOf(id); if (i >= 0) l.splice(i, 1); else l.push(id); want[tr] = acts.filter(a => l.includes(a)); drawCustom(); } } },
        tile(ic, c, 't-sm'), h('span', t('act.' + id)));
      })))));
    const said_ = l => l.length ? l.map(id => ACT[id] ? t('actLower.' + id) : id).join(t('prot.sep')) : t('prot.onlyTell');
    const changed = JSON.stringify(w.warn) !== JSON.stringify(cur.warn) || JSON.stringify(w.critical) !== JSON.stringify(cur.critical);
    fill(custSum, ...tx('prot.sum', { warn: h('b', t('prot.sumWarn')), warnDoes: said_(w.warn), critical: h('b', t('prot.sumCritical')), criticalDoes: said_(w.critical) }));
    useBtn.disabled = !changed && st.preset === 'custom'; resetBtn.hidden = !changed;
  }
  async function saveResponses() {
    const w = want || { warn: S.responses.warn, critical: S.responses.critical };
    const r = await app.bridge.act('responses', '', JSON.stringify({ warn: w.warn, critical: w.critical }));
    if (said(r, t('prot.ownSet'), t('prot.cantSet'))) { want = null; await app.reload('settings'); }
  }

  // learning mode
  const learn = enter(h('div.panel.s-learn'), 'right', .3);
  let learnDays = 7;
  function drawLearn() {
    const st = S;
    learn.classList.toggle('small', !st.learningMatters);
    if (!st.learningMatters) {
      fill(learn, h('div.ph', h('h3', t('learn.title'))), h('div.ln-off', tile('eye', COLORS.dim, 't-lg'), h('p', t('learn.notMatters'))));
      return;
    }
    const until = st.learning && st.learningUntil ? new Date(st.learningUntil) : null;
    const left = until ? Math.max(0, (until - now()) / 86400000) : 0;
    const days = h('b.ln-n', { 'aria-live': 'polite' }, String(learnDays));
    const step = d => () => { learnDays = Math.max(1, Math.min(30, learnDays + d)); days.textContent = String(learnDays); minus.disabled = learnDays <= 1; plus.disabled = learnDays >= 30; };
    const minus = h('button.ln-s', { type: 'button', 'aria-label': t('learn.fewer'), on: { click: step(-1) } }, line('min'));
    const plus = h('button.ln-s', { type: 'button', 'aria-label': t('learn.more'), on: { click: step(1) } }, line('plus'));
    minus.disabled = learnDays <= 1; plus.disabled = learnDays >= 30;
    fill(learn,
      h('div.ph', h('h3', t('learn.title')), h('span.state', { data: { on: st.learning ? '1' : '0' } }, st.learning ? t('ui.on') : t('ui.off'))),
      h('div.ln-top', ring(st.learning ? Math.min(1, left / 30) : 0, st.learning ? String(Math.ceil(left)) : '0', t(st.learning ? 'learn.daysLeft' : 'learn.days', { n: st.learning ? Math.ceil(left) : 0 })),
        h('p', st.learning ? (until ? t('learn.onUntil', { until: dayTime(until.toISOString()) }) : t('learn.on')) : t('learn.offText'))),
      h('div.ln-set', h('span', st.learning ? t('learn.fromToday') : t('learn.learnFor')), h('div.ln-step', minus, days, plus), h('span', t('learn.daysUnit', { n: learnDays })),
        button(st.learning ? t('learn.set') : t('learn.start'), { cls: 'sm', onClick: () => setLearn(learnDays) }),
        st.learning ? button(t('learn.end'), { cls: 'sm ghost', onClick: () => setLearn(0) }) : null),
      h('button.lnk.ln-go', { type: 'button', on: { click: () => app.go('trusted') } }, t('learn.noticed'), line('chev')));
  }
  async function setLearn(n) {
    const r = await app.bridge.act('learn-days', '', String(n));
    if (said(r, n ? t('learn.onFor', { n }) : t('learn.offToast'), t('learn.cantChange'))) app.reload('settings');
  }

  const play = h('button.play', { type: 'button', 'aria-label': t('test.run'), on: { click: () => app.runTest() } }, line('play'));
  const test = enter(h('div.panel.s-test', tile('snow', COLORS.ice, 't-xl', { live: true }), h('div', h('b', t('test.run')), h('p', t('prot.testText'))), play), 'up', .4);
  panes.protection.append(level, custom, learn, test);

  /* ================ Traps ================ */
  const traps = enter(h('div.s-traps'), 'up', .2);
  const canary = enter(h('div.panel.s-canary'), 'up', .3), recent = enter(h('div.panel.s-recent'), 'up', .36), wkey = enter(h('div.panel.s-wkey'), 'up', .42);
  panes.traps.append(traps, canary, recent, wkey);
  const sw = (kind, name) => async on => {
    const r = await app.bridge.act(kind, '', on ? 'on' : 'off');
    toast(words(r, t(on ? 'sw.on' : 'sw.off', { name }), t('sw.cant', { name })), r.ok ? 'ok' : 'bad');
    app.reload('settings'); return r.ok;
  };
  const trapTest = { clipboard: null, miners: null };
  function trapCard(icon, color, on, name, text, kind, testBtn) {
    return h('div.panel.trap', { class: on ? '' : 'off', data: { trap: kind } }, tile(icon, color, 't-lg', { live: true }), toggle(on, name, sw(kind, name)), h('b', name), h('p', text), testBtn ? h('div.tr-foot', testBtn) : null);
  }
  // A trap's own test: it says how it went right on the card.
  function trapTestButton(kind, label, warnText) {
    const out = h('span.tr-res', { role: 'status' });
    const b = button(label, { icon: 'play', cls: 'sm ghost', onClick: async () => {
      fill(out, spinner(), h('span', warnText)); out.dataset.s = 'run';
      const r = await app.bridge.act(kind);
      // (the CLI tells the whole story, step by step: the card says how it ended, the rest is on hover)
      const msg = r.message || (r.ok ? '' : t('test.didntFinish'));
      out.dataset.s = r.ok ? 'ok' : 'bad'; out.title = msg;
      fill(out, line(r.ok ? 'check' : 'warn'), h('span', r.ok ? t('trap.caughtIt') : words(r, '', t('test.didntFinish'))));
      app.reload('settings', true);
    } });
    return h('div.tr-t', b, out);
  }
  trapTest.clipboard = trapTestButton('clipboard-test', t('trap.test'), t('trap.clipTesting'));
  trapTest.miners = trapTestButton('miners-test', t('trap.test'), t('trap.minerTesting'));
  const instantTest = h('div.tr-t', button(t('test.run'), { icon: 'play', cls: 'sm ghost', onClick: () => app.runTest() }));

  // canary tokens
  const canaryEmail = field(t('canary.email'), { placeholder: 'you@example.com', kind: 'email', max: 254, check: checks.email, onEnter: () => makeCanary() });
  async function makeCanary() {
    if (!canaryEmail.ok()) return;
    const email = canaryEmail.value;
    await confirmDialog(t('canary.ask'), [t('canary.ask1'), t('canary.ask2')], { yes: t('canary.yes'), icon: 'bird', color: COLORS.amber,
      doIt: async () => { const r = await app.bridge.act('canary-on', '', JSON.stringify({ email })); if (r.ok) { canaryEmail.clear(); toast(words(r, t('canary.made'), ''), 'ok'); app.reload('settings'); } return r; } });
  }
  function drawCanary() {
    const c = S.canary;
    fill(canary, h('div.ph', h('h3', t('canary.title')), h('span.state', { data: { on: c.on ? '1' : '0' } }, c.on ? t('ui.on') : t('ui.off'))),
      h('div.cn-top', tile('bird', COLORS.amber, 't-lg', { live: true }), h('p', t('canary.text'))),
      c.on ? [h('ul.cn-list', c.tokens.map(x => h('li', line(x.kind === 'web' ? 'globe' : 'cloud'), h('span', t('canary.kind.' + (x.kind === 'web' ? 'web' : 'aws')))))),
        h('p.fine', ...tx('canary.reports', { email: h('b.sel', c.email || t('canary.you')) }))]
        : [canaryEmail.el, h('div.cn-btns', button(t('canary.make'), { icon: 'bird', cls: 'sm', onClick: makeCanary }))]);
  }
  function drawRecent() {
    fill(recent, tile('eye', COLORS.teal, 't-lg', { live: true }), toggle(S.cleanRecent, t('recent.title'), sw('recent', t('recent.name'))),
      h('b', t('recent.title')), h('p', t('recent.text', { where: ex.recent() })));
  }
  const keyField = field(t('wkey.field'), { placeholder: 'bc1q… / 0x… / T…', mono: true, max: 100, check: checks.wallet, onEnter: () => showKey() });
  async function showKey() {
    if (!keyField.ok()) return;
    const r = await app.bridge.act('clipboard-key', keyField.value);
    if (r.ok) toast(t('wkey.shown'), 'info');
    else keyField.error(words(r, '', t('wkey.cant')));
  }
  fill(wkey, h('div.ph', h('h3', t('wkey.title'))), h('div.wk-top', tile('key', COLORS.amber, 't-lg', { live: true }), h('p', t('wkey.text'))),
    keyField.el, h('div.wk-btns', button(t('wkey.show'), { icon: 'lock', cls: 'sm', onClick: showKey })), h('p.fine', t('wkey.fine')));

  /* ================ NetShield (netshield.js) ================ */
  const shield = createShield(app, panes.netshield);

  /* ================ Ransomware undo ================ */
  const undoHero = enter(h('div.panel.s-undo'), 'up', .2), undoHow = enter(h('div.panel.s-udhow'), 'right', .3);
  panes.undo.append(undoHero, undoHow);
  const mac = () => host.os === 'darwin';
  function drawUndoHow() {
    fill(undoHow, h('div.ph', h('h3', t('ud.how'))), h('ul.ud-list',
      [['history', COLORS.ice, 'ud.h1', 'ud.h1Text'], ['shield', COLORS.green, 'ud.h2', 'ud.h2Text'],
        ['lock', COLORS.green, 'ud.h3', 'ud.h3Text'], ['warn', COLORS.amber, 'ud.h4', 'ud.h4Text']]
        .map(([ic, c, b, p]) => h('li', tile(ic, c, 't-lg', { live: true }), h('div', h('b', t(b)), h('p', t(p)))))));
  }
  const pct = n => t('ud.pct', { n });
  const EVERY = [2, 4, 8, 24].map(n => ({ id: String(n), label: n === 24 ? t('ud.daily') : t('ud.hours', { n }) }));
  const KEEP = [1, 3, 7].map(n => ({ id: String(n), label: t('ud.days', { n }) }));
  // (Windows only: a Mac has no cap of ABA's. A cap chosen before 2026-12-01, 10% or more, is kept but no longer
  // offered: it shows as one more choice, ticked, "10% (your earlier choice)", until another is picked.)
  const CAPS = [2, 3, 5];
  const undoSet = (kind, key) => async v => {
    const r = await app.bridge.act(kind, '', v);
    if (!said(r, t(key), t('ns.cantChangeIt'))) drawUndo(); else app.reload('settings', true);
  };
  const uEvery = segmented(t('ud.every'), EVERY, '4', undoSet('undo-every', 'ud.chEvery'), { cls: 'sm' });
  const uKeep = segmented(t('ud.keep'), KEEP, '3', undoSet('undo-keep', 'ud.chKeep'), { cls: 'sm' });
  const capSeg = earlier => segmented(t('ud.cap'),
    [...CAPS, ...(earlier ? [earlier] : [])].map(n => ({ id: String(n), label: n === earlier ? t('ud.pctEarlier', { n }) : pct(n) })), '3',
    v => { if (v !== String(S.undo.capPercent)) undoSet('undo-cap', 'ud.chCap')(v); }, { cls: 'sm' });
  let capEarlier = 0, uCap = capSeg(0);
  let undoBusy = false;
  // (one decimal for GB, as `aba undo status` writes it)
  const size = n => n >= 1 << 30 ? t('size.GB', { v: num(n / (1 << 30), 1, 1) }) : n >= 1 << 20 ? t('size.MB', { v: num(Math.round(n / (1 << 20))) }) : t('size.KB', { v: num(Math.max(0, Math.round(n / 1024))) });
  // What ABA's service wrote about it (English): a sentence, as one.
  const sentence = w => goN(w.replace(/^./, c => c.toUpperCase()).replace(/([^.])$/, '$1.'));
  async function undoSwitch(on) {
    if (on) {
      undoBusy = true; drawUndo();
      const r = await app.bridge.act('undo', '', 'on');
      undoBusy = false; said(r, t('ud.onTaken'), t('ud.cantOn')); app.reload('settings'); return r.ok;
    }
    const r = await confirmDialog(t('ud.offQ'), [t('ud.off1'), t('ud.off2')], { yes: t('ud.offYes'), icon: 'history', color: COLORS.amber,
      doIt: async () => { const r2 = await app.bridge.act('undo', '', 'off'); if (r2.ok) toast(words(r2, t('ud.isOff'), '') || t('ud.isOff'), 'ok'); return r2; } });
    app.reload('settings'); return !!r;
  }
  async function undoNow() {
    undoBusy = true; drawUndo();
    const r = await app.bridge.act('undo-now');
    undoBusy = false; said(r, t('ud.taken'), t('ud.cantTake')); app.reload('settings');
  }
  function drawUndo() {
    const u = S.undo;
    const disk = (u.disks || [])[0];
    const n = u.on ? u.copies : 0;
    let line1 = u.copies > 0 ? t('ud.offLeft', { n: u.copies }) : t('ud.offTurnOn');
    if (u.on && u.copies === 0) line1 = t('ud.firstBeing');
    else if (u.on) line1 = [u.copies > 1 ? t('ud.newestOldest', { newest: dayTime(u.newest), oldest: dayTime(u.oldest) }) : t('ud.newest', { newest: dayTime(u.newest) }),
      u.held ? ' ' + t('ud.held', { n: u.held }) : ''];
    let line2 = '';
    if (disk && disk.total) line2 = disk.known ? (disk.max > 0 ? t('ud.diskAll', { used: size(disk.used), max: size(disk.max), free: size(disk.free), total: size(disk.total) })
      : t('ud.diskAllNoMax', { used: size(disk.used), free: size(disk.free), total: size(disk.total) })) : t('ud.diskFree', { free: size(disk.free), total: size(disk.total) });
    uEvery.set(String(u.everyHours)); uKeep.set(String(u.keepDays));
    const earlier = CAPS.includes(u.capPercent) ? 0 : u.capPercent;
    if (earlier !== capEarlier) { capEarlier = earlier; uCap = capSeg(earlier); }
    uCap.set(String(u.capPercent));
    fill(undoHero,
      h('div.ud-top2', tile('history', u.on ? COLORS.ice : COLORS.dim, 't-xl', { live: true }), h('div', h('h3', t('ud.title')),
        h('b.ud-big', u.on ? String(n) : t('ud.off')), h('span.state', { data: { on: u.on && !u.problem ? '1' : '0' } }, !u.on ? t('ud.off') : u.problem ? t('ud.needsLook') : t('ud.copies', { n })))),
      h('p.ud-line', line1), line2 ? h('p.ud-disk', line2) : null,
      u.on && u.notes ? u.notes.map(x => h('p.ud-disk', sentence(x))) : null,
      u.on && u.problem ? h('p.sp-problem', { role: 'alert' }, sentence(u.problem)) : u.on && u.warn ? h('p.sp-problem', sentence(u.warn)) : null,
      u.on ? h('div.ud-sets', h('div.ud-set', h('h4', t('ud.every')), uEvery.el),
        mac() ? h('div.ud-set', h('h4', t('ud.keep')), h('p.fine', t('ud.macKeep'))) : h('div.ud-set', h('h4', t('ud.keep')), uKeep.el),
        mac() ? null : h('div.ud-set', h('h4', t('ud.cap')), uCap.el)) : null,
      undoBusy ? h('div.ud-prog', spinner(), h('span', t('ud.taking'))) : u.on ? h('div.ud-acts', button(t('ud.takeNow'), { icon: 'history', cls: 'sm', onClick: undoNow })) : null,
      h('div.ud-auto', toggle(u.on, t('ud.title'), undoSwitch), h('div', h('b', t('ud.keepMine')), h('p', u.on ? (mac() ? t('ud.saysMac') : t('ud.saysWin', { h: u.everyHours, d: u.keepDays, cap: pct(u.capPercent) }))
        : t('ud.usesSpace')))));
  }
  drawUndoHow();

  /* ================ Phone alerts ================ */
  let via = '';
  const f = {
    server: field(t('pf.server'), { placeholder: NTFY, value: NTFY, max: 200, check: checks.server }),
    topic: field(t('pf.topic'), { placeholder: 'aba-' + 'k3m9…', mono: true, max: 64, check: checks.topic, hint: t('pf.topicHint') }),
    token: field(t('pf.token'), { secret: true, max: 200, placeholder: '' }),
    webhook: field(t('pf.webhook'), { secret: true, max: 300, placeholder: t('pf.webhookPh'), hint: t('pf.webhookHint') }),
    appToken: field(t('pf.appToken'), { secret: true, max: 30 }),
    userKey: field(t('pf.userKey'), { secret: true, max: 30 }),
    host: field(t('pf.host'), { placeholder: 'smtp.gmail.com', max: 253, check: checks.host }),
    port: field(t('pf.port'), { value: '587', kind: 'number', max: 5, check: checks.port }),
    user: field(t('pf.user'), { placeholder: 'you@example.com', max: 254, check: checks.plain }),
    pass: field(t('pf.pass'), { secret: true, max: 200 }),
    from: field(t('pf.from'), { placeholder: t('pf.fromPh'), kind: 'email', max: 254, check: v => v ? checks.email(v) : '' }),
    to: field(t('pf.to'), { placeholder: 'you@example.com', kind: 'email', max: 254, check: checks.email }),
  };
  const SECRET = ['token', 'webhook', 'appToken', 'userKey', 'pass'];
  for (const k2 of SECRET) f[k2].input.dataset.secret = '1';
  const tls = segmented(t('pf.security'), [{ id: 'starttls', label: 'STARTTLS (587)' }, { id: 'tls', label: t('pf.tls') }], 'starttls', v => { if (!f.port.dirty) f.port.value = v === 'tls' ? '465' : '587'; }, { cls: 'sm' });
  const chan = segmented(t('pf.how'), CHANNELS().map(c => ({ ...c })), '', v => { via = v; drawForm(); preview(); }, { cls: 'chan' });
  for (const b of chan.buttons) { const c = CHANNELS().find(x => x.id === b.dataset.v); b.querySelector(':scope > span:not(.tile)').append(h('small', c.sub)); b.querySelector('.tile').classList.replace('t-sm', 't-lg'); }
  const tier = segmented(t('pf.which'), TIER_PICK(), 'warn', async v => {
    if (!S || !S.phone.on || v === S.phone.minTier) return;
    const r = await app.bridge.act('phone-tier', '', v);
    if (!said(r, t('pf.tierChanged'), t('ns.cantChangeIt'))) tier.set(S.phone.minTier); else app.reload('settings', true);
  }, { cls: 'tier' });
  const formBox = h('div.pf-form'), pfStatus = h('div.pf-status', { role: 'status' });
  const saveBtn = button(t('pf.save'), { icon: 'bell', cls: 'primary sm', onClick: savePhone });
  const offBtn = button(t('pf.off'), { cls: 'sm ghost', onClick: phoneOff });
  const weeklyBox = h('div.pf-weekly');
  const pform = enter(h('div.panel.s-pform', h('div.ph', h('h3', t('pf.how')), h('span.hint', t('pf.pickOne'))), chan.el, formBox,
    h('div.pf-tier', h('h4', t('pf.which')), tier.el), weeklyBox, language() === 'en' ? null : h('p.fine.pf-en', t('pf.english')), h('div.pf-foot', pfStatus, offBtn, saveBtn)), 'up', .2);
  const phonePanel = enter(h('div.panel.s-phone'), 'right', .3);
  panes.phone.append(pform, phonePanel);
  const row = (...kids) => h('div.pf-row', kids);
  function drawForm() {
    const ph = S ? S.phone : { on: false };
    const same = ph.on && ph.via === via;
    const keep = w => same ? t('pf.keepSuffix', { text: w }) : w;
    f.token.input.placeholder = same && ph.ntfy && ph.ntfy.hasToken ? t('pf.leaveKeep') : t('pf.leaveNone');
    f.webhook.input.placeholder = same ? t('pf.leaveKeep') : t('pf.webhookPh');
    f.appToken.input.placeholder = f.userKey.input.placeholder = same ? t('pf.leaveKeep') : t('chk.pushKey').replace(/\.$/, '');
    f.pass.input.placeholder = same && ph.email && ph.email.hasPassword ? t('pf.leaveKeep') : '';
    f.topic.input.placeholder = same ? t('pf.leaveTopic') : 'aba-…';
    const kids = {
      ntfy: [row(f.server.el, f.topic.el), row(f.token.el), same ? h('p.pf-note', line('lock'), ...tx('pf.topicHidden', { show: h('button.lnk', { type: 'button', on: { click: reveal } }, t('pf.showTopic')) })) : null],
      discord: [row(f.webhook.el), h('p.pf-note', line('lock'), keep(t('pf.webhookSecret')))],
      pushover: [row(f.appToken.el, f.userKey.el), h('p.pf-note', line('lock'), keep(t('pf.pushoverNote')))],
      email: [row(f.host.el, f.port.el, h('div.fl', h('span.fl-l', t('pf.security')), tls.el)), row(f.user.el, f.pass.el), row(f.from.el, f.to.el)],
    }[via] || [h('div.pf-pick', line('chev'), t('pf.pickFour'))];
    fill(formBox, kids);
    saveBtn.disabled = !via;
  }
  async function reveal() {
    const r = await app.bridge.act('phone-reveal');
    toast(r.ok ? t('pf.topicShown') : words(r, '', t('pf.cantShow')), r.ok ? 'info' : 'bad');
  }
  function phoneJSON() {
    const ph = S.phone, same = ph.on && ph.via === via;
    const out = { kind: via, minTier: tier.value || 'warn' };
    const need = (fl, w) => { if (fl.value || same) return true; return fl.error(w); };
    if (via === 'ntfy') {
      if (!f.server.ok()) return null;
      if (f.topic.value || !same) { if (!f.topic.ok()) return null; }
      out.ntfy = { server: f.server.value || NTFY, topic: f.topic.value, token: f.token.value };
    } else if (via === 'discord') {
      if (!need(f.webhook, t('pf.pasteWebhook'))) return null;
      if (f.webhook.value && !f.webhook.error(checks.webhook(f.webhook.value))) return null;
      out.discord = { webhookUrl: f.webhook.value };
    } else if (via === 'pushover') {
      if (!need(f.appToken, t('pf.pasteToken')) || !need(f.userKey, t('pf.pasteKey'))) return null;
      if (f.appToken.value && !f.appToken.error(checks.pushKey(f.appToken.value))) return null;
      if (f.userKey.value && !f.userKey.error(checks.pushKey(f.userKey.value))) return null;
      out.pushover = { appToken: f.appToken.value, userKey: f.userKey.value };
    } else if (via === 'email') {
      for (const fl of [f.host, f.port, f.user, f.from, f.to]) if (!fl.ok()) return null;
      out.email = { host: f.host.value, port: +f.port.value, implicitTls: tls.value === 'tls', username: f.user.value, password: f.pass.value, from: f.from.value, to: f.to.value };
    } else return null;
    return out;
  }
  function clearSecrets() { for (const k2 of SECRET) f[k2].clear(); }
  async function savePhone() {
    const j = phoneJSON(); if (!j) return;
    status('run', t('pf.saving'));
    const r = await app.bridge.act('phone-set', '', JSON.stringify(j));
    clearSecrets(); f.topic.clear(); // sent (or refused): never kept in the page (the topic is stored masked: "Show my topic")
    if (!r.ok) { status('bad', words(r, '', t('pf.cantSave'))); return; }
    const d = r.details || {};
    if (d.testError) status('warn', words({ ok: false, message: r.message || d.testError }, '', t('pf.savedNoTest')));
    else status('ok', d.tested ? t('pf.savedTest') : words(r, t('pf.saved'), ''));
    for (const k2 of ['host', 'port', 'user', 'from', 'to']) f[k2].value = f[k2].value; // (no longer "typed over")
    app.reload('settings', true);
  }
  async function phoneOff() {
    await confirmDialog(t('pf.offQ'), t('pf.offText'), { yes: t('pf.offYes'), icon: 'bell', color: COLORS.amber,
      doIt: async () => { const r = await app.bridge.act('phone-off'); if (r.ok) { status('', ''); toast(words(r, t('pf.offDone'), ''), 'ok'); app.reload('settings', true); } return r; } });
  }
  function status(s, w) {
    pfStatus.dataset.s = s; const text = Array.isArray(w) ? w.map(x => typeof x === 'string' ? x : x.textContent).join('') : w || '';
    pfStatus.title = text; fill(pfStatus, s === 'run' ? spinner() : s ? line(s === 'ok' ? 'check' : 'warn') : null, w && (!Array.isArray(w) || w.length) ? h('span', w) : null);
  }
  // the phone on the right shows what an alert will look like
  function preview() {
    const ph = S.phone; const on = ph.on; const v = via || ph.via || 'ntfy';
    const app_ = { ntfy: ['ntfy', 'bell'], discord: ['Discord', 'discord'], pushover: ['Pushover', 'phone'], email: [t('pf.mail'), 'mail'] }[v] || ['ntfy', 'bell'];
    const tierWords = ph.minTier ? t('pf.tierWords.' + ph.minTier) : '';
    const fri = longDay(new Date(2026, 10, 27));
    fill(phonePanel,
      h('div.ph', h('h3', t('tab.phone')), h('span.state', { data: { on: on ? '1' : '0' } }, on ? t('pf.onBy', { via: viaName(ph.via) }) : t('pf.notSetUp'))),
      h('div.phone', { class: on ? '' : 'off', 'aria-hidden': 'true' }, h('div.ph-notch'), h('div.ph-time', '14:02'), h('div.ph-date', fri.charAt(0).toUpperCase() + fri.slice(1)),
        h('div.push', { data: { via: v } }, tile(app_[1], v === 'discord' ? COLORS.ice : COLORS.green, 't-sm'), h('div', h('em', t('pf.pushNow', { app: app_[0].toUpperCase() })), h('b', t('push.froze')), h('p', t('push.frozeText', { name: 'NitroGen-Free.exe', bait: t('pf.discordBait') })))),
        on ? h('div.push.p2', { data: { via: v } }, tile(app_[1], v === 'discord' ? COLORS.ice : COLORS.green, 't-sm'), h('div', h('em', t('pf.push2min', { app: app_[0].toUpperCase() })), h('b', t('push.test')), h('p', t('push.testText')))) : null),
      on && ph.problem ? h('p.sp-problem', { role: 'alert' }, ...tx('pf.notSent', { why: goN(ph.problem.replace(/^alerts aren.t sent: /, '').replace(/([^.])$/, '$1.')) })) : null,
      h('div.sp-foot', h('div', h('b', on ? (ph.describe || viaName(ph.via)) : t('pf.nothingSent')), on ? h('span', tierWords) : h('span', t('pf.pickLeft'))),
        on ? button(t('pf.sendTest'), { icon: 'bell', cls: 'sm', onClick: async () => { const r = await app.bridge.act('phone-test'); toast(words(r, t('pf.sent'), t('pf.cantSend')), r.ok ? 'ok' : 'bad'); } }) : null));
    fill(weeklyBox, weeklyRow(ph));
    if (on && ph.weekly) $('.phone', phonePanel).append(h('div.push.p3', { data: { via: v } }, tile(app_[1], v === 'discord' ? COLORS.ice : COLORS.green, 't-sm'),
      h('div', h('em', t('pf.pushSunday', { app: app_[0].toUpperCase() })), h('b', t('push.weekly')), h('p', t('push.weeklyText')))));
  }
  // The weekly summary (Act weekly-summary): off unless switched on, and only with phone alerts.
  function weeklyRow(ph) {
    const s2 = toggle(!!(ph.on && ph.weekly), t('weekly.label'), ph.on ? async v => {
      const r = await app.bridge.act('weekly-summary', '', v ? 'on' : 'off');
      if (!said(r, v ? t('weekly.on') : t('weekly.off'), t('ns.cantChangeIt'))) return false;
      app.reload('settings', true); return true;
    } : null);
    return h('div.sp-weekly', { class: ph.on ? '' : 'off' }, tile('pulse', COLORS.teal, 't-sm'),
      h('div', h('b', t('weekly.title')), h('span', ph.on ? t('weekly.text') : t('weekly.first'))), s2);
  }

  /* ================ Updates ================ */
  let updBusy = false, progress = [];
  const updHero = enter(h('div.panel.s-uhero'), 'up', .2), updHow = enter(h('div.panel.s-uhow'), 'right', .3);
  panes.updates.append(updHero, updHow);
  fill(updHow, h('div.ph', h('h3', t('upd.how'))), h('ul.uh-list',
    [['lock', COLORS.green, 'signed'], ['hook', COLORS.green, 'stay'], ['pulse', COLORS.ice, 'pause'], ['update', COLORS.teal, 'looks']]
      .map(([ic, c, k2]) => h('li', tile(ic, c, 't-lg', { live: true }), h('div', h('b', t('upd.' + k2)), h('p', t('upd.' + k2 + 'Text')))))));
  const STEPS = ['check', 'download', 'verify', 'install', 'restart'];
  function drawUpdates() {
    const u = S.update;
    const verWord = !u.updatable ? t('upd.testBuild') : u.available ? t('upd.ready', { v: u.latest }) : t('upd.newest');
    const stepAt = !updBusy ? (u.available ? 0 : -1) : Math.min(4, progress.length + 1);
    fill(updHero,
      h('div.uh-top', tile('update', COLORS.green, 't-xl', { live: true }), h('div', h('h3', t('upd.runs')), h('b.uh-ver', u.version), h('span.state', { data: { on: u.available ? '0' : '1' } }, verWord))),
      h('p.uh-line', !u.updatable ? t('upd.testBuildText', { v: u.version }) : u.available ? t('upd.out', { v: u.latest })
        : u.lastResult ? [t(u.lastCheck ? 'upd.checkedResult' : 'upd.notYetResult', { ago: u.lastCheck ? ago(u.lastCheck) : '' }), ' ', goN(u.lastResult + (/[.!?]$/.test(u.lastResult) ? '' : '.'))] : t(u.lastCheck ? 'upd.checked' : 'upd.notYet', { ago: u.lastCheck ? ago(u.lastCheck) : '' })),
      u.updatable ? h('ol.uh-track', { data: { busy: updBusy ? '1' : '0' } }, STEPS.map((k2, i) => h('li', { class: i < stepAt ? 'done' : i === stepAt && updBusy ? 'now' : '' }, h('i'), h('span', t('upd.step.' + k2))))) : null,
      updBusy ? h('div.s-prog', { role: 'status' }, spinner(), h('span', progress.length ? goN(progress[progress.length - 1]) : t('upd.working')))
        : u.updatable ? h('div.s-ubtns', button(t('upd.check'), { icon: 'refresh', cls: 'sm', onClick: check }), u.available ? button(t('upd.install', { v: u.latest }), { icon: 'save', cls: 'sm ice', onClick: install }) : null) : null,
      u.updatable ? h('div.uh-auto', toggle(u.auto, t('upd.autoLabel'), sw('auto-update', t('upd.autoName'))), h('div', h('b', t('upd.autoTitle')), h('p', u.auto ? t('upd.autoOn') : t('upd.autoOff')))) : null,
      u.updatable ? h('div.uh-auto.uh-beta', toggle(!!u.beta, t('upd.beta'), setChannel), h('div', h('b', t('upd.beta')), h('p', u.beta ? t('upd.betaOn') : t('upd.betaOff')))) : null);
  }
  async function setChannel(on) {
    const r = await app.bridge.act('update-channel', '', on ? 'beta' : 'stable');
    toast(words(r, on ? t('upd.betaToast') : t('upd.releasesToast'), t('upd.cantChannel')), r.ok ? 'ok' : 'bad');
    app.reload('settings'); return r.ok;
  }
  async function check() {
    const r = await app.bridge.act('update-check');
    toast(words(r, t('upd.checkedToast'), t('upd.cantCheck')), r.ok ? 'ok' : 'bad'); app.reload('settings');
  }
  async function install() {
    updBusy = true; progress = []; drawUpdates();
    const stop = app.watchProgress(evs => { progress = evs.filter(e => e.event === 'step').map(e => e.text); if (S) drawUpdates(); });
    const r = await app.bridge.act('update');
    stop(); updBusy = false; progress = [];
    toast(words(r, t('upd.updated'), t('upd.didntFinish')), r.ok ? 'ok' : 'bad'); app.reload('settings');
  }

  /* ================ Upkeep ================ */
  const doc = { ran: false, busy: false, checks: [], fixed: [] };
  const docPanel = enter(h('div.panel.s-doctor'), 'up', .2);
  const relPanel = enter(h('div.panel.s-release'), 'right', .28), tourPanel = enter(h('div.panel.s-tour'), 'right', .36);
  const danger = enter(h('div.panel.s-danger'), 'up', .44);
  panes.upkeep.append(docPanel, relPanel, tourPanel, danger);
  const LV = { ok: ['check', 'ok'], note: ['eye', 'note'], warning: ['warn', 'warn'], problem: ['warn', 'bad'] };
  function drawDoctor() {
    const bad = doc.checks.filter(c => c.level === 'warning' || c.level === 'problem');
    const sum = doc.busy ? t('doc.checking', { what: ex.watching() }) : !doc.ran ? t('doc.looks', { what: ex.watching() })
      : bad.length ? t('doc.needLook', { n: bad.length }) : t('doc.allRight');
    fill(docPanel,
      h('div.ph', h('h3', t('doc.title')), doc.ran && !doc.busy ? h('span.state', { data: { on: bad.length ? '0' : '1' } }, bad.length ? t('doc.toFix', { n: bad.length }) : t('doc.allGood')) : null),
      h('div.dc-top', tile('pulse', bad.length ? COLORS.amber : COLORS.green, 't-lg', { live: true }), h('div', { role: 'status' }, h('b', sum)),
        h('div.dc-btns', button(doc.ran ? t('doc.again') : t('doc.check'), { icon: 'refresh', cls: 'sm', onClick: () => runDoctor(false) }),
          bad.length && !doc.busy ? button(t('doc.fix'), { icon: 'wrench', cls: 'sm primary', onClick: () => runDoctor(true) }) : null)),
      doc.fixed.length ? h('ul.dc-fixed', doc.fixed.map(w => h('li', line('check'), h('span', goN(w))))) : null,
      doc.busy ? h('div.dc-wait', spinner()) : h('ul.dc-list', doc.checks.map(c => {
        const [ic, s] = LV[c.level] || LV.note;
        return h('li', { data: { s } }, line(ic), h('div', h('b', goN(c.name)), h('span', c.detail ? goN(c.detail) : ''), c.fix ? h('em', goN(c.fix)) : null));
      })));
  }
  async function runDoctor(fix) {
    if (doc.busy) return; doc.busy = true; doc.ran = true; if (!fix) doc.fixed = []; drawDoctor();
    const r = await app.bridge.act(fix ? 'doctor-fix' : 'doctor');
    doc.busy = false;
    const d = r.details || {};
    doc.checks = Array.isArray(d.checks) ? d.checks : []; doc.fixed = Array.isArray(d.fixed) ? d.fixed : doc.fixed;
    if (!r.ok && !doc.checks.length) toast(words(r, '', t('doc.didntFinish')), 'bad');
    else if (fix) toast(words(r, t('doc.done'), t('ui.didntWork')), r.ok ? 'ok' : 'bad');
    drawDoctor(); if (fix) { app.reload('settings', true); app.reload('baits', true); }
  }
  fill(relPanel, h('div.ph', h('h3', t('rel.title'))), h('div.rl-top', tile('unlock', COLORS.ice, 't-lg', { live: true }), h('p', t('rel.text'))),
    h('div.rl-btns', button(t('rel.title'), { icon: 'unlock', cls: 'sm', onClick: () => confirmDialog(t('rel.q'), [t('rel.q1'), t('rel.q2')],
      { yes: t('rel.title'), icon: 'unlock', color: COLORS.ice, doIt: async () => { const r = await app.bridge.act('release'); if (r.ok) { toast(words(r, t('rel.done'), ''), 'ok'); app.reload('settings'); } return r; } }) })));
  drawTour();
  const purge = tick(false, t('dz.purge'));
  fill(danger, h('div.dz-l', tile('power', COLORS.red, 't-lg'), h('div', h('h3', t('dz.title')), h('b', t('dz.remove')), h('p', t('dz.text')))),
    h('div.dz-r', h('label.dz-p', purge, h('span', { 'aria-hidden': 'true' }, t('dz.purge'))), button(t('dz.button'), { icon: 'trash', cls: 'kill sm', onClick: uninstall })));
  async function uninstall() {
    const all = purge.getAttribute('aria-checked') === 'true';
    const r = await confirmDialog(t('dz.q'), [t('dz.q1'), all ? t('dz.q2purge') : t('dz.q2keep'), t('dz.q3')],
      { yes: t('dz.yes'), danger: true, icon: 'power', color: COLORS.red, doIt: () => app.bridge.act('uninstall', '', all ? 'purge' : '') });
    if (r && r !== true) app.goodbye(words(r, t('bye.title') + '.', ''));
  }

  /* ================ Display: theme, language, text size ================ */
  const disp = enter(h('div.panel.s-display'), 'up', .2), dispNote = h('p.fine.dp-note', { role: 'status' });
  panes.display.append(disp);
  function drawDisplay() {
    const p = app.prefs();
    const theme = segmented(t('disp.theme'), [{ id: 'system', label: t('disp.system'), icon: 'pc', color: COLORS.teal }, { id: 'dark', label: t('disp.dark'), icon: 'snow', color: COLORS.ice }, { id: 'light', label: t('disp.light'), icon: 'star', color: COLORS.amber }],
      p.theme, v => app.setPrefs({ theme: v }), { cls: 'dp-theme' });
    const langs = segmented(t('disp.language'), [{ id: 'system', label: t('disp.systemLang') }, ...LANGS.map(l => ({ id: l, label: NATIVE[l], lang: l }))],
      p.lang, v => { fill(dispNote, t('disp.reloading')); app.setPrefs({ lang: v }); }, { cls: 'dp-lang' });
    for (const b of langs.buttons) { const l = b.dataset.v; if (l !== 'system') b.setAttribute('lang', l); }
    const zoom = segmented(t('disp.size'), [100, 125, 150, 175, 200].map(z => ({ id: String(z), label: t('disp.percent', { n: z }) })), String(p.zoom),
      v => app.setPrefs({ zoom: +v }), { cls: 'dp-zoom' });
    fill(disp,
      h('div.dp-row', h('div.dp-l', h('h3', t('disp.theme')), h('p', t('disp.themeText'))), theme.el),
      h('div.dp-row', h('div.dp-l', h('h3', t('disp.language')), h('p', t('disp.languageText'))), langs.el),
      h('div.dp-row', h('div.dp-l', h('h3', t('disp.size')), h('p', t('disp.sizeText'))), zoom.el),
      trayBox, dispNote);
    if (!app.prefsSaved()) fill(dispNote, t('disp.notSaved'));
  }
  // ABA in the taskbar's corner and its window as you sign in (Windows: Act tray, open-at-startup).
  const trayBox = h('div.dp-tray');
  function drawTray() {
    const tr = S && S.tray;
    trayBox.hidden = !(tr && tr.supported);
    if (trayBox.hidden) { fill(trayBox); return; }
    fill(trayBox,
      h('div.dp-row.dp-icon', h('div.dp-l', h('h3', t('disp.tray')), h('p', t('disp.trayText'))), toggle(tr.on, t('disp.trayLabel'), sw('tray', t('disp.trayLabel')))),
      h('div.dp-row.dp-startup', h('div.dp-l', h('h3', t('disp.startup')), h('p', t('disp.startupText'))), toggle(tr.openAtStartup, t('disp.startupLabel'), sw('open-at-startup', t('disp.startupLabel')))));
  }
  drawDisplay();

  /* ---------------- drawing ---------------- */
  let last = '';
  function update(st) {
    if (!st) return;
    const key = JSON.stringify(st); if (key === last) return; last = key; S = st;
    // protection
    k.set(st.preset);
    fill(opts, st.presets.map(p => h('button', { type: 'button', class: p.id === st.preset ? 'on' : '', 'aria-pressed': String(p.id === st.preset), data: { preset: p.id }, on: { click: () => k.pick(p.id) } },
      h('b', presetName(p)), h('div.seq', { 'aria-hidden': 'true' }, p.does.filter(d => DOES[d]).map(d => tile(DOES[d][0], DOES[d][1], 't-sm'))), h('p', presetCard(p)))));
    lvNote.hidden = st.preset !== 'custom';
    lvNote.textContent = st.preset === 'custom' ? t('prot.customNote') : '';
    custom.classList.toggle('cur', st.preset === 'custom');
    drawCustom(); drawLearn();
    // traps
    const cards = [trapCard('snow', COLORS.ice, st.instant, t('home.pill.instant'), t('trap.instantText'), 'instant', instantTest)];
    if (st.clipboard.supported) cards.push(trapCard('clipboard', COLORS.amber, st.clipboard.on, t('trap.clipboard'), t('trap.clipboardText'), 'clipboard', trapTest.clipboard));
    if (st.miners.supported) cards.push(trapCard('pick', COLORS.green, st.miners.on, t('home.pill.miners'), t('trap.minersText'), 'miners', trapTest.miners));
    cards.push(trapCard('tape', COLORS.teal, st.recorder, t('trap.recorder'), t('trap.recorderText'), 'recorder', null));
    traps.dataset.n = cards.length; fill(traps, cards);
    wkey.hidden = !st.clipboard.supported;
    drawCanary(); drawRecent();
    // NetShield (its tab only where it works)
    const ns = st.netshield;
    const nsTab = tabBtns.find(b => b.dataset.tab === 'netshield');
    nsTab.hidden = !(ns && ns.supported);
    if (ns && ns.supported) shield.update(ns); else if (tab === 'netshield') show('protection');
    // ransomware undo (its tab only where it works)
    const uTab = tabBtns.find(b => b.dataset.tab === 'undo');
    uTab.hidden = !(st.undo && st.undo.supported);
    if (st.undo && st.undo.supported) { drawUndoHow(); drawUndo(); } else if (tab === 'undo') show('protection');
    fitTabs(); // (a tab came or went)
    // phone
    const ph = st.phone;
    if (!via || (ph.on && !document.activeElement.closest('.s-pform'))) { via = ph.on ? ph.via : via; chan.set(via); }
    tier.set(ph.minTier || 'warn');
    if (ph.on && ph.via === 'ntfy' && ph.ntfy) f.server.sync(ph.ntfy.server);
    if (ph.on && ph.via === 'email' && ph.email) { const e = ph.email; f.host.sync(e.host); f.port.sync(String(e.port)); f.user.sync(e.username); f.from.sync(e.from); f.to.sync(e.to); if (!f.port.dirty) tls.set(e.implicitTls ? 'tls' : 'starttls'); }
    offBtn.hidden = !ph.on;
    drawForm(); preview();
    // updates
    drawUpdates();
    drawTray();
    if (tab === 'upkeep') drawDoctor();
  }
  drawDoctor();
  show('protection');

  // The welcome tour: "Finish setting up" while it still has what the install left to ask.
  function drawTour() {
    const left = app.tourLeft().length > 0;
    fill(tourPanel, h('div.ph', h('h3', left ? t('setup.finish') : t('tour.title'))), h('div.rl-top', tile('star', COLORS.green, 't-lg', { live: true }),
      h('p', left ? t('tour.leftText') : t('tour.text'))),
    h('div.rl-btns', button(left ? t('setup.finish') : t('tour.again'), { icon: 'play', cls: 'sm', onClick: () => app.openWelcome() })));
  }
  return {
    el, update,
    tab: (id, replay = false) => show(id, replay),
    get current() { return tab; },
    tourChanged: () => drawTour(),
    prefsChanged: () => drawDisplay(),
    setTestRunning(v) { play.disabled = v; play.classList.toggle('busy', v); },
  };
}

// A ring that fills: days of learning left.
function ring(frac, big, small) {
  const NS = 'http://www.w3.org/2000/svg'; const svg = document.createElementNS(NS, 'svg'); svg.setAttribute('viewBox', '0 0 80 80'); svg.setAttribute('aria-hidden', 'true');
  for (const [cls, len] of [['r0', null], ['r1', frac]]) { const c = document.createElementNS(NS, 'circle'); c.setAttribute('cx', 40); c.setAttribute('cy', 40); c.setAttribute('r', 33); c.setAttribute('class', cls); if (len !== null) { c.setAttribute('pathLength', 100); c.setAttribute('stroke-dasharray', `${Math.round(len * 100)} 100`); } svg.append(c); }
  return h('div.ln-ring', svg, h('b', big), h('span', small));
}
