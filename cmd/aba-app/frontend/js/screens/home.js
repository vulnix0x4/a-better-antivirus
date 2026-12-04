// Home: is this PC protected, how strictly, which traps are set, and what
// touched a bait lately. While something is frozen it says so and takes you
// to the decision.
import { h, $, fill, day, ago, clamp, cap } from '../dom.js';
import { tile, line, COLORS, alertIcon } from '../icons.js';
import { enter, knob, button } from '../ui.js';
import { kindIcon } from './netshield.js';
import { reduced } from '../gfx.js';
import { paint } from '../theme.js';
import { createTouchChart } from './touchchart.js';
import { t, tx, has, goT, goN, num as fmtNum } from '../i18n.js';
import { rowLine, presetName, presetSays, listKind, list } from '../words.js';

const STATE_TONE = { protected: 'ok', frozen: 'ice', isolated: 'ice', attention: 'warn', stopped: 'bad' };

export function createHome(app) {
  const el = $('#home');
  const hLive = h('span.live.big'), hText = h('span'), sub = h('p.h-sub'), probs = h('ul.h-probs'), wait = h('div.h-wait');
  // NetShield's capsule: what it blocked today, one click from its settings.
  const shield = h('button.h-shield', { type: 'button', on: { click: () => app.go('settings', { tab: 'netshield' }) } });
  const status = enter(h('div.h-status', h('h1', hLive, hText), h('div.h-subrow', sub, shield), probs, wait), 'left', .5);

  const k = knob({ onChange: id => app.setPreset(id) });
  const lvName = h('strong'), lvSays = h('span');
  const level = enter(h('div.panel.h-level', h('h3', t('home.level')), k.el, h('div.g-mid', lvName, lvSays)), 'right', .7);

  const pills = h('div.pills');
  const traps = enter(h('div.panel.h-traps', h('h3', t('home.traps')), pills), 'right', .82);

  // "Bait touches, last 30 days" (Snapshot.touches); without it (an older
  // service), the last harmless touches as a list.
  const recent = h('div.rq'), chart = createTouchChart(app);
  const actTitle = h('h3', t('home.lately'));
  const histLink = h('button.lnk', { type: 'button', on: { click: () => app.go('history') } }, t('home.allHistory'), line('chev'));
  const activity = enter(h('div.panel.h-activity', h('div.ph', actTitle, h('div.ph-r', chart.legend, histLink)), recent, chart.el), 'up', .95);

  const play = h('button.play', { type: 'button', 'aria-label': t('test.run'), on: { click: () => app.runTest() } }, line('play'));
  // The safe test: a panel in line with the two above it (the website demo picks it out in amber: site-demo.mjs).
  const test = enter(h('div.panel.h-test', h('div.tl-top', tile('snow', COLORS.ice, '', { live: true })),
    h('strong', t('test.run')), h('p', t('home.testText')), play), 'right', .95);

  el.append(status, level, traps, activity, test);

  const num = n => h('b', { data: { count: n } }, fmtNum(n));
  function pill(icon, color, on, value, label, main) {
    return h('div.pill', { class: main ? 'main' : (on ? '' : 'off') }, tile(icon, color, '', { live: true }), h('b', value), h('em', label));
  }

  // "Finish setting up": what the install left for the welcome tour and is still off, until the
  // tour is gone through (Setup asks nothing; skipping the tour leaves the extras off).
  function setupNote(sn) {
    const left = app.tourLeft(), tr = sn.traps, w = [];
    if (!left.length || sn.waiting.length) return null;
    let plural = false;
    if (left.includes('phone') && !app.phoneOn()) { w.push(t('setup.phone')); plural = true; }
    const both = ['clipboard', 'miners'].filter(it => left.includes(it) && tr[it].supported && !tr[it].on);
    if (both.length) { w.push(both.length === 2 ? t('setup.twoTraps') : both[0] === 'clipboard' ? t('setup.clipboard') : t('setup.miners')); plural = plural || both.length === 2; }
    if (left.includes('netshield') && tr.netshield.supported && !tr.netshield.on) w.push(t('setup.netshield'));
    if (!w.length) return null;
    const one = w.length === 1 && !plural;
    return h('li.soft.h-setup', line('star'), h('span', h('button.lnk', { type: 'button', on: { click: () => app.openWelcome() } }, t('setup.finish'), line('chev')),
      h('em', ' ', t('setup.stillOff', { list: cap(list(w)), one: one ? 'yes' : 'no' }))));
  }

  let last = '';
  function update(sn, force) {
    if (!sn) return;
    const key = JSON.stringify({ ...sn, now: 0, tour: app.tourLeft() }); if (key === last && !force) return; last = key;
    const p = sn.protection, tone = STATE_TONE[p.state] || 'warn';
    el.dataset.tone = tone;
    const head = has('state.' + p.state) ? t('state.' + p.state) : goT(p.headline);
    hText.textContent = head; hText.parentElement.classList.toggle('long', head.length > 20);

    // one line under the headline
    const b = sn.baits; const parts = [];
    if (b.total === 0) parts.push(t('home.noBaits'));
    else if (b.healthy === b.total) parts.push(...tx('home.armed', { n: b.total, count: num(b.total) }));
    else parts.push(...tx('home.inPlace', { healthy: num(b.healthy), total: num(b.total) }));
    if (!sn.waiting.length) {
      if (sn.quietDays > 0) parts.push(' ', ...tx('home.quiet', { n: sn.quietDays, days: num(sn.quietDays) }));
      else if (sn.quietDays === 0 && sn.lastCatch) parts.push(' ', t('home.lastCatchToday'));
    }
    fill(sub, parts);
    const notes = p.problems.slice(0, 3).map(w => h('li', line('warn'), h('span', goN(w))));
    if (p.learning) notes.push(h('li.soft', line('eye'), h('span', p.learningUntil ? t('home.learningUntil', { day: day(p.learningUntil) }) : t('home.learning'))));
    const setup = setupNote(sn); if (setup) notes.push(setup);
    if (sn.update && sn.update.available) notes.push(h('li.soft', line('update'), h('button.lnk', { type: 'button', on: { click: () => app.go('settings') } }, t('home.versionReady', { v: sn.update.latest }), line('chev'))));
    fill(probs, notes);
    drawShield(sn.traps.netshield, sn.waiting.length > 0);

    // something waiting for an answer
    fill(wait, sn.waiting.slice(0, 2).map(w => {
      const [ic, c] = alertIcon(w.icon);
      return h('div.hw', tile(ic, c, 't-lg', { live: true }), h('div.hw-t', h('strong', w.program || goT(w.title)), h('span', w.outcome === 'frozen' ? t('home.heldWaiting') : rowLine(w))),
        button(t('home.decide'), { cls: 'ice', onClick: () => app.openAlert(w.id) }));
    }), sn.waiting.length > 2 ? h('p.hw-more', t('home.moreWaiting', { n: sn.waiting.length - 2 })) : null);

    // protection level
    k.set(sn.preset.id); lvName.textContent = presetName(sn.preset); lvSays.textContent = presetSays(sn.preset);

    // traps: the baits, then what else is set (only what this system has)
    const tr = sn.traps, onOff = v => v ? t('ui.on') : t('ui.off');
    const cards = [pill('hook', COLORS.green, true, fmtNum(tr.baits), t('home.pill.baits'), true)];
    if (tr.clipboard.supported) cards.push(pill('clipboard', COLORS.amber, tr.clipboard.on, onOff(tr.clipboard.on), t('home.pill.clipboard')));
    if (tr.miners.supported) cards.push(pill('pick', COLORS.green, tr.miners.on, onOff(tr.miners.on), t('home.pill.miners')));
    if (cards.length < 3) cards.push(pill('snow', COLORS.ice, tr.instant, onOff(tr.instant), t('home.pill.instant')));
    if (cards.length < 3) cards.push(pill('tape', COLORS.teal, tr.recorder, onOff(tr.recorder), t('home.pill.recorder')));
    fill(pills, cards);

    // the 30-day chart; or, without its data (sn.absent: touchChart), harmless touches lately
    const hasChart = !!sn.touches && !sn.absent.includes('touchChart');
    activity.classList.toggle('chart', hasChart); chart.el.hidden = !hasChart; chart.legend.hidden = !hasChart; recent.hidden = hasChart;
    actTitle.textContent = hasChart ? t('home.touches30') : t('home.lately');
    if (hasChart) chart.update(sn.touches);
    const rq = hasChart ? [] : sn.recentQuiet.slice(0, 3);
    activity.hidden = !hasChart && rq.length === 0;
    fill(recent, rq.map(r => h('button.rq-i', { type: 'button', on: { click: () => app.openAlert(r.id) } },
      tile('eye', COLORS.green, 't-sm'), h('div', h('b', r.program || goT(r.title)), h('p', r.bait ? t('home.quietRow', { bait: goT(r.bait), line: rowLine(r) }) : rowLine(r))), h('time', ago(r.time)))));
    countUp();
  }

  function drawShield(n, busy) {
    // (while something waits for an answer, Home is about that alone)
    shield.hidden = !n || !n.supported || busy;
    if (shield.hidden) return;
    const state = !n.on ? 'off' : n.paused ? 'paused' : !n.filtering ? 'starting' : 'on';
    shield.dataset.s = state;
    const words = {
      off: [h('b', t('ns.cap.off')), h('span', t('ns.cap.offSub'))],
      paused: [h('b', t('ns.cap.paused')), h('span', t('ns.cap.pausedSub'))],
      starting: [h('b', t('ns.cap.starting')), h('span', t('ns.cap.startingSub'))],
      on: [h('b', ...tx('ns.cap.blocked', { n: n.blockedToday, count: num(n.blockedToday) })),
        h('span', n.byCategory.length ? n.byCategory.slice(0, 2).map(c => t('ns.cap.kind', { n: c.count, kind: listKind(c.id, c.label) })).join(' · ') : t('ns.cap.onSub'))],
    }[state];
    const bar = state === 'on' && n.blockedToday ? h('span.hs-bar', { 'aria-hidden': 'true' }, n.byCategory.map(c => { const i = h('i'); i.style.flexGrow = String(c.count); paint(i, 'background', kindIcon(c.id)[1]); return i; })) : null;
    fill(shield, tile('netshield', state === 'on' ? COLORS.green : state === 'off' ? COLORS.dim : COLORS.amber, 't-sm', { live: state === 'on' }), h('div.hs-t', ...words, bar), line('chev'));
  }

  // The numbers count up the first time Home is shown (on the scene's clock).
  let counted = false, countT0 = null;
  function countUp() {
    if (counted || reduced || !app.hasScene() || !el.classList.contains('enter')) return; counted = true;
    countT0 = app.sceneTime() + 1.0;
    for (const n of el.querySelectorAll('b[data-count]')) n.textContent = fmtNum(0);
  }
  app.onFrame(t0 => {
    if (countT0 === null) return;
    const k2 = clamp((t0 - countT0) / 1.3), e = 1 - Math.pow(1 - k2, 3);
    for (const n of el.querySelectorAll('b[data-count]')) n.textContent = fmtNum(Math.round(+n.dataset.count * e));
    if (k2 >= 1) countT0 = null;
  });

  return { el, update, setTestRunning(v) { play.disabled = v; play.classList.toggle('busy', v); } };
}
