// Caught: what ABA caught, what it did about it, and the decision. Opens by
// itself on a catch. Every word about the program is the program's own
// (its name, where it sent): shown as text, never as markup.
import { h, $, fill, offset, span, count, date, dayTime, now, cap, bytes } from '../dom.js';
import { tile, line, alertIcon } from '../icons.js';
import { enter, button, spinner, words } from '../ui.js';
import { t, tx, goT, goN, language } from '../i18n.js';

const BTN = {
  kill: { label: 'btn.kill', sub: 'btn.recommended', cls: 'kill', icon: 'x', busy: 'btn.killBusy' },
  resume: { label: 'btn.resume', busy: 'btn.resumeBusy' },
  trust: { label: 'btn.trust', busy: 'btn.trustBusy' },
  release: { label: 'btn.release', busy: 'btn.releaseBusy' },
};
const OUTCOMES = ['killed', 'trusted', 'resumed', 'stopped', 'alerted', 'noted', 'answered', 'frozen', 'cut-off'];

export function headWord(a) {
  if (a.keptRunning && a.cutOff) return [t('head.cutOff'), 'ice'];
  if (a.frozenNow) return [t('head.frozen'), 'ice'];
  if (a.test) return [t('head.test'), 'ok'];
  // (no program was caught: ABA telling you something about itself, AlertRow.notice)
  if (a.notice) return [t('head.notice'), 'warn'];
  if (a.isolated) return [t('head.offline'), 'ice'];
  switch (a.outcome) {
    case 'cut-off': return [t('head.cutOff'), 'ice'];
    case 'killed': return [t('head.killed'), 'ink'];
    case 'trusted': return [t('head.trusted'), 'ok'];
    case 'resumed': return [t('head.resumed'), 'ink'];
    case 'stopped': return [t('head.stopped'), 'ink'];
    case 'noted': return [t('head.noted'), 'ok'];
    case 'alerted': return [t('head.caught'), 'warn'];
    default: return [t('head.caught'), 'ink'];
  }
}
// "NitroGen.exe opened your Discord login bait.": name is the program's name
// (a node or text).
export function didWhat(a, name) {
  const b = a.baits[0]; if (!b) return tx('did.none', { name });
  if (b.access === 'swap') return tx('did.swap', { name });
  if (b.access === 'mine') return tx('did.mine', { name });
  if (b.access === 'elevate') return tx('did.elevate', { name });
  const verb = { read: 'read', delete: 'delete', write: 'write' }[b.access] || 'touch';
  const label = goT(b.label);
  return tx(/bait$/i.test(b.label) ? 'did.' + verb + 'Named' : 'did.' + verb, { name, bait: label });
}
// The bait's moment on a timeline: "Opened the Discord login bait".
export function baitMoment(a, bait) {
  const b = a.baits[0];
  const label = bait || (b ? b.label : '');
  if (b && b.access === 'swap') return t('moment.swap');
  if (b && b.access === 'mine') return t('moment.mine');
  if (b && b.access === 'elevate') return t('moment.elevate');
  if (!label) return t('moment.anyBait');
  const verb = { delete: 'delete', write: 'write' }[b && b.access] || 'read';
  return t(/bait$/i.test(label) ? 'moment.' + verb + 'Named' : 'moment.' + verb, { bait: goT(label) });
}
// A timeline event's words (internal/appapi TimelineEvent), the language's way.
export function eventLabel(a, e) {
  switch (e.kind) {
    case 'start': return t('event.start');
    case 'read': return e.who && e.what ? t('event.read.' + e.what, { who: e.who }) : goT(e.label);
    case 'send': return e.bytes ? t('event.send', { amount: bytes(e.bytes), host: e.host || e.detail || t('event.otherHosts') }) : goT(e.label);
    case 'bait': return baitMoment(a, e.bait);
    case 'frozen': return e.what ? t('event.' + e.what) : goT(e.label);
  }
  return goT(e.label);
}

// A file's signature in a few words of the app's language ("not signed",
// "signed by Contoso Ltd"), from a payload's or an add-on's fields; "" when
// it wasn't checked.
export function sigWords(f) {
  if (f.signed) return f.signer ? t('sig.signedBy', { signer: f.signer }) : t('sig.signed');
  return f.signature ? goN(f.signature) : '';
}
// "Signed by Contoso Ltd." (one full stop when the signer's name ends with one).
export const signedBy = signer => t('caught.signedBy', { signer }).replace(/\.\.$/, '.');

// What the report found, in a few words of the app's language (the report
// itself, ABA's autopsy, is written in English): from its tone and what
// left the PC, never more than that says.
export function gist(r) {
  if (r.dataLeft === 'nothing') return t('gist.nothingLeft');
  if (r.dataLeft === 'cannot-tell') return t('gist.cannotTell');
  return t('gist.' + (['good', 'bad', 'warn'].includes(r.tone) ? r.tone : 'info'));
}

// The few moments worth showing on the strip: what it did that was bad,
// the bait, the freeze.
function moments(a) {
  const tl = a.report && !a.report.pending ? a.report.timeline : [];
  let bait = tl.find(e => e.kind === 'bait'), fz = tl.find(e => e.kind === 'frozen');
  const start = tl.find(e => e.kind === 'start');
  if (!bait && a.baits[0]) bait = { kind: 'bait', offsetMs: 0, words: baitMoment(a) };
  if (!fz && (a.frozenNow || a.did.some(d => d.action === 'freeze' && d.ok))) fz = { kind: 'frozen', offsetMs: a.latencyMs || 0, words: t(a.keptRunning ? (a.cutOff ? 'event.keptCut' : 'event.kept') : 'event.frozen'), guess: !a.latencyMs };
  const rest = tl.filter(e => e.kind === 'read' || e.kind === 'send');
  const bad = rest.filter(e => e.bad), other = rest.filter(e => !e.bad);
  const pick = [...bad.slice(0, 2), ...other.slice(0, Math.max(0, 2 - bad.length))].sort((x, y) => x.offsetMs - y.offsetMs);
  return { before: bait ? [...pick, bait] : pick, fz, start, more: rest.length - pick.length };
}

export function createCaught(app) {
  const el = $('#caught');
  const h1 = enter(h('h1'), 'left', .15), lede = enter(h('p.c-lede'), 'left', .28), prog = enter(h('div.c-prog'), 'left', .4);
  const verdict = enter(h('div.c-verdict'), 'left', .52), actions = enter(h('div.c-actions'), 'up', .66);
  const fine = enter(h('p.c-fine'), 'up', .72), result = h('p.c-result', { role: 'status' });
  const more = enter(h('div.c-more'), 'up', .78);
  const left = h('div.c-left', h1, lede, prog, verdict, actions, result, fine, more);
  const strip = enter(h('div.panel.c-time'), 'up', .8);
  el.append(left, strip);
  const held = $('#held');

  let A = null, last = '', working = false;
  setInterval(() => { const ht = $('#heldT'); if (ht && A && A.frozenNow && A.frozenSince && el.classList.contains('on')) ht.textContent = count(now() - date(A.frozenSince)); }, 500);

  async function answer(kind, btn) {
    const a = A; if (!a || working) return;
    working = true; el.classList.add('working'); btn.classList.add('busy');
    fill(result, spinner(), h('span', t(BTN[kind].busy))); result.dataset.kind = 'busy';
    const r = await app.answer(a, kind);
    working = false; el.classList.remove('working'); btn.classList.remove('busy');
    fill(result, line(r.ok ? 'check' : 'warn'), h('span', words(r, t('btn.done.' + kind), t('ui.didntWork')))); result.dataset.kind = r.ok ? 'ok' : 'bad';
    last = ''; update(app.currentAlert()); // the alert changed (or didn't): draw it again from fresh data
  }

  // A host program's payload in a few words: "It ran helper.dll (not signed)."
  function payloadWords(pl) {
    if (!pl) return null;
    if (pl.kind === 'code') return t('caught.payloadCode');
    const name = pl.kind === 'url' ? pl.path : (pl.path || '').split(/[\\/]/).pop();
    if (!name) return null;
    const how = pl.kind === 'file' || pl.kind === 'url' ? 'open' : 'ran';
    const sig = pl.note ? '' : sigWords(pl);
    return sig ? tx('caught.payloadSig', { how, name, sig }) : tx('caught.payload', { how, name });
  }

  function update(a) {
    if (!a) return;
    const key = JSON.stringify(a); if (key === last || working) return; last = key;
    if (!A || A.id !== a.id) { fill(result); delete result.dataset.kind; }
    A = a;
    const [word, tone] = headWord(a); h1.textContent = word; h1.classList.toggle('long', word.length > 9); el.dataset.tone = tone;
    el.setAttribute('aria-label', t(a.notice ? 'screen.notice' : 'screen.caught'));
    const p = a.program;

    // what happened, in two sentences
    const l1 = p ? didWhat(a, h('b', p.name)) : [goN(a.title)];
    let l2 = [];
    const lat = a.latencyMs ? h('b.icet', span(a.latencyMs)) : '';
    if (a.keptRunning) {
      // the browser you're using: never frozen; what put its code in may be
      l2 = tx('caught.kept', { browser: a.browser || '', cut: a.cutOff ? 'yes' : 'no', n: (a.injectors || []).length, injectors: (a.injectors || []).join(', ') });
      if (a.injectorStarters && a.injectorStarters.length) l2 = [l2, ' ', tx('caught.keptStarters', { n: a.injectorStarters.length, starters: a.injectorStarters.join(', ') })];
      if (a.otherAccess && a.otherAccess.length) l2 = [l2, ' ', tx('caught.otherAccess', { browser: a.browser || '', names: a.otherAccess.join('; ') })];
    } else if (a.onScreen) {
      const where = ['downloads', 'desktop', 'temp'].includes(a.startedWhere) ? a.startedWhere : 'folder';
      l2 = tx('caught.onScreen', { browser: a.browser || '', starter: h('b', a.startedBy || ''), where, folder: where === 'folder' ? (a.startedWhere || '') : '' });
    } else if (a.frozenNow) {
      l2 = tx('caught.froze', { lat: a.latencyMs ? 'yes' : 'no', latency: lat, cut: a.cutOff ? 'yes' : 'no', iso: a.isolated ? 'yes' : 'no' });
    } else if (a.test) l2 = tx('caught.test', { lat: a.latencyMs ? 'yes' : 'no', latency: lat });
    else {
      const done = a.did.filter(d => d.ok).map(d => goT(d.words));
      if (done.length) l2 = tx('caught.abaDid', { what: done.join(t('caught.didJoin')) });
      else if (a.outcome === 'noted') l2 = [t('caught.noted')];
      else if (a.outcome === 'alerted') l2 = [t(a.notice ? 'caught.notice' : 'caught.alerted')];
      if (a.note && a.status === 'resolved' && !/^(killed|test)$/.test(a.note)) l2.push(' ', t('caught.note', { note: cap(goT(a.note)) }));
    }
    fill(lede, h('span.c-l1', l1), h('span.c-l2', l2, a.frozenNow ? null : h('time', ' ' + t('caught.when', { when: dayTime(a.time) }))));

    // the program
    const [ic, c] = alertIcon(a.test ? 'test' : a.outcome === 'trusted' ? 'trusted' : a.outcome === 'noted' ? 'quiet' : a.category === 'miner' ? 'miner' : a.category === 'clipper' ? 'clipper' : p ? 'stealer' : 'system');
    prog.hidden = !p;
    const pw = p && payloadWords(p.payload);
    if (p) fill(prog, tile(ic, c, 't-lg', { live: true }), h('div', h('strong', p.name), h('span',
      p.signed ? (p.signer ? signedBy(p.signer) : t('caught.signed')) : t('caught.unsigned'), p.folder ? [' ', t('caught.ranFrom', { folder: goT(p.folder) })] : null,
      pw ? [' ', pw] : null)));

    // did it take real data?
    const r = a.report; let tn = 'info', body = null, vicon = 'ask';
    if (r && r.pending) { tn = 'wait'; body = [h('b', t('caught.looking')), ' ', t('caught.lookingSub')]; }
    else if (r) {
      tn = r.tone; vicon = r.tone === 'good' ? 'check' : r.tone === 'bad' ? 'warn' : 'ask';
      const extra = r.summary.length ? r.summary[r.summary.length - 1] : '';
      // (the autopsy's own words are English: in another language, its gist first, then them)
      body = language() === 'en' ? [h('b', r.headline), extra && (r.headline.length + extra.length) < 210 ? ' ' + extra : '']
        : [h('b', gist(r)), ' ', goN(r.headline)];
    } else if (a.test) { tn = 'good'; vicon = 'check'; body = [h('b', t('caught.testOk')), ' ', t('caught.testOkSub')]; }
    else if (a.summary) body = [h('b', t(a.notice ? 'caught.whatItMeans' : 'caught.why')), ' ', goN(a.summary + (/[.!?]$/.test(a.summary) ? '' : '.'))];
    verdict.hidden = !body; verdict.dataset.tone = tn;
    if (body) fill(verdict, tn === 'wait' ? spinner() : line(vicon), h('p', body));

    // the answers it takes
    actions.hidden = a.buttons.length === 0;
    fill(actions, a.buttons.filter(b => BTN[b]).map(b => {
      const d = BTN[b]; const btn = button(t(d.label), { icon: d.icon, sub: d.sub ? t(d.sub) : undefined, cls: d.cls || '' });
      btn.dataset.act = b; btn.addEventListener('click', () => answer(b, btn)); return btn;
    }));
    const canTrust = a.buttons.includes('trust');
    fine.hidden = !canTrust;
    // (no "Unfreeze once" when nothing of it is held: then only "It's mine" is named)
    const both = a.buttons.includes('resume');
    fine.textContent = !canTrust ? '' : a.trustForGood ? t(both ? 'caught.fineForGood' : 'caught.fineTrustForGood') : t(both ? 'caught.fineOnce' : 'caught.fineTrustOnce');
    fill(more,
      a.buttons.length === 0 ? h('span.c-out', { data: { o: a.outcome } }, t('outcome.' + (OUTCOMES.includes(a.outcome) ? a.outcome : 'answered'))) : null,
      h('button.lnk', { type: 'button', data: { go: 'report' }, on: { click: () => app.go('report', { id: a.id }) } }, t('caught.seeReport'), line('chev')),
      a.undo && a.undo.supported && a.undo.ransomware && !a.undo.restored ? h('button.lnk', { type: 'button', data: { go: 'undo' }, on: { click: () => app.go('report', { id: a.id }) } }, t('ud.titleRansom'), line('chev')) : null,
      a.buttons.length === 0 ? h('button.lnk.dim', { type: 'button', on: { click: () => app.go('home') } }, t('caught.backHome')) : null);

    held.dataset.on = a.frozenNow && a.frozenSince ? '1' : '0';
    const ht = $('#heldT'); if (ht && a.frozenNow && a.frozenSince) ht.textContent = count(now() - date(a.frozenSince));
    drawStrip(a);
  }

  function drawStrip(a) {
    const m = moments(a); const n = m.before.length;
    strip.hidden = n === 0 && !m.fz;
    if (strip.hidden) return;
    const split = m.fz ? 68 : 100; strip.style.setProperty('--split', split + '%');
    const free = m.fz && m.start ? t('strip.ranFree', { span: span(m.fz.offsetMs - m.start.offsetMs) }) : a.latencyMs && m.fz ? t('strip.stoppedAfter', { span: span(a.latencyMs) }) : '';
    const after = a.frozenNow ? [t('strip.held'), a.cutOff ? t('strip.cut') : '', a.isolated ? t('strip.offline') : ''].filter(Boolean).join(' ')
      : m.fz ? t(a.outcome === 'killed' ? 'strip.thenKilled' : a.outcome === 'trusted' ? 'strip.thenTrusted' : a.outcome === 'resumed' ? 'strip.thenOnce' : a.test ? 'strip.thenTest' : 'strip.noLonger') : '';
    const step = Math.min(23, (split - 8) / Math.max(1, n));
    const evs = m.before.map((e, i) => h('div.ev', { class: e.kind === 'bait' ? 'amber' : e.bad ? 'red' : 'dim', vars: { left: (6 + i * step) + '%', '--w': `calc(${step}% - 26px)`, '--k': i } },
      h('time', offset(e.offsetMs)), h('u'), h('p', e.words || eventLabel(a, e))));
    if (m.fz) evs.push(h('div.ev.ice', { vars: { left: `calc(${split}% - 8px)`, '--k': n } }, h('time', m.fz.guess ? '' : offset(m.fz.offsetMs)), h('u'), h('p', m.fz.words || eventLabel(a, m.fz))));
    fill(strip,
      h('div.ct-free', free ? h('span', free) : null), m.fz ? h('div.ct-ice', { class: a.frozenNow ? '' : 'past' }, h('span', after)) : null,
      h('div.ct-line', h('i')), evs,
      m.more > 0 ? h('span.ct-more', t('strip.more', { n: m.more })) : null);
  }

  return { el, update, get alert() { return A; }, reset() { last = ''; } };
}
