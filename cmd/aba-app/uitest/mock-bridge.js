// The mock bridge: stands in for what Wails injects (window.go.main.API and
// window.runtime) and serves the fixtures. Development and tests only; it is
// never part of the app.
(() => {
  const F = window.__FIXTURES, Q = new URLSearchParams(location.search);
  const clone = v => JSON.parse(JSON.stringify(v));
  const wait = ms => new Promise(r => setTimeout(r, Q.has('fast') ? 0 : ms * (Q.has('slow') ? 6 : 1)));
  const mode = Q.get('mode') === 'locked' ? 'locked' : 'full';
  const calls = [];

  const alerts = {}; // by ID; ?alert=<fixture> wins for an ID two fixtures share
  for (const [name, v] of Object.entries(F)) if (name.startsWith('alert-')) alerts[v.id] = clone(v);
  const pick = Q.get('alert') && F['alert-' + Q.get('alert')] ? clone(F['alert-' + Q.get('alert')]) : null;
  if (pick) alerts[pick.id] = pick;
  let snap = clone(F['home-' + (Q.get('home') === 'frozen' ? 'frozen' : 'protected')]);
  const settings = clone(Q.get('settings') === 'custom' ? F['settings-custom'] : Q.get('settings') === 'undo' ? F['settings-undo'] : F.settings), history = clone(F.history), baits = clone(F.baits);
  const catalog = clone(F.catalog), trusted = clone(F.trusted);
  if (Q.has('nophone')) settings.phone = { on: false, via: '', describe: '', minTier: 'warn' };
  if (Q.has('httpntfy')) { settings.phone = { on: true, via: 'ntfy', describe: 'ntfy (http://ntfy.example.com/********cd)', minTier: 'warn', ntfy: { server: 'http://ntfy.example.com', topic: '********cd', hasToken: false }, problem: "alerts aren't sent: the ntfy server has to start with https:// (http:// only works for a server on your own network: localhost, an address like 192.168.x.x or 10.x.x.x, or a name like nas.local)" }; }
  if ((Q.get('os') || 'windows') !== 'windows') settings.tray.supported = false; // (the icon in the taskbar is Windows only)
  if (Q.has('nolearn')) { settings.learningMatters = false; trusted.learning = { on: false, matters: false }; }
  if (Q.has('nosuggest')) trusted.suggestions = [];
  // The welcome tour after a first install (package tour): ?welcome=1 is a fresh Setup (everything
  // left to ask, the extras off, the tour not seen yet); ?tour=phone,netshield names what's left;
  // ?welcomed=1 says the tour was seen (skipped) but not finished: Home's "Finish setting up" only.
  const ALL_LEFT = ['phone', 'clipboard', 'miners', 'netshield', 'updates'];
  // (an old install's "undo" is dropped, as internal/tour Clean does: undo is turned on in Settings only)
  let tourLeft = Q.get('tour') ? Q.get('tour').split(',').filter(x => ALL_LEFT.includes(x)) : Q.has('welcome') ? ALL_LEFT.slice() : [];
  if (!tourLeft.some(it => it !== 'updates')) tourLeft = []; // (updates alone: on already, no tour: internal/tour Asks)
  let welcomed = Q.has('welcomed') || !tourLeft.length, uninstalled = false;
  // strings a caught program (or a planted file name) could choose: they must stay text
  if (Q.has('hostile')) {
    const H = '<img src=x onerror=alert(1)>';
    trusted.rules[0].path = 'C:\\Tools\\' + H + '.exe'; trusted.rules[0].note = '<b>bold</b>'; trusted.rules[0].signer = 'Evil\u202eCorp';
    trusted.suggestions[0].program = '<script>alert(2)</script>.exe'; trusted.suggestions[0].path = 'C:\\x\\<iframe src=javascript:alert(3)>.exe'; trusted.suggestions[0].signer = '';
    catalog.items[1].label = H; catalog.items[1].description = '<u>under</u>'; catalog.items[5].reason = '<svg onload=alert(4)>';
    settings.canary.email = '<b>evil</b>@example.com';
    settings.phone.describe = 'ntfy (' + H + ')';
    baits.items[0].label = '<img src=x onerror=alert(5)>';
    settings.netshield.recent[0].name = '<img src=x onerror=alert(6)>.evil.example'; settings.netshield.recent[0].listed = '';
    settings.netshield.allow.push('<b>bold</b>.example');
  }
  // what a person typed as a secret reaches only phone-set / canary-on (the tests look)
  const secretsSent = [];
  if (Q.has('empty')) { snap.baits.tags = []; snap.baits.total = snap.baits.healthy = 0; snap.traps.baits = 0; snap.recentQuiet = []; history.items = []; history.counts = { total: 0, caught: 0, frozen: 0, killed: 0, trusted: 0, quiet: 0, tests: 0 }; baits.items = []; baits.total = baits.healthy = 0; if (snap.touches) { snap.touches.days.forEach(d => { d.quiet = d.alerts = 0; }); snap.touches.catches = []; snap.touches.total = snap.touches.quiet = 0; snap.touches.from = snap.touches.days[27].date; } }
  // macOS and Linux have neither trap (yet)
  if (Q.get('os') === 'darwin' || Q.get('os') === 'linux') for (const o of [snap.traps, settings]) { o.clipboard.supported = false; o.miners.supported = false; }
  snap.traps.undo = { on: settings.undo.on, supported: settings.undo.supported };
  if (Q.get('undocap')) settings.undo.capPercent = +Q.get('undocap'); // (a cap chosen before 3% was the default: 10, 15, 20)
  if (Q.has('noundo')) { settings.undo.supported = snap.traps.undo.supported = false; settings.undo.why = "ransomware undo isn't available on Linux"; }
  if (Q.has('nosupport')) { for (const o of [snap.traps, settings]) { o.clipboard.supported = false; o.miners.supported = false; } settings.netshield.supported = snap.traps.netshield.supported = false; }
  const NS = settings.netshield;
  // what a first install leaves off until the tour turns it on
  if (tourLeft.includes('phone')) settings.phone = { on: false, via: '', describe: '', minTier: 'warn' };
  for (const k of ['clipboard', 'miners']) if (tourLeft.includes(k)) settings[k].on = snap.traps[k].on = false;
  if (tourLeft.includes('netshield')) { NS.on = false; NS.filtering = false; for (const l of NS.lists) { l.on = false; l.blockedToday = 0; } NS.today.blocked = 0; NS.recent = []; }
  if (Q.has('nsoff')) { NS.on = false; NS.filtering = false; }
  // "What's new" after an update from the terminal-only ABA (internal/whatsnew, fixture whatsnew.json):
  // ?whatsnew=1 shows every item, NetShield off; ?whatsnew=app only that one. Seen IDs are remembered.
  const newsSeen = new Set();
  let news = Q.has('whatsnew') ? clone(F.whatsnew).filter(it => Q.get('whatsnew') === '1' || Q.get('whatsnew').split(',').includes(it.id)) : [];
  if (news.some(it => it.id === 'netshield')) { NS.on = false; NS.filtering = false; for (const l of NS.lists) { l.on = false; l.blockedToday = 0; } NS.today.blocked = 0; NS.recent = []; }
  if (Q.has('nsempty')) { NS.recent = []; NS.allow = []; NS.today = { blocked: 0, answered: 0, avgMs: 0 }; for (const l of NS.lists) l.blockedToday = 0; }
  if (Q.has('nspaused')) NS.pausedUntil = new Date(Date.parse(snap.now) + 3600000).toISOString();
  if (Q.has('nsstarting')) { NS.filtering = false; NS.problem = 'its block lists aren’t downloaded yet'; }
  function nsSync() { // Home's tile follows the Settings model
    const t = snap.traps.netshield; t.on = NS.on; t.filtering = NS.on && NS.filtering; t.paused = !!NS.pausedUntil; t.blockedToday = NS.today.blocked;
    t.lists = NS.lists.filter(l => l.on).length; t.byCategory = NS.lists.filter(l => l.blockedToday).map(l => ({ id: l.id, label: l.label, count: l.blockedToday })).sort((a, b) => b.count - a.count);
  }
  nsSync();
  // a Telegram bot among the addresses (its token's shape is real; the token is made up)
  if (Q.has('bot')) for (const a of Object.values(alerts)) if (a.report) a.report.addresses.push({ kind: 'telegram-bot', label: 'Telegram bot', value: '7012345678:AAHfake-token-for-tests-0123456789ab', where: 'file', shareable: true, n: a.report.addresses.length + 1, action: 'report' });
  // an older service: no 30-day chart yet (Home lists the last harmless touches instead)
  if (Q.has('notouch')) { delete snap.touches; snap.absent = [...snap.absent, 'touchChart']; }
  if (Q.has('noreplant')) for (const b of baits.items.slice(0, 3)) { b.replant = false; b.replantWhy = b.files[0].path + ' changed after ABA made it (something else may use it now): ABA leaves it as it is'; }
  if (Q.has('update')) { for (const o of [snap.update, settings.update]) { o.latest = 'v0.10.3'; o.available = true; } }
  // The look (Settings › Display): ?theme=dark|light (else the system's), ?lang=es|pt-BR|fr|de (else
  // the browser's), ?zoom=125. SetPrefs keeps them for this page (and says the language it speaks).
  const LANGS = ['en', 'es', 'pt-BR', 'fr', 'de'];
  const sysLang = () => { for (const l of navigator.languages || []) { const b = l.split('-')[0]; const m = b === 'pt' ? 'pt-BR' : LANGS.find(x => x === b); if (m) return m; } return 'en'; };
  const prefs = { theme: ['dark', 'light'].includes(Q.get('theme')) ? Q.get('theme') : 'system', lang: LANGS.includes(Q.get('lang')) ? Q.get('lang') : 'system', zoom: [100, 125, 150, 175, 200].includes(+Q.get('zoom')) ? +Q.get('zoom') : 100 };
  // (kept across a reload, as the app keeps them in a file: the language changes by reloading)
  try { const kept = JSON.parse(sessionStorage.getItem('mock.prefs') || 'null'); if (kept) Object.assign(prefs, kept); } catch { /* none */ }
  const langNow = () => prefs.lang === 'system' ? sysLang() : prefs.lang;
  const pending = [];
  let progress = { running: false, kind: '', events: [] };
  const step = text => progress.events.push({ event: 'step', text, time: new Date().toISOString() });

  function resolve(a, outcome, note, words) {
    a.outcome = outcome; a.status = 'resolved'; a.note = note; a.frozenNow = false; a.cutOff = false; a.buttons = [];
    if (words) a.did.push({ action: outcome, ok: true, words, time: new Date().toISOString() });
    const p = clone(F['home-protected']); p.preset = snap.preset; p.traps = snap.traps; p.quietDays = 0; snap = p;
    const row = history.items.find(i => i.id === a.id); if (row) row.outcome = outcome;
  }
  const exported = {}, undoPlans = {}; let fixedOnce = false;
  function plant(c, path, custom) {
    c.planted = true; c.health = 'ok';
    const now = new Date(Date.parse(snap.now)).toISOString();
    baits.items.push({ id: c.id, label: c.label, icon: c.icon, name: c.name, description: c.description, category: c.category, kind: c.kind, health: 'ok', custom: !!custom, createdAt: now, lastCheck: now, files: [{ path: path || 'C:\\Users\\sam\\AppData\\' + c.id, tripwire: true, size: 2048 }], hasText: c.kind === 'file', touchedBy: [] });
    baits.total++; baits.healthy++; snap.baits.total++; snap.baits.healthy++; snap.traps.baits++;
    snap.baits.tags.push({ id: c.id, label: c.label, icon: c.icon, health: 'ok' });
  }
  function phoneOn(j) {
    const p = { on: true, via: j.kind, minTier: j.minTier || settings.phone.minTier || 'warn' };
    if (j.kind === 'ntfy') { const t = j.ntfy.topic || 'kept-topic'; p.ntfy = { server: j.ntfy.server, topic: '********' + (t.length >= 10 ? t.slice(-2) : ''), hasToken: !!j.ntfy.token || !!(settings.phone.ntfy && settings.phone.ntfy.hasToken) }; p.describe = `ntfy (${j.ntfy.server}/${p.ntfy.topic})`; }
    if (j.kind === 'discord') { p.discord = { host: 'discord.com' }; p.describe = 'Discord webhook'; }
    if (j.kind === 'pushover') { p.pushover = { set: true }; p.describe = 'Pushover'; }
    if (j.kind === 'email') { const e = j.email; p.email = { host: e.host, port: e.port, implicitTls: !!e.implicitTls, username: e.username || '', hasPassword: !!e.password || !!(settings.phone.email && settings.phone.email.hasPassword), from: e.from || '', to: e.to }; p.describe = 'Email to ' + e.to; }
    settings.phone = p;
  }
  async function act(kind, id, arg) {
    calls.push(['Act', kind, id, arg]);
    if (Q.get('fail') === kind) { await wait(500); return { ok: false, message: "ABA couldn't do that: access is denied (mock)." }; }
    const a = alerts[id];
    switch (kind) {
      case 'kill': await wait(1400); if (!a) break; resolve(a, 'killed', 'killed', 'Killed it'); return { ok: true, message: `Killed ${a.program ? a.program.name : 'it'}. The evidence is saved.` };
      case 'resume': await wait(700); if (!a) break; resolve(a, 'resumed', 'let go once', 'Let it go, once'); return { ok: true, message: 'Unfrozen. It runs this once; ABA trusts nothing from it.' };
      case 'trust': await wait(700); if (!a) break; resolve(a, 'trusted', 'you trusted this program', 'Unfroze it'); return { ok: true, message: 'Trusted. ABA will leave it alone from now on.' };
      case 'release': await wait(700); if (a) resolve(a, 'resumed', 'released'); return { ok: true, message: 'Reconnected.' };
      case 'instant': case 'recorder': await wait(350); settings[kind] = arg === 'on'; snap.traps[kind] = arg === 'on'; return { ok: true, message: '' };
      case 'clipboard': case 'miners': await wait(350); settings[kind].on = arg === 'on'; snap.traps[kind].on = arg === 'on'; return { ok: true, message: '' };
      case 'auto-update': await wait(350); settings.update.auto = snap.update.auto = arg === 'on'; return { ok: true, message: `Updates ${arg === 'on' ? 'install themselves' : 'wait for you'} now.` };
      case 'update-channel': { await wait(350); if (arg !== 'beta' && arg !== 'stable') break; settings.update.beta = snap.update.beta = arg === 'beta'; return { ok: true, message: arg === 'beta' ? 'This PC gets betas now: new versions a few days early, signed and checked like every release.' : 'Releases only.', details: { channel: arg } }; }
      case 'preset': { await wait(450); const p = settings.presets.find(x => x.id === arg); if (!p) break; settings.preset = arg; snap.preset = { id: p.id, name: p.name, says: { alert: 'On a catch: tell you, stop nothing', balanced: 'On a catch: freeze it, cut its internet', strict: 'On a catch: freeze it, take this PC offline' }[arg] }; return { ok: true, message: `Protection level: ${p.name}.` }; }
      case 'bait-show': {
        await wait(300); const b = baits.items.find(x => x.id === id); if (!b) break;
        return { ok: true, message: '', details: { files: b.files.map((f, i) => i === 0 ? { path: f.path, size: f.size, binary: false, text: 'gmail      sam.k.wright@gmail.com      Tr0ub4dor&3-horse\nbank       sam.wright                  correct-staple-9\n<img src=x onerror=alert(9)> <script>alert(10)</script>\n' } : { path: f.path, size: f.size, binary: true, text: '' }) } };
      }
      case 'test': {
        progress = { running: true, kind, events: [] };
        step('A harmless fake stealer is about to read password list on the Desktop.'); await wait(1300);
        step('Waiting for ABA to catch it…'); await wait(1700);
        step('Caught and frozen.'); await wait(300);
        progress.running = false;
        return { ok: true, message: 'ABA caught the test.', details: { alertId: F['alert-test'].id, latencyMs: 110, instant: true } };
      }
      case 'update-check': await wait(900); return { ok: true, message: snap.update.available ? `${snap.update.latest} is available.` : 'You have the newest version.', details: { current: snap.update.version, latest: snap.update.latest, available: snap.update.available } };
      case 'update': progress = { running: true, kind, events: [] }; step('Downloading ' + snap.update.latest); await wait(1500); step('Installing and restarting the service'); await wait(1500); progress.running = false; for (const o of [snap.update, settings.update]) { o.version = o.latest; o.available = false; } return { ok: true, message: 'Updated to ' + snap.update.latest + '.' };
      case 'phone-test': await wait(800); return settings.phone.on ? { ok: true, message: 'Sent. Check your phone.' } : { ok: false, message: 'Phone alerts are off.' };

      // ---- the rest of the CLI (PARITY.md) ----
      case 'alert-json': await wait(200); if (!a) break; return { ok: true, message: '', details: clone(a) };
      case 'autopsy-now': await wait(1500); if (!a) break; if (!a.frozenNow) return { ok: false, message: 'It is no longer frozen: there is nothing to look into.' }; return { ok: true, message: 'Looked into it again. The report is up to date.' };
      case 'export-ioc': { await wait(600); if (!a) break; const n = (exported[id] = (exported[id] || 0) + 1); const path = 'C:\\Users\\sam\\Downloads\\aba-ioc-' + id + (n > 1 ? ` (${n})` : '') + '.json';
        return { ok: true, message: 'Saved to ' + path + '.', details: { path, ioc: { alert: id, program: a.program ? a.program.name : '', sha256: a.program ? a.program.sha256 : '', addresses: a.report ? a.report.addresses.map(x => x.value) : [] } } }; }
      case 'doctor': case 'doctor-fix': {
        await wait(kind === 'doctor' ? 1200 : 2000);
        const checks = [
          { level: 'ok', name: 'Service', detail: 'running, checked in 1 min ago' },
          { level: 'ok', name: 'Instant freeze', detail: 'armed on 14 baits' },
          { level: kind === 'doctor' && !fixedOnce ? 'warning' : 'ok', name: 'Windows auditing', detail: kind === 'doctor' && !fixedOnce ? 'file auditing is off: the backup watcher is blind' : 'on', fix: kind === 'doctor' && !fixedOnce ? 'ABA can turn it back on.' : '' },
          { level: kind === 'doctor' && !fixedOnce ? 'problem' : 'ok', name: 'Discord login bait', detail: kind === 'doctor' && !fixedOnce ? 'missing: the file was deleted' : 'in place', fix: kind === 'doctor' && !fixedOnce ? 'ABA plants it again.' : '' },
          { level: 'note', name: 'Clipboard bait', detail: 'waits until nobody is using the PC' },
        ];
        if (kind === 'doctor-fix') { fixedOnce = true; return { ok: true, message: 'Fixed 2 things.', details: { fixed: ['Turned Windows file auditing back on.', 'Planted the Discord login bait again.'], checks } }; }
        return { ok: true, message: fixedOnce ? 'Everything looks right.' : '2 things need a look.', details: { checks } };
      }
      case 'learn-days': { await wait(400); const d = +arg; if (!(d >= 0 && d <= 30) || String(d) !== arg) break;
        const until = d ? new Date(Date.parse(snap.now) + d * 86400000).toISOString() : undefined;
        settings.learning = trusted.learning.on = snap.protection.learning = d > 0; settings.learningUntil = trusted.learning.until = snap.protection.learningUntil = until;
        return { ok: true, message: d ? `Learning mode is on for ${d} day${d === 1 ? '' : 's'}.` : 'Learning mode is off.' }; }
      case 'learn-trust': { await wait(600); const ids = arg.split(','); const picked = trusted.suggestions.filter(x => ids.includes(x.id)); if (!picked.length || picked.length !== ids.length) break;
        for (const x of picked) trusted.rules.push({ id: x.id.split('').reverse().join(''), path: x.path, signer: x.signer, baits: x.baits, tricks: false, says: x.says });
        trusted.suggestions = trusted.suggestions.filter(x => !ids.includes(x.id)); return { ok: true, message: `Trusted ${picked.length} program${picked.length === 1 ? '' : 's'}.` }; }
      case 'ignore-add': { await wait(500); let j; try { j = JSON.parse(arg); } catch { break; }
        if (!(Q.get('os') && Q.get('os') !== 'windows' ? /^(\/|\*\*\/)/ : /^([A-Za-z]:\\|\*\*\\)/).test(j.path || '')) return { ok: false, message: 'The pattern must be a full path, like C:\\Program Files\\Backup\\*.exe.' };
        trusted.rules.push({ id: 'c0ffee' + String(trusted.rules.length).padStart(6, '0'), path: j.path, signer: j.signer || '', baits: [], tricks: !!j.allowTricks, note: j.note || '', says: (j.signer ? 'signed by ' + j.signer + '; ' : '') + 'all baits' + (j.allowTricks ? '; also when it reads in ways that look like evasion' : '') });
        return { ok: true, message: 'ABA leaves it alone from now on.' }; }
      case 'ignore-remove': { await wait(400); const i = trusted.rules.findIndex(r => r.id === id); if (i < 0) break; trusted.rules.splice(i, 1); return { ok: true, message: 'Taken back. ABA watches it again.' }; }
      case 'bait-add': { await wait(900); const c = catalog.items.find(x => x.id === id); if (!c || c.planted || !c.available) break; plant(c); return { ok: true, message: `Planted ${c.label}.` }; }
      case 'bait-add-file': { await wait(900); if (!(Q.get('os') && Q.get('os') !== 'windows' ? /^\/[^*?\\]+[^/]$/ : /^[A-Za-z]:\\[^*?"<>|]+$/).test(arg) || arg.includes('..')) return { ok: false, message: "That isn't a file ABA can use: give the full path, like C:\\Users\\sam\\Desktop\\bank logins.txt." };
        const name = arg.split('\\').pop(); const c = { id: 'custom-' + (0xa11 + baits.items.length).toString(16), label: name, icon: 'doc', name, category: 'Custom', kind: 'file', description: 'Your own file' };
        plant(c, arg, true); return { ok: true, message: `${name} is a bait now.` }; }
      case 'bait-remove': { await wait(700); const i = baits.items.findIndex(x => x.id === id); if (i < 0) break; const [b] = baits.items.splice(i, 1);
        baits.total--; baits.healthy -= b.health === 'ok' ? 1 : 0; snap.baits.tags = snap.baits.tags.filter(t => t.id !== id); snap.baits.total--; snap.baits.healthy -= b.health === 'ok' ? 1 : 0; snap.traps.baits--;
        const c = catalog.items.find(x => x.id === id); if (c) { c.planted = false; delete c.health; } return { ok: true, message: `Removed ${b.label}.` }; }
      case 'bait-rename': await wait(1400); return { ok: true, message: 'Every bait has new file names.' };
      case 'responses': { await wait(500); let j; try { j = JSON.parse(arg); } catch { break; } settings.responses = { info: [], warn: j.warn || [], critical: j.critical || [] }; settings.preset = 'custom'; snap.preset = { id: 'custom', name: 'Custom', says: 'On a catch: your own response' }; return { ok: true, message: 'Your own response is set.' }; }
      case 'recent': await wait(350); settings.cleanRecent = arg === 'on'; return { ok: true, message: '' };
      case 'tray': await wait(350); settings.tray.on = arg === 'on'; return { ok: true, message: arg === 'on' ? "ABA's icon is in the taskbar's corner." : "No icon in the taskbar's corner." };
      case 'open-at-startup': await wait(350); settings.tray.openAtStartup = arg === 'on'; return { ok: true, message: '' };
      case 'phone-set': { await wait(1300); let j; try { j = JSON.parse(arg); } catch { break; } secretsSent.push(arg);
        if (Q.get('failtest') === '1') { phoneOn(j); return { ok: true, message: "Saved, but the test didn't arrive: the server said 401 Unauthorized.", details: { tested: false, testError: '401 Unauthorized' } }; }
        phoneOn(j); return { ok: true, message: 'Saved. A test is on its way to your phone.', details: { tested: true } }; }
      case 'phone-off': await wait(400); settings.phone = { on: false, via: '', describe: '', minTier: settings.phone.minTier }; return { ok: true, message: 'Phone alerts are off.' };
      case 'phone-tier': await wait(350); settings.phone.minTier = arg; return { ok: true, message: '' };
      case 'phone-reveal': await wait(300); if (settings.phone.via !== 'ntfy') return { ok: false, message: 'Phone alerts are not set up with ntfy.' }; return { ok: true, message: 'Shown in a window of its own.' };
      case 'canary-on': { await wait(1500); let j; try { j = JSON.parse(arg); } catch { break; } secretsSent.push(arg); settings.canary = { on: true, email: j.email, tokens: [{ kind: 'aws_keys', bait: 'aws', label: 'Fake AWS keys' }, { kind: 'web', bait: 'passwords', label: 'A link in the password list' }] }; return { ok: true, message: 'Canary tokens made. Anyone who tries them is reported to you.' }; }
      case 'clipboard-test': await wait(2500); return { ok: true, message: 'A harmless fake clipper in your Temp folder is about to swap the fake wallet address ABA puts on the clipboard. Don\'t touch the mouse or keyboard for a few seconds. Bait out… Caught critical: it swapped the fake wallet address. Frozen while ABA proved it was the one. Cleaned up: the fake clipper was killed. ABA caught the fake clipper. Your clipboard is back as it was.' };
      case 'netshield': await wait(400); NS.on = arg === 'on'; NS.filtering = NS.on; if (!NS.on) NS.pausedUntil = undefined; nsSync(); return { ok: true, message: NS.on ? 'NetShield on: blocking ' + NS.lists.filter(l => l.on).map(l => l.label).join(', ') + '.' : 'NetShield off: name lookups go straight to your DNS servers again.' };
      case 'netshield-list': { await wait(400); const l = NS.lists.find(x => x.id === id); if (!l || (arg !== 'on' && arg !== 'off')) break; l.on = arg === 'on'; if (l.on && !l.names) { l.names = 12345; l.updated = snap.now; } if (l.on) NS.on = true; if (!NS.lists.some(x => x.on)) NS.on = false; nsSync(); return { ok: true, message: `${l.label} ${arg}.` }; }
      case 'netshield-allow': { await wait(350); const s2 = String(arg).trim().toLowerCase().replace(/^https?:\/\//, '').replace(/[/?#:].*$/, ''); if (!/^([a-z0-9_-]+\.)+[a-z]{2,}$/.test(s2)) return { ok: false, message: `"${arg}" isn't a site's name (like example.com)` }; if (!NS.allow.includes(s2)) NS.allow.push(s2); NS.allow.sort(); return { ok: true, message: `${s2} unblocked, and everything under it. Give it up to a minute.` }; }
      case 'netshield-unallow': { await wait(350); NS.allow = NS.allow.filter(a => a !== arg); return { ok: true, message: `${arg} is up to the lists again.` }; }
      case 'netshield-pause': await wait(350); NS.pausedUntil = arg === 'off' ? undefined : new Date(Date.parse(snap.now) + (+arg) * 60000).toISOString(); nsSync(); return { ok: true, message: arg === 'off' ? 'NetShield is blocking again.' : 'NetShield paused.' };
      case 'netshield-update': await wait(1500); return { ok: true, message: 'Block lists up to date: 1139755 names (0 changed).' };
      case 'netshield-forget': await wait(300); NS.recent = []; return { ok: true, message: 'The list of recently blocked sites is cleared.' };
      case 'miners-test': await wait(2500); return { ok: true, message: 'ABA caught the fake miner at its fake pool.' };
      case 'clipboard-key': await wait(300); if (!/^(bc1|[13]|0x|T)[A-Za-z0-9]{20,}$/.test(id)) return { ok: false, message: `${id} isn't an address ABA put out as a bait.` }; return { ok: true, message: 'Shown in a window of its own.' };
      // ransomware undo: the plan is a real `aba undo preview --json` (testdata/undo-plan.json)
      case 'undo': { await wait(600); if (arg !== 'on' && arg !== 'off') break; const u = settings.undo; u.on = arg === 'on'; snap.traps.undo.on = u.on;
        if (u.on) { u.copies = Math.max(1, u.copies); u.newest = u.newest || snap.now; u.oldest = u.oldest || snap.now; }
        return { ok: true, message: u.on ? 'Ransomware undo on. Copy taken.' : "Ransomware undo off: no new copies; ABA's copies stay until they age out" }; }
      case 'undo-now': await wait(800); settings.undo.copies++; settings.undo.newest = snap.now; return { ok: true, message: 'Copy taken.' };
      case 'undo-every': case 'undo-keep': case 'undo-cap': { await wait(300); const f = { 'undo-every': 'everyHours', 'undo-keep': 'keepDays', 'undo-cap': 'capPercent' }[kind];
        if (!settings.undo.choices[f].includes(+arg) || String(+arg) !== arg) break; settings.undo[f] = +arg; return { ok: true, message: '' }; }
      case 'undo-preview': { await wait(900); if (!a || !a.undo) break; const p = clone(F['undo-plan']);
        if (Q.has('hostile')) p.restore[0].path = 'C:\\Users\\sam\\Desktop\\<img src=x onerror=alert(7)>.docx';
        if (Q.has('nothing')) { p.restore = []; p.unsure = []; p.new = []; p.counts = { restore: 0, bytes: 0, unsure: 0, kept: 0, new: 0, skipped: 0 }; }
        undoPlans[id] = p; return { ok: true, message: '', details: p }; }
      case 'undo-restore': { const p = undoPlans[id]; if (!a || !p) break; const [dg, extra] = String(arg).split(',');
        if (dg !== p.digest) return { ok: false, message: 'Your files changed since the preview, so nothing was restored: look again.' }; arg = extra || ''; progress = { running: true, kind, events: [] }; step('Restored 0 of ' + p.counts.restore + ' files'); await wait(900);
        progress.running = false; const items = arg === 'unsure' ? p.restore.concat(p.unsure) : p.restore;
        a.undo.restored = snap.now; return { ok: true, message: `Restored ${items.length} file(s).`, details: { alert: id, at: snap.now, restored: items.map(i => ({ path: i.path, kept: i.kind === 'damaged' ? i.path.replace(/(\.[^.\\]+)?$/, ' (damaged copy)$1') : undefined })), failed: [], bytes: p.counts.bytes, record: 'C:\\ProgramData\\FileAccessMonitor\\undo\\restore-' + id + '.json' } }; }
      // ---- the extras: shut a webhook down, report a bot, ticks, replant, weekly summary ----
      // ?takedown=deleted|already-gone|failed|rate-limited picks what Discord says (default: deleted).
      case 'webhook-delete': case 'bot-report': {
        await wait(kind === 'webhook-delete' ? 1100 : 300); if (!a || !a.report || !/^[1-9][0-9]{0,2}$/.test(arg)) break;
        const ad = a.report.addresses.find(x => x.n === +arg); if (!ad) break;
        if (kind === 'bot-report') {
          if (ad.action !== 'report') return { ok: false, message: `address ${arg} isn't a Telegram bot` };
          const bot = ad.value.split(':')[0];
          return { ok: true, message: '', details: { n: +arg, report: { to: 'abuse@telegram.org', subject: 'Malware is sending stolen data to Telegram bot ' + bot, botId: bot,
            body: 'Hello,\n\nA malicious program (an information stealer) that ran on my computer was set up to send what it steals to a Telegram bot.\n\nBot ID: ' + bot + '\nBot token, as found in the program: ' + ad.value + '\n\nPlease shut this bot down.\n\nThank you.\n',
            notes: ["Send it from your own email, from any device. ABA doesn't send it for you.", "It holds the bot's ID and key, and the program's fingerprint: nothing of yours."] } } };
        }
        if (ad.action !== 'shutdown') return { ok: false, message: `address ${arg} isn't a Discord webhook: ABA only deletes those` };
        const state = Q.get('takedown') || 'deleted', t = new Date(Date.parse(snap.now) + 60000).toISOString();
        const words = { deleted: "Deleted. Discord took the webhook down: the thief's program can't send anything there any more, from any computer.",
          'already-gone': "It was already gone: Discord says this webhook doesn't exist any more (someone deleted it, maybe Discord itself).",
          failed: "ABA couldn't reach Discord (no such host). The webhook may still work: try again once this computer is online.",
          'rate-limited': 'Discord asked to wait before trying again (30 seconds). Nothing was deleted yet.' }[state];
        ad.takedown = { state, words, time: t }; if (state === 'rate-limited') ad.takedown.retryAt = new Date(Date.parse(snap.now) + 30000).toISOString();
        return state === 'deleted' || state === 'already-gone' ? { ok: true, message: words, details: { n: +arg, takedown: ad.takedown } } : { ok: false, message: words };
      }
      case 'step-done': case 'step-undo': {
        await wait(250); if (!a || !a.todo || !/^[0-9a-f]{12}$/.test(arg)) break;
        const st = a.todo.steps.find(x => x.id === arg); if (!st) return { ok: false, message: 'alert has no such step (the list may have changed: look again)' };
        st.done = kind === 'step-done'; a.todo.done = a.todo.steps.filter(x => x.done).length;
        return { ok: true, message: `${st.done ? 'Done' : 'Not done'}: ${st.text}`, details: { step: arg, done: st.done, doneCount: a.todo.done, total: a.todo.steps.length } };
      }
      case 'bait-replant': {
        await wait(1200); const b = baits.items.find(x => x.id === id); if (!b) break;
        if (!b.replant) return { ok: false, message: `${id} wasn't replanted: ${b.replantWhy || 'it can’t be'}` };
        b.createdAt = new Date(Date.parse(snap.now)).toISOString(); b.health = 'ok'; delete b.healthNote;
        return { ok: true, message: 'planted again with fresh fake content: ' + b.name };
      }
      case 'weekly-summary': {
        await wait(350); if (arg !== 'on' && arg !== 'off') break;
        if (arg === 'on' && !settings.phone.on) return { ok: false, message: 'phone alerts aren’t set up: set them up first, then switch the weekly summary on' };
        settings.phone.weekly = arg === 'on'; return { ok: true, message: arg === 'on' ? 'Your phone gets a short summary once a week, on Sunday evening.' : 'No weekly summary.' };
      }
      case 'uninstall': await wait(2500); uninstalled = true; return { ok: true, message: arg === 'purge' ? 'ABA is removed, and its history with it.' : 'ABA is removed. Your alert history is kept.' };
    }
    return { ok: false, message: `no such thing: ${kind} ${id}` };
  }

  const full = fn => (...a) => mode === 'full' ? fn(...a) : Promise.reject(new Error('this needs administrator rights: use Open ABA'));
  const API = {
    Info: async () => ({ mode, elevated: mode === 'full', version: snap.version, alert: Q.has('open') ? (pick ? pick.id : snap.waiting[0] ? snap.waiting[0].id : '') : '', runtime: 'mock', guard: { ok: true }, selftest: false, probe: Q.has('probe'), welcome: mode === 'full' && tourLeft.length > 0 && !welcomed, tour: mode === 'full' ? tourLeft.slice() : [], os: Q.get("os") || "windows", prefs: clone(prefs), lang: langNow(), systemTheme: Q.get('systheme') || undefined,
      whatsNew: mode === 'full' && !(tourLeft.length > 0 && !welcomed) ? clone(news.filter(it => !newsSeen.has(it.id))) : [] }),
    Snapshot: full(async () => { if (Q.has('nodata')) throw new Error('open C:\\ProgramData\\FileAccessMonitor\\config.json: Access is denied.'); return clone(snap); }),
    Alert: full(async id => { calls.push(['Alert', id]); if (!alerts[id]) throw new Error('no alert ' + id); return clone(alerts[id]); }),
    History: full(async () => clone(history)),
    Baits: full(async () => clone(baits)),
    Settings: full(async () => clone(settings)),
    Locked: async () => clone(F[Q.get('home') === 'frozen' ? 'locked-frozen' : 'locked']),
    Catalog: full(async () => { calls.push(['Catalog']); return clone(catalog); }),
    Trusted: full(async () => clone(trusted)),
    WelcomeDone: async () => { calls.push(['WelcomeDone']); welcomed = true; return mode === 'full'; },
    WhatsNewSeen: async ids => { calls.push(['WhatsNewSeen', (ids || []).join(',')]); for (const id of ids || []) if (F.whatsnew.some(it => it.id === id)) newsSeen.add(id); return mode === 'full'; },
    SetupLeft: async left => { calls.push(['SetupLeft', (left || []).join(',')]); welcomed = true; tourLeft = tourLeft.filter(it => (left || []).includes(it)); if (!tourLeft.some(it => it !== 'updates')) tourLeft = []; return mode === 'full'; },
    Act: (kind, id, arg) => mode === 'full' ? act(kind, id, arg) : Promise.resolve({ ok: false, message: 'this needs administrator rights: use Open ABA' }),
    Progress: async () => clone(progress),
    OpenElevated: async () => { calls.push(['OpenElevated']); await wait(300); return Q.has('uac') ? '' : "Windows didn't start ABA as administrator (mock)."; },
    Copy: async text => { calls.push(['Copy', text]); window.__copied = text; return true; },
    Pending: async () => pending.shift() || '',
    SetPrefs: async (theme, lang, zoom) => {
      calls.push(['SetPrefs', theme, lang, zoom]);
      const ok = ['system', 'dark', 'light'].includes(theme) && (lang === 'system' || LANGS.includes(lang)) && [100, 125, 150, 175, 200].includes(zoom);
      if (ok) { Object.assign(prefs, { theme, lang, zoom }); try { sessionStorage.setItem('mock.prefs', JSON.stringify(prefs)); } catch { /* none */ } }
      return { saved: ok && mode === 'full', lang: langNow() };
    },
    SelftestDone: async () => {}, Probe: async () => ({ clicks: 0, keys: 0 }), ProbeConfirm: async () => ({ clicks: 0, keys: 0 }),
  };
  window.go = { main: { API } };
  window.runtime = { WindowMinimise: () => calls.push(['min']), WindowToggleMaximise: () => calls.push(['max']), Quit: () => calls.push(['quit']) };
  window.__abaDev = {
    tier: Q.get('tier') || undefined, reduced: Q.has('reduced') ? true : (Q.has('motion') ? false : undefined), manual: Q.has('manual'),
    screen: Q.get('screen') || '', stageH: Number(Q.get('stageh')) || 0, alert: pick && !Q.has('open') ? pick.id : '', fixedNow: !Q.has('realnow'), calls,
    // a catch while the app is open: the alert goes into the snapshot and the open request
    // (a notice, catchNow('notice'), freezes nothing: it goes into the history and the open request)
    catchNow(name = 'frozen-sent') {
      const a = clone(F['alert-' + name]); alerts[a.id] = a;
      if (a.notice) history.items.unshift({ id: a.id, shortId: a.shortId, time: a.time, category: a.category, tier: a.tier, outcome: a.outcome, program: '', title: a.title, line: a.summary, icon: 'system', test: false, notice: true });
      else { const fz = clone(F['home-frozen']); fz.preset = snap.preset; snap = fz; }
      pending.push(a.id);
    },
    state: () => ({ prefs: clone(prefs), snap, settings, alerts, catalog, trusted, baits, uninstalled, tourLeft, newsSeen: [...newsSeen] }),
    secretsSent,
  };
  // ?catchin=5: a stealer is caught 5 seconds after the page opens (for a screen reader to hear it arrive)
  if (Number(Q.get('catchin')) > 0) setTimeout(() => window.__abaDev.catchNow(), Number(Q.get('catchin')) * 1000);
})();
