# appapi: the contract between the app's page and Go

Schema 1. The Go types are in `types.go` (each field commented); the
fixtures in `testdata/*.json` are real output of the builders for realistic
scenarios (`scenarios_test.go`) and are checked by `go test`. Build and test
the page against them.

**Every string may come from a caught program** (its file name, command
line, download address, the webhook it sends to, file names in its zip).
Show strings with `textContent` / text nodes only, never `innerHTML`,
attributes built by concatenation, or URLs you navigate to.
`alert-hostile.json` is full of such strings: it must render as plain text.

Times are RFC 3339 (UTC in the fixtures; show them in local time). Sizes
are bytes. Optional times are left out when unknown. Lists are always
present (`[]`, never `null`).

`absent` (on every model that has it) lists parts of the design the
app does not have data for. Hide those parts:

| absent value | hide |
|---|---|
| `touchChart` | Home: "Bait touches, last 30 days" (the service hasn't started its activity log yet: an older service, or not run since the update); show the last harmless touches (`recentQuiet`) instead |
| `blockedSends` | Full report: "3 sends blocked", "194 KB never left", the blue "stopped by the freeze" flow |
| `programSize` | Full report: the program's Size row |
| `heartbeatTrace` | Baits: the heartbeat line (show "Armed, checked N min ago" from `lastCheck`) |

## Bridge (window.go.main.API)

All methods return promises. IDs are checked in Go; anything not on disk is
an error.

| method | returns | notes |
|---|---|---|
| `Info()` | `{mode, elevated, version, alert, runtime, guard, selftest, probe, welcome, tour, whatsNew, os?, service?, softwareGL?, gl?}` | `mode` "full" or "locked"; `alert` is the alert the app was opened for (`--alert`), or ""; `tour` is what a first install left for the welcome tour to ask (`internal/tour` items), `welcome` whether the tour comes up by itself now; `whatsNew` is the "What's new" card's items (`internal/whatsnew`, fixture `whatsnew.json`): what an update brought that this PC wasn't shown, never with the tour; an item has an `action` (Act kind and argument: its "Turn on") or an `open` {screen, tab?, label} (its button only goes there: ransomware undo's opens Settings › Undo, nothing is turned on from the card). Ransomware undo is never a `tour` item (an old install's "undo" is dropped). macOS and Linux only (docs/app-unix.md): `os` (`darwin`, `linux`; absent: Windows) for the page's words and paths ("Mac", "computer", `/…`), `service` why ABA's service didn't answer, `softwareGL` the machine draws without a GPU (WebKit hides the renderer's name: the page draws its light scene), `gl` the renderer |
| `Snapshot()` | Snapshot | Home + the frame (title bar state, version) |
| `Alert(id)` | Alert | Caught screen + Full report |
| `History()` | History | |
| `Baits()` | Baits | |
| `Settings()` | Settings | |
| `Catalog()` | Catalog | every bait ABA knows, for "Add a bait" (looks at the disk: call it when that screen opens, not on a timer) |
| `Trusted()` | Trusted | trusted programs, suggestions, learning mode |
| `Locked()` | Locked | the only data method that works in locked mode |
| `Act(kind, id, arg)` | Result `{ok, message, details?}` | see Actions |
| `Progress()` | `{running, kind, events: [Event]}` | events of the running `test` / `update` (poll every ~300 ms while Act is pending) |
| `OpenElevated()` | string | locked view's "Open ABA": "" or why it didn't happen |
| `Copy(text)` | bool | puts text (max 256 KB) on the clipboard (the page can't) |
| `WelcomeDone()` | bool | the welcome tour was seen (or skipped): it doesn't come up by itself again |
| `WhatsNewSeen(ids)` | bool | the "What's new" card showed these items (turned on or not): they don't come up again; only known IDs count |
| `SetupLeft(left)` | bool | the tour was gone through to its end; `left` is what it still owes (a "Turn on" that failed), only items the install left count; nothing left: no more "Finish setting up" |
| `Pending()` | string | an alert ID to show now ("" if none): set when ABA catches something while the app is open (poll every ~2 s) |

On macOS and Linux the same methods are answered by the service over its
socket (package apphelp), which checks each request exactly as here; the
data methods return the same JSON.

In full mode the data methods read the files fresh on every call: call
them again after an action and every few seconds on the Caught screen (the
report fills in as `report.pending` turns false).

## Snapshot (`home-protected.json`, `home-frozen.json`)

- `protection.state`: `protected` | `frozen` | `isolated` | `attention` | `stopped`;
  `headline` the words for it ("Protected", "Something is frozen", "Offline:
  something was caught", "Needs a look", "Not running"); `problems` what's
  wrong in sentences; `serviceRunning`, `heartbeat`, `health[]` ({name, ok,
  detail}) the service's checks; `isolatedSince`; `learning`, `learningUntil`.
- `baits`: `total` planted, `healthy`, `lastCheck`, `byKind[]` ({category,
  total, healthy}; categories Files, Browsers, Wallets, Apps, Credentials,
  Custom), `tags[]` ({id, label, icon, health}) most tempting first: the
  labels in the scene.
- `quietDays`: whole days since the last catch (or install); -1 unknown.
  `lastCatch`: time of the last catch.
- `preset`: {id `alert|balanced|strict|custom`, name "Balanced", says "On a
  catch: freeze it, cut its internet"}.
- `traps`: {baits (count), instant, recorder, clipboard {on, supported},
  miners {on, supported}, netshield (below), undo {on, supported}
  (ransomware undo)}. Hide an unsupported trap.
  `netshield`: {supported, on, filtering, paused, blockedToday, byCategory[]
  {id, label, count} most first, lists (how many on)}: Home's capsule.
- `update`: see UpdateView below.
- `waiting[]`: AlertRows waiting for an answer, newest first. When the app
  opens without an alert and this isn't empty, go to the Caught screen of
  `waiting[0]`.
- `frozen[]`: {alertId, program, pid, since} what's frozen now.
- `recentQuiet[]`: the last ≤10 harmless touches (AlertRows).
- `touches` (absent: `touchChart`): "Bait touches, last 30 days" (package
  activity: counts only, kept by the service, administrators only).
  `days[]` {date `2006-01-02`, quiet, alerts} the last 30 days, oldest
  first, today last (`quiet`: harmless, noted quietly or by a program ABA
  trusts; `alerts`: touches that made or added to an alert); `from` the
  install day when it's within them (days before it are before ABA: draw
  nothing there); `catches[]` {alertId, date, time, label ("Hidden miner
  killed"), icon} the catches on those days, oldest first (the diamonds:
  open the alert); `total`, `quiet`. Safe tests aren't counted.

UpdateView: `version` running, `latest` newest seen, `available` (latest is
newer), `auto` (updates install themselves), `beta` (on the beta channel:
betas too, a few days early; docs/beta.md), `updatable` (false for a dev
build), `lastCheck`, `lastResult` (words), `updatedAt`.

## AlertRow (in History.items, Snapshot.waiting/recentQuiet)

`id`, `shortId` (the last part: what `aba kill` takes), `time`,
`category` (`stealer|miner|clipper|tamper|bait|test`), `tier`
(`info|warn|critical`), `outcome` (below), `program` (file name, "" for an
alert about ABA itself), `title` (ABA's full title), `line` (one short
sentence: "Stealer. Opened the Discord login bait."), `bait` (first bait's
label), `access` (what was done to it: `read|delete|write|swap|mine`; the
page writes `line` in the app's language from it), `icon` (`stealer|miner|clipper|trusted|quiet|test|system`), `test`.
`notice` (true, else absent): no program was caught; ABA tells you
something about itself (ransomware undo or file auditing switched off, a
bait put back or retired, restore copies gone). The page calls it a notice
("Heads up."), never a catch; it's no ice cube in History. A miner or
clipper the trap saw without telling which program is still a catch.

`outcome`: `frozen` (frozen now, waiting), `cut-off` (internet cut, not
frozen, waiting), `killed`, `trusted` ("It's mine"), `resumed` (let run once,
nothing trusted), `stopped` (was frozen; ended or released since),
`alerted` (told you, did nothing), `noted` (harmless, noted quietly),
`answered` (other).

## History (`history.json`)

`counts`: {total, caught (stopped or critical, not tests), frozen (now),
killed, trusted, quiet, tests}; `items[]` every alert newest first. The
12-week calendar is drawn from `items[].time` and `outcome`/`icon`.

## Alert (`alert-*.json`)

- Same as AlertRow: `id`, `shortId`, `time`, `category`, `tier`, `outcome`,
  `title`, `test`, `notice`; plus `status` (`open|resolved|noted`), `note` (how it was
  answered), `summary`, `learning`.
- `frozenNow`, `frozenSince` ("Held in ice for 0:50" counts from here),
  `cutOff` (its internet is cut now), `isolated` (the PC is offline for this
  alert), `instant` (caught the moment it opened the bait), `latencyMs`
  ("froze it 0.12 s later"; 0 = unknown).
- `program` (absent for alerts about ABA itself): `name`, `path`, `pid`,
  `signed`, `signer`, `signature` (a sentence: "None. Nobody vouches for this
  file."), `sha256`, `folder` ("your Downloads folder", or ""), `startedBy`,
  `commandLine`, `user`, `exited`, `origin` {url, referrer, via, line}
  (where the browser said it was downloaded from: a lead, not proof),
  `startChain` (what started it, oldest first, ending with it:
  "explorer.exe → ecmds.exe (pid 4410) → rundll32.exe"; only when more than
  one program led to it, else `startedBy` says the one), `startSteps[]`
  (the same step by step, for the page's language: {name, pid (when it's
  said), ended (then it's "a program that has ended (pid …)")}), `payload` (a
  Windows host program's: rundll32, regsvr32, mshta, wscript/cscript,
  PowerShell; `alert-host-program.json`) {kind (`dll|cpl|script|file|code|url|com`),
  label ("Ran this DLL"), line (all of it in words), path, entry (the
  function rundll32 called), code (kind `code`: code written into its command
  line), clsid (kind `com`: the COM object), note (why ABA didn't look at it: on another computer, reached
  through a link, held by another program, too big; or that it's one of
  ABA's baits), unchecked (from the command line only so far: ABA looks for
  the file a moment after the alert, then the alert changes),
  signed, signer, signature ("not signed", "signed by …"; "" not checked),
  sha256, origin {url, referrer, via, line}}, `modules[]` (the add-ons (DLLs)
  it had loaded that aren't Windows' own nor its own maker's, unsigned first,
  at most 20; filled in a moment after the alert, while it's frozen; named
  by Windows from what's mapped into it, not the program's own list) {path,
  signed, signer, signature ("not looked at: …" when skip), sha256, skip}, `modulesMore` (the ones left out), `modulesIncomplete` (a sentence
  when ABA couldn't finish the list: show it with the list),
  `security[]` (sentences: a security company signed it, what it ran, or what
  started it; for the person to judge, nothing is trusted for it),
  `securityNotes[]` (the same as facts, for the page's language: {of
  (`program|payload|parent`), noun (`dll|script|file`, of a payload), name (a
  parent's), signer, vendor ("ESET")}; the app says `alerts.SecurityJudge`
  once after them). Every
  string in `payload` and `modules` is the attacker's choice: text only
  (hidden characters already shown as ‹U+…› by Go, and again by the bridge).
- `baits[]`: {id, label, icon, name, path, access (`read|delete|write|swap|mine`), time}.
- `reasons[]`: why ABA rated it so.
- `browser` ("Chrome"), for an alert about a genuine browser going through
  its fake profile. `keptRunning`: it's the browser you're using, left
  running (its internet cut): `frozenNow` and "kill" are then about
  `injectors`, the programs frozen for putting their code into it (never the
  browser), and `injectorStarters`, what started the copy of the browser
  they did that through, frozen with it; `otherAccess` names signed programs that also have access to it,
  left alone as usually normal. `onScreen`: a browser with a window on your
  screen frozen whole because what started it (`startedBy`, in
  `startedWhere`: "downloads", "desktop", "temp" or a folder's path) is
  untrusted; "resume" gives it back (`alert-browser-kept.json`,
  `alert-browser-onscreen.json`: new fixtures with these fields, written on
  Windows like the others; their reasons and actions are shortened: a real
  alert of the kind has more reasons, e.g. 6 for the `.bat` case).
- `undo` (`alert-ransomware.json`; absent unless it's a critical catch of a
  program that went at files): {ransomware (it went to overwrite or delete
  baits: "Undo the damage"; else it read one: "Did it change your files?"),
  supported (hide the section when false), on, copies (ABA's from before the
  catch), restored? (when a restore was done)}. The plan comes from the
  `undo-preview` action, the restore from `undo-restore`.
- `did[]`: {action, ok, words ("Froze it", "Cut its internet", "Couldn't
  kill it: …"), time}.
- `buttons[]`: the answers it takes, in order: `kill` ("Kill it",
  recommended), `resume` ("Unfreeze once"), `trust` ("It's mine"), `release`
  ("Reconnect this PC"). Empty: nothing to answer (show what happened).
- `trustForGood`: "It's mine" trusts it from now on (for the baits it
  read); false: it lets it run this once and trusts nothing (say so, and
  act `trust` with the argument `once`, so it does exactly that). An
  unsigned program whose fingerprint ABA reads a moment after the alert
  counts as trusted for good from the start (`alert-test.json` changed to
  true for that).
- `checklist[]`: what to do after a critical catch (sentences; no ticks).
- `todo` (absent: nothing to do): "Do these now" as the report shows it,
  with the ticks: `urgent` ("Do these now", else "To be safe"), `steps[]`
  {id, text, done}, `done` ("1 of 3 done"). The finished report's steps,
  else a critical catch's checklist. A tick is Act `step-done` / `step-undo`
  with the step's `id` (it stays with the step's words); ABA keeps the
  ticks in the alert (`aba alerts done`, `aba alerts show` shows them).
- `mine` {pool, wallet, agent} for a miner; `clipper` {wallet, note} for a
  clipper.
- `report`: the full report, absent when ABA didn't look into the program.

### report

- `pending` (still looking: show a spinner, poll), `started`, `finished`.
- `answer` to "did it take my real data?": `read` | `no-sign` | `cannot-tell`;
  `tone` `bad|warn|good`; `headline`; `summary[]`.
- `steps[]` "Do these now" (urgent when `stepsUrgent`, else "To be safe").
- `unsure[]` why ABA can't be sure; `leads[]` hints without proof.
- `dataLeft`: `sent` (assume taken) | `nothing` (proved nothing left once it
  had your data) | `cannot-tell` (with `dataLeftWhy[]`) | "" (not looked at).
- `baitAt` (the timeline's zero), `processStart`, `frozenAt`.
- `timeline[]`: {at, offsetMs (from baitAt; negative = before), kind
  `start|read|send|bait|frozen`, label ("Read your real Chrome cookies",
  "Sent 4.1 KB to discord.com", "Opened the Discord login bait", "Frozen"),
  detail, bad}. "Ran free for 1.9 s" = frozen.offsetMs − start.offsetMs.
- `reads[]`: {store, name ("your Chrome"), kind, path, at, offsetMs, count,
  pid, image, how (how ABA knows)}.
- `sends[]`: {to (address:port), host (name it looked up), bytes,
  bytesAfter, after (sent after it had your data), first, last, offsetMs,
  conns, lan, udp, pid, image, via}. "What left your PC" draws these.
- `addresses[]`: {kind `discord-webhook|telegram-bot|url|connection`, label,
  value, where `memory|file|memory+file|connection`, shareable, n, action,
  takedown}. "Where it was sending": show the first webhook/bot; Copy uses
  `Copy(value)`. `n` is the address's number in the alert: what
  `webhook-delete` and `bot-report` take (the page never sends an address
  back). `action`: `shutdown` (a Discord webhook: "Shut down this webhook",
  ask first), `report` (a Telegram bot: "Report this bot"), or "".
  `takedown` (absent: not tried) {state `deleted|already-gone|failed|rate-limited`,
  words, time, retryAt?}: deleted and already-gone are done (no button);
  failed offers "Try again"; rate-limited too, not before `retryAt`.
- `staged[]`: {path, name, folder, size, appeared, heldOpen (certainly
  its), what, archive, entries[] {name, size, tag, what}, more (not listed),
  saved (copy in evidence), baits, real}. `tag`: `bait` (fake, nothing lost),
  `real-copy` (the same bytes as your real file: "Real"), `named-like`
  (named like one, contents differ), "" (unknown).
- `unpacked[]` {dir, files, size}: its own code, unpacked while it ran.
- `watched[]` {name, state `watched|absent|not-seen`, why, since}.
- `openFiles[]` {path, pid, what}; `left[]` what will start it again.
- `attackerWallet`, `walletNote`.
- `evidence`: {saved, folder (admin-only), memoryImage, memoryScanned}.
- `notes[]` what couldn't be looked at.
- `sections[]` {key, title, lines[]}: the whole report as text (what `aba
  autopsy` prints; keys: answer, steps, unsure, leads, sent, reads, watched,
  open, staged, left, addresses, program, did, evidence, notes). "Copy" /
  "Save a shareable summary" copy these; show any section the layout
  doesn't cover as plain lines.

## Baits (`baits.json`)

`total`, `healthy`, `lastCheck`, `serviceRunning`, `checks[]` (= health:
"Instant freeze armed", "Backup watcher on", …), `items[]`:
{id, label, icon, name (catalog name), description ("Fake token, next to
the real one"), category, kind (`file|decoy|canary`), health
(`ok|missing|error`), healthNote, custom, createdAt, lastCheck, files[]
{path, tripwire, size}, hasText ("See what's inside" has text: Act
`bait-show`), touchedBy[] {alertId, program, time, outcome, access},
replant ("Replant" can plant it again with fresh fake content: Act
`bait-replant`), replantWhy (why not, when it can't: a file of yours, a
file something rewrote since, a retired decoy)}.

Icons (baits): `doc grid hashi vault globe chrome firefox wallet telegram
discord server cloud key git`.

## Settings (`settings.json`, `settings-custom.json`)

`preset` (`alert|balanced|strict|custom`), `presets[]` {id, name, says,
does[] of `alert|freeze|cut|offline`}, `instant`, `recorder`, `clipboard`
{on, supported}, `miners` {on, supported}, `netshield` (below), `phone`
(below), `update` (UpdateView), `learning`.

`netshield` (docs/netshield.md): `supported` (`why` when not: hide the tab),
`on`, `filtering` (lookups go through it now; `problem` says why not),
`pausedUntil`, `names` (sites the lists that are on block), `lists[]` {id
(for `netshield-list`), label, says, caveat, warn (a few words for next to its switch: the DNS bypass list's "can stop VPN apps"), on, recommended, names (0: not
downloaded), updated, problem (the last download was refused or failed: the
copy in use stays), blockedToday}, `allow[]` (sites unblocked), `maxAllow`,
`today` {blocked, answered, avgMs}, `recent[]` {time, name, listed, category,
count} newest first (names come from lookups programs made: text only),
`source` (who makes the lists, and their license).

`undo` (`settings-undo.json`; docs/ransomware-undo.md): `supported` (`why`
when not: hide the tab), `on`, `everyHours`, `keepDays`, `capPercent`
(`choices` {everyHours, keepDays, capPercent} lists the values each takes,
the default first: 3 % of the disk since 2026-12-01; a cap chosen before
that, 10/15/20, is kept and shown though no longer a choice; on a Mac "keep"
is a day whatever it says: macOS's limit, and there's no cap),
`copies` (ABA's), `held` (kept longer for a catch), `newest`, `oldest`,
`disks[]` {volume, total, free, known, used, max (-1 unlimited, 0 none),
at} (`known`: Windows' shadow storage figures), `lastTry`, `lastError`,
`lastSkip`, `vanished[]` (ABA's copies deleted by something else), `problem`
and `warn` (sentences, or absent).

The rest of `aba configure` (PARITY.md has every step):

- `learningUntil` (absent when off), `learningMatters` (learning mode
  changes anything only when suspicious readers get more than an alert:
  hide the learning control otherwise, as setup does).
- `responses` {info[], warn[], critical[]}: the actions each tier gets now
  (`freeze|block-program|kill|isolate|disable-adapters`; empty = only tell
  me). `actions[]` {id, says}: the ones a custom response may use. Setup
  lets you choose `warn` ("suspicious") and `critical`.
- `cleanRecent`: baits are kept out of Windows' Recent files.
- `tray` {supported, on, openAtStartup}: ABA's icon in the taskbar's corner
  (on unless switched off: Act `tray`) and its window as someone signs in
  (off unless switched on: Act `open-at-startup`). Only where `supported`
  (Windows; docs/tray.md).
- `canary` {on, email, tokens[] {kind `aws_keys|web`, bait, label}}.
- `phone`: {on, via `ntfy|discord|pushover|email`, describe ("ntfy
  (https://ntfy.sh/********cd)"), minTier `info|warn|critical`, and for the
  channel in use one of: `ntfy` {server, topic (masked: at most its last 2 characters), hasToken},
  `discord` {host}, `pushover` {set}, `email` {host, port, implicitTls,
  username, hasPassword, from, to}, and `problem` when alerts set up this way
  aren't sent (an ntfy server on plain http:// over the internet: "alerts
  aren't sent: ..."), and `weekly` (the weekly summary is on: Act
  `weekly-summary`; it goes only while phone alerts are on). **No stored secret is ever in it**:
  "Show my topic" is Act `phone-reveal` (the app shows it in its own
  window); a form saved with a secret field left empty keeps the stored one.

## Catalog (`catalog.json`)

`categories[]` in order; `items[]` {id (for `bait-add`), label, icon, name,
category, kind `file|decoy|canary`, description, caveat (why it's opt-in),
synced (its folder syncs to a cloud: a sentence), recommended, planted,
available, reason (why it doesn't fit this PC), health (planted only:
`ok|missing|error`)}. Offer "Add" for available, unplanted items, "Remove"
(`bait-remove`) for planted ones. Custom baits are in `Baits()` (`custom`).

## Trusted (`trusted.json`)

- `rules[]`: {id (for `ignore-remove`), path, signer, sha256, commandLine,
  dir, baits[] {id, label} (empty = every bait), tricks, note, says}.
- `suggestions[]`: programs that touched baits and could be trusted (what
  `aba learn` lists): {id (for `learn-trust`), program, path, signer (""
  = unsigned: say so, plainly), tier, count, last, baits[], says,
  recommended (tick it to start with), alerts[]}. Most frequent first.
- `learning` {on, until, matters}; `builtin`: what's trusted without a rule.

## Locked (`locked.json`, `locked-frozen.json`)

For a person without administrator rights: `mode` "locked", `version`,
`state`/`headline` (as Protection), `somethingFrozen` ("An administrator
needs to decide"), `isolated`, `baits`, `baitsHealthy`, `openAlerts` (the
alerts waiting for an answer, as Home's `waiting`: a safe test's open alert
waits for nothing; the same rules as Home decide `state` and
`somethingFrozen`, from the status file the service keeps),
`heartbeat`, `health[]`, `alert` (the ID the app was opened for, nothing
else about it). One button: "Open ABA" → `OpenElevated()`.

## Actions: `Act(kind, id, arg)` → `{ok, message, details}`

`message` is one or a few plain sentences to show. `ok` false: show the
message as the error. Unknown kinds, bad IDs and bad args are refused
before anything runs.

| kind | id | arg | does | details |
|---|---|---|---|---|
| `kill` | alert | | "Kill it" (saves the evidence first; may take up to ~90 s) | |
| `resume` | alert | | "Unfreeze once", trusts nothing | |
| `trust` | alert | `once` or nothing | "It's mine" (`once`: let it run this once, trust nothing) | |
| `release` | alert or "" | | reconnect / unfreeze / unblock everything (for that alert) | |
| `instant` `clipboard` `miners` `recorder` | | `on`/`off` | switch a trap | |
| `auto-update` | | `on`/`off` | updates install themselves | |
| `update-channel` | | `stable`/`beta` | "Get new versions early (beta)" (docs/beta.md) | `{"channel"}` |
| `preset` | | `alert`/`balanced`/`strict` | protection level | |
| `bait-show` | bait | | "See what's inside" (never opens the bait: the text ABA kept) | `{"files":[{"path","size","text","binary"}]}` |
| `test` | | | the safe test; progress via `Progress()` | `{"alertId": "…"}` |
| `update-check` | | | check for a new version | `{"current","latest","available","url","channel"}` |
| `update` | | | install it; progress via `Progress()` | |
| `phone-test` | | | send a test phone alert | |

The rest of the CLI (PARITY.md maps every command). `arg` that is JSON is a
string holding a JSON object (unknown fields are refused, 8 KB at most).

| kind | id | arg | does | details |
|---|---|---|---|---|
| `alert-json` | alert | | the alert file as is | the alert |
| `autopsy-now` | alert | | look into it again from here (only while it's frozen; can take ~30 s) | |
| `export-ioc` | alert | | write what's safe to share to the person's Downloads folder | `{"path", "ioc"}` |
| `doctor` | | | check everything | `{"checks": [{level `ok|note|warning|problem`, name, detail, fix}]}` |
| `doctor-fix` | | | repair, then check | `{"fixed": [sentences], "checks": […]}` |
| `learn-days` | | `0`–`30` | learning mode for N days from now; `0` ends it | |
| `learn-trust` | | suggestion IDs, comma-separated (≤ 50) | trust those programs | |
| `ignore-add` | | JSON `{"path", "signer"?, "note"?, "allowTricks"?}` | trust a program by its path pattern (`*` within a folder, `**` across) | |
| `ignore-remove` | rule ID | | stop trusting it | |
| `bait-add` | catalog ID | | plant it | |
| `bait-add-file` | | an absolute path | make that file a bait (made with fake passwords if it isn't there) | |
| `bait-remove` | bait ID | | take it away | |
| `bait-rename` | | | give every bait new file names | |
| `responses` | | JSON `{"warn": [...], "critical": [...]}` | your own responses (preset becomes `custom`) | |
| `recent` | | `on`/`off` | keep baits out of Recent files | |
| `phone-set` | | JSON, below | set up phone alerts, then send a test (when they changed; `tested` false and no `testError` when they didn't) | `{"tested": bool, "testError"?}` |
| `phone-off` | | | no phone alerts | |
| `phone-tier` | | `info`/`warn`/`critical` | which alerts reach the phone | |
| `phone-reveal` | | | the app shows the ntfy topic in its own window | |
| `canary-on` | | JSON `{"email"}` | make canary tokens (asks canarytokens.org; your address is shared with it) | |
| `clipboard-test` | | | the clipper test (don't touch mouse or keyboard for a few seconds) | |
| `clipboard-key` | a bait wallet address | | the app shows its private key in its own window | |
| `miners-test` | | | the miner test | |
| `uninstall` | | `""` or `purge` (also delete alert history) | remove ABA (`aba uninstall --from-app`: the CLI leaves the calling app open, if it really is the installed app, so it can show the canary tokens' links in its own window); the app closes 8 s after, deleting its own WebView2 profile | |
| `netshield` | | `on`/`off` | NetShield on or off | |
| `netshield-list` | a list's ID | `on`/`off` | block that list or not | |
| `netshield-allow` `netshield-unallow` | | a site (`example.com`, or an address with one) | unblock it (and everything under it), or let the lists block it again | |
| `netshield-pause` | | `1`–`1440` (minutes) or `off` | block nothing until then | |
| `netshield-update` | | | fetch the lists now (up to ~10 min) | |
| `netshield-forget` | | | clear the recent blocks | |
| `undo` | | `on`/`off` | ransomware undo on (takes the first copy, a few seconds) or off (no new copies; ABA's age out). Only from Settings › Undo: the tour and the What's new card never turn it on | |
| `undo-now` | | | take a copy now | |
| `undo-every` `undo-keep` `undo-cap` | | hours `2`/`4`/`8`/`24`; days `1`/`3`/`7`; percent `2`/`3`/`5` | how often, how long, how much of the disk (ABA's own copies, Windows) | |
| `undo-preview` | alert | | the dry run: what a restore would put back (up to a minute or two) | the plan: `{alert, program, from, to, stopped, manual?, copies: [{id, volume, created, ours, kind}], roots: [{path, id, moved?}], digest, restore, unsure, kept, new, skipped: [{path, kind, size?, was?, now?, nowSize?, copy, why}], counts: {restore, bytes, unsure, kept, new, skipped}, notes: [sentences], truncated?, incomplete?, scanned}` (each list at most 2000; counts complete) |
| `undo-restore` | alert | the preview's `digest`, then `,unsure` to also restore the files that changed without looking encrypted | restore, only if a fresh look finds exactly what the preview did (else it says to look again); progress via `Progress()` | `{alert, at, restored: [{path, as?, kept?}], failed: [{path, error}], bytes, record}` |
| `webhook-delete` | alert | the address's number (`n`, 1–999) | delete that Discord webhook (`aba ioc webhook-delete`): one DELETE to the webhook's own address, nothing of yours in it; refused while the PC is cut off; what came of it is kept in the alert (`takedown`). `ok` false when it wasn't deleted (the message says why) | `{"n", "takedown"}` |
| `bot-report` | alert | the address's number | write the report for Telegram's abuse desk about that bot (`aba ioc bot-report`); ABA sends nothing and never uses the bot's token | `{"n", "report": {to, subject, body, botId, notes[]}}` |
| `step-done` `step-undo` | alert | a step's `id` (12 hex) | tick a step of "Do these now" off, or not (`aba alerts done [--undo]`) | `{"step", "done", "doneCount", "total"}` |
| `bait-replant` | bait | | plant it again with fresh fake content, under the same name (`aba bait replant`); only a bait whose files are all ABA's, as ABA left them | |
| `weekly-summary` | | `on`/`off` | the weekly phone summary (`aba phone weekly`): only with phone alerts set up | |
| `tray` | | `on`/`off` | ABA's icon in the taskbar's corner (`aba tray`, Windows): the service starts or ends it in each session | |
| `open-at-startup` | | `on`/`off` | ABA's window opens as someone signs in (`aba open-at-startup`, Windows), with Windows' administrator prompt | |

`phone-set` takes `{"kind": "ntfy"|"discord"|"pushover"|"email", "minTier"?:
"info"|"warn"|"critical"}` plus the channel's own object:
`"ntfy": {"server": "https://ntfy.sh", "topic", "token"?}`,
`"discord": {"webhookUrl"}`, `"pushover": {"appToken", "userKey"}`,
`"email": {"host", "port", "implicitTls", "username"?, "password"?, "from"?, "to"}`.
A secret left out or "" (ntfy token, webhook, Pushover keys, password)
keeps the stored one when phone alerts already go the same way.

Events: `{event: "step"|"done", text, time}`.
