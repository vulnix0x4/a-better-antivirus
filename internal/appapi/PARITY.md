# The app does what the CLI does

The owner's requirement: everything a person can do with `aba` they can do
in the desktop app. The CLI stays (the app runs it for every action).

Each row is a user-facing command, subcommand, flag or `aba configure`
step, with what the app reads it from (a bridge method, see CONTRACT.md)
and the `Act(kind, id, arg)` that does it. Every Act runs the installed
`aba.exe … --json --yes`; secrets go to it on standard input, never on its
command line (where any program on the PC can read them).

## Everyday

| CLI | App reads | App does (Act) | Notes |
|---|---|---|---|
| `aba`, `aba status`, `status --once` | `Snapshot()` | | the Home screen is the dashboard |
| `aba alerts`, `alerts --all` | `History()` (the newest 500) | | |
| `aba alerts show <id>` | `Alert(id)` | | what a host program ran (`program.payload`), what it had loaded (`program.modules`), the chain that started it (`program.startChain`); `--json`: the whole alert |
| `aba alerts json <id>` | | `alert-json` (id) | details: the alert file as is (for "Copy raw") |
| `aba test` | | `test` | progress via `Progress()` |
| `aba doctor` | | `doctor` | details: `{checks}`; a check, so an Act (it looks at the service, Windows auditing, every bait file's metadata) rather than a read on every refresh |
| `aba doctor --fix` | | `doctor-fix` | details: `{fixed, checks}` |
| `aba learn` (list) | `Trusted().suggestions`, `.learning` | | |
| `aba learn` (tick several, trust them) | | `learn-trust` (arg: suggestion IDs, comma-separated) | new flag `aba learn --trust <id,…>` |
| `aba learn --extend N`, `--stop`, setup's "learning mode N days" | `Settings().learningUntil`, `Trusted().learning` | `learn-days` (arg `0`–`30`) | new flag `aba learn --days N` (N days from now; 0 ends it). `--extend` adds to the current end; the app sets it from now, as setup does |

## When something trips

| CLI | App reads | App does (Act) | Notes |
|---|---|---|---|
| `aba trust <id>` | `Alert(id).buttons`, `trustForGood` | `trust` (id) | |
| `aba kill <id>` | | `kill` (id) | |
| `aba resume <id>` | | `resume` (id) | |
| `aba resume <id> --ignore` | | `trust` (id) | the same thing ("It's mine") |
| `aba release` | | `release` ("") | |
| `aba release <id>` | | `release` (id) | |
| `aba report <id>`, `aba reports` | `Alert(id).report`, `History()` | | the app is the report now: no browser page |
| `aba autopsy <id>` | `Alert(id).report` (`sections` = what it prints) | | |
| `aba autopsy <id> --now` | | `autopsy-now` (id) | then read `Alert(id)` again |
| `aba export-ioc <id>` (`-o file`) | | `export-ioc` (id) | see "Where export-ioc writes" below; details `{path, ioc}` |
| `aba ioc list <id>` | `Alert(id).report.addresses` (`n`, `takedown`) | | the numbers are the same |
| `aba ioc webhook-delete <id> <n>` | `Alert(id).report.addresses[].takedown` | `webhook-delete` (id, arg: n) | "Shut down this webhook"; the page sends the number, never the address |
| `aba ioc bot-report <id> <n>` | | `bot-report` (id, arg: n) | "Report this bot": details `{report}` (to copy and send) |
| `aba alerts done <id> <n or step id> [--undo]` | `Alert(id).todo` | `step-done` / `step-undo` (id, arg: the step's id) | the ticks on "Do these now"; `aba alerts show` and `aba autopsy` show them too |

## Setup

| CLI | App reads | App does (Act) | Notes |
|---|---|---|---|
| `aba bait list` | `Baits()` | | |
| `aba bait catalog` | `Catalog()` | | |
| `aba bait show <id>` | | `bait-show` (id) | |
| `aba bait add <catalog id>`, setup's bait list (tick) | `Catalog()` | `bait-add` (id) | |
| `aba bait add <path>` | | `bait-add-file` (arg: the path) | new flag `aba bait add --file` (the argument is a path even if it looks like an ID); paths are checked (below) |
| `aba bait remove <id>`, setup's bait list (untick) | | `bait-remove` (id) | catalog or custom |
| `aba bait rename` | | `bait-rename` | |
| `aba bait replant <id>` | `Baits().items[].replant`, `.replantWhy` | `bait-replant` (id) | fresh fake content under the same name, through the bait guard |
| `aba ignore list` | `Trusted().rules` | | each rule has an `id` |
| `aba ignore add <pattern> [--signer S] [--note N] [--allow-tricks]` | | `ignore-add` (arg: JSON `{path, signer, note, allowTricks}`) | pattern checked (below) |
| `aba ignore remove <number>` | | `ignore-remove` (id: the rule's ID) | new: `ignore remove` also takes the rule's ID, which can't come to mean another rule the way a number can |
| `aba preset`, `preset alert/balanced/strict`, setup's "What should happen" | `Settings().preset`, `.presets` | `preset` (arg) | |
| setup's "Custom" response (per tier) | `Settings().responses`, `.actions` | `responses` (arg: JSON `{warn, critical}`) | new: `aba preset custom --warn a,b --critical a,b` |
| `aba instant on/off` | `Settings().instant` | `instant` | |
| `aba recorder on/off` | `Settings().recorder` | `recorder` | |
| `aba clipboard on/off`, setup's "Detect clippers?" | `Settings().clipboard` | `clipboard` | |
| `aba clipboard test` | | `clipboard-test` | |
| `aba clipboard key <address>` | | `clipboard-key` (id: the address) | the key is shown in a window of the app's own (not the page); see "Secrets" |
| `aba miners on/off`, setup's "Detect hidden crypto miners?" | `Settings().miners` | `miners` | |
| `aba miners test` | | `miners-test` | |
| `aba netshield`, `status` | `Settings().netshield`, `Snapshot().traps.netshield` | | Home's capsule, Settings › NetShield |
| `aba netshield on/off`, setup's "Block harmful sites with NetShield?" | `Settings().netshield.on` | `netshield` (`on`/`off`) | |
| `aba netshield lists`, `lists <list> on/off` | `Settings().netshield.lists` | `netshield-list` (id: the list, arg `on`/`off`) | |
| `aba netshield allow/unallow <site>` | `Settings().netshield.allow`, `.recent` | `netshield-allow` / `netshield-unallow` (arg: the site) | checked in Go (`netshield.ParseSite`): a name, or an address with one |
| `aba netshield pause [minutes/off]` | `Settings().netshield.pausedUntil` | `netshield-pause` (arg `1`–`1440` or `off`) | |
| `aba netshield update` | `Settings().netshield.lists[].updated` | `netshield-update` | |
| `aba netshield forget` | | `netshield-forget` | clears the recent blocks |
| `aba undo`, `undo on/off`, `aba install --undo` (Setup's `/UNDO=1`) | `Settings().undo`, `Snapshot().traps.undo` | `undo` (`on`/`off`) | Settings › Undo only (never offered by setup, the welcome tour or What's new); docs/ransomware-undo.md |
| `aba undo now` | `Settings().undo.newest` | `undo-now` | |
| `aba undo set --every/--keep/--cap` | `Settings().undo.everyHours`, `.keepDays`, `.capPercent` | `undo-every` / `undo-keep` / `undo-cap` | |
| `aba undo preview <alert>` | `Alert().undo` | `undo-preview` (id: the alert) | the report's "Undo the damage" |
| `aba undo restore <alert> [--plan <digest>] [--unsure]` | `Alert().undo.restored` | `undo-restore` (id: the alert, arg the preview's digest, `,unsure`) | `--path` and `--from` are terminal only |
| `aba undo list` | | | terminal only (every copy on the disk, ABA's and the system's) |
| `aba update` | `Settings().update` | `update` | |
| `aba update --check` | | `update-check` | |
| `aba update auto on/off`, setup's "Keep it up to date" | `Settings().update.auto` | `auto-update` | |
| `aba update channel stable/beta` | `Settings().update.beta` | `update-channel` | new: betas a few days early (docs/beta.md) |
| `aba phone test` | | `phone-test` | |
| setup's phone alerts: ntfy (topic, server, token) | `Settings().phone.ntfy` (topic masked) | `phone-set` (arg: JSON, see CONTRACT.md) | new: `aba phone set` reads the same JSON on standard input |
| setup's phone alerts: Discord webhook | `Settings().phone.discord` (only that it's set) | `phone-set` | |
| setup's phone alerts: Pushover (app token, user key) | `Settings().phone.pushover` | `phone-set` | |
| setup's phone alerts: email (SMTP host, port, TLS, username, password, to) | `Settings().phone.email` (no password) | `phone-set` | `implicitTls` true = TLS from the start (465), false = STARTTLS (587) |
| setup's "Get alerts on your phone too?" → Not now | `Settings().phone.on` | `phone-off` | new: `aba phone off` |
| setup's "Which alerts should reach your phone?" | `Settings().phone.minTier` | `phone-tier` (arg `info`/`warn`/`critical`) | new: `aba phone tier` |
| (see the ntfy topic you set) | | `phone-reveal` | shown in a window of the app's own |
| `aba phone weekly on/off` | `Settings().phone.weekly` | `weekly-summary` (arg `on`/`off`) | off unless switched on; needs phone alerts |
| `aba tray on/off` (Windows) | `Settings().tray.on` | `tray` (arg `on`/`off`) | new: ABA in the taskbar's corner (docs/tray.md); on unless switched off |
| `aba open-at-startup on/off` (Windows) | `Settings().tray.openAtStartup` | `open-at-startup` (arg `on`/`off`) | new: ABA's window as someone signs in; off unless switched on |
| setup's "Add canary tokens?" + email | `Settings().canary` | `canary-on` (arg: JSON `{email}`) | new: `aba canary` (status), `aba canary on` (email on standard input, or `--email` in a terminal) |
| setup's "Keep baits out of your Recent files?" | `Settings().cleanRecent` | `recent` (`on`/`off`) | new: `aba recent on/off` |
| setup's "Learning mode?" | see `learn-days` | | |
| `aba configure` (the whole wizard) | all of the above | each step on its own | the app changes one thing at a time, as the CLI commands above do; nothing is reinstalled |
| `aba uninstall` | | `uninstall` (""; runs `aba uninstall --from-app`) | the app closes once it's done (and has shown the canary links) |
| `aba uninstall --purge` | | `uninstall` (`purge`) | |

## Not in the app

| CLI | Why |
|---|---|
| `aba install` (all its flags) | The app is installed by it (or by ABA-Setup.exe); there's no app before ABA is installed. Repairing an install is `doctor-fix`; every setting it takes is above. |
| `aba configure`'s "Keep my settings" (repair/upgrade in place) | That's `aba install --yes --keep-settings`, the setup program's job (it replaces the program files the app runs from). `doctor-fix` repairs what can be repaired while running. |
| `aba service run` | the service itself |
| `aba notify` | the service's popup and toast, run in your session |
| `aba test-reader`, `test-clipper`, `test-miner` | the harmless fake stealer, clipper and miner the tests start |
| `aba clipboard-guard`, `clipboard-free`, `clipboard-keeper` | the clipboard bait's helpers, started by the service |
| `aba window-check` | the service's helper for the instant freeze |
| `aba update apply` | the second half of an update, run by `aba update` |
| `aba notify --demo`, the hidden preview commands | for developers |
| `--json`, `--yes`, `--pause` | how the app runs the CLI |
| canary tokens off | not in the CLI either: once made, a token is in your baits and can only be switched off at canarytokens.org (the management links are in ABA's secrets file; uninstalling prints them) |

## Where export-ioc writes

The app is elevated, so writing a file is writing it as an administrator.
A path from the page (or a Save dialog the page opens) would let anything
that can drive the page choose where an administrator writes. So the app
asks for `aba export-ioc --downloads <id>`, which writes
`aba-ioc-<id>.json` into the protected person's own Downloads folder
(`config.User.Downloads`), never overwriting anything (it creates a new
file, `aba-ioc-<id> (2).json` and so on if the name is taken). The result
has the path (to show) and the file's contents (`details.ioc`, so the page
can offer Copy as well). Nothing is uploaded.

## What the app checks before the CLI runs

On top of the CLI's own checks (Command in act.go):

- IDs: alert IDs and bait IDs as before; a catalog bait must be in the
  catalog; a rule ID and a suggestion ID are 12 lowercase hex digits; an
  alert, planted bait or rule must exist.
- Custom bait paths: an absolute local path (`C:\…`), no `..`, no
  `\\?\` or network paths, no wildcards or control characters, at most 260
  characters, a file name at the end, and not in Windows, Program Files,
  ProgramData or ABA's own folders.
- Ignore patterns: an absolute local path pattern (or `**\…`), no control
  characters or quotes, at most 400 characters, and the file name part
  must name something (`*.exe`, `*`, `**` refused). Signer and note: plain
  text, at most 200 characters.
- Phone settings: ntfy server a plain `https://` (or `http://`) address,
  topic `A–Z a–z 0–9 _ -` up to 64; Discord a `https://discord.com/api/webhooks/<id>/<token>`
  address; Pushover keys 30 letters and digits; email host a host name,
  port 1–65535, addresses plain `name@domain`, no line breaks anywhere.
- Canary email: a plain address. Clipboard key: a Bitcoin, Ethereum or Tron
  address's shape.
- Responses: only the five actions, no repeats.
- Addresses a caught program sent to: by their number in the alert (1 to
  999), never the address itself; the CLI reads the address from the
  alert's own file and checks it's a Discord webhook (or a Telegram bot for
  `bot-report`). Steps of "Do these now": a step's ID (12 lowercase hex).

## Secrets

- The page never gets a stored secret back: not the ntfy topic (masked)
  or token, the Discord webhook, Pushover's keys, the SMTP password, the
  canary management links, or a clipboard bait's private key. (The page's
  WebView2 processes run with the person's ordinary rights: see
  docs/app-phase0.md.)
- The two things a person may need to see whole (their ntfy topic, to
  subscribe on the phone; a bait address's private key, should money ever
  be sent to it) are shown by the app itself in a native window
  (`phone-reveal`, `clipboard-key`); the page only learns it was shown.
- Secrets the page sends (`phone-set`, `canary-on`) reach the CLI on
  standard input, as JSON, never on its command line.
- `phone-set` with a secret field left empty keeps the stored one, when
  the channel is the same kind as now (so the form can be saved without
  typing the password again).
