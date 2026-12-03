# Discord put back, and baits read through a shadow copy

Two holes a stealer could use to keep stealing, or to read a bait without ABA noticing, closed in one change.

## 1. A stealer's code written into Discord

### What stealers do

Many stealers (Blank Grabber, Umbral, Raid, the Kotlin Discord RAT, the doxbin stub and others) rewrite the small file
the Discord desktop app starts its main part from:

```
%LOCALAPPDATA%\Discord\app-<version>\modules\discord_desktop_core-<n>\discord_desktop_core\index.js
```

Discord ships it as one line that loads the real code: `module.exports = require('./core.asar');` (42 bytes on
Windows, checked on Discord 1.0.9271; SHA-256 `0540cc68…1032`). The stealer puts its own JavaScript in front of
that line. From the next start on, Discord itself sends every login, password change, two-factor code and card you
add to the attacker, and keeps doing it after the stealer is frozen, killed or deleted, because the stealing now
happens inside Discord.

Raid goes one step further: it copies the whole core module into a new, higher-numbered folder
(`discord_desktop_core-999`), which Discord then loads instead, and rewrites the copy. So ABA looks at every core
module folder, not only the one Discord made.

### What ABA does

- **Every 5 minutes (the health check) and after every catch**, ABA reads that file in every Discord app (Discord,
  PTB, Canary, Development; every version folder; every core module folder) of everyone it protects, and judges it
  on its contents alone:
  - **Discord's own line**: nothing to do.
  - **A known mod's loader**: left alone (see below).
  - **A loader of some other file** on this PC, then Discord's line: a warning, once.
  - **Anything else** (code, an obfuscated line, Discord's line missing or with something after it, a file
    bigger than 4 MB): **put back** with Discord's own line (made writable first if the stealer made it read-only), and the changed file kept as evidence in
    `C:\ProgramData\FileAccessMonitor\evidence\discord-<time>-<hash>\` (`startup-file.txt`, as text so nobody runs it
    by double-clicking, and `about.txt`: where, its hash, when it was changed, the web addresses in it).
  Then it tells you, in plain words, to change your Discord password from your phone or another device, turn on
  two-factor authentication, and log out all other devices (User Settings › Devices). If it couldn't put the file
  back, it says to reinstall Discord before logging in. The same file (the same contents in the same place) is kept
  as evidence once, and put back at most 3 times: when something puts it straight back each time, ABA stops
  writing and says to reinstall, instead of filling the evidence folder every 5 minutes. A file that couldn't be
  put back is alerted about once; one put back that has code in it again is alerted about again each time (a
  stealer is still at work). A file holding only the start of Discord's own line is being written (Discord's
  updater writes it too): it's looked at again, never acted on.
  - **A file ABA can't read the safe way** (made a link, given a second name, given to another owner: what a stealer
    would do to hide what it wrote) is a warning at once: reinstall Discord and change your password. Any other
    failure to read it (the file held open while it's written, Discord's updater at work) is a warning only when
    it fails at two checks in a row.
- **After a catch**, the report of the caught program says what it did to Discord: a file it was seen writing, or
  one that changed while it ran. A changed Discord makes the report's answer "it took your data" (its login is the
  attacker's until the password is changed), whatever else was found. A loader is said, and left as it is (it may
  be a mod of yours; the report says to reinstall Discord if not). Code found in a file that changed before the
  program started (or when its start isn't known) is put back too, but it isn't blamed on that program: it gets an
  alert of its own, as from the health check.
- **Live, on Windows**: ABA puts an audit rule on each Discord version's `modules` folder ("audit writing data, by
  Everyone", inherited by everything below it, never on the folder itself). Windows then names every program that
  writes below it, with its process number. Discord's own updater does, when it installs a module, and writes
  Discord's own file. So after a write ABA reads the file (at 0.4, 1.5 and 4 seconds: Windows logs the open before
  the program writes); only code, or a loader of an unknown file, makes the writer a catch. Code: the file is put
  back first, then the program is **frozen and cut off like a program caught at a bait**, whatever it is and whoever
  signed it (no trust rule changes that; answering "It's mine" lets it go). A loader alone: a warning, not frozen.
  A program that writes the file and leaves it so ABA can't read it (a second name, another owner) is caught the
  same way as one that wrote code: hiding it is what a stealer does, never Discord. The health check makes sure the
  rule is still on every version's folder each time, and puts it back (and logs it) when it's gone: a Discord
  reinstalled at the same place, or a rule someone took off. A version folder Discord removed is dropped from ABA's
  record of them; one still there that ABA no longer watches (a person it no longer protects) has the rule taken
  off. Uninstalling takes each rule off as its own person's folder, by the account kept with it.
- **macOS and Linux**: the health check and the check after a catch (Discord keeps the file in
  `~/Library/Application Support/discord/<version>/modules/discord_desktop_core/` and
  `~/.config/discord/<version>/modules/discord_desktop_core/`). Nothing names the writer live there yet.

ABA reads and writes these files the way it handles baits in your folders: reached through no junction or link, no
second name (hard link), on Windows yours or an administrator's (a stealer run as administrator writes its file as
theirs); on macOS and Linux with your own rights, never root's.

The names `discord_desktop_core`, `index.js` and Discord's line are put together when ABA runs, never stored whole
in the program: a program holding them side by side looks like the stealers that do this to antivirus scanners (the
same caution as with the bait store list, see [AV false positives](false-positive-reports.md)).

### Client mods are left alone

| Mod | What it changes | ABA |
|---|---|---|
| Vencord (installer CLI 1.5.2) | `resources\app.asar` (a 221-byte shim) and `_app.asar`, `%APPDATA%\Vencord\dist\patcher.js` | never touches the core file: not looked at |
| BetterDiscord (installer 2.0.0) | `resources\app\index.js` + `package.json`, `%APPDATA%\BetterDiscord\data\betterdiscord.asar` | the same |
| OpenAsar, other current mods | `resources\app.asar` | the same |
| BetterDiscord before installer 2.0 | the core file, two lines: a `require` of `…\BetterDiscord\data\betterdiscord.asar`, then Discord's line | recognised as BetterDiscord, left alone, but only when that file is in the person's own BetterDiscord folder (`%APPDATA%\BetterDiscord\data\` on Windows, `~/Library/Application Support/BetterDiscord/data/` on macOS, `~/.config/BetterDiscord/data/` on Linux). The same two lines loading a file of that name anywhere else (a stealer's own, dropped in Public) are a loader |

Anything else that only loads one file on this PC by a plain path and then runs Discord's line is a "loader": an old
or unknown mod, or a stealer that put its code in a file beside it. That's a warning, not a freeze: if you didn't
just install a mod, reinstall Discord and change your password.

### Wallet apps (Exodus, Atomic): not done, and why

Stealers also replace `app.asar` in Exodus (`%LOCALAPPDATA%\exodus\app-<version>\resources\app.asar`) and Atomic
Wallet (`%LOCALAPPDATA%\Programs\atomic\resources\app.asar`) with a copy that sends your password and recovery phrase
when you unlock the wallet. ABA doesn't check those, because it can't be done with the same certainty as Discord's
file:

- There's no "own" version to compare with. Discord's file is one fixed line in every version; a wallet's `app.asar`
  is tens of megabytes of the wallet's code, different in every release (Exodus releases every week or two), and
  neither Exodus nor Atomic publishes its hashes. ABA would need a list of every release's hash, kept up to date by
  someone, or it would alert on every update.
- The wallets' code signatures cover their `.exe`, not `app.asar`. Electron's own `app.asar` integrity check exists
  but whether these wallets turn it on, on Windows, isn't something ABA can rely on.
- "Changed by something other than the wallet's updater" would judge the writer by its identity, not by what it
  wrote, and a stealer can run its write through the updater's own process.

What ABA does instead: the wallets' data (seed and keys) is watched by the flight recorder, and their baits catch the
stealer that goes for them. A later version could add the live audit rule on the wallet's `resources` folder and
compare against hashes once a reliable source for them exists.

## 2. Baits read through a shadow copy

### The hole

A shadow copy is a snapshot of a drive that Windows keeps (System Restore, backups, ABA's own ransomware undo). Each
file in it is a copy of the file as it was, **with the same audit rules**. Some stealers read files that way:
`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Users\you\...` (or a link to the snapshot made with `mklink /d`),
because what's locked or watched on the drive isn't in the snapshot.

Tested on main (v0.11 + #114, Windows 11 Arm, ABA's undo copy `HarddiskVolumeShadowCopy1`), a stand-in run as
administrator from Downloads:

| How it read the Exodus bait (`seed.seco`) | Windows' Security log | ABA on main |
|---|---|---|
| `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Users\labuser\AppData\Roaming\Exodus\exodus.wallet\seed.seco` | 4663, read, `\Device\HarddiskVolumeShadowCopy1\Users\labuser\…\seed.seco`, the stand-in's process | **nothing** |
| through `mklink /d C:\sc \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\`, the 2FA backup codes bait | 4663 with the `\Device\HarddiskVolumeShadowCopy1\…` name | **nothing** |
| the whole drive raw (`\\.\C:`, 256 MB) | nothing | nothing |

So Windows saw it and named the program; ABA dropped the event because the name wasn't a bait's.

### The fix

An audited read of `\Device\HarddiskVolumeShadowCopy<N>\<path>` is now taken as a read of `<drive>:\<path>` when that
is a bait (or a file in one of the flight recorder's folders), `<drive>` being the disk the shadow copy was taken of
(from Windows' list of shadow copies; for a copy not in that list, the first drive where the path is one). The alert names the
shadow copy as how it read the bait. It's said, not held against it: what reads a shadow copy is judged like any
other reader, because backup programs read every file that way, and only administrators and the system can. A
stealer run as administrator from your folders is critical as always; an installed, signed backup program is judged
as when it reads your files on the drive. Windows Backup, System Restore and ABA's own undo copies raise nothing (see
the lab below): Windows Backup copies the drive block by block, not file by file.

The instant freeze (the oplock on each bait) doesn't see a read of the copy: it's another file. The Security log path
does, a moment later.

### What ABA can't see

**A raw read of the drive** (`\\.\C:` or `\\.\PhysicalDrive0`, sector by sector) names no file, so no audit rule
fires; it takes an administrator, and making sense of what's read takes parsing NTFS. Such a tool still has to send
what it found, and ABA's network record notes what programs send after a catch; but the read itself goes unseen.
Defender's tamper protection and its own behaviour rules are what stand against that (and ABA builds nothing that
Defender already does).

## Lab

Windows 11 Arm (a linked clone of the Edge lab), real Discord 1.0.9271 (signed by Discord Inc.), ABA installed with
`aba install` (balanced, ransomware undo on); main = v0.11 + #114 (`4188f34`). Results checked by content: the file's
SHA-256 (Discord's own is `0540cc68…1032`), the evidence folder, and whether every thread of the writer was suspended.

### A stand-in stealer (writes the way real ones do; its "webhook" is a lab address)

| Run (from Downloads) | main | this change |
|---|---|---|
| code in front of Discord's line, by a program you started | nothing; the file stays injected (`d1774f9c…`) | **frozen**, cut off, file back to `0540cc68…`, evidence kept, critical alert "Stealer caught: … changed Discord to steal your Discord login" (1.4 s) |
| the same, file deleted and made again | nothing | the same |
| Raid's way: a `discord_desktop_core-999` copy, its file rewritten | nothing | the same, for the `-999` copy |
| opened, then written 2.5 s later | nothing | the same (the third look, 4 s after the open) |
| run as administrator | nothing | the same |
| only a loader of `C:\Users\Public\x.js` | nothing | a warning, not frozen, file left |
| the old BetterDiscord two lines | nothing | nothing (log: "BetterDiscord's loader … left alone") |
| written (code + Raid's copy) while ABA's service was stopped, then the service started | nothing | both files put back by the first check, **one** critical alert with both, each with its own evidence folder |

### A real stealer: Raid Stealer's agent

Raid Stealer v4.2's agent (the `meow` trial build, stage 2, `c267713e…`), run the way its loader runs it (Eclipse
Temurin's `javaw.exe` renamed `SearchHost.exe` in `%LOCALAPPDATA%\wsvc\jdk`), in the same lab switched to host-only
networking (no internet, no shared clipboard or folders), Discord running:

| | main | this change |
|---|---|---|
| the stealer | frozen at the Desktop password bait (165 ms) | frozen at the same bait (172 ms) |
| Discord | **left injected**: a new `discord_desktop_core-999\discord_desktop_core\index.js` (5,739 bytes, `351056a1…`, starting `const _o=require('./index.js.bak');module.exports=_o;const{BrowserWindow,session}=…`), made **read-only** | **put back** to Discord's line, the 5,739-byte file kept as evidence |
| the report | "No sign it read anything real" | "It changed your Discord app to go on stealing your Discord login: change your Discord password now", with the steps |

The first branch run found the read-only attribute (Raid sets it so the file can't simply be written over):
"Access is denied", nothing put back, the report saying to reinstall Discord. ABA now takes the attribute off (the
same guarded way it reaches the file) before putting Discord's line back; the second run is the one above.

Raid writes its copy at the same moment it starts on the baits, so which comes first varies; either way the file is
put back. The `-999` folder itself is left: it's a copy of Discord's own module, and with Discord's line back in its
file it runs Discord as usual.

### A bait read through a shadow copy (stand-in run as administrator from Downloads)

| How | main | this change |
|---|---|---|
| `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy2\…\exodus.wallet\seed.seco` | nothing | **critical**, frozen and cut off (1.1 s), "it read this file's copy in a shadow copy (\Device\HarddiskVolumeShadowCopy2\…)" |
| `mklink /d C:\sc` to the shadow copy, `C:\sc\Users\labuser\Documents\Passwords.txt` | nothing | the same (1.05 s), all threads suspended |
| `\\.\C:` raw, 256 MB | nothing | nothing (no event: see above) |

### Things that must not be caught

| Run | Result |
|---|---|
| Vencord (installer CLI 1.5.2, `-install`), then Discord started | no alert; core file untouched |
| BetterDiscord installer 2.0.0 (the window, clicked through), Discord restarted by it | no alert; core file untouched |
| Discord updating itself to another version (its updater's state reset: it installed `app-1.0.9270` with fresh modules) | no alert; the next check put the rule on the new version's folder |
| writes of Discord's own line into a watched folder | log only ("… Discord's own") |
| a System Restore point (`Checkpoint-Computer`) | no alert |
| ABA's ransomware undo: a copy taken, `aba undo preview` and `aba undo restore` | no alert |
| Windows Backup (`wbadmin start backup -include:C:` to a second disk, the wbengine service) | no alert, and no audit event at all: it copies the drive block by block, not file by file |
| `robocopy /B` run as administrator, copying Documents out of a shadow copy | critical, the same as main gives the same robocopy copying Documents from the drive (robocopy is one of the built-in tools ABA treats as abused): nothing new |

### After review: a second run (a fresh clone, a stand-in Discord folder, the branch with the review fixes)

| Run | Result |
|---|---|
| code written by a program from Downloads | frozen, put back, evidence kept, critical (1.4 s) |
| the same code again, by another program | frozen, put back; **the same evidence folder** (no second copy) |
| code, then a second name for the file (a hard link) | frozen, critical: "and then the file was given a second name (a hard link), so that ABA can't look at what it wrote" (5 s: after the three looks); the next health check: a warning "ABA can't check Discord for a stealer's code", and Discord's health line says so |
| ABA's audit rule taken off the modules folder, then a health check | "the audit rule was gone … put back" in the log, the rule back on; code written next: frozen |
| BetterDiscord's two lines loading `C:\Users\Public\BetterDiscord\data\betterdiscord.asar` | a warning (a loader ABA doesn't know), not left alone |
| the same two lines loading the person's own `%APPDATA%\BetterDiscord\data\betterdiscord.asar` | left alone (log only) |
| a bait read through a shadow copy (now matched on the main loop) | critical, frozen, the shadow copy named |
| code written while the live watch was off, then another program caught at a bait | that program's report doesn't mention Discord; a separate critical alert "Discord was changed to steal your Discord login", file put back |

### After the second review: a third run (a fresh clone, the same stand-in Discord folder)

| Run | Result |
|---|---|
| Windows' list of shadow copies (lab test) | `harddiskvolumeshadowcopy1 -> C:` |
| a bait read through that shadow copy | critical, frozen, the copy named |
| half of Discord's line written (`module.exports = requ`) | log only ("still empty"), nothing caught |
| Discord's own line written by PowerShell, the stand-in's code 1.2 s later (one look sees both) | the stand-in frozen and named, not PowerShell (the program blamed is the last to open the file before the look, once the Security log has named every writer) |
| the live watch off, the same code written back twice, a health check after each | put back both times, **two** alerts (told again when it comes back) |
| a second version folder, then removed | dropped from ABA's record |
| a version folder ABA no longer watches, still there | its rule taken off, dropped from the record |
| `aba uninstall` | "Removing the Discord watch's audit rules 1 folder(s)"; no rule left |

Unit tests: `internal/clientfix` (what Discord ships, every kind of file, the BetterDiscord shapes on Windows and macOS,
finding the files on each system, putting back, evidence, no tell-tale strings written out), `internal/engine`
(caught whoever signed it, a loader is a warning), `internal/service` (shadow-copy names), `internal/winsec` (the rule
reaches folders made later and comes off alone; run in the lab as administrator), `internal/baits` (a read-only file is
put back; a file with a second name isn't touched; run in the lab).
