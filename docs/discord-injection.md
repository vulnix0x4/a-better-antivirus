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
    bigger than 4 MB): **put back** with Discord's own line, and the changed file kept as evidence in
    `C:\ProgramData\FileAccessMonitor\evidence\discord-<time>-<hash>\` (`startup-file.txt`, as text so nobody runs it
    by double-clicking, and `about.txt`: where, its hash, when it was changed, the web addresses in it).
  Then it tells you, in plain words, to change your Discord password from your phone or another device, turn on
  two-factor authentication, and log out all other devices (User Settings › Devices). If it couldn't put the file
  back, it says to reinstall Discord before logging in.
- **After a catch**, the report of the caught program says what it did to Discord. Code written into the file is
  always put back; a loader, or a mod's file, counts only if it changed while that program ran. A changed Discord
  makes the report's answer "it took your data" (its login is the attacker's until the password is changed), whatever
  else was found.
- **Live, on Windows**: ABA puts an audit rule on each Discord version's `modules` folder ("audit writing data, by
  Everyone", inherited by everything below it, never on the folder itself). Windows then names every program that
  writes below it, with its process number. Discord's own updater does, when it installs a module, and writes
  Discord's own file. So after a write ABA reads the file (at 0.4, 1.5 and 4 seconds: Windows logs the open before
  the program writes); only code, or a loader of an unknown file, makes the writer a catch. Code: the file is put
  back first, then the program is **frozen and cut off like a program caught at a bait**, whatever it is and whoever
  signed it (no trust rule changes that; answering "It's mine" lets it go). A loader alone: a warning, not frozen.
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
| BetterDiscord before installer 2.0 | the core file, two lines: a `require` of `…\BetterDiscord\data\betterdiscord.asar`, then Discord's line | recognised as BetterDiscord, left alone |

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
is a bait (or a file in one of the flight recorder's folders): the first drive where it is one. The alert names the
shadow copy as how it read the bait. It's said, not held against it: what reads a shadow copy is judged like any
other reader, because backup programs read every file that way, and only administrators and the system can. A
stealer run as administrator from your folders is critical as always; Windows Backup (running as a service) and an
installed, signed backup program are what they are when they read your files on the drive.

The instant freeze (the oplock on each bait) doesn't see a read of the copy: it's another file. The Security log path
does, a moment later.

### What ABA can't see

**A raw read of the drive** (`\\.\C:` or `\\.\PhysicalDrive0`, sector by sector) names no file, so no audit rule
fires; it takes an administrator, and making sense of what's read takes parsing NTFS. Such a tool still has to send
what it found, and ABA's network record notes what programs send after a catch; but the read itself goes unseen.
Defender's tamper protection and its own behaviour rules are what stand against that (and ABA builds nothing that
Defender already does).

## Lab

LAB_RESULTS
