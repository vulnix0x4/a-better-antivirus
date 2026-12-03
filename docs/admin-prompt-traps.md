# Admin prompt traps (Windows)

Windows asks before a program gets administrator rights (the UAC prompt).
Some of Windows' own programs are trusted to skip that prompt, and malware
abuses them: it writes a command where one of them looks for what to run,
starts it, and its own program comes back as administrator without you
being asked. Stealers do this to read more, to switch protection off, and
to make a scheduled task that brings them back as administrator at every
sign-in (BigoApp, reported on #101, does all of that).

ABA now sets traps on those routes. They are on for everyone on Windows;
there is nothing to switch on.

## What ABA watches

| route (Windows program that skips the prompt) | where malware writes | what ABA does |
|---|---|---|
| `fodhelper.exe`, `ComputerDefaults.exe` | `HKCU\Software\Classes\ms-settings\Shell\Open\command` | takes the command out, freezes the writer |
| `slui.exe`, `changepk.exe` | `HKCU\Software\Classes\Launcher.SystemSettings\Shell\Open\command` | the same |
| `sdclt.exe`, `slui.exe` | `HKCU\Software\Classes\exefile\shell\open\command` (and `runas`) | the same |
| `eventvwr.exe`, `CompMgmtLauncher.exe` | `HKCU\Software\Classes\mscfile\shell\open\command` | the same |
| `WSReset.exe` | `HKCU\Software\Classes\AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2\Shell\open\command` | the same |
| `sdclt.exe` | `HKCU\Software\Classes\Folder\shell\open\command` | see "File managers" below |
| the SilentCleanup task | `windir` or `systemroot` in `HKCU\Environment` | takes the value out, freezes the writer |
| Windows checking its own folder by name | a look-alike folder `C:\Windows \` (with a space) | ABA keeps that folder, locked: the attempt is refused and the writer frozen |

- **Who wrote it.** Windows' audit log names the program that wrote the
  value. The hijack keys don't exist on a clean PC, and ABA never makes
  them. So each signed-in person's file types key carries a rule that only
  the keys made right under it get: Windows logs a key made under one of
  those (event 4663, with the program that made it). When that's a hijack
  point's top (`ms-settings`, `exefile`, `Folder`…), ABA puts its rule on
  it and looks at what's there: a command is judged as if its write had
  been heard. At `ms-settings` and `Launcher.SystemSettings`, nothing has
  a reason to make those keys for a person, so the program that made them
  is caught even when what it put there is gone again by the time ABA
  looks (Blank Grabber deletes its command half a second after writing
  it). The other tops are made by installers and apps too: there only a
  command found counts. Where a hijack path's keys exist already, they
  carry the rule on values written, and keys made under them get it too.
  When the writer was `reg.exe` or a console, the program that started it
  is the one caught, unless that's a part of Windows that doesn't run
  what it's given (Explorer, a service, the SSH server): then it was you,
  and the console is named. A program that had exited by then is named,
  and its programs that the trick started are frozen, but nothing is done
  to its PID: that may be someone else's by then.
- **Nothing legitimate writes there**, except at the folder point. The
  alert is critical whatever the program is or whoever signed it, and it
  can't be trusted from the alert.
- **The command is taken out** right after it's written. It's a race with
  the Windows program the malware starts next, and Windows' report of the
  write takes about a second to arrive. Where the malware wins, the program
  the command names, running as administrator since the write, is frozen
  and cut off with the writer (unless the command runs a script host or a
  part of Windows: which copy is the trick's can't be told from the file).
  And whatever it got started as administrator is caught on its own when it
  opens a bait (next section).
- **One alert per trick.** Windows logs a write to a key more than once;
  ABA tells you once (per program, per trap, per minute). The popup offers
  to end the program or let it go on, never to trust it, and the
  checklist says where to look for what it may have left behind (Task
  Scheduler, the Startup folder) and to check Windows Security is still on.

## What got administrator rights that way

A program running as administrator gets some leniency: Microsoft-signed
programs an administrator runs are left to the event log, and an
administrator's program isn't counted as sweeping or wrecking folders. A
program that got its rights by going around the prompt loses all of that.
ABA recognises it by what started it: one of the Windows programs above
(the real one, in `System32`, signed by Microsoft) starting something it
doesn't start in normal use (or, for `sdclt.exe`, its Backup and Restore
panel `control.exe` starting a script host or a program that isn't
Windows' own: that panel is what runs the folder command), CMSTPLUA and the
other Windows parts from #114, or Windows' SilentCleanup task run with
`%windir%` changed. Reading a
bait then is critical, it's frozen the moment it opens the bait, and the
program that set the trick up (where it's still running) is frozen with
it. A program you run as administrator through the prompt keeps its
leniency.

## Scheduled tasks made by malware

Windows logs every scheduled task made (event 4698), with the program that
asked for it. When that program is one ABA judges malware, or one running
as administrator through a trick, the task's programs go on record (in
`elevation.json` in ABA's data folder, at most 128). After a restart, a
program that task starts and that reads a bait is judged like the task's
maker, even with the maker long gone: BigoApp's `App_<user>` task, which
starts its Java as administrator at every sign-in, is frozen. Tasks made by
installers and updaters (Chrome, Edge, OneDrive, Adobe, game launchers,
NVIDIA) are never recorded: their makers aren't malware. Nor are tasks made
by a program you ran as administrator through the prompt (an unsigned
installer from Downloads making its app's updater task), nor ABA's own
check task. A record stays until its task is deleted (event 4699), so it
outlives a reinstall of ABA on purpose: the task it describes is still
there.

## Windows Defender

With Microsoft Defender's real-time protection on, Defender's behaviour
monitoring stopped every one of the classic routes in the lab before ABA
saw anything (it names them `Behavior:Win32/UACBypassExp.T!gen`,
`VirTool:Win32/UACBypassExp.gen!B`, `Behavior:Win32/UACBypassExp.F!sdclt`,
`VirTool:Win32/UACBypassExpReg.B` and `VirTool:Win32/SilentCleanupUACBypass.A`).
These traps are for the PCs where that isn't so: Defender switched off or
replaced, or blinded first by the malware (ABA's Defender watch catches that),
or a route it doesn't know. They take nothing from Defender and run
alongside it.

## In the lab

Windows 11 24H2 (Arm), Defender off, the prompt at its default setting,
ABA at Balanced. Each run checked what happened on the PC (threads
suspended, the registry, the bait's reader), not ABA's log.

| route | ABA before | ABA with these traps |
|---|---|---|
| `fodhelper.exe` / `ComputerDefaults.exe` (PowerShell payload) | writer not caught, command left in place; PowerShell came back as administrator, read the bait, and was judged later from the event log | writer frozen within about a second and the command taken out; the payload either never started or was frozen the moment it opened the bait, named as started through `fodhelper.exe` |
| `sdclt.exe` (script payload) | the same | writer frozen, command taken out, payload never started |
| `sdclt.exe` (unsigned program of its own) | not caught | told about the folder command; the program, started as administrator through Backup and Restore's panel, frozen the moment it opened the bait |
| SilentCleanup (`%windir%`) | not caught | writer frozen, value taken out |
| look-alike `C:\Windows \System32` | made, with a program in it | refused by Windows, writer frozen |
| BigoApp-style task (`App_<user>`, Java as administrator at sign-in, made through CMSTPLUA) | after a restart: a warning only, Java read the bait unhindered | after a restart: critical, Java frozen the moment it opened the bait, named as started by the task the tricked program made |
| prompt switched off (CMSTPLUA, `fodhelper.exe`) | | the same as above |
| real Blank Grabber (writes `ms-settings`, starts `ComputerDefaults.exe`, its copy comes back as administrator in 0.4 s) | elevated, went to add itself to Defender's exclusions, checked its Discord token online, read the Exodus wallet bait, frozen then | writer caught 1.3 s after the write; both of its copies running as administrator frozen at once and cut off; no bait opened, nothing sent, no exclusion asked for |

No alert at all, in the same lab, from: installing 7-Zip, Chrome, Git,
VLC, Steam and VS Code; their first runs; setting 7-Zip as the program for
`.7z` and `.zip`; Settings' Default apps and Windows Update pages; a
Windows Update scan; a restart. 7-Zip's File Manager made the program
folders open in was a warning, with the command left in place.

## File managers

Explorer replacements (Directory Opus, XYplorer, Total Commander's add-ons
and others) make themselves the program that opens folders, at the same
place the `sdclt.exe` trick writes. So there ABA looks at the command: a
program on disk is a file manager, and you're only told (the alert says
when it isn't signed: 7-Zip's File Manager isn't); a script host or system
tool that runs what it's given (`cmd`, PowerShell, `mshta`, `rundll32`…),
a program that isn't there, or no program at all is the trick. When a
program of the attacker's own is let through that way, `sdclt.exe` starts
it as administrator, and it's caught the moment it opens a bait (see
above); the lab run below shows it.

## What it changes on your PC

- The audit policy: "Registry" and "Other Object Access Events" successes,
  and "File System" and "Handle Manipulation" failures, are switched on
  (Windows 11 24H2 logs a refused write in the look-alike folder only with
  both failures on). Uninstalling puts each back as it was. The cost, in
  the lab: about 870 registry events in seven minutes of installing Chrome,
  Git, VLC, Steam, 7-Zip and VS Code, and about 4 seconds of ABA's CPU
  time in all over that round.
- Audit rules in each signed-in person's registry: on `HKCU\Environment`;
  on the parts of the hijack paths that exist (and the keys made under
  those); and on `HKCU\Software\Classes` one that only the keys made right
  under it from then on get, logging a key made under one of those (an
  installer registering a file type makes a few such events). Nothing
  Explorer writes all day (its folder views) is logged.
  Removed on uninstall for everyone signed in; for someone not signed in
  then, it stays in their registry file, logging nothing once the audit
  policy is back.
- The folder `C:\Windows \` with `System32` in it, hidden, owned by Windows'
  own account, read-only to everyone else. Removed on uninstall.

## Known gaps

- The race: a command taken out a moment after it's written may already
  have been read. The program started that way is then judged as above.
- A key renamed into place (made elsewhere, renamed to `ms-settings`) isn't
  audited until the next health check (every 5 minutes) puts the rule on
  it.
- A command written at `exefile`, `mscfile`, `Folder` or the Store's key,
  where those keys didn't exist, and deleted again before ABA looks (about
  a second) isn't caught there: making those keys isn't the trick on its
  own. What it started as administrator is still caught when it opens a
  bait.
- A task made through Windows' WMI interface (PowerShell's
  `Register-ScheduledTask`) names WMI's host as its maker, not the program
  behind it: such a task isn't recorded.
- A task's program that exits before ABA reads its command line can't be
  tied to its task (the command line is what does that).
- With the prompt at its default setting, CMSTPLUA shows the prompt unless
  the program asking runs from the Windows folder; with the prompt off it
  is silent, and caught as above.
- On Windows 11 24H2, running the SilentCleanup task by hand with
  `%windir%` changed fails; the value is still caught and taken out.
- Someone who signs in is watched within 15 seconds.
