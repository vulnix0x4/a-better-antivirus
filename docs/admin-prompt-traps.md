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
  value. ABA puts an audit rule on each signed-in person's file types key
  that keys made later inherit, so the hijack keys (which don't exist on a
  clean PC) are watched the moment they're made, without ABA ever making
  them. When the writer was `reg.exe` or a console, the program that
  started it is the one caught.
- **Nothing legitimate writes there**, except at the folder point. The
  alert is critical whatever the program is or whoever signed it, and it
  can't be trusted from the alert.
- **The command is taken out** right after it's written. It's a race with
  the Windows program the malware starts next; where the malware wins, the
  program it got started as administrator is caught on its own (next
  section).

## What got administrator rights that way

A program running as administrator gets some leniency: Microsoft-signed
programs an administrator runs are left to the event log, and an
administrator's program isn't counted as sweeping or wrecking folders. A
program that got its rights by going around the prompt loses all of that.
ABA recognises it by what started it: one of the Windows programs above
(the real one, in `System32`, signed by Microsoft) starting something it
doesn't start in normal use, CMSTPLUA and the other Windows parts from
#114, or Windows' SilentCleanup task run with `%windir%` changed. Reading a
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
NVIDIA) are never recorded: their makers aren't malware.

## File managers

Explorer replacements (Directory Opus, XYplorer, Total Commander's add-ons
and others) make themselves the program that opens folders, at the same
place the `sdclt.exe` trick writes. So there ABA looks at the command: a
signed program is a file manager, and you're only told; a script host or
system tool that runs what it's given (`cmd`, PowerShell, `mshta`,
`rundll32`…), a program nothing vouches for, or no program at all is the
trick.

## What it changes on your PC

- The audit policy: "Registry" and "Other Object Access Events" successes,
  and "File System" failures, are switched on. Uninstalling puts each back
  as it was.
- An audit rule on each signed-in person's `HKCU\Software\Classes` and
  `HKCU\Environment` keys (and the parts of the hijack paths that exist).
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
- A task made through Windows' WMI interface (PowerShell's
  `Register-ScheduledTask`) names WMI's host as its maker, not the program
  behind it: such a task isn't recorded.
- Someone who signs in is watched within 15 seconds.
