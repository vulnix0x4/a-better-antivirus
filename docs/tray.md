# ABA's icon by the clock (Windows)

A small ABA icon in the taskbar's corner (the "notification area", by the clock) shows at a glance whether you're
protected, and opens the app. It is on for everyone, new installs and upgrades alike; Settings › Display (or
`aba tray off`) hides it, and its own menu has **Hide this icon**. A second setting, **Open ABA as you sign in**
(`aba open-at-startup on`), opens the app itself each time someone signs in; it's off unless you turn it on.

Windows 11 puts a new program's icon under the `^` arrow at first. Drag it out next to the clock to keep it in
sight (Windows doesn't let a program do that for you).

## What it shows

| Icon | When | Tooltip (one line) |
|---|---|---|
| ABA's logo | all is well | ABA: Protected |
| a red mark with `!` | the internet is cut off, a program is frozen or waits for your answer, or something was caught lately (24 hours; ABA's safe test: 1 hour) and you haven't opened ABA from the icon since you signed in | ABA: Offline, something was caught / ABA: Something is frozen. Open ABA to decide. / ABA caught something 5 min ago |
| an amber mark with `!` | something needs a look (as on the app's home screen: a bait not armed, an update failing, …) | ABA: Needs a look |
| greyed out | ABA's service isn't running | ABA isn’t running |

- **Click** opens the ABA app the usual way: Windows asks for administrator rights, as from the Start menu. If ABA is
  already open, it's brought to the front instead.
- **Right-click** shows the state, then **Open ABA**, the latest alert (**Show what ABA caught** / **Show the latest
  alert**, which opens the app on it; **No alerts yet**, greyed, when there are none), and **Hide this icon**.
- **Hide this icon** asks Windows to run `aba tray off` as administrator, so it's off for everyone on this PC. If you
  say no, the icon still goes, until you next sign in (or ABA's service restarts).
- Its words follow the app's language (Settings › Display), from the app's own word lists: nothing new to translate
  apart from the app's catalogs.

## How it works

- It's the desktop app started as `aba-app.exe --tray`, as you, with no administrator rights. That mode is a plain
  Windows notification icon (`Shell_NotifyIcon`): one hidden window for its messages, no WebView and no page. It
  looks at ABA's public status (`C:\ProgramData\FileAccessMonitor\public\status.json`, the summary anyone may read)
  and whether the service is running every 2 seconds, and sleeps otherwise. Measured in the Windows 11 Arm VM: about
  5 MB of memory (Task Manager's figure, the private working set) and 0.04 % of one CPU core while idle.
- What the icon shows is decided in `internal/tray` (`Decide`) from that status alone, with tests for each state.
  The public status gained the newest alert's time and whether it was a test or still open (no id, no program,
  nothing about baits), and whether the icon is switched off.
- It can't do anything the app's locked view can't: everything it does is open the app (which asks for
  administrator rights) or ask Windows to run `aba tray off` (which also asks). No new admin action is reachable
  through it.
- One icon per session (`Local\ABA.Tray` mutex). It goes away by itself when the setting is turned off, when ABA
  is uninstalled, or when its program file is gone; when an update replaces the app, it starts the new one and goes.

### Starting at sign-in: the service starts it

Neither a `Run` key nor a scheduled task: ABA's service already runs, so every 3 seconds it looks at who is
signed in (the sessions with a person in them, and when they signed in) and, once per sign-in, starts
`aba-app.exe --tray` in that session as that person (their ordinary, non-elevated token; the same way the service
already starts its popups). With **Open ABA as you sign in** on, it also starts `aba-app.exe --elevate` for a
sign-in less than 3 minutes old, which asks Windows for administrator rights like the Start menu does.

Why this way:

- **Nothing to set up or clean up.** Setup, `install.ps1`, upgrades and `aba uninstall` don't write or remove any
  autostart entry: the settings are two fields in ABA's config, and the uninstall asks every running icon to go
  (its quit event) before it removes the app. An upgrade from before the icon existed shows it at once, without
  signing out.
- **No autostart entry for malware, or antivirus, to look at.** A program that writes itself into `Run` keys is
  one of the things antivirus engines score as suspicious, and ABA's binaries would carry the key's path. The
  service starting a program in someone's session is what it already does for popups.
- **Admins decide, once, for the PC.** The settings live in ABA's admin-only config, like every other setting, and
  apply to everyone who signs in; a change works at once, without signing out.
- **Every sign-in, including a switched user** (fast user switching, Remote Desktop) gets its icon; a sign-in that
  happened while the service was stopped gets it when the service starts.

If starting fails (no desktop yet), the service tries again on its next look, up to 15 times per sign-in.

## Files

- `cmd/aba-app/tray_windows.go`: the icon (Win32), `tray_words.go`: its words from the page's catalogs.
- `internal/tray`: what the icon shows, from the public status (all platforms, tested on all).
- `internal/service/tray*.go`: starting it at sign-in; `internal/session/signin_windows.go`: who signed in when.
- `internal/cli/tray.go`: `aba tray` and `aba open-at-startup`; the app's `Act` kinds `tray` and
  `open-at-startup` (Settings › Display).
- `cmd/aba-app/winres/tray-*.ico`: the four icons, drawn by `installer/art/src/tray.mjs` from the logo.

## Later: macOS menu bar

The state logic (`internal/tray`) and the words (`tray.*` keys in the app's catalogs) aren't tied to Windows. A
macOS menu-bar item would be another front end to them (an `NSStatusItem`), started by the service's per-user
LaunchAgent; it isn't built yet.
