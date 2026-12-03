package install

// The desktop app (aba-app.exe, cmd/aba-app): installed next to aba.exe, in
// the Start menu as "ABA".
//
// Like everything else, ABA installs and removes it itself, whichever way ABA
// came onto the PC: ABA-Setup.exe, install.ps1 and a release's download put
// aba-app.exe next to the aba.exe that runs `aba install`, and an update
// brings the new one along (package update). A PC that has none (updated by
// a version from before the app, or set up from a bare aba.exe) gets its
// version's from the release, checked against the signed checksum list
// (update.KeepApp, run by the service).

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/pehash"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// AppShortcutName is the app's Start menu entry.
const AppShortcutName = "ABA"

// AppShortcutArgs is what it passes the app.
const AppShortcutArgs = "--elevate"

// appMade is set on the Installed apps entry once ABA has made the app's
// shortcut, so an update doesn't put it back after you deleted it.
const appMade = "ABAAppShortcut"

func (e appEntry) appShortcut() string { return filepath.Join(e.menuDir, AppShortcutName+".lnk") }

func (e appEntry) addAppShortcut() error {
	// The app asks for administrator rights itself as it opens (--elevate:
	// one UAC prompt, before any window; declined, it shows its locked
	// view). Not the shortcut's "run as administrator" flag: declined, that
	// opens nothing at all.
	if err := createShortcut(e.appShortcut(), e.app, AppShortcutArgs, e.dir, "Open ABA: whether you're protected, and anything it caught"); err != nil {
		return err
	}
	k, err := registry.OpenKey(e.root, e.keyPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetDWordValue(appMade, 1)
}

// appShortcutOnce makes the app's shortcut if ABA never made it before, and
// takes away the two entries from before the app (an install that had them
// gets the one "ABA" instead). Not listed in Installed apps yet (a first
// install, mid-way): nothing to do, the listing makes it.
func (e appEntry) appShortcutOnce() error {
	if !fileExists(e.app) {
		return nil
	}
	k, err := registry.OpenKey(e.root, e.keyPath, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	_, _, err = k.GetIntegerValue(appMade)
	k.Close()
	if err != nil {
		if err := os.MkdirAll(e.menuDir, 0o755); err != nil {
			return err
		}
		if err := e.addAppShortcut(); err != nil {
			return err
		}
	}
	if !fileExists(e.appShortcut()) {
		// You deleted the app's entry: the others are all the Start menu has.
		return nil
	}
	return e.removeTerminalShortcuts()
}

// forgetAppShortcut: the app was taken away with its shortcut, so the next
// time it comes, it gets its shortcut again (that wasn't you deleting it).
func (e appEntry) forgetAppShortcut() error {
	k, err := registry.OpenKey(e.root, e.keyPath, registry.SET_VALUE)
	if err != nil {
		return nil // not listed: nothing remembered
	}
	defer k.Close()
	if err := k.DeleteValue(appMade); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

// AppWanted reports whether the app belongs on this PC: it wasn't left out
// on purpose.
func AppWanted() bool { return !fileExists(paths.AppOffFile()) }

// InstallApp puts the app at src in place (a copy that's open is moved
// aside, see CopyFile) and adds its Start menu entry if ABA never made one.
// Whoever calls it has checked src: its hash is in a release's signed
// checksum list (package update).
func InstallApp(src string) error {
	if err := os.MkdirAll(paths.InstallDir(), 0o755); err != nil {
		return err
	}
	if err := CopyFile(src, paths.InstalledApp()); err != nil {
		return err
	}
	return appInPlace()
}

func appInPlace() error {
	os.Remove(paths.AppOffFile())
	e, err := systemAppEntry()
	if err != nil {
		return err
	}
	return e.appShortcutOnce()
}

// appSHA256 is the digest (pehash) of each architecture's aba-app.exe from
// the same release, "amd64:<hex>,arm64:<hex>": set by the release build
// (.goreleaser.yaml's ldflags, from scripts/apphash). Empty in a build of
// one's own.
var appSHA256 string

// expectedApp is the digest of this release's app for arch ("" if unknown).
func expectedApp(arch string) string {
	for _, part := range strings.Split(appSHA256, ",") {
		if a, d, ok := strings.Cut(part, ":"); ok && a == arch && len(d) == 64 {
			return strings.ToLower(d)
		}
	}
	return ""
}

var releaseTag = regexp.MustCompile(`^v\d+\.\d+\.\d+`)

// maxApp: the app is about 15 MB.
const maxApp = 128 << 20

// checkedApp reads the aba-app.exe at src and checks it is this release's
// own: what's next to aba.exe when it installs is in a folder the person
// (and any program running as them) can write to, even while Windows asks
// for permission, so it's whatever they left there until shown otherwise.
// Read once, through a handle that lets nobody change it meanwhile; what
// was checked is what gets installed. A build of one's own (not a release:
// version isn't vX.Y.Z) knows no digest and takes the app as it is.
func checkedApp(src, version string) ([]byte, error) {
	want := expectedApp(goruntime.GOARCH)
	if want == "" && releaseTag.MatchString(version) {
		return nil, errors.New("this aba.exe doesn't know which app came with it, so it doesn't install the one next to it")
	}
	u, err := windows.UTF16PtrFromString(src)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(u, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), src)
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxApp+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxApp {
		return nil, fmt.Errorf("%s is too big to be the ABA app", src)
	}
	if want == "" {
		return data, nil
	}
	got, err := pehash.Digest(data)
	if err != nil {
		return nil, fmt.Errorf("%s isn't the ABA app: %w", src, err)
	}
	if got != want {
		return nil, fmt.Errorf("%s isn't the app that came with this aba.exe (its hash doesn't match), so it wasn't installed", src)
	}
	return data, nil
}

// installApp installs the app that came with this aba.exe (next to it, and
// matching the digest it carries), or leaves it out when install.ps1 was
// told to (aba-app.off next to it). With neither, the install keeps what it
// has. An app that doesn't match is refused: the service then fetches this
// version's from the release, checked against its signed checksum list
// (update.KeepApp).
func installApp(self, version string) (string, error) {
	dir := filepath.Dir(self)
	if fileExists(filepath.Join(dir, paths.AppOffName)) && !paths.Same(dir, paths.InstallDir()) {
		return "left out, as asked", leaveAppOut()
	}
	src := filepath.Join(dir, paths.AppExe)
	switch {
	case fileExists(src) && !paths.Same(src, paths.InstalledApp()):
		data, err := checkedApp(src, version)
		if err != nil {
			if fileExists(paths.InstalledApp()) {
				return "", fmt.Errorf("%w (kept the app already installed)", err)
			}
			return "", fmt.Errorf("%w (ABA fetches its own from the release in a few minutes)", err)
		}
		if err := os.MkdirAll(paths.InstallDir(), 0o755); err != nil {
			return "", err
		}
		if err := copyInto(bytes.NewReader(data), paths.InstalledApp()); err != nil {
			return "", err
		}
		if err := appInPlace(); err != nil {
			return "", err
		}
		return "in the Start menu as \"" + AppShortcutName + "\"", nil
	case fileExists(paths.InstalledApp()):
		return "in the Start menu as \"" + AppShortcutName + "\"", nil
	case !AppWanted():
		return "left out, as asked earlier", nil
	}
	// A bare aba.exe: the service fetches its release's app (update.KeepApp).
	return "not included in this copy of aba.exe", nil
}

// leaveAppOut removes the app and its shortcut and remembers that, so
// updates don't bring it back. (The install's listing step then puts the
// terminal dashboard and the reports in the Start menu instead.)
func leaveAppOut() error {
	if err := os.MkdirAll(paths.InstallDir(), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(paths.AppOffFile(), []byte("The ABA app was left out on purpose: updates don't install it. Delete this file, or run ABA-Setup.exe, to get it back.\r\n"), 0o644); err != nil {
		return err
	}
	closeApp()
	var errs []error
	if fileExists(paths.InstalledApp()) {
		old := fmt.Sprintf("%s.old-%d", paths.InstalledApp(), time.Now().UnixNano())
		if err := os.Rename(paths.InstalledApp(), old); err != nil {
			errs = append(errs, err)
		} else {
			scheduleDelete(old)
		}
	}
	if e, err := systemAppEntry(); err == nil {
		if err := e.removeAppShortcut(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (e appEntry) removeAppShortcut() error {
	if err := os.Remove(e.appShortcut()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return e.forgetAppShortcut()
}

// closeApp ends the installed app if it's open (it is about to be removed).
// Its WebView2 processes end with it. The app that asked for this uninstall
// (SpareCallingApp) is left open: it still has to show the canary tokens'
// links, and it closes itself right after.
func closeApp() {
	quitTrays()
	snap, err := procinfo.Snapshot()
	if err != nil {
		return
	}
	n := 0
	for pid := range snap {
		if pid == sparedApp {
			continue
		}
		if img, err := procinfo.ImagePath(pid); err == nil && isApp(img) {
			procinfo.Kill(pid)
			n++
		}
	}
	if n > 0 {
		time.Sleep(time.Second)
	}
}

// quitTrays asks ABA's icon in the taskbar's corner to go, in every session
// that has the app running (cmd/aba-app tray_windows.go: its quit event),
// and gives them a moment: an icon that goes by itself takes itself out of
// the taskbar, one that's ended stays drawn there until the mouse passes
// over it. Whatever's left is ended with the rest of the app.
func quitTrays() {
	snap, err := procinfo.Snapshot()
	if err != nil {
		return
	}
	sessions := map[uint32]bool{}
	for pid := range snap {
		if img, err := procinfo.ImagePath(pid); err == nil && isApp(img) {
			var s uint32
			if windows.ProcessIdToSessionId(pid, &s) == nil {
				sessions[s] = true
			}
		}
	}
	var own uint32
	windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &own)
	asked := false
	for s := range sessions {
		names := []string{fmt.Sprintf(`Session\%d\%s`, s, trayQuitName)}
		if s == own {
			names = append(names, `Local\`+trayQuitName)
		}
		for _, n := range names {
			p, _ := windows.UTF16PtrFromString(n)
			h, err := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, p)
			if err != nil {
				continue
			}
			windows.SetEvent(h)
			windows.CloseHandle(h)
			asked = true
			break
		}
	}
	if asked {
		time.Sleep(1500 * time.Millisecond)
	}
}

// trayQuitName is the icon's quit event's name in its session (it makes it:
// see cmd/aba-app tray_windows.go).
const trayQuitName = "ABA.Tray.Quit"

// sparedApp is the app that runs this uninstall (0: none), and the account
// it runs as (its WebView2 profile is the one left to it).
var (
	sparedApp    uint32
	sparedAppSID string
)

// SpareCallingApp: this uninstall was asked for in the app (aba uninstall
// --from-app), which waits for its result to show the canary tokens' links
// in a window of its own. If the program that started this one is indeed
// the installed app, closeApp leaves it open (the app quits itself once the
// links were shown, and the program folder goes when it has). Anything else
// claiming to be the app gets nothing: all apps are closed as usual.
func SpareCallingApp() bool {
	parent := procinfo.ParentPID(uint32(os.Getpid()))
	if parent == 0 {
		return false
	}
	img, err := procinfo.ImagePath(parent)
	if err != nil || !isApp(img) {
		return false
	}
	sparedApp = parent
	sparedAppSID = processSID(parent)
	return true
}

// processSID is the account process pid runs as ("" if it can't be told).
func processSID(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	var tok windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok) != nil {
		return ""
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return ""
	}
	return tu.User.Sid.String()
}

// removeAppData deletes the app's WebView2 profile (%LocalAppData%\ABA\webview,
// see appsec.WebViewDir) for every person on this PC who may have opened it.
// It holds nothing ABA needs: a cache and the page's own storage.
func removeAppData() (string, error) {
	closeApp()
	var errs []error
	n, busyLeft := 0, 0
	for _, u := range localAppDataUsers() {
		removed, err := removeWebViewProfile(u)
		if err != nil && removed && sparedApp != 0 && sparedAppSID != "" && strings.EqualFold(u.SID, sparedAppSID) {
			// The open app's own (its browser holds it): the app deletes it
			// itself as it closes (appsec.RemoveWebViewDir).
			busyLeft++
			continue
		}
		if err != nil {
			errs = append(errs, err)
		}
		if removed {
			n++
		}
	}
	var msg string
	switch {
	case n > 0 && busyLeft > 0:
		msg = fmt.Sprintf("%d profile(s); the open app's own goes when it closes", n)
	case n > 0:
		msg = fmt.Sprintf("%d profile(s)", n)
	case busyLeft > 0:
		msg = "the open app's own goes when it closes"
	default:
		msg = "there was none"
	}
	return msg, errors.Join(errs...)
}

// removeWebViewProfile deletes <u.LocalAppData>\ABA\webview, and ABA's folder
// there once it's empty. That folder belongs to the person, who can put a
// junction or link anywhere in it (or on the way to it): an administrator
// deleting through one would delete whatever it points at. So it goes
// through handles from the person's profile (baits.RemoveTreeFor): a
// junction on the way is refused, one inside is deleted itself.
func removeWebViewProfile(u config.UserInfo) (bool, error) {
	if u.LocalAppData == "" {
		return false, nil
	}
	aba := filepath.Join(u.LocalAppData, paths.ProductName)
	profile := filepath.Join(aba, "webview")
	tries := 10
	if sparedApp != 0 && strings.EqualFold(u.SID, sparedAppSID) {
		tries = 2 // (the open app's own stays busy: no use waiting)
	}
	var removed bool
	var err error
	// The browser processes can take a moment to end after the app.
	for try := 0; ; try++ {
		removed, err = baits.RemoveTreeFor(u, profile)
		if err == nil || !removed || try == tries-1 {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err != nil {
		return removed, err
	}
	if removed {
		baits.RemoveDirFor(u, aba) // only if nothing else is in it
	}
	return removed, nil
}

// localAppDataUsers lists each person's %LocalAppData% (with their SID): the
// protected person's as setup found it, and the usual place in every
// person's profile Windows knows of (from the registry: no folder on the PC
// is listed or searched).
func localAppDataUsers() []config.UserInfo {
	var out []config.UserInfo
	seen := map[string]bool{}
	add := func(u config.UserInfo) {
		p := u.LocalAppData
		if p == "" || u.SID == "" || seen[strings.ToLower(filepath.Clean(p))] {
			return
		}
		seen[strings.ToLower(filepath.Clean(p))] = true
		out = append(out, u)
	}
	if cfg, err := config.LoadConfig(); err == nil {
		add(cfg.User)
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return out
	}
	defer k.Close()
	sids, _ := k.ReadSubKeyNames(-1)
	for _, sid := range sids {
		if !strings.HasPrefix(sid, "S-1-5-21-") { // people, not SYSTEM and the service accounts
			continue
		}
		pk, err := registry.OpenKey(k, sid, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		dir, _, err := pk.GetStringValue("ProfileImagePath")
		pk.Close()
		if err != nil || dir == "" {
			continue
		}
		if x, err := registry.ExpandString(dir); err == nil {
			dir = x
		}
		add(config.UserInfo{SID: sid, Profile: dir, LocalAppData: filepath.Join(dir, "AppData", "Local")})
	}
	return out
}

// isApp: img is the installed app, or a copy an update moved aside while it
// was open (aba-app.exe.old-<n>, see CopyFile), which is still running.
func isApp(img string) bool {
	base := strings.ToLower(filepath.Base(img))
	return paths.Same(filepath.Dir(img), paths.InstallDir()) &&
		(base == strings.ToLower(paths.AppExe) || strings.HasPrefix(base, strings.ToLower(paths.AppExe)+".old"))
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// appAsks: the app is installed here, so its welcome tour can ask what a
// first install left open (see leaveTour).
func appAsks() bool { return AppWanted() && fileExists(paths.InstalledApp()) }
