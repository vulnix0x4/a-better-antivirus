package main

// ABA's icon in the taskbar's corner (docs/tray.md): aba-app.exe --tray. The
// service starts it as the person (no administrator rights) in each session
// someone signs in to. It's a plain Windows notification icon: no WebView, no
// page, one hidden window for the icon's messages, a look at ABA's public
// status every few seconds, and nothing else running. What it shows is
// decided in package tray, from what anyone may read (config.Public and the
// service's state); the only thing it does is open the app the usual way
// (the app asks Windows for administrator rights), or, from its menu, ask
// Windows to run `aba tray off` as administrator.

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
	"github.com/vulnix0x4/a-better-antivirus/internal/tray"
)

const (
	trayClass = "ABATrayWindow"
	// trayMutex: one icon per session; trayQuit: set, the icon goes (the
	// uninstall sets it before it removes the app: install.closeApp).
	trayMutex = `Local\ABA.Tray`
	trayQuit  = `Local\ABA.Tray.Quit`
	trayEvery = 2 * time.Second

	wmTrayIcon = 0x8000 + 1 // WM_APP+1: the icon's messages
	wmTrayDone = 0x8000 + 2 // WM_APP+2: `aba tray off` was asked for

	menuOpen   = 1
	menuLatest = 2
	menuHide   = 3
)

var (
	shell32              = windows.NewLazySystemDLL("shell32.dll")
	procShellNotifyIcon  = shell32.NewProc("Shell_NotifyIconW")
	procRegisterClassEx  = user32.NewProc("RegisterClassExW")
	procCreateWindowEx   = user32.NewProc("CreateWindowExW")
	procDefWindowProc    = user32.NewProc("DefWindowProcW")
	procDestroyWindow    = user32.NewProc("DestroyWindow")
	procPeekMessage      = user32.NewProc("PeekMessageW")
	procTranslateMessage = user32.NewProc("TranslateMessage")
	procDispatchMessage  = user32.NewProc("DispatchMessageW")
	procMsgWaitForMulti  = user32.NewProc("MsgWaitForMultipleObjectsEx")
	procPostQuitMessage  = user32.NewProc("PostQuitMessage")
	procSetTimer         = user32.NewProc("SetTimer")
	procCreatePopupMenu  = user32.NewProc("CreatePopupMenu")
	procAppendMenu       = user32.NewProc("AppendMenuW")
	procSetMenuDefault   = user32.NewProc("SetMenuDefaultItem")
	procTrackPopupMenuEx = user32.NewProc("TrackPopupMenuEx")
	procDestroyMenu      = user32.NewProc("DestroyMenu")
	procLoadImage        = user32.NewProc("LoadImageW")
	procDestroyIcon      = user32.NewProc("DestroyIcon")
	procGetSysMetricsDpi = user32.NewProc("GetSystemMetricsForDpi")
	procGetDpiForSystem  = user32.NewProc("GetDpiForSystem")
	procAllowSetFg       = user32.NewProc("AllowSetForegroundWindow")
	procIsIconic         = user32.NewProc("IsIconic")
	procGetForeground    = user32.NewProc("GetForegroundWindow")
	procGetCursorPos     = user32.NewProc("GetCursorPos")
)

// notifyIconData is NOTIFYICONDATAW (shellapi.h).
type notifyIconData struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         windows.GUID
	HBalloonIcon     uintptr
}

type wndClassEx struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

type winMsg struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      struct{ X, Y int32 }
	Private uint32
}

const (
	nimAdd, nimModify, nimDelete, nimSetVersion = 0, 1, 2, 4
	nifMessage, nifIcon, nifTip, nifShowTip     = 0x1, 0x2, 0x4, 0x80
	notifyIconVersion4                          = 4
	ninSelect, ninKeySelect                     = 0x400, 0x401
	wmContextMenu, wmTimer, wmDestroy           = 0x7B, 0x113, 0x2
	wmDisplayChange, wmQuit                     = 0x7E, 0x12
)

// trayApp is the running icon.
type trayApp struct {
	hwnd, inst     uintptr
	taskbarCreated uintptr
	words          trayWords
	icons          map[string]uintptr
	shown          bool      // the icon is in the taskbar
	view           tray.View // what it shows
	seen           time.Time // last opened from the icon
	lastOpen       time.Time
	app            string // the installed app, what the icon opens
	appID          fileID // the app's file as it was when the icon started (zero: not watched)
	missing        int    // looks in a row without the app's file
	hiding         bool
	quitEv, mutex  windows.Handle
	restart        bool // a newer app is there: start its icon on the way out
}

// runTray is aba-app.exe --tray. It returns the exit code.
func runTray() int {
	runtime.LockOSThread() // the window, its messages and the icon: one thread
	name, _ := windows.UTF16PtrFromString(trayMutex)
	mutex, err := windows.CreateMutex(nil, true, name)
	if err != nil {
		if mutex != 0 {
			windows.CloseHandle(mutex)
		}
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return 0 // the icon is there already
		}
		return 1
	}
	t := &trayApp{mutex: mutex, icons: map[string]uintptr{}, app: paths.InstalledApp()}
	defer func() {
		if t.mutex != 0 {
			windows.CloseHandle(t.mutex)
		}
	}()
	if t.quitEv, err = quitEvent(); err != nil {
		return 1
	}
	defer windows.CloseHandle(t.quitEv)
	windows.ResetEvent(t.quitEv) // (a leftover from an icon before)
	// The app's file, to see an update put a new one in its place.
	if self, err := os.Executable(); err == nil && paths.Same(self, t.app) {
		t.appID, _ = idOf(t.app)
	} else if _, err := os.Stat(t.app); err != nil {
		t.app = self // a copy run from elsewhere (development): it opens itself
	}
	t.words = newTrayWords(frontendFS(), newLooks().lang())
	if err := t.makeWindow(); err != nil {
		return 1
	}
	t.loadIcons()
	t.refresh()
	procSetTimer.Call(t.hwnd, 1, uintptr(trayEvery/time.Millisecond), 0)
	t.loop()
	t.remove()
	procDestroyWindow.Call(t.hwnd)
	if t.restart {
		// Let go of the one-per-session lock first, then start the new app's
		// icon (the service would too, but only on its next start).
		windows.CloseHandle(t.mutex)
		t.mutex = 0
		cmd := exec.Command(paths.InstalledApp(), "--tray")
		cmd.Dir = filepath.Dir(paths.InstalledApp())
		cmd.Start()
	}
	return 0
}

// quitEvent is the session's "icon, go" event: anyone in the session may
// set it (anything running as the person could end the icon anyway), and
// administrators and SYSTEM too (the uninstall).
func quitEvent() (windows.Handle, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return 0, err
	}
	sd, err := windows.SecurityDescriptorFromString("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;" + tu.User.Sid.String() + ")")
	if err != nil {
		return 0, err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	name, _ := windows.UTF16PtrFromString(trayQuit)
	h, err := windows.CreateEvent(&sa, 1, 0, name)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		err = nil
	}
	return h, err
}

func (t *trayApp) makeWindow() error {
	windows.GetModuleHandleEx(0, nil, (*windows.Handle)(unsafe.Pointer(&t.inst)))
	cls, _ := windows.UTF16PtrFromString(trayClass)
	wc := wndClassEx{LpfnWndProc: windows.NewCallback(t.wndProc), HInstance: t.inst, LpszClassName: cls}
	wc.CbSize = uint32(unsafe.Sizeof(wc))
	if r, _, err := procRegisterClassEx.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return err
	}
	// A plain top-level window that's never shown (a message-only one
	// doesn't hear that the taskbar was made again).
	hwnd, _, err := procCreateWindowEx.Call(0x80 /* WS_EX_TOOLWINDOW */, uintptr(unsafe.Pointer(cls)), uintptr(unsafe.Pointer(cls)), 0, 0, 0, 0, 0, 0, 0, t.inst, 0)
	if hwnd == 0 {
		return err
	}
	t.hwnd = hwnd
	tc, _ := windows.UTF16PtrFromString("TaskbarCreated")
	t.taskbarCreated, _, _ = procRegisterWinMsg.Call(uintptr(unsafe.Pointer(tc)))
	return nil
}

// loop handles the window's messages until it's told to go: by the quit
// event, or a WM_QUIT.
func (t *trayApp) loop() {
	const qsAllInput, mwmoInputAvailable, pmRemove = 0x04FF, 0x4, 0x1
	for {
		h := t.quitEv
		r, _, _ := procMsgWaitForMulti.Call(1, uintptr(unsafe.Pointer(&h)), uintptr(windows.INFINITE), qsAllInput, mwmoInputAvailable)
		if r == uintptr(windows.WAIT_OBJECT_0) {
			return
		}
		var m winMsg
		for {
			if got, _, _ := procPeekMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0, pmRemove); got == 0 {
				break
			}
			if m.Message == wmQuit {
				return
			}
			procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
			procDispatchMessage.Call(uintptr(unsafe.Pointer(&m)))
		}
	}
}

func (t *trayApp) wndProc(hwnd, msg, wp, lp uintptr) uintptr {
	switch {
	case msg == wmTrayIcon:
		switch lp & 0xFFFF {
		case ninSelect, ninKeySelect:
			t.open(false)
		case wmContextMenu:
			t.menu(int32(int16(wp&0xFFFF)), int32(int16((wp>>16)&0xFFFF)))
		}
		return 0
	case msg == wmTimer:
		t.refresh()
		return 0
	case msg == wmTrayDone:
		procPostQuitMessage.Call(0)
		return 0
	case msg == t.taskbarCreated && t.taskbarCreated != 0:
		// Explorer started again: the icon is put back.
		t.shown = false
		t.loadIcons()
		t.show()
		return 0
	case msg == wmDisplayChange:
		t.loadIcons() // the screen's scale may have changed
		t.show()
		return 0
	case msg == wmDestroy:
		return 0
	}
	r, _, _ := procDefWindowProc.Call(hwnd, msg, wp, lp)
	return r
}

// refresh looks at ABA's status and shows what package tray decides.
func (t *trayApp) refresh() {
	if t.watchApp() {
		procPostQuitMessage.Call(0)
		return
	}
	p, err := config.LoadPublic()
	if err != nil {
		p = nil
	}
	svc := tray.ServiceUnknown
	switch st, err := svcctl.Status(); {
	case err != nil:
	case st == svcctl.Running:
		svc = tray.ServiceRunning
	case st == svcctl.NotInstalled:
		svc = tray.ServiceMissing
	case st == svcctl.Stopped:
		svc = tray.ServiceStopped
	}
	v := tray.Decide(tray.Input{Public: p, Service: svc, Now: time.Now(), Seen: t.seen})
	if v.Gone {
		procPostQuitMessage.Call(0)
		return
	}
	changed := v.Icon != t.view.Icon || t.words.text(v.Tip) != t.words.text(t.view.Tip)
	t.view = v
	if changed || !t.shown {
		t.show()
	}
}

// watchApp reports whether the icon should go: the app's file was
// replaced (an update: the new one's icon takes over, see restart) or has
// been gone for a while (ABA was removed, or the app left out).
func (t *trayApp) watchApp() bool {
	if t.appID == (fileID{}) {
		return false
	}
	id, err := idOf(t.app)
	switch {
	case err != nil:
		t.missing++
		return t.missing > 5
	case id != t.appID:
		t.restart = true
		return true
	}
	t.missing = 0
	return false
}

// show puts the icon in the taskbar, or brings it up to date.
func (t *trayApp) show() {
	if t.view.Icon == "" {
		return
	}
	d := notifyIconData{HWnd: t.hwnd, UID: 1, UFlags: nifMessage | nifIcon | nifTip | nifShowTip, UCallbackMessage: wmTrayIcon}
	d.CbSize = uint32(unsafe.Sizeof(d))
	d.HIcon = t.icons[t.view.Icon]
	tip, _ := windows.UTF16FromString(t.words.text(t.view.Tip))
	if len(tip) > len(d.SzTip) {
		tip = append(tip[:len(d.SzTip)-1], 0)
	}
	copy(d.SzTip[:], tip)
	op := uintptr(nimModify)
	if !t.shown {
		op = nimAdd
	}
	if r, _, _ := procShellNotifyIcon.Call(op, uintptr(unsafe.Pointer(&d))); r == 0 {
		// The taskbar isn't there yet (just signed in), or Explorer started
		// again and the icon must be added anew: tried again next look.
		t.shown = false
		return
	}
	if !t.shown {
		d.UVersion = notifyIconVersion4
		procShellNotifyIcon.Call(nimSetVersion, uintptr(unsafe.Pointer(&d)))
		t.shown = true
	}
}

// remove takes the icon out of the taskbar.
func (t *trayApp) remove() {
	if !t.shown {
		return
	}
	d := notifyIconData{HWnd: t.hwnd, UID: 1}
	d.CbSize = uint32(unsafe.Sizeof(d))
	procShellNotifyIcon.Call(nimDelete, uintptr(unsafe.Pointer(&d)))
	t.shown = false
}

// loadIcons loads each picture at the taskbar's size for the screen's
// scale, from the app's resources (winres.json): TRAY_<ICON>.
func (t *trayApp) loadIcons() {
	dpi, _, _ := procGetDpiForSystem.Call()
	if dpi == 0 {
		dpi = 96
	}
	const smCxSmIcon, smCySmIcon, imageIcon = 49, 50, 1
	cx, _, _ := procGetSysMetricsDpi.Call(smCxSmIcon, dpi)
	cy, _, _ := procGetSysMetricsDpi.Call(smCySmIcon, dpi)
	if cx == 0 || cy == 0 {
		cx, cy = 16, 16
	}
	old := t.icons
	t.icons = map[string]uintptr{}
	for _, ic := range tray.Icons {
		name, _ := windows.UTF16PtrFromString("TRAY_" + toUpper(ic))
		h, _, _ := procLoadImage.Call(t.inst, uintptr(unsafe.Pointer(name)), imageIcon, cx, cy, 0)
		if h == 0 {
			app, _ := windows.UTF16PtrFromString("APP")
			h, _, _ = procLoadImage.Call(t.inst, uintptr(unsafe.Pointer(app)), imageIcon, cx, cy, 0)
		}
		t.icons[ic] = h
	}
	for _, h := range old {
		if h != 0 {
			procDestroyIcon.Call(h)
		}
	}
}

func toUpper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			b[i] = c - 32
		}
	}
	return string(b)
}

// menu is the right-click menu: how ABA is, Open ABA, the latest alert,
// and taking the icon away.
func (t *trayApp) menu(x, y int32) {
	if x == 0 && y == 0 {
		var pt struct{ X, Y int32 }
		procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
		x, y = pt.X, pt.Y
	}
	t.refresh()
	const mfString, mfGrayed, mfSeparator = 0x0, 0x1, 0x800
	m, _, _ := procCreatePopupMenu.Call()
	if m == 0 {
		return
	}
	defer procDestroyMenu.Call(m)
	add := func(flags, id uintptr, s string) {
		p, _ := windows.UTF16PtrFromString(s)
		procAppendMenu.Call(m, flags, id, uintptr(unsafe.Pointer(p)))
	}
	add(mfString|mfGrayed, 0, t.words.text(t.view.Tip))
	add(mfSeparator, 0, "")
	add(mfString, menuOpen, t.words.say("tray.open"))
	latest := uintptr(mfString)
	if !t.view.AlertOn {
		latest |= mfGrayed
	}
	add(latest, menuLatest, t.words.text(t.view.Alert))
	add(mfSeparator, 0, "")
	if !t.hiding {
		add(mfString, menuHide, t.words.say("tray.hide"))
	}
	procSetMenuDefault.Call(m, menuOpen, 0)
	// (The menu closes when you click elsewhere only if its window is in front.)
	procSetForegroundWindow.Call(t.hwnd)
	const tpmRightButton, tpmReturnCmd, tpmNoNotify, tpmBottomAlign = 0x2, 0x100, 0x80, 0x20
	id, _, _ := procTrackPopupMenuEx.Call(m, tpmRightButton|tpmReturnCmd|tpmNoNotify|tpmBottomAlign, uintptr(x), uintptr(y), t.hwnd, 0)
	procPostMessage.Call(t.hwnd, 0, 0, 0) // WM_NULL: lets the menu go properly
	switch id {
	case menuOpen:
		t.open(false)
	case menuLatest:
		t.open(true)
	case menuHide:
		t.hide()
	}
}

// open opens ABA, the usual way: the app asks Windows for administrator
// rights as it starts (declined: its locked view). Already open: brought to
// the front, with no question. latest: on the newest alert.
func (t *trayApp) open(latest bool) {
	now := time.Now()
	if now.Sub(t.lastOpen) < 1500*time.Millisecond {
		return // (a double click is one)
	}
	t.lastOpen, t.seen = now, now
	defer t.refresh()
	if !latest && bringForward() {
		return
	}
	args := []string{"--elevate"}
	if latest {
		args = append(args, "--latest")
	}
	procAllowSetFg.Call(^uintptr(0)) // ASFW_ANY: the app may come to the front
	cmd := exec.Command(t.app, args...)
	cmd.Dir = filepath.Dir(t.app)
	if cmd.Start() == nil {
		go cmd.Wait()
	}
}

// bringForward brings the app's window to the front when it's open in this
// session as administrator, and reports whether it did.
func bringForward() bool {
	hwnd := findAppWindowInSession(windowClass)
	if hwnd == 0 {
		return false
	}
	if r, _, _ := procIsIconic.Call(hwnd); r != 0 {
		procShowWindow.Call(hwnd, 9 /* SW_RESTORE */)
	}
	procSetForegroundWindow.Call(hwnd)
	fg, _, _ := procGetForeground.Call()
	return fg == hwnd
}

// hide takes the icon away for good: Windows asks for administrator rights
// to run `aba tray off` (the setting is the PC's). Said no to, it goes all
// the same until the next sign-in.
func (t *trayApp) hide() {
	if t.hiding {
		return
	}
	t.hiding = true
	cli := paths.InstalledCLI()
	hwnd := t.hwnd
	go func() {
		verb, _ := windows.UTF16PtrFromString("runas")
		file, _ := windows.UTF16PtrFromString(cli)
		args, _ := windows.UTF16PtrFromString("tray off")
		dir, _ := windows.UTF16PtrFromString(filepath.Dir(cli))
		windows.ShellExecute(windows.Handle(hwnd), verb, file, args, dir, windows.SW_HIDE)
		procPostMessage.Call(hwnd, wmTrayDone, 0, 0)
	}()
}

// fileID is a file's identity: the volume and the file's number on it.
type fileID struct {
	vol        uint32
	idxHi, idx uint32
}

func idOf(p string) (fileID, error) {
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return fileID{}, err
	}
	h, err := windows.CreateFile(name, 0x80 /* FILE_READ_ATTRIBUTES */, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return fileID{}, err
	}
	defer windows.CloseHandle(h)
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return fileID{}, err
	}
	return fileID{fi.VolumeSerialNumber, fi.FileIndexHigh, fi.FileIndexLow}, nil
}
