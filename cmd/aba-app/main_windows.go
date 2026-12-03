// Command aba-app is ABA's desktop app: a WebView2 window hosted by Wails v2
// used as a library, its page built in, and a small bridge (bridge_windows.go)
// to ABA's data and actions (package appapi).
//
// Elevated (the normal case: started from the Start menu with a UAC prompt,
// or by the service on a catch with the person's elevated token), it shows
// everything; without administrator rights it shows only a locked view
// whose one button asks Windows to start it again elevated.
//
//	aba-app.exe [--elevate] [--alert <id> [--from-service]] [--selftest [--selftest-out <file>]] [--probe] [--debug-log <file>]
//
// --elevate (what the Start menu's "ABA" passes) asks Windows straight away
// for administrator rights: the UAC prompt comes before any window, and the
// copy that gets them is started without --elevate (so it can't ask again).
// Declined, or not possible: this copy goes on to the locked view, whose
// "Open ABA" asks again.
//
// --alert opens on that alert. --from-service: the service started it for a
// catch, and shows the popup instead if this copy can't open (so it ends at
// once, with no error box of its own) or never says it showed its window
// (paths.AppShownFile).
//
// Elevated, --selftest-out and --debug-log write only to selftest.json and
// debug.log in the app's admin-only folder (paths.AppDir), whatever file
// they name: anyone may start the app with any arguments, and an
// administrator writing where they said is more than they may do.
//
// --selftest runs the app, has the page check WebGL and try what the guard
// must stop, prints a JSON report and exits 0 when everything held.
// --probe shows a button and counts clicks and keys reaching the page (for
// the VM check that lower programs can't drive the app).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/logger"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	wopts "github.com/wailsapp/wails/v2/pkg/options/windows"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/appsec"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/sysenv"
	"github.com/vulnix0x4/a-better-antivirus/internal/tour"
	"github.com/vulnix0x4/a-better-antivirus/internal/whatsnew"
)

var version = "dev"

const windowClass = "ABAAppWindow"

// trace logs start-up steps when --debug-log is given.
var trace = func(string, ...any) {}

func main() {
	// First: nothing below may see what the person put in WEBVIEW2_*, nor
	// their own idea of where Windows, Program Files and ProgramData are
	// (their variables come along into an elevated start; package sysenv).
	scrubbed := appsec.ScrubProcessEnv()
	sysenv.CleanProcess()

	alert := flag.String("alert", "", "alert ID to open")
	selftest := flag.Bool("selftest", false, "check the app works and is locked down, then exit")
	selftestOut := flag.String("selftest-out", "", "also write the self-test report here")
	probe := flag.Bool("probe", false, "show a probe button and count input reaching the page")
	debugLog := flag.String("debug-log", "", "write start-up steps to this file")
	elevate := flag.Bool("elevate", false, "ask for administrator rights first (the Start menu's ABA)")
	fromService := flag.Bool("from-service", false, "started by the service for --alert (it has the popup ready)")
	trayMode := flag.Bool("tray", false, "ABA's icon in the taskbar's corner (the service starts it at sign-in)")
	latest := flag.Bool("latest", false, "open on the newest alert (the icon's menu)")
	flag.Parse()
	if *trayMode {
		// A plain Windows icon, no window or page: tray_windows.go.
		os.Exit(runTray())
	}
	elevated := appsec.IsElevated()
	if elevated && (*debugLog != "" || *selftestOut != "") {
		*debugLog, *selftestOut = elevatedOutputs(*debugLog, *selftestOut)
	}
	if *debugLog != "" {
		if f, err := os.Create(*debugLog); err == nil {
			trace = func(f2 string, args ...any) {
				fmt.Fprintf(f, time.Now().Format("15:04:05.000 ")+f2+"\n", args...)
				f.Sync()
			}
			go func() { // a stuck start: where is everyone?
				time.Sleep(12 * time.Second)
				buf := make([]byte, 1<<20)
				trace("goroutines at 12s:\n%s", buf[:goruntime.Stack(buf, true)])
			}()
		}
	}
	trace("start, planted WEBVIEW2_* variables removed: %v", scrubbed)

	a := &App{
		version: version, selftest: *selftest, selftestOut: *selftestOut, probe: *probe,
		elevated: elevated, scrubbed: scrubbed, guard: newGuard(), fromService: *fromService,
		report: map[string]any{}, done: make(chan int, 1), looks: newLooks(),
	}
	if *alert != "" {
		if !appsec.ValidAlertID(*alert) {
			a.fatal(fmt.Errorf("not an alert ID: %q", *alert))
		}
		a.alert = *alert
	}
	a.latest = *latest && a.alert == ""
	if a.latest && elevated && !*selftest && !*probe {
		a.alert = latestAlertID()
		trace("newest alert: %q", a.alert)
	}
	a.mode = "locked"
	if a.elevated {
		a.mode = "full"
	}
	if *elevate && !a.elevated && !a.selftest && !a.probe {
		err := relaunchElevated(a.alert, a.latest)
		trace("asked Windows for administrator rights: %v", err)
		if err == nil {
			return // the elevated copy takes over
		}
	}
	os.Exit(a.run())
}

// elevatedOutputs is where an elevated app writes its debug log and
// self-test report: fixed names in its admin-only folder ("" for what
// wasn't asked for, or when that folder isn't safe).
func elevatedOutputs(debugLog, selftestOut string) (string, string) {
	dir, err := appsec.PrepareAppDir()
	if err != nil {
		return "", ""
	}
	if debugLog != "" {
		debugLog = filepath.Join(dir, "debug.log")
	}
	if selftestOut != "" {
		selftestOut = filepath.Join(dir, "selftest.json")
	}
	return debugLog, selftestOut
}

// App is the running app; API (the methods the page may call) wraps it.
type App struct {
	version, mode, alert string
	elevated             bool
	selftest, probe      bool
	// latest: open on the newest alert (--latest; resolved once elevated:
	// the alerts are for administrators).
	latest              bool
	fromService         bool
	selftestOut         string
	scrubbed            []string
	runtimeDir, dataDir string
	guard               *guard
	ctx                 context.Context

	mu       sync.Mutex
	report   map[string]any
	clicks   int
	keys     int
	confirm  string
	done     chan int // the self-test's exit code
	finished bool
	logLines []string
	// uninstalled: ABA was uninstalled from here; the app's own WebView2
	// profile goes as it closes (the uninstall couldn't, with it open).
	uninstalled atomic.Bool
	// looks: the theme, language and text size (Settings › Display).
	looks *looks
}

func (a *App) run() int {
	if a.mode == "full" {
		inst, err := appsec.SingleInstance()
		trace("single instance: %v", err)
		if errors.Is(err, appsec.ErrAlreadyRunning) {
			code := 0
			if a.alert != "" && !a.selftest {
				// The open app shows it (it asks for it every few seconds).
				err := leaveOpenRequest(a.alert)
				trace("open request for %s: %v", a.alert, err)
				if err == nil {
					a.markShown()
				} else {
					code = 2 // the service's popup, then
				}
			}
			if hwnd := findAppWindowInSession(windowClass); hwnd != 0 {
				procShowWindow.Call(hwnd, 9 /* SW_RESTORE */)
				procSetForegroundWindow.Call(hwnd)
			}
			if a.selftest {
				a.finish(map[string]any{"ok": false, "error": err.Error()})
				return 3
			}
			return code
		}
		if err != nil {
			a.fatal(err)
		}
		defer inst.Release()
	}

	var err error
	a.runtimeDir, err = appsec.ResolveRuntime()
	trace("runtime %q: %v", a.runtimeDir, err)
	if err != nil {
		a.fatal(err)
	}
	if a.mode == "full" {
		_, err = appsec.PrepareAppDir()
	}
	if err == nil {
		a.dataDir, err = appsec.WebViewDir()
	}
	trace("user data folder %q: %v", a.dataDir, err)
	if err != nil {
		a.fatal(err)
	}

	ffs := frontendFS()
	idx, err := fs.ReadFile(ffs, "index.html")
	if err != nil {
		a.fatal(err)
	}
	csp, err := contentSecurityPolicy(idx)
	if err != nil {
		a.fatal(err)
	}
	headers := securityHeaders(csp)

	if a.selftest {
		go func() { // a page that never reports is a failure too
			time.Sleep(90 * time.Second)
			a.finish(map[string]any{"ok": false, "error": "timed out waiting for the page"})
		}()
	}

	trace("wails.Run")
	err = wails.Run(&options.App{
		Title:     "ABA",
		Width:     1440,
		Height:    900,
		MinWidth:  1100,
		MinHeight: 720,
		Frameless: true,
		// Shown by the guard's owner (startup) once the guard is in place.
		StartHidden:      true,
		BackgroundColour: windowColour(a.looks.dark()),
		AssetServer: &assetserver.Options{
			Assets: ffs,
			Middleware: func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					for k, v := range headers {
						w.Header().Set(k, v)
					}
					next.ServeHTTP(w, r)
				})
			},
		},
		Bind:                             []any{&API{a}},
		OnStartup:                        a.startup,
		Logger:                           (*appLogger)(a),
		LogLevel:                         logger.WARNING,
		LogLevelProduction:               logger.WARNING,
		EnableDefaultContextMenu:         false,
		EnableFraudulentWebsiteDetection: false,
		DragAndDrop:                      &options.DragAndDrop{EnableFileDrop: false, DisableWebViewDrop: true},
		Windows: &wopts.Options{
			WebviewBrowserPath:  a.runtimeDir,
			WebviewUserDataPath: a.dataDir,
			WindowClassName:     windowClass,
			Theme:               wopts.Dark,
			DisablePinchZoom:    true,
			// DLLs only from System32 (and by full path, like WebView2's).
			DLLSearchPaths: wopts.DLLSearchSystem32,
		},
	})
	if err != nil {
		a.fatal(err)
	}
	trace("wails.Run returned: %v", err)
	if a.uninstalled.Load() {
		err := appsec.RemoveWebViewDir()
		trace("removed the WebView2 profile after uninstall: %v", err)
	}
	select {
	case code := <-a.done:
		return code
	default:
		if a.selftest {
			a.finish(map[string]any{"ok": false, "error": "window closed before the self-test ended"})
			return <-a.done
		}
		return 0
	}
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	trace("startup")
	go func() {
		a.guard.attach(ctx, windowClass)
		trace("guard: %v", a.guard.wait(0))
		if err := a.guard.wait(0); err != nil {
			// Fail closed: nothing is shown with the WebView unguarded.
			a.fatal(err)
		}
		fitWorkArea(findOwnWindow(windowClass))
		runtime.WindowShow(ctx)
		a.markShown()
	}()
}

// fitWorkArea makes the (still hidden) window fit the work area of the
// screen it's on when 1440x900 doesn't: a 1366x768 or 1280x800 screen, or
// 1920x1080 at 125 or 150%, the usual laptop. Without it Windows squeezed
// it to the screen and left its top bar, which holds the frameless
// window's minimise and close buttons, above the screen's edge, and its
// bottom under the taskbar.
func fitWorkArea(hwnd uintptr) {
	if hwnd == 0 {
		return
	}
	const monitorDefaultToNearest = 2
	mon, _, _ := procMonitorFromWindow.Call(hwnd, monitorDefaultToNearest)
	if mon == 0 {
		return
	}
	var mi struct {
		size          uint32
		monitor, work windows.Rect
		flags         uint32
	}
	mi.size = uint32(unsafe.Sizeof(mi))
	if r, _, _ := procGetMonitorInfo.Call(mon, uintptr(unsafe.Pointer(&mi))); r == 0 {
		return
	}
	var cur windows.Rect
	if r, _, _ := procGetWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&cur))); r == 0 {
		return
	}
	w0 := mi.work
	if cur.Left >= w0.Left && cur.Top >= w0.Top && cur.Right <= w0.Right && cur.Bottom <= w0.Bottom {
		return // it fits as it is
	}
	dpi, _, _ := procGetDpiForWindow.Call(hwnd)
	if dpi == 0 {
		dpi = 96
	}
	px := func(v int) int { return v * int(dpi) / 96 } // the window's sizes are at 96 DPI
	x, y, w, h, ok := fitInWorkArea(int(w0.Left), int(w0.Top), int(w0.Right-w0.Left), int(w0.Bottom-w0.Top), px(1440), px(900), px(1100), px(720))
	trace("screen work area %v at %d DPI, window %v: now %dx%d at %d,%d", w0, dpi, cur, w, h, x, y)
	if !ok {
		return
	}
	const swpNoZOrder, swpNoActivate = 0x4, 0x10
	procSetWindowPos.Call(hwnd, 0, uintptr(int32(x)), uintptr(int32(y)), uintptr(w), uintptr(h), swpNoZOrder|swpNoActivate)
}

// markShown tells the service, which started this app for an alert, that
// the person has it in front of them (paths.AppShownFile): no popup. Only an
// elevated app can write there; the service doesn't wait for a locked one.
func (a *App) markShown() {
	if a.alert == "" || a.mode != "full" || a.selftest {
		return
	}
	var sess uint32
	windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &sess)
	err := os.WriteFile(paths.AppShownFile(sess, a.alert), nil, 0o600)
	trace("shown marker: %v", err)
}

// fatal tells the person (or the self-test) and ends the app. Started by
// the service for a catch, it ends at once instead: the service sees that
// and shows the popup, which has the answer buttons (an error box here would
// only hold that up).
func (a *App) fatal(err error) {
	trace("fatal: %v", err)
	if a.selftest {
		a.finish(map[string]any{"ok": false, "error": err.Error()})
		os.Exit(1)
	}
	if a.fromService && a.alert != "" {
		os.Exit(1)
	}
	messageBox("ABA", "ABA can't open: "+err.Error())
	os.Exit(1)
}

// finish writes the self-test report (once) and ends the app.
func (a *App) finish(r map[string]any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.finished {
		return
	}
	a.finished = true
	r["version"] = a.version
	r["mode"] = a.mode
	r["elevated"] = a.elevated
	r["runtime"] = a.runtimeDir
	r["userDataFolder"] = a.dataDir
	r["envScrubbed"] = a.scrubbed
	r["guard"] = a.guard.status()
	if len(a.logLines) > 0 {
		r["log"] = a.logLines
	}
	b, _ := json.MarshalIndent(r, "", "  ")
	fmt.Println(string(b))
	if a.selftestOut != "" {
		os.WriteFile(a.selftestOut, append(b, '\n'), 0o644)
	}
	code := 1
	if ok, _ := r["ok"].(bool); ok {
		code = 0
	}
	a.done <- code
	if a.ctx != nil {
		go runtime.Quit(a.ctx)
	}
}

// API is what the page may call (bound by Wails as window.go.main.API).
// Every method checks its input; nothing takes a path or a command.
type API struct{ a *App }

// Info is the page's starting point. It waits until the guard is in place.
type Info struct {
	Mode     string      `json:"mode"` // "full" (elevated) or "locked"
	Elevated bool        `json:"elevated"`
	Version  string      `json:"version"`
	Alert    string      `json:"alert,omitempty"`
	Runtime  string      `json:"runtime"` // the WebView2 version in use
	Guard    GuardStatus `json:"guard"`
	Selftest bool        `json:"selftest"`
	Probe    bool        `json:"probe"`
	// Welcome: the first time the full app opens after a first install
	// that left something to ask (the welcome tour; WelcomeDone says it was
	// seen).
	Welcome bool `json:"welcome"`
	// Tour is what the install left for the tour to ask (package tour's
	// items), until it's finished (SetupDone). Home nudges while there is.
	Tour []string `json:"tour"`
	// WhatsNew is the "What's new" card's items (package whatsnew): what
	// an update brought that this PC hasn't been shown. Never with the
	// welcome tour. WhatsNewSeen says they were shown.
	WhatsNew []whatsnew.Item `json:"whatsNew"`
	// Prefs: the theme, language and text size picked in Settings ›
	// Display; Lang the language the app speaks now (the picked one, or
	// the system's if ABA has it).
	Prefs Prefs  `json:"prefs"`
	Lang  string `json:"lang"`
	// SystemTheme: the system's light or dark where the page can't tell
	// (Linux: WebKitGTK may not follow the desktop's setting).
	SystemTheme string `json:"systemTheme,omitempty"`
}

func (p *API) Info() Info {
	a := p.a
	a.guard.wait(15 * time.Second)
	in := Info{Mode: a.mode, Elevated: a.elevated, Version: a.version, Alert: a.alert,
		Runtime: filepath.Base(a.runtimeDir), Guard: a.guard.status(), Selftest: a.selftest, Probe: a.probe, Tour: []string{},
		WhatsNew: []whatsnew.Item{}, Prefs: a.looks.prefs(), Lang: a.looks.lang()}
	if a.mode == "full" && !a.selftest && !a.probe {
		if left := tour.Left(); len(left) > 0 {
			in.Tour, in.Welcome = left, !welcomed()
		}
		var f whatsnew.Facts
		if s, err := p.source(); err == nil {
			if st := s.Settings(); st != nil {
				f.NetShield, f.Undo = st.NetShield.WhatsNewFacts(), st.UndoFacts()
			}
		}
		in.WhatsNew = whatsnew.CardFor(a.version, in.Welcome, f)
	}
	return in
}

// SetPrefs keeps the page's look (Settings › Display): only the full view
// (an administrator) may keep it; the locked view's lasts until it closes.
func (p *API) SetPrefs(theme, lang string, zoom int) PrefsResult {
	return p.a.looks.set(theme, lang, zoom, p.a.mode == "full")
}

// OpenElevated (locked view's "Open ABA") starts the app again with
// administrator rights and closes this one. It returns a message for the
// page when that didn't happen.
func (p *API) OpenElevated() string {
	a := p.a
	if a.mode != "locked" {
		return ""
	}
	if err := relaunchElevated(a.alert, a.latest); err != nil {
		return "Windows didn't start ABA as administrator (" + err.Error() + ")."
	}
	go runtime.Quit(a.ctx)
	return ""
}

// relaunchElevated starts this app again with administrator rights (the UAC
// prompt), for the alert it was opened for if any. Never with --elevate:
// the new copy is elevated or never starts. latest: on the newest alert,
// which the new copy looks up (--latest).
func relaunchElevated(alert string, latest bool) error {
	args := []string{}
	switch {
	case alert != "":
		args = append(args, "--alert", alert)
	case latest:
		args = append(args, "--latest")
	}
	return appsec.RelaunchElevated(args...)
}

// latestAlertID is the alert the icon's "latest alert" opens: the newest
// one waiting for an answer, else the newest that wasn't only noted ("":
// none). Only an administrator can read the alerts.
func latestAlertID() string {
	list, err := alerts.List(alerts.Window)
	if err != nil {
		return ""
	}
	if st, err := config.LoadState(); err == nil {
		for _, a := range list {
			if len(alerts.Answers(a, st)) > 0 {
				return a.ID
			}
		}
	}
	if a := alerts.Latest(list); a != nil {
		return a.ID
	}
	return ""
}

// ProbeCounts: input that reached the page, in --probe mode.
type ProbeCounts struct {
	Clicks  int    `json:"clicks"`
	Keys    int    `json:"keys"`
	Confirm string `json:"confirm,omitempty"` // the native dialog's answer
}

// Probe counts a click or key press that reached the page and records the
// totals in the app's admin-only folder (for the VM check).
func (p *API) Probe(kind string) ProbeCounts {
	a := p.a
	if !a.probe {
		return ProbeCounts{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	switch kind {
	case "click":
		a.clicks++
	case "key":
		a.keys++
	}
	return a.saveProbe()
}

func (a *App) saveProbe() ProbeCounts {
	c := ProbeCounts{a.clicks, a.keys, a.confirm}
	if a.mode == "full" {
		b, _ := json.Marshal(c)
		os.WriteFile(filepath.Join(paths.AppDir(), "probe.json"), b, 0o600)
	}
	return c
}

// ProbeConfirm shows a native Yes/No box owned by the app's (elevated)
// window, the way a dangerous action would be confirmed, and records the
// answer: can a lower program answer it?
func (p *API) ProbeConfirm() ProbeCounts {
	a := p.a
	if !a.probe {
		return ProbeCounts{}
	}
	a.mu.Lock()
	a.confirm = "open"
	a.saveProbe()
	a.mu.Unlock()
	answer := "no"
	if confirmBox(findOwnWindow(windowClass), "ABA confirm", "Probe: let the program go?") {
		answer = "yes"
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.confirm = answer
	return a.saveProbe()
}

// SelftestDone takes the page's report, adds what Go knows and decides.
func (p *API) SelftestDone(report string) {
	a := p.a
	if !a.selftest {
		return
	}
	var page map[string]any
	if err := json.Unmarshal([]byte(report), &page); err != nil {
		page = map[string]any{"error": "bad report: " + err.Error()}
	}
	time.Sleep(500 * time.Millisecond) // let the last blocked events land
	g := a.guard.status()
	problems := selftestProblems(a.mode, page, g)
	a.finish(map[string]any{"ok": len(problems) == 0, "problems": problems, "page": page})
}

// appLogger keeps Wails' warnings and errors for the self-test report.
type appLogger App

func (l *appLogger) add(level, msg string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.logLines) < 50 {
		l.logLines = append(l.logLines, level+": "+strings.TrimSpace(msg))
	}
}
func (l *appLogger) Print(string)     {}
func (l *appLogger) Trace(string)     {}
func (l *appLogger) Debug(string)     {}
func (l *appLogger) Info(string)      {}
func (l *appLogger) Warning(m string) { l.add("warning", m) }
func (l *appLogger) Error(m string)   { l.add("error", m) }
func (l *appLogger) Fatal(m string)   { l.add("fatal", m) }
