package appapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// The actions the page may ask for. Each runs the installed CLI (aba.exe)
// as a child of the (elevated) app, with --json --yes: what freezes, kills
// and cuts off stays in the CLI, and the app only reads its one-line result.
// Nothing the page sends reaches a command line unless it is one of a few
// fixed words, an ID that matches a strict pattern and names something that
// exists, or (for the settings of PARITY.md) a path, pattern or address that
// passed the checks in check.go; always after "--" or as a flag's own value
// ("--signer=…"), never where it could be taken for a flag. Secrets go to
// the CLI on its standard input, never on its command line.

// Kinds of action.
const (
	ActKill       = "kill"
	ActResume     = "resume"
	ActTrust      = "trust"
	ActRelease    = "release"
	ActInstant    = "instant"
	ActClipboard  = "clipboard"
	ActMiners     = "miners"
	ActRecorder   = "recorder"
	ActAutoUpdate = "auto-update"
	// ActUpdateChannel: arg stable or beta (docs/beta.md).
	ActUpdateChannel = "update-channel"
	ActPreset        = "preset"
	ActBaitShow      = "bait-show"
	ActTest          = "test"
	ActUpdateCheck   = "update-check"
	ActUpdate        = "update"
	ActPhoneTest     = "phone-test"

	// The rest of the CLI (PARITY.md).
	ActAlertJSON     = "alert-json"
	ActAutopsyNow    = "autopsy-now"
	ActExportIOC     = "export-ioc"
	ActDoctor        = "doctor"
	ActDoctorFix     = "doctor-fix"
	ActLearnDays     = "learn-days"
	ActLearnTrust    = "learn-trust"
	ActIgnoreAdd     = "ignore-add"
	ActIgnoreRemove  = "ignore-remove"
	ActBaitAdd       = "bait-add"
	ActBaitAddFile   = "bait-add-file"
	ActBaitRemove    = "bait-remove"
	ActBaitRename    = "bait-rename"
	ActResponses     = "responses"
	ActRecent        = "recent"
	ActPhoneSet      = "phone-set"
	ActPhoneOff      = "phone-off"
	ActPhoneTier     = "phone-tier"
	ActPhoneReveal   = "phone-reveal"
	ActCanaryOn      = "canary-on"
	ActClipboardTest = "clipboard-test"
	ActClipboardKey  = "clipboard-key"
	ActMinersTest    = "miners-test"
	ActUninstall     = "uninstall"

	// NetShield (docs/netshield.md).
	ActNetShield        = "netshield"         // arg on/off
	ActNetShieldList    = "netshield-list"    // id: a list (category), arg on/off
	ActNetShieldAllow   = "netshield-allow"   // arg: a site
	ActNetShieldUnallow = "netshield-unallow" // arg: a site
	ActNetShieldPause   = "netshield-pause"   // arg: minutes (1-1440) or off
	ActNetShieldUpdate  = "netshield-update"  // fetch the lists now
	ActNetShieldForget  = "netshield-forget"  // clear the recent blocks

	// Ransomware undo (docs/ransomware-undo.md).
	ActUndo        = "undo"         // arg on/off (off deletes ABA's copies)
	ActUndoNow     = "undo-now"     // take a copy now
	ActUndoEvery   = "undo-every"   // arg: hours (2, 4, 8, 24)
	ActUndoKeep    = "undo-keep"    // arg: days (1, 3, 7)
	ActUndoCap     = "undo-cap"     // arg: percent of the disk (2, 3, 5)
	ActUndoPreview = "undo-preview" // id: an alert; the dry run (details: undo.Plan)
	ActUndoRestore = "undo-restore" // id: an alert; arg "" or "unsure" (also the files that don't look encrypted)
	// The app's extras.
	ActWebhookDelete = "webhook-delete" // id: alert, arg: the address's number (Address.N)
	ActBotReport     = "bot-report"     // id: alert, arg: the address's number
	ActStepDone      = "step-done"      // id: alert, arg: a step's ID (TodoStep.ID)
	ActStepUndo      = "step-undo"      // id: alert, arg: a step's ID
	ActBaitReplant   = "bait-replant"   // id: bait
	ActWeeklySummary = "weekly-summary" // arg on/off
	// ABA in the taskbar's corner and its window at sign-in (Windows, docs/tray.md).
	ActTray          = "tray"            // arg on/off
	ActOpenAtStartup = "open-at-startup" // arg on/off
)

var (
	// alertIDRe: what alerts.NewID makes (20261127-140207-7f3a), and the
	// IDs the tests use.
	alertIDRe = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}-[0-9a-f]{4,8}$`)
	// baitIDRe: catalog IDs (discord, chrome-profile) and custom-<hex>.
	baitIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
)

// ValidAlertID reports whether id looks like an alert ID (whether it
// exists is up to the caller).
func ValidAlertID(id string) bool { return alertIDRe.MatchString(id) }

// ValidBaitID reports whether id looks like a bait ID.
func ValidBaitID(id string) bool { return baitIDRe.MatchString(id) }

// Exists tells Command whether an alert, a bait, a catalog bait or an
// ignore rule is there.
type Exists struct {
	Alert func(id string) bool
	Bait  func(id string) bool
	// Catalog: id is in the bait catalog. Rule: an ignore rule has that ID.
	Catalog func(id string) bool
	Rule    func(id string) bool
}

// Invocation is how the CLI is run for an action.
type Invocation struct {
	Args  []string
	Stdin []byte // nil: nothing
}

// Command is the CLI's arguments for an action, or why the action is refused.
func Command(kind, id, arg string, ex Exists) ([]string, error) {
	inv, err := Prepare(kind, id, arg, ex)
	return inv.Args, err
}

// Prepare is how the CLI is run for an action, or why the action is refused.
func Prepare(kind, id, arg string, ex Exists) (Invocation, error) {
	alert := func() error {
		if !ValidAlertID(id) {
			return fmt.Errorf("not an alert: %q", id)
		}
		if ex.Alert == nil || !ex.Alert(id) {
			return fmt.Errorf("no alert %s", id)
		}
		return nil
	}
	onOff := func() error {
		if arg != "on" && arg != "off" {
			return fmt.Errorf("%s takes on or off, not %q", kind, arg)
		}
		return nil
	}
	none := func() error {
		if id != "" || arg != "" {
			return fmt.Errorf("%s takes no ID or argument", kind)
		}
		return nil
	}
	var args []string
	var stdin []byte
	var err error
	if len(arg) > maxArg || len(id) > maxArg {
		return Invocation{}, fmt.Errorf("%s: too long", kind)
	}
	switch kind {
	case ActTrust:
		// arg "once": the app said "It's mine" lets it run this once
		// (trustForGood false): `aba trust --once`, whatever ABA has
		// learnt about the program since.
		switch err = alert(); {
		case err != nil:
		case arg == "once":
			args = []string{kind, "--once", "--", id}
		case arg != "":
			err = fmt.Errorf("%s takes once or nothing, not %q", kind, arg)
		default:
			args = []string{kind, "--", id}
		}
	case ActKill, ActResume:
		if err = alert(); err == nil && arg != "" {
			err = fmt.Errorf("%s takes no argument", kind)
		}
		args = []string{kind, "--", id}
	case ActRelease:
		switch {
		case arg != "":
			err = errors.New("release takes no argument")
		case id == "":
			args = []string{"release"}
		default:
			err = alert()
			args = []string{"release", "--", id}
		}
	case ActInstant, ActClipboard, ActMiners, ActRecorder:
		if err = onOff(); err == nil && id != "" {
			err = fmt.Errorf("%s takes no ID", kind)
		}
		args = []string{kind, arg}
	case ActAutoUpdate:
		if err = onOff(); err == nil && id != "" {
			err = fmt.Errorf("%s takes no ID", kind)
		}
		args = []string{"update", "auto", arg}
	case ActUpdateChannel:
		switch {
		case id != "":
			err = errors.New("update-channel takes no ID")
		case arg != "stable" && arg != "beta":
			err = fmt.Errorf("update-channel takes stable or beta, not %q", arg)
		}
		args = []string{"update", "channel", arg}
	case ActPreset:
		switch {
		case id != "":
			err = errors.New("preset takes no ID")
		case arg != "alert" && arg != "balanced" && arg != "strict":
			err = fmt.Errorf("no protection level %q", arg)
		}
		args = []string{"preset", arg}
	case ActBaitShow:
		switch {
		case arg != "":
			err = errors.New("bait-show takes no argument")
		case !ValidBaitID(id):
			err = fmt.Errorf("not a bait: %q", id)
		case ex.Bait == nil || !ex.Bait(id):
			err = fmt.Errorf("no bait %s", id)
		}
		args = []string{"bait", "show", "--", id}
	case ActTest:
		err = none()
		args = []string{"test"}
	case ActUpdateCheck:
		err = none()
		args = []string{"update", "--check"}
	case ActUpdate:
		err = none()
		args = []string{"update"}
	case ActPhoneTest:
		err = none()
		args = []string{"phone", "test"}
	default:
		args, stdin, err = prepareMore(kind, id, arg, ex)
	}
	if err != nil {
		return Invocation{}, err
	}
	// The flags go before "--": everything after it is an ID, never a flag.
	for i, a := range args {
		if a == "--" {
			out := append([]string{}, args[:i]...)
			out = append(out, "--json", "--yes")
			return Invocation{Args: append(out, args[i:]...), Stdin: stdin}, nil
		}
	}
	return Invocation{Args: append(args, "--json", "--yes"), Stdin: stdin}, nil
}

// timeout is how long an action may take.
func timeout(kind string) time.Duration {
	switch kind {
	case ActKill:
		return 4 * time.Minute // it waits up to 90 s for the evidence, then saves it itself
	case ActUpdate:
		return 16 * time.Minute
	case ActTest, ActClipboardTest, ActMinersTest:
		return 90 * time.Second
	case ActDoctorFix, ActAutopsyNow, ActUninstall, ActBaitRename, ActBaitReplant:
		return 5 * time.Minute
	case ActNetShieldUpdate:
		return 11 * time.Minute
	case ActUndo, ActUndoNow, ActUndoPreview:
		return 10 * time.Minute
	case ActUndoRestore:
		return 2 * time.Hour
	}
	return 2 * time.Minute
}

// Runner runs the CLI with args, calls line for every line it prints, and
// returns once it ends. (Windows: without a console window; see
// run_windows.go.)
// stdin, when not nil, is written to its standard input (then closed).
type Runner func(ctx context.Context, exe string, args []string, stdin []byte, line func(string)) error

// Actor runs actions, one at a time.
type Actor struct {
	CLI    string // the installed aba.exe
	Exists Exists
	Run    Runner
	// Secrets reads the secrets file (for phone-reveal, which needs no CLI).
	Secrets func() (*config.Secrets, error)

	// Remote, when set, has someone else check and run the action (the
	// service, for the app on macOS and Linux: docs/app-unix.md), feeding
	// line what the CLI prints. Prepare and Run aren't used then; a refusal
	// comes back as a *RefusedError.
	Remote func(ctx context.Context, kind, id, arg string, line func(string)) error
	// Reveal, when set, answers phone-reveal (the service reads the secrets).
	Reveal func() Result

	run sync.Mutex // held while an action runs

	mu      sync.Mutex
	kind    string
	running bool
	events  []Event
}

// Progress is what the running action has said so far.
type Progress struct {
	Running bool    `json:"running"`
	Kind    string  `json:"kind,omitempty"`
	Events  []Event `json:"events"`
}

// Progress returns the running (or last) action's progress events.
func (a *Actor) Progress() Progress {
	a.mu.Lock()
	defer a.mu.Unlock()
	return Progress{Running: a.running, Kind: a.kind, Events: append([]Event{}, a.events...)}
}

// Act runs one action and returns its result.
func (a *Actor) Act(kind, id, arg string) Result {
	if kind == ActPhoneReveal {
		if a.Reveal != nil {
			return a.Reveal()
		}
		return a.reveal(id, arg)
	}
	var inv Invocation
	if a.Remote == nil {
		var err error
		if inv, err = Prepare(kind, id, arg, a.Exists); err != nil {
			return Result{OK: false, Message: err.Error()}
		}
	} else if len(arg) > maxArg || len(id) > maxArg {
		return Result{OK: false, Message: kind + ": too long"}
	}
	if !a.run.TryLock() {
		return Result{OK: false, Message: "ABA is still busy with the last thing you asked. Try again in a moment."}
	}
	defer a.run.Unlock()
	a.mu.Lock()
	a.kind, a.running, a.events = kind, true, nil
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.running = false
		a.mu.Unlock()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), timeout(kind))
	defer cancel()
	var last []byte
	var other []string
	line := func(l string) {
		l = strings.TrimSpace(l)
		if l == "" {
			return
		}
		var ev Event
		if strings.HasPrefix(l, "{") && json.Unmarshal([]byte(l), &ev) == nil && ev.Event != "" {
			a.mu.Lock()
			a.events = append(a.events, ev)
			a.mu.Unlock()
			return
		}
		if strings.HasPrefix(l, "{") {
			last = []byte(l)
			return
		}
		if len(other) < 20 {
			other = append(other, l)
		}
	}
	var runErr error
	if a.Remote != nil {
		runErr = a.Remote(ctx, kind, id, arg, line)
		var ref *RefusedError
		if errors.As(runErr, &ref) {
			return Result{OK: false, Message: ref.Msg}
		}
	} else {
		runErr = a.Run(ctx, a.CLI, inv.Args, inv.Stdin, line)
	}
	res, perr := ParseResult(last)
	if perr != nil {
		msg := "ABA didn't answer as expected"
		switch {
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			msg = "ABA took too long to answer"
		case runErr != nil:
			msg += " (" + runErr.Error() + ")"
		}
		if len(other) > 0 {
			msg += ": " + strings.Join(other, " ")
		}
		return Result{OK: false, Message: msg}
	}
	if kind == ActClipboardKey {
		res = keepKey(res)
	}
	if kind == ActUninstall {
		res = keepLinks(res)
	}
	a.mu.Lock()
	a.events = append(a.events, Event{Event: "done", Text: firstLine(res.Message), Time: time.Now()})
	a.mu.Unlock()
	return res
}

// RefusedError is an action the service refused to run (Actor.Remote): its
// message is for the person.
type RefusedError struct{ Msg string }

func (e *RefusedError) Error() string { return e.Msg }

// ParseResult reads the CLI's --json result line.
func ParseResult(line []byte) (Result, error) {
	var raw struct {
		OK      *bool           `json:"ok"`
		Message string          `json:"message"`
		Details json.RawMessage `json:"details"`
	}
	if len(bytes.TrimSpace(line)) == 0 {
		return Result{}, errors.New("no result")
	}
	if err := json.Unmarshal(line, &raw); err != nil {
		return Result{}, err
	}
	if raw.OK == nil {
		return Result{}, errors.New("no ok in the result")
	}
	res := Result{OK: *raw.OK, Message: raw.Message}
	if len(raw.Details) > 0 && string(raw.Details) != "null" {
		res.Details = json.RawMessage(raw.Details)
	}
	return res, nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// scanLines feeds line every line read from r (helper for Runners).
func scanLines(r interface{ Read([]byte) (int, error) }, line func(string)) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	for sc.Scan() {
		line(sc.Text())
	}
}
