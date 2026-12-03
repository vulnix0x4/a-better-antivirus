package service

// The admin prompt traps on Windows (package elevtrap): what the service
// does with the Security log's reports of a value written at a hijack
// point (4657), an attempt to write in the look-alike Windows folder
// (4656 refused, 4663), and a scheduled task made or deleted (4698, 4699).

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/elevtrap"
	"github.com/vulnix0x4/a-better-antivirus/internal/evtlog"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// securityQuery is what the service reads from the Security log: bait
// reads (4663), and the admin prompt traps' events. Refused handle
// requests (4656 with the "Audit Failure" keyword) are only those the
// look-alike folder logs: nothing else ABA makes logs failures.
const securityQuery = "*[System[EventID=4663 or EventID=4657 or EventID=4698 or EventID=4699 or (EventID=4656 and band(Keywords,4503599627370496))]]"

// elevWatch is what the service keeps for the admin prompt traps.
type elevWatch struct {
	elev     *elevtrap.Store
	elevArm  elevtrap.Armed
	mockPath string

	elevMu    sync.Mutex
	elevHives map[string]bool      // people's registries armed already
	elevSeen  map[string]time.Time // trap and program caught at it, when
}

// elevOnce is how long one program going for one trap again (the trick
// writes a command and an empty DelegateExecute next to it; a copy into
// the look-alike folder is several refused opens) is the same alert.
const elevOnce = time.Minute

// elevFirst reports whether program pid (created at ct) going for trap at
// at is news, not more of what was just caught.
func (s *server) elevFirst(trap string, pid uint32, ct int64, at time.Time) bool {
	s.elevMu.Lock()
	defer s.elevMu.Unlock()
	if s.elevSeen == nil {
		s.elevSeen = map[string]time.Time{}
	}
	for k, t := range s.elevSeen {
		if at.Sub(t) > elevOnce || t.Sub(at) > elevOnce {
			delete(s.elevSeen, k)
		}
	}
	k := fmt.Sprintf("%s|%d|%d", trap, pid, ct)
	if _, seen := s.elevSeen[k]; seen {
		return false
	}
	s.elevSeen[k] = at
	return true
}

func (s *server) initElevation() {
	s.elev = elevtrap.Open(filepath.Join(paths.DataDir(), "elevation.json"))
	s.mockPath = elevtrap.MockPath(elevtrap.SystemDrive())
	s.elevHives = map[string]bool{}
	s.eng.Armed = func(id string) string { return s.elevArm.Get(id, time.Now()) }
	s.eng.TaskBorn = func(image, cmdline string) (string, bool) {
		b, ok := s.elev.Match(image, cmdline, systemVars)
		if !ok {
			return "", false
		}
		return b.Why, true
	}
}

// heardElevation takes the Security log's events that are the admin
// prompt traps' (and reports whether ev was one).
func (s *server) heardElevation(ctx context.Context, ev *evtlog.Event) bool {
	switch ev.ID {
	case 4657:
		s.heardRegistry(ev)
		return true
	case 4698, 4699:
		s.heardTask(ev)
		return true
	case 4656, 4663:
		if elevtrap.InMock(ev.Data["ObjectName"], elevtrap.SystemDrive()) {
			s.heardMock(ev)
			return true
		}
		return ev.ID == 4656 // (a refusal elsewhere: nothing of ABA's)
	}
	return false
}

func evNum(s string) uint32 {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(strings.ToLower(s), "0x") {
		v, _ := strconv.ParseUint(s[2:], 16, 32)
		return uint32(v)
	}
	v, _ := strconv.ParseUint(s, 10, 32)
	return uint32(v)
}

func evUser(ev *evtlog.Event) string {
	u := ev.Data["SubjectUserName"]
	if d := ev.Data["SubjectDomainName"]; d != "" && u != "" {
		return d + `\` + u
	}
	return u
}

// heardRegistry: a value was written in a key with ABA's audit rule. At a
// hijack point, it's taken out again and whoever wrote it is caught (a
// file manager making itself the program folders open in is only told).
func (s *server) heardRegistry(ev *evtlog.Event) {
	h, ok := elevtrap.FromRegistry(ev.Data["ObjectName"], ev.Data["ObjectValueName"], ev.Data["NewValue"])
	if !ok {
		return
	}
	h.Deleted = strings.TrimSpace(ev.Data["OperationType"]) == "%%1906"
	pid := evNum(ev.Data["ProcessId"])
	if pid == uint32(os.Getpid()) || elevtrap.Ignored(h) {
		return
	}
	el := &detect.Elevate{Point: h.Point.ID, Where: h.Point.Where(), Value: h.Value, Data: h.Data}
	if h.Point.Folder {
		bad, why := s.eng.FolderCommandBad(h.Data)
		el.Warn, el.Why = !bad, why
	}
	if !el.Warn {
		removed, err := elevtrap.Remove(h)
		if err != nil {
			s.log.Printf("admin prompt trap: taking out %s: %v", h.Key, err)
		}
		el.Removed = removed
	}
	actor, via := s.elevActor(pid, ev.Data["ProcessName"], ev.Time)
	el.Writer = via
	who := filepath.Base(actor.Image)
	if via != "" {
		who += " (through " + via + ")"
	}
	if !el.Warn {
		s.elevArm.Set(h.Point.ID, who, ev.Time)
	}
	s.log.Printf("admin prompt trap: %s wrote %q into %s (%s); removed=%v warn=%v", who, h.Data, h.Key, h.Value, el.Removed, el.Warn)
	if !s.elevFirst(h.Point.ID, actor.PID, actor.CreateTime, ev.Time) {
		return // the same program at the same trap a moment ago: one alert
	}
	a := &detect.Access{Time: ev.Time, PID: actor.PID, Image: actor.Image, Path: el.Where, Op: detect.OpElevate,
		User: evUser(ev), UserID: ev.Data["SubjectUserSid"], Elevate: el}
	go s.safe("admin prompt trap", func() { s.eng.HandleAccess(a) })
}

// heardMock: something went to write in the look-alike Windows folder.
func (s *server) heardMock(ev *evtlog.Event) {
	pid := evNum(ev.Data["ProcessId"])
	if pid == uint32(os.Getpid()) {
		return
	}
	actor, via := s.elevActor(pid, ev.Data["ProcessName"], ev.Time)
	el := &detect.Elevate{Point: detect.MockFolder, Where: s.mockPath, Data: ev.Data["ObjectName"], Writer: via, Refused: ev.ID == 4656}
	s.log.Printf("look-alike Windows folder: %s (pid %d) went for %s (refused=%v)", actor.Image, actor.PID, el.Data, el.Refused)
	if !s.elevFirst(detect.MockFolder, actor.PID, actor.CreateTime, ev.Time) {
		return
	}
	a := &detect.Access{Time: ev.Time, PID: actor.PID, Image: actor.Image, Path: s.mockPath, Op: detect.OpElevate,
		User: evUser(ev), UserID: ev.Data["SubjectUserSid"], Elevate: el}
	go s.safe("look-alike folder trap", func() { s.eng.HandleAccess(a) })
}

// goBetweens are programs malware has do the writing for it (reg add…):
// the program behind them is the one caught.
var goBetweens = map[string]bool{"reg.exe": true, "cmd.exe": true, "conhost.exe": true, "powershell.exe": true, "pwsh.exe": true}

// fronts are where a person starts programs from: a go-between started from
// one of these is the person's (or a script they opened), and nothing
// behind it is.
var fronts = map[string]bool{"explorer.exe": true, "svchost.exe": true, "services.exe": true, "wininit.exe": true,
	"winlogon.exe": true, "userinit.exe": true, "windowsterminal.exe": true, "openconsole.exe": true, "sihost.exe": true,
	"taskhostw.exe": true, "runtimebroker.exe": true}

// elevActor is who's behind what the process pid (name, as the event
// says) did at at: pid itself, or, where pid is a go-between (reg.exe, a
// console) the program that started it, running still if it is. via names
// the go-between then. Where everything has exited, it's the program that
// did it (nothing to freeze then: the alert says what happened).
func (s *server) elevActor(pid uint32, name string, at time.Time) (actor procinfo.Ancestor, via string) {
	img := name
	var chain []procinfo.Ancestor
	if ct := s.CreateTime(pid); ct != 0 && !fromFileTime(ct).After(at.Add(2*time.Second)) {
		if live, err := procinfo.ImagePath(pid); err == nil && live != "" {
			img = live
		}
		chain = s.eng.Chain(pid, ct, img)
	} else if s.netRec != nil {
		start, rimg := s.netRec.RunningAt(pid, at)
		if start.IsZero() {
			time.Sleep(1500 * time.Millisecond) // (the record may be a moment behind)
			start, rimg = s.netRec.RunningAt(pid, at)
		}
		if strings.Contains(rimg, `\`) {
			img = rimg
		}
		chain = s.eng.Chain(pid, toFileTime(start), img)
	} else {
		chain = s.eng.Chain(pid, 0, img)
	}
	actor = chain[0]
	for i := 0; i < len(chain); i++ {
		actor = chain[i]
		if !goBetweens[strings.ToLower(filepath.Base(chain[i].Image))] {
			break
		}
		if i+1 == len(chain) || fronts[strings.ToLower(filepath.Base(chain[i+1].Image))] || s.eng.WindowsFront(chain[i+1].Image) {
			break // a go-between the person started: it's the one
		}
	}
	if actor.PID != pid {
		via = filepath.Base(img)
	}
	return actor, via
}

// heardTask: a scheduled task was made (or deleted). One made by a program
// judged malware, or by one running as administrator through a way around
// the prompt, is put on record: what it starts is judged like its maker,
// after a restart too (see classify's byTask).
func (s *server) heardTask(ev *evtlog.Event) {
	name := ev.Data["TaskName"]
	if ev.ID == 4699 {
		if err := s.elev.RemoveTask(name); err != nil {
			s.log.Printf("task record: %v", err)
		}
		return
	}
	task, err := elevtrap.ParseTask(ev.Data["TaskContent"])
	if err != nil || len(task.Actions) == 0 {
		return
	}
	// Who asked the Task Scheduler (Windows 10 1903 and later say): schtasks.exe
	// or the program itself; classify's TaskCreator looks past schtasks.exe.
	pid := evNum(ev.Data["ClientProcessId"])
	if pid == 0 || pid == uint32(os.Getpid()) {
		return
	}
	img, ct := "", int64(0)
	if c := s.CreateTime(pid); c != 0 && !fromFileTime(c).After(ev.Time.Add(2*time.Second)) {
		ct = c
		img, _ = procinfo.ImagePath(pid)
	} else if s.netRec != nil {
		start, rimg := s.netRec.RunningAt(pid, ev.Time)
		if start.IsZero() {
			time.Sleep(1500 * time.Millisecond)
			start, rimg = s.netRec.RunningAt(pid, ev.Time)
		}
		ct, img = toFileTime(start), rimg
	}
	if img == "" {
		return
	}
	why, bad := s.eng.TaskMadeBy(pid, ct, img)
	if !bad {
		return
	}
	var bs []elevtrap.Born
	for _, a := range task.Actions {
		bs = append(bs, elevtrap.Born{Task: name, Command: a.Command, Args: a.Args, Why: why, At: ev.Time})
	}
	if err := s.elev.AddTask(bs...); err != nil {
		s.log.Printf("task record: %v", err)
	}
	s.log.Printf("task record: %s %s (logon=%v highest=%v): what it starts is judged like its maker", name, why, task.AtLogon, task.Highest)
}

// elevationLoop arms the registry of each person who signs in, soon after
// they do (the health check does it too, only less often).
func (s *server) elevationLoop(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		hives, err := elevtrap.Hives()
		if err != nil {
			continue
		}
		s.elevMu.Lock()
		fresh := false
		for _, h := range hives {
			fresh = fresh || !s.elevHives[h]
		}
		s.elevMu.Unlock()
		if fresh {
			s.armElevation()
		}
	}
}

// armElevation puts the audit rules on everyone signed in. It says how
// many people's registries are watched.
func (s *server) armElevation() (int, error) {
	hives, _ := elevtrap.Hives()
	n, err := elevtrap.Arm(s.elev)
	s.elevMu.Lock()
	for _, h := range hives {
		s.elevHives[h] = true
	}
	s.elevMu.Unlock()
	return n, err
}

// elevationHealth keeps the admin prompt traps armed: the audit policy
// they need, the rules on everyone's registry, the look-alike folder.
func (s *server) elevationHealth(startup bool, add func(name string, ok bool, detail string)) {
	changed, err := elevtrap.EnsureAudit(s.elev)
	n, aerr := s.armElevation()
	switch {
	case err != nil:
		add("Admin prompt traps", false, err.Error())
	case aerr != nil:
		add("Admin prompt traps", false, fmt.Sprintf("watching %d people's registry; %v", n, aerr))
	default:
		add("Admin prompt traps", true, fmt.Sprintf("watching %d people's registry", n))
	}
	if len(changed) > 0 && !startup {
		s.eng.SystemAlert(alerts.KindAuditDisabled, config.TierWarn, "Windows auditing ABA's traps need was switched off",
			"Something turned off Windows' "+strings.Join(changed, " and ")+" auditing, which ABA's admin prompt traps need. It has been turned back on. Malware with admin rights does this; so do some 'optimizer' tools.", nil)
	}
	switch elevtrap.Mock(s.mockPath) {
	case elevtrap.MockOurs:
		add("Look-alike Windows folder", true, "kept by ABA")
	case elevtrap.MockMissing:
		before := s.elev.Read().Mock
		if err := elevtrap.MakeMock(s.mockPath); err != nil {
			add("Look-alike Windows folder", false, err.Error())
			return
		}
		s.elev.Update(func(st *elevtrap.State) { st.Mock = s.mockPath })
		if before != "" {
			s.log.Printf("look-alike Windows folder %q was gone: made again", s.mockPath)
		}
		add("Look-alike Windows folder", true, "kept by ABA")
	case elevtrap.MockOther:
		add("Look-alike Windows folder", false, "something other than ABA has made or changed "+s.mockPath+"\\ (\"Windows\" with a space): malware makes it to trick Windows into running a program as administrator without asking you")
	}
}

// systemVars fills in the %VARIABLES% a scheduled task's command may use
// that are the same for everyone (where a person's own are used, the rest
// of the path is matched: see elevtrap.Runs).
func systemVars(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	for _, v := range []string{"windir", "SystemRoot", "SystemDrive", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432",
		"ProgramData", "CommonProgramFiles", "CommonProgramFiles(x86)", "CommonProgramW6432"} {
		val := os.Getenv(v)
		if val == "" {
			continue
		}
		s = replaceFold(s, "%"+v+"%", val)
	}
	return s
}

// replaceFold replaces old in s, whatever its case, with new.
func replaceFold(s, old, new string) string {
	lo, lold := strings.ToLower(s), strings.ToLower(old)
	var b strings.Builder
	for {
		i := strings.Index(lo, lold)
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:i])
		b.WriteString(new)
		s, lo = s[i+len(old):], lo[i+len(old):]
	}
}
