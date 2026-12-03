package defblind

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Events as Windows 11 24H2 wrote them in the lab (Defender 4.18.26100.4,
// Tamper Protection on), after Add-MpPreference, Set-MpPreference and
// reg.exe on the policies.
const (
	ev5007Add     = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Windows Defender' Guid='{11cd958a-c507-4ef3-b3f2-5fd9dfbd2c78}'/><EventID>5007</EventID><Version>0</Version><Level>4</Level><Task>0</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime='2026-12-03T05:30:45.7533565Z'/><EventRecordID>355</EventRecordID><Correlation/><Execution ProcessID='6620' ThreadID='3960'/><Channel>Microsoft-Windows-Windows Defender/Operational</Channel><Computer>ABA-EDGE-LAB</Computer><Security UserID='S-1-5-18'/></System><EventData><Data Name='Product Name'>Microsoft Defender Antivirus</Data><Data Name='Product Version'>4.18.26100.4</Data><Data Name='Old Value'></Data><Data Name='New Value'>HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\evil1 = 0x0</Data></EventData></Event>`
	ev5013Blocked = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Windows Defender' Guid='{11cd958a-c507-4ef3-b3f2-5fd9dfbd2c78}'/><EventID>5013</EventID><Version>0</Version><Level>4</Level><TimeCreated SystemTime='2026-12-03T05:30:47.0090000Z'/><EventRecordID>357</EventRecordID><Channel>Microsoft-Windows-Windows Defender/Operational</Channel></System><EventData><Data Name='Product Name'>Microsoft Defender Antivirus</Data><Data Name='Product Version'>4.18.26100.4</Data><Data Name='Changed Type'>Blocked</Data><Data Name='Value'>HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring = (Current)</Data></EventData></Event>`
	ev5013Ignored = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Windows Defender' Guid='{11cd958a-c507-4ef3-b3f2-5fd9dfbd2c78}'/><EventID>5013</EventID><Version>0</Version><Level>4</Level><Task>0</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime='2026-12-03T05:30:49.1678414Z'/><EventRecordID>359</EventRecordID><Correlation/><Execution ProcessID='6620' ThreadID='1872'/><Channel>Microsoft-Windows-Windows Defender/Operational</Channel><Computer>ABA-EDGE-LAB</Computer><Security UserID='S-1-5-18'/></System><EventData><Data Name='Product Name'>Microsoft Defender Antivirus</Data><Data Name='Product Version'>4.18.26100.4</Data><Data Name='Changed Type'>Ignored</Data><Data Name='Value'>HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring = 0x1(Not Applicable)</Data></EventData></Event>`
)

func ev5007(old, new string) string {
	return `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>5007</EventID><TimeCreated SystemTime='2026-12-03T05:30:38.2170000Z'/></System><EventData><Data Name='Old Value'>` +
		old + `</Data><Data Name='New Value'>` + new + `</Data></EventData></Event>`
}

func TestDefenderEvents(t *testing.T) {
	cs := ParseDefender(ev5007Add)
	if len(cs) != 1 {
		t.Fatalf("5007 exclusion: %+v", cs)
	}
	c := cs[0]
	if c.Kind != KindExclusion || c.Target != `C:\evil1` || c.ExclusionType != "Path" || c.Policy || c.Blocked {
		t.Errorf("5007 exclusion: %+v", c)
	}
	if !strings.Contains(c.What, `exclusion for the folder or file C:\evil1`) || c.Key != `exclusion paths c:\evil1` {
		t.Errorf("5007 exclusion words: %q, key %q", c.What, c.Key)
	}
	if c.At.IsZero() || c.At.Year() != 2026 {
		t.Errorf("time: %v", c.At)
	}

	// The other lists.
	for _, tc := range []struct{ value, typ, target, words string }{
		{`HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes\evil.exe = 0x0`, "Process", "evil.exe", "the program evil.exe"},
		{`HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions\evilx = 0x0`, "Extension", "evilx", "files ending in .evilx"},
		{`HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\IpAddresses\10.9.9.9 = 0x0`, "IpAddress", "10.9.9.9", "the network address 10.9.9.9"},
	} {
		cs := ParseDefender(ev5007("", tc.value))
		if len(cs) != 1 || cs[0].ExclusionType != tc.typ || cs[0].Target != tc.target || !strings.Contains(cs[0].What, tc.words) {
			t.Errorf("%s: %+v", tc.value, cs)
		}
	}

	// Taken off again, a setting ABA doesn't watch, protection back on,
	// Defender's own temporary exclusions: nothing.
	for _, x := range []string{
		ev5007(`HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\evil1 = 0x0`, ``),
		ev5007(``, `HKLM\SOFTWARE\Microsoft\Windows Defender\CoreService\SdpFeatures = `),
		ev5007(`HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring = 0x1`, `HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring = 0x0`),
		ev5007(``, `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\TemporaryPaths\C:\x = 0x0`),
		`not xml`,
	} {
		if cs := ParseDefender(x); len(cs) != 0 {
			t.Errorf("%s: %+v", x, cs)
		}
	}

	// Real-time protection switched off (Tamper Protection off).
	cs = ParseDefender(ev5007(`HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring = 0x0`,
		`HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring = 0x1`))
	if len(cs) != 1 || cs[0].Kind != KindProtection || cs[0].Blocked || cs[0].Policy || cs[0].Target != "real-time protection" ||
		cs[0].Key != "protection disablerealtimemonitoring" {
		t.Errorf("real-time protection off: %+v", cs)
	}
	// Cloud protection off.
	cs = ParseDefender(ev5007(``, `HKLM\SOFTWARE\Microsoft\Windows Defender\Spynet\SpynetReporting = 0x0`))
	if len(cs) != 1 || cs[0].Target != "cloud-delivered protection" {
		t.Errorf("cloud protection off: %+v", cs)
	}

	// Tamper Protection blocked it: still reported, nothing to undo.
	cs = ParseDefender(ev5013Blocked)
	if len(cs) != 1 || cs[0].Kind != KindProtection || !cs[0].Blocked || cs[0].Policy || !strings.Contains(cs[0].What, "Tamper Protection blocked it") {
		t.Errorf("5013 blocked: %+v", cs)
	}
	// A policy value it ignored: the value is there.
	cs = ParseDefender(ev5013Ignored)
	if len(cs) != 1 || !cs[0].Blocked || !cs[0].Policy || cs[0].Key != `policy hklm\software\policies\microsoft\windows defender\real-time protection\disablerealtimemonitoring` ||
		!strings.Contains(cs[0].What, "ignored") {
		t.Errorf("5013 ignored: %+v", cs)
	}
	if undoFor := cs[0]; undoFor.Strong() {
		t.Error("a protection switch is strong")
	}
}

// payload builds a WMI-Activity event 11 payload.
func payload(op string, pid uint32, created uint64) []byte {
	var b []byte
	str := func(s string) {
		for _, c := range utf16.Encode([]rune(s)) {
			b = binary.LittleEndian.AppendUint16(b, c)
		}
		b = append(b, 0, 0)
	}
	str("{34D68F23-B151-4A31-A130-7EAA0252CC4E}")
	b = binary.LittleEndian.AppendUint32(b, 2183)
	b = binary.LittleEndian.AppendUint32(b, 2184)
	str(op)
	str("ABA-EDGE-LAB")
	str("ABA-EDGE-LAB")
	str(`ABA-EDGE-LAB\labuser`)
	b = binary.LittleEndian.AppendUint32(b, pid)
	b = binary.LittleEndian.AppendUint64(b, created)
	str(`\\.\root\Microsoft\Windows\Defender`)
	b = binary.LittleEndian.AppendUint32(b, 1)
	return b
}

func TestWMICall(t *testing.T) {
	at := time.Now()
	w, ok := ParseWMICall(at, payload(`Start IWbemServices::ExecMethod - root\Microsoft\Windows\Defender : MSFT_MpPreference::Add`, 3988, 134407494295666260))
	if !ok || w.PID != 3988 || w.Created != 134407494295666260 || w.Object != "MSFT_MpPreference::Add" || !strings.Contains(w.How, `labuser`) {
		t.Fatalf("Add: %+v %v", w, ok)
	}
	if _, ok := ParseWMICall(at, payload(`Start IWbemServices::ExecMethod - root\Microsoft\Windows\Defender : MSFT_MpPreference::Set`, 3988, 1)); !ok {
		t.Error("Set not taken")
	}
	for _, op := range []string{
		`Start IWbemServices::CreateInstanceEnum - root\Microsoft\Windows\Defender : MSFT_MpPreference`, // reading the settings
		`Start IWbemServices::ExecMethod - root\Microsoft\Windows\Defender : MSFT_MpPreference::Remove`,
		`Start IWbemServices::ExecQuery - root\cimv2 : select * from Win32_Process`,
	} {
		if w, ok := ParseWMICall(at, payload(op, 3988, 1)); ok {
			t.Errorf("%s taken: %+v", op, w)
		}
	}
	// Cut short anywhere: never taken, never a panic.
	full := payload(`Start IWbemServices::ExecMethod - root\Microsoft\Windows\Defender : MSFT_MpPreference::Add`, 3988, 5)
	tail := 2*len(`\\.\root\Microsoft\Windows\Defender`) + 2 + 4 // (NamespaceName and IsLocal aren't needed)
	for n := 0; n < len(full)-tail; n++ {
		if w, ok := ParseWMICall(at, full[:n]); ok {
			t.Fatalf("cut at %d taken: %+v", n, w)
		}
	}
}

func TestWriters(t *testing.T) {
	var ws Writers
	now := time.Now()
	ws.Add(Writer{At: now.Add(-40 * time.Second), PID: 1, Object: "MSFT_MpPreference::Add"})
	ws.Add(Writer{At: now.Add(-time.Second), PID: 2, Object: "MSFT_MpPreference::Add"})
	ws.Add(Writer{At: now.Add(-500 * time.Millisecond), PID: 3, Object: `HKLM\SOFTWARE\Policies\X\Y`})
	isAdd := func(o string) bool { return o == "MSFT_MpPreference::Add" }
	if w, ok := ws.Find(now, 30*time.Second, 5*time.Second, isAdd); !ok || w.PID != 2 {
		t.Errorf("latest Add: %+v %v", w, ok)
	}
	if _, ok := ws.Find(now.Add(-10*time.Second), time.Second, time.Second, isAdd); ok {
		t.Error("found one outside the window")
	}
	// It comes in late: Wait finds it.
	go func() {
		time.Sleep(200 * time.Millisecond)
		ws.Add(Writer{At: now.Add(time.Second), PID: 4, Object: "late"})
	}()
	if w, ok := ws.Wait(now, time.Second, 2*time.Second, 2*time.Second, func(o string) bool { return o == "late" }); !ok || w.PID != 4 {
		t.Errorf("late writer: %+v %v", w, ok)
	}
	if _, ok := ws.Wait(now, time.Second, time.Second, 150*time.Millisecond, func(o string) bool { return o == "never" }); ok {
		t.Error("found one that never came")
	}
}

func TestRegistryWrite(t *testing.T) {
	// The 4657 the lab's reg.exe made.
	data := map[string]string{
		"SubjectUserSid": "S-1-5-21-2612431431-32341096-3707241039-1000", "SubjectUserName": "labuser", "SubjectDomainName": "ABA-EDGE-LAB",
		"ObjectName":      `\REGISTRY\MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection`,
		"ObjectValueName": "DisableRealtimeMonitoring", "OperationType": "%%1904", "NewValue": "1",
		"ProcessId": "0x2174", "ProcessName": `C:\Windows\System32\reg.exe`,
	}
	w, ok := RegistryWrite(time.Now(), data)
	if !ok || w.PID != 0x2174 || w.Image != `C:\Windows\System32\reg.exe` ||
		w.Object != `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring` {
		t.Fatalf("4657: %+v %v", w, ok)
	}
	data["OperationType"] = "%%1906"
	if _, ok := RegistryWrite(time.Now(), data); ok {
		t.Error("a deleted value taken as a write")
	}
}

func TestPolicyDiff(t *testing.T) {
	defender := `HKLM\` + DefenderPolicy
	chrome := `HKLM\SOFTWARE\Policies\Google\Chrome\ApplicationBoundEncryptionEnabled`
	old := Values{chrome: "1", defender + `\Real-Time Protection\DisableRealtimeMonitoring`: "0"}
	now := Values{
		chrome: "0",
		defender + `\Real-Time Protection\DisableRealtimeMonitoring`: "1",
		defender + `\Exclusions\Paths\C:\evil3`:                      "0",
		defender + `\Exclusions\Extensions\exe`:                      "0",
		defender + `\DisableAntiSpyware`:                             "0", // (on: fine)
	}
	cs := Diff(old, now, time.Now())
	got := map[string]Change{}
	for _, c := range cs {
		got[c.Key] = c
	}
	if len(cs) != 4 {
		t.Fatalf("changes: %+v", cs)
	}
	if c := got["policy "+strings.ToLower(chrome)]; c.Kind != KindABE || c.Browser != "Chrome" || !c.Policy || !c.Strong() || c.Setting != chrome {
		t.Errorf("Chrome's ABE off: %+v", c)
	}
	if c := got[`exclusion paths c:\evil3`]; c.Kind != KindExclusion || !c.Policy || c.Target != `C:\evil3` || c.Setting != defender+`\Exclusions\Paths\C:\evil3` {
		t.Errorf("policy exclusion: %+v", c)
	}
	if c := got["exclusion extensions exe"]; c.Kind != KindExclusion || c.ExclusionType != "Extension" {
		t.Errorf("extension: %+v", c)
	}
	if c := got["policy "+strings.ToLower(defender+`\Real-Time Protection\DisableRealtimeMonitoring`)]; c.Kind != KindProtection || !c.Policy || c.Blocked {
		t.Errorf("real-time off: %+v", c)
	}
	// Nothing new: nothing. Bad before and still bad: nothing.
	if cs := Diff(now, now, time.Now()); len(cs) != 0 {
		t.Errorf("no change: %+v", cs)
	}
	// One exclusion more: only it.
	more := Values{defender + `\Exclusions\Paths\C:\evil4`: "0"}
	for k, v := range now {
		more[k] = v
	}
	if cs := Diff(now, more, time.Now()); len(cs) != 1 || cs[0].Target != `C:\evil4` {
		t.Errorf("one more: %+v", cs)
	}
	// Edge and Brave too; other browser policies aren't watched.
	if !Watched(`HKLM\SOFTWARE\Policies\Microsoft\Edge\ApplicationBoundEncryptionEnabled`) || !Watched(`HKLM\SOFTWARE\Policies\BraveSoftware\Brave\ApplicationBoundEncryptionEnabled`) {
		t.Error("Edge or Brave not watched")
	}
	if Watched(`HKLM\SOFTWARE\Policies\Google\Chrome\HomepageLocation`) || Watched(`HKLM\SOFTWARE\Policies\Microsoft\Windows\System\X`) {
		t.Error("watching a value it shouldn't")
	}
	if bad := Bad(now); len(bad) != 4 {
		t.Errorf("bad: %+v", bad)
	}
	// An excluded folder's path is its value's name, backslashes and all.
	if k, n := splitPath(defender + `\Exclusions\Paths\C:\Users\bob\AppData`); k != defender+`\Exclusions\Paths` || n != `C:\Users\bob\AppData` {
		t.Errorf("split: %q %q", k, n)
	}
}

func TestWide(t *testing.T) {
	for _, p := range []string{`C:\`, `C:`, `D:\`, `%TEMP%`, `%APPDATA%`, `C:\Users\bob\AppData\Local\Temp`, `C:\Users\bob\Downloads\`, `C:\ProgramData`, `*`} {
		if !Wide(p) {
			t.Errorf("%s isn't wide", p)
		}
	}
	for _, p := range []string{`C:\Users\bob\source\repos\app`, `C:\Games\Steam`, `C:\evil1`} {
		if Wide(p) {
			t.Errorf("%s is wide", p)
		}
	}
}

func TestBrowserFolders(t *testing.T) {
	exp := func(s string) string {
		return strings.NewReplacer("%ProgramFiles%", `C:\Program Files`, "%ProgramFiles(x86)%", `C:\Program Files (x86)`).Replace(s)
	}
	b, dir, ok := BrowserOf(`C:\Program Files\Google\Chrome\Application\131.0.1\helper.dll`, exp)
	if !ok || b.Name != "Chrome" || dir != `C:\Program Files\Google\Chrome\Application` {
		t.Errorf("Chrome: %v %q %v", b.Name, dir, ok)
	}
	if b, _, ok := BrowserOf(`C:\Program Files (x86)\Microsoft\Edge\Application\x.exe`, exp); !ok || b.Name != "Edge" {
		t.Errorf("Edge: %v %v", b.Name, ok)
	}
	if _, _, ok := BrowserOf(`C:\Program Files\Google\Chrome\Applications\x.exe`, exp); ok {
		t.Error("a look-alike folder taken")
	}
	chromeB := Browsers[0]
	if !chromeB.Vouched(provenance.Result{Signed: true, Valid: true, Signer: "Google LLC"}) ||
		!chromeB.Vouched(provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Corporation"}) {
		t.Error("Google's or Microsoft's file not vouched for")
	}
	if chromeB.Vouched(provenance.Result{Signed: true, Valid: true, Signer: "Glove Ltd"}) || chromeB.Vouched(provenance.Result{}) ||
		chromeB.Vouched(provenance.Result{Signed: true, Signer: "Google LLC"}) {
		t.Error("someone else's, an unsigned or a broken file vouched for")
	}
	// Edge ships Google's Widevine (widevinecdm.dll, signed by Google) in
	// its own folder: an Edge update must not look like a stealer's drop.
	edgeB, _, _ := BrowserOf(`C:\Program Files (x86)\Microsoft\Edge\Application\158.0.4370.45\WidevineCdm\_platform_specific\win_x64\widevinecdm.dll`, exp)
	if !edgeB.Vouched(provenance.Result{Signed: true, Valid: true, Signer: "Google LLC"}) ||
		edgeB.Vouched(provenance.Result{Signed: true, Valid: true, Signer: "Glove Ltd"}) {
		t.Error("Edge: Google's Widevine not vouched for, or someone else's vouched for")
	}
	if chromeB.Vouched(provenance.Result{Signed: true, Valid: true, Signer: "Brave Software, Inc."}) {
		t.Error("Chrome: another browser maker's file vouched for")
	}
	c := BrowserFile(chromeB, `C:\Program Files\Google\Chrome\Application\elevator.exe`, provenance.Result{}, time.Now())
	if c.Kind != KindBrowserFile || !c.Strong() || c.Browser != "Chrome" || !strings.Contains(c.What, "elevator.exe") {
		t.Errorf("browser file: %+v", c)
	}
}
