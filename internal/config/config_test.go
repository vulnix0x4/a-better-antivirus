package config

import (
	"os"
	"path/filepath"
	"testing"
)

// A config from before setup asked about the traps: both stay off, and its
// version says setup hasn't asked yet.
func TestOldConfigLeavesTrapsOff(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	os.WriteFile(p, []byte(`{"version":4,"preset":"balanced","autoUpdate":true,"baits":[{"id":"aws"}]}`), 0o644)
	c, err := loadConfigFrom(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.ClipboardBait || c.MinerTrap || c.Version >= TrapsAskedSince || !c.AutoUpdate {
		t.Fatalf("%+v", c)
	}
	if Default().MinerTrap || Default().ClipboardBait || Default().Version < TrapsAskedSince {
		t.Fatal("a new config switches no trap on by itself")
	}
	os.WriteFile(p, []byte(`{"version":5,"clipboardBait":true,"minerTrap":true}`), 0o644)
	if c, _ := loadConfigFrom(p); !c.ClipboardBait || !c.MinerTrap {
		t.Fatalf("%+v", c)
	}
}

// ABA's icon in the taskbar's corner is on, and opening ABA at sign-in off,
// for a new config and for one from before either setting existed (an
// upgrade): neither field is in the file then. Each one reads back as set.
func TestTrayDefaults(t *testing.T) {
	if c := Default(); !c.TrayOn() || c.OpenAtStartup {
		t.Fatalf("new config: tray %v, open at startup %v", c.TrayOn(), c.OpenAtStartup)
	}
	p := filepath.Join(t.TempDir(), "config.json")
	os.WriteFile(p, []byte(`{"version":5,"preset":"balanced","autoUpdate":true}`), 0o644)
	c, err := loadConfigFrom(p)
	if err != nil {
		t.Fatal(err)
	}
	if !c.TrayOn() || c.OpenAtStartup {
		t.Fatalf("upgraded config: tray %v, open at startup %v", c.TrayOn(), c.OpenAtStartup)
	}
	c.TrayOff, c.OpenAtStartup = true, true
	if err := writeJSONAtomic(p, c); err != nil {
		t.Fatal(err)
	}
	if c, _ := loadConfigFrom(p); c.TrayOn() || !c.OpenAtStartup {
		t.Fatalf("read back: tray %v, open at startup %v", c.TrayOn(), c.OpenAtStartup)
	}
	var none *Config
	if none.TrayOn() {
		t.Fatal("no config at all: no icon")
	}
	// The icon learns it was hidden from the public status.
	if p := MakePublic(c, NewState(), "v1", 0, 0); !p.TrayOff {
		t.Fatal("the public status doesn't say the icon is hidden")
	}
}

// "Alert only" has no responses at all. Read back, its empty list must stay
// empty: decoding it over the defaults merged Balanced's freeze + internet cut
// for critical readers back in (lab 2026-11-30: Setup /PRESET=alert, and
// `aba preset alert`, both still froze a stealer). A config that doesn't say
// what to do at all keeps the default preset's responses.
func TestAlertOnlyStaysAlertOnlyWhenRead(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	c := Default()
	if err := c.ApplyPreset("alert"); err != nil {
		t.Fatal(err)
	}
	if err := writeJSONAtomic(p, c); err != nil {
		t.Fatal(err)
	}
	got, err := loadConfigFrom(p)
	if err != nil {
		t.Fatal(err)
	}
	if got.Preset != "alert" || len(got.ActionsFor(TierCritical, got.LearningUntil)) != 0 || len(got.Responses) != 0 {
		t.Fatalf("alert only read back as preset %q with responses %v", got.Preset, got.Responses)
	}
	// Custom with nothing for critical: the same.
	os.WriteFile(p, []byte(`{"version":5,"preset":"custom","responses":{"warn":["alert"]}}`), 0o644)
	if got, _ := loadConfigFrom(p); len(got.Responses[TierCritical]) != 0 {
		t.Fatalf("custom without critical read back with %v", got.Responses)
	}
	// No responses in the file at all: the default preset's.
	os.WriteFile(p, []byte(`{"version":5,"preset":"balanced"}`), 0o644)
	if got, _ := loadConfigFrom(p); !Has(got.Responses[TierCritical], ActionFreeze) {
		t.Fatalf("a config without responses lost the defaults: %v", got.Responses)
	}
}

// What was frozen besides the program's own tree (what started it) is named,
// not counted as "processes it started".
func TestFreezeDoneNamesWhatWasFrozenWithIt(t *testing.T) {
	for detail, want := range map[string]string{
		"1 process(es) frozen": "Froze it",
		"3 process(es) frozen": "Froze it and 2 process(es) it started",
		"2 process(es) frozen; with it: Meeting Helper (pid 1015)":                         "Froze it; with it: Meeting Helper (pid 1015)",
		"4 process(es) frozen; with it: sh (pid 7), Meeting Helper (pid 1015)":             "Froze it and 1 process(es) it started; with it: sh (pid 7), Meeting Helper (pid 1015)",
		"2 process(es) frozen the moment it opened the bait; with it: Launcher (pid 5120)": "Froze it; with it: Launcher (pid 5120)",
	} {
		if got := ActionFreeze.Done(detail); got != want {
			t.Errorf("Done(%q) = %q, want %q", detail, got, want)
		}
	}
}
