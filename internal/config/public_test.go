package config

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// The newest alert's time, and whether it was a test or still open, is all
// the icon in the taskbar's corner reads about alerts: no id, no program.
func TestPublicLatestAlert(t *testing.T) {
	at := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	p := &Public{Latest: &PublicAlert{Time: at, Test: true, Open: true}}
	b, _ := json.Marshal(p)
	var back Public
	if err := json.Unmarshal(b, &back); err != nil || back.Latest == nil || !back.Latest.Time.Equal(at) || !back.Latest.Test || !back.Latest.Open {
		t.Fatalf("%s -> %+v %v", b, back.Latest, err)
	}
	if b, _ := json.Marshal(&Public{}); strings.Contains(string(b), "latest") || strings.Contains(string(b), "trayOff") {
		t.Fatalf("empty fields written: %s", b)
	}
}

// The summary anyone may read must not give away where the baits are, what
// they're called, which programs were trusted or what touched what.
func TestPublicStatusGivesNothingAway(t *testing.T) {
	cfg := Default()
	cfg.User = UserInfo{Name: `PC\bob`, Profile: `C:\Users\bob`, Variant: "c0ffee"}
	cfg.Baits = []BaitConfig{{ID: "discord"}, {ID: "custom-1a2b", Path: `C:\Users\bob\Documents\bank logins.txt`}}
	cfg.Ignore = []IgnoreRule{{Path: `C:\Users\bob\AppData\Local\Programs\MyTool\tool.exe`, Signer: "MyTool Inc", Baits: []string{"discord"}}}
	st := NewState()
	st.Baits["discord"] = &BaitState{ID: "discord", Name: "Discord token store", Status: "ok",
		Files: []BaitFile{{Path: `C:\Users\bob\AppData\Roaming\discord\Local Storage\leveldb\000041.ldb`, Text: "secret bait text"}}}
	st.Baits["custom-1a2b"] = &BaitState{ID: "custom-1a2b", Name: "bank logins.txt (custom)", Status: "error", StatusNote: `C:\Users\bob\Documents\bank logins.txt: denied`}
	st.Baits["opera"] = &BaitState{ID: "opera", Status: "retired"}
	st.Persona = map[string]string{"email": "jordan.marsh1987@outlook.com"}
	st.Frozen = []FrozenProcess{{PID: 4242, Image: `C:\Users\bob\Downloads\crack.exe`, AlertID: "20260101-000000-abcd"}}
	st.Blocked = []BlockedProgram{{Path: `C:\Users\bob\Downloads\crack.exe`}}
	// A fixed time: a clock reading can contain any digits, "4242" included.
	st.Isolation = &Isolation{Since: time.Date(2026, 1, 2, 3, 5, 7, 0, time.UTC), AlertID: "20260101-000000-abcd"}
	st.Health = []HealthItem{{Name: "Baits", OK: false, Detail: "1 of 2 healthy"}}
	st.Bookmark = "<BookmarkList/>"

	cfg.LearningUntil = time.Now().Add(48 * time.Hour)
	p := MakePublic(cfg, st, "v9.9.9", 7, 2)
	b, _ := json.Marshal(p)
	// Nor how ABA would respond: "alerts only" or "learning" would tell a
	// stealer that nothing stops it.
	for _, secret := range []string{"bob", "discord", "Discord", "ldb", "leveldb", "bank", "custom", "MyTool", "tool.exe", "crack", "4242",
		"jordan", "secret bait text", "c0ffee", "abcd", "Bookmark", "opera",
		"balanced", "preset", "freeze", "block_program", "learning", "responses"} {
		if strings.Contains(string(b), secret) {
			t.Errorf("the public status mentions %q: %s", secret, b)
		}
	}
	if p.Baits != 2 || p.BaitsHealthy != 1 || p.Frozen != 1 || p.Blocked != 1 || p.IsolatedSince == nil || p.Alerts != 7 || p.OpenAlerts != 2 {
		t.Fatalf("counts: %+v", p)
	}
	// And the dashboard can still be drawn from it.
	c2, s2 := p.View()
	healthy := 0
	for _, bs := range s2.Baits {
		if bs.Status == "ok" {
			healthy++
		}
	}
	if c2.Preset != "" || len(c2.Responses) != 0 || !c2.LearningUntil.IsZero() || len(s2.Baits) != 2 || healthy != 1 || len(s2.Frozen) != 1 || s2.Isolation == nil || s2.ServiceVersion != "v9.9.9" {
		t.Fatalf("view: %+v %+v", c2, s2)
	}
	// The update channel is there for `aba update --check` without admin
	// rights: always said, so an empty one means an older service.
	if p.UpdateChannel != "stable" {
		t.Errorf("channel %q", p.UpdateChannel)
	}
	cfg.UpdateChannel = "beta"
	if p := MakePublic(cfg, st, "v9.9.9", 7, 2); p.UpdateChannel != "beta" {
		t.Errorf("channel %q", p.UpdateChannel)
	} else if c3, _ := p.View(); c3.UpdateChannel != "beta" {
		t.Errorf("view channel %q", c3.UpdateChannel)
	}
}
