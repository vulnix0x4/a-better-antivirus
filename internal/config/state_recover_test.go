package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Issue #139: a power cut before v0.12.0 could leave state.json full of
// zeros; the service then never started and Setup stopped at "Turning on
// Windows file auditing: parse state: invalid character '\x00'".
func TestDamagedStateIsRecovered(t *testing.T) {
	dir := t.TempDir()
	main, bak := filepath.Join(dir, "state.json"), filepath.Join(dir, "state.json.bak")

	for name, data := range map[string][]byte{
		"zeros":     make([]byte, 4096),
		"cut short": []byte(`{"baits": {"x": {"id": "x"`),
		"empty":     {},
	} {
		os.WriteFile(main, data, 0o600)
		os.Remove(bak)
		s, why, err := loadStateAt(main, bak)
		if err != nil || s == nil || s.Baits == nil || !strings.Contains(why, "started fresh") {
			t.Fatalf("%s, no backup: want a fresh state, got %v %q %v", name, s, why, err)
		}

		os.WriteFile(bak, []byte(`{"baits": {"b1": {"id": "b1", "name": "Chrome"}}, "persona": {"name": "x"}}`), 0o600)
		s, why, err = loadStateAt(main, bak)
		if err != nil || s.Baits["b1"] == nil || !strings.Contains(why, "backup") {
			t.Fatalf("%s, with a backup: want the backup's baits, got %+v %q %v", name, s, why, err)
		}
	}

	// A good file is read as it is, the backup ignored.
	os.WriteFile(main, []byte(`{"baits": {"m": {"id": "m"}}}`), 0o600)
	if s, why, err := loadStateAt(main, bak); err != nil || why != "" || s.Baits["m"] == nil {
		t.Fatalf("good file: %+v %q %v", s, why, err)
	}
	// No file yet: fresh, nothing to recover.
	os.Remove(main)
	if s, why, err := loadStateAt(main, bak); err != nil || why != "" || len(s.Baits) != 0 {
		t.Fatalf("no file: %+v %q %v", s, why, err)
	}
	// JSON that doesn't fit (a newer ABA's state) is not "damaged": never
	// replaced by the backup or a fresh state.
	os.WriteFile(main, []byte(`{"baits": []}`), 0o600)
	if _, why, err := loadStateAt(main, bak); err == nil || why != "" {
		t.Fatalf("mismatched JSON must stay an error, got %q %v", why, err)
	}
}

// The backup copy follows, at once, whatever ABA would have to undo: a
// state file damaged right after an incident must not lose which network
// adapters ABA turned off, what it isolated, froze or blocked. Changes that
// don't matter for that wait for backupEvery as before.
func TestBackupFollowsWhatToUndo(t *testing.T) {
	bak := filepath.Join(t.TempDir(), "state.json.bak")
	lastBackup.Lock()
	lastBackup.at, lastBackup.key = time.Time{}, ""
	lastBackup.Unlock()
	read := func() *State {
		t.Helper()
		s, err := readState(bak, false)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	s := NewState()
	s.Baits["b1"] = &BaitState{ID: "b1"}
	backupStateAt(bak, s)
	if read().Baits["b1"] == nil {
		t.Fatal("first backup not written")
	}

	// Within backupEvery, a change that doesn't matter for undoing waits...
	s.Heartbeat = time.Now()
	s.LearningNotice = time.Now()
	backupStateAt(bak, s)
	if !read().LearningNotice.IsZero() {
		t.Fatal("backup rewritten for a change that undoes nothing")
	}

	// ...but each of these is in the backup at once.
	steps := []struct {
		name   string
		change func(*State)
		check  func(*State) bool
	}{
		{"isolation", func(s *State) { s.Isolation = &Isolation{AlertID: "a1", Method: "adapters"} },
			func(b *State) bool { return b.Isolation != nil && b.Isolation.AlertID == "a1" }},
		{"adapters turned off", func(s *State) { s.DisabledAdapters = []string{"Wi-Fi", "Ethernet"} },
			func(b *State) bool { return len(b.DisabledAdapters) == 2 }},
		{"frozen", func(s *State) { s.Frozen = append(s.Frozen, FrozenProcess{PID: 42, AlertID: "a1"}) },
			func(b *State) bool { return len(b.Frozen) == 1 }},
		{"pending", func(s *State) { s.Pending = append(s.Pending, FrozenProcess{PID: 43}) },
			func(b *State) bool { return len(b.Pending) == 1 }},
		{"blocked", func(s *State) { s.Blocked = append(s.Blocked, BlockedProgram{Path: `C:\x.exe`, AlertID: "a1"}) },
			func(b *State) bool { return len(b.Blocked) == 1 }},
		{"bait swapped, same count", func(s *State) { delete(s.Baits, "b1"); s.Baits["b2"] = &BaitState{ID: "b2"} },
			func(b *State) bool { return b.Baits["b2"] != nil && b.Baits["b1"] == nil }},
		{"audit rule added", func(s *State) { s.RecorderDirs = append(s.RecorderDirs, `C:\r`) },
			func(b *State) bool { return len(b.RecorderDirs) == 1 }},
		{"released", func(s *State) { s.Isolation, s.DisabledAdapters, s.Frozen, s.Blocked = nil, nil, nil, nil },
			func(b *State) bool { return b.Isolation == nil && len(b.DisabledAdapters) == 0 && len(b.Frozen) == 0 }},
	}
	for _, st := range steps {
		st.change(s)
		backupStateAt(bak, s)
		if !st.check(read()) {
			t.Fatalf("%s: not in the backup right away", st.name)
		}
	}
}
