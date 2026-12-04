package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
