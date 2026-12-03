package baits

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// A startup file a stealer made read-only (Raid does) is still put back, and
// one with a second name isn't touched.
func TestRewriteAppFileReadOnly(t *testing.T) {
	prof := t.TempDir()
	u := config.UserInfo{Profile: prof}
	dir := filepath.Join(prof, "AppData", "Local", "App", "core")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "start.js")
	os.WriteFile(p, []byte("evil code"), 0o644)
	if err := os.Chmod(p, 0o444); err != nil { // read-only attribute
		t.Fatal(err)
	}
	if err := RewriteAppFile(u, p, []byte("own line\r\n")); err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	b, err := ReadAppFile(u, p, 100)
	if err != nil || string(b) != "own line\r\n" {
		t.Fatalf("now %q, %v", b, err)
	}
	if _, ok := AppFileChanged(u, p); !ok {
		t.Error("no time of change")
	}
	if _, err := ReadAppFile(u, p, 3); err != ErrTooBig {
		t.Errorf("too big: %v", err)
	}
	// (A file too big to read whole is hashed all the same.)
	if sum, err := HashAppFile(u, p); err != nil || sum != sha(t, "own line\r\n") {
		t.Errorf("hash: %s %v", sum, err)
	}

	q := filepath.Join(dir, "other.js")
	os.WriteFile(q, []byte("x"), 0o644)
	if err := os.Link(q, filepath.Join(prof, "second-name.js")); err != nil {
		t.Skip("no hard links here:", err)
	}
	if err := RewriteAppFile(u, q, []byte("y")); err == nil {
		t.Error("a file with a second name was rewritten")
	}
	// A second name is a file made so ABA won't read it: Blocked.
	if _, err := ReadAppFile(u, q, 100); err == nil || !Blocked(err) {
		t.Errorf("read of a file with a second name: %v (blocked %v)", err, Blocked(err))
	}
}

func sha(t *testing.T, s string) string {
	t.Helper()
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}
