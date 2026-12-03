//go:build !windows

package baits

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestHashAppFile(t *testing.T) {
	prof := t.TempDir()
	u := config.UserInfo{Profile: prof}
	p := filepath.Join(prof, "start.js")
	data := strings.Repeat("x", 5<<20) // bigger than ABA reads whole
	if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte(data))
	if sum, err := HashAppFile(u, p); err != nil || sum != hex.EncodeToString(want[:]) {
		t.Fatalf("HashAppFile = %s, %v", sum, err)
	}
	// Never through a link at its own name; that's a file made so ABA won't
	// read it: Blocked.
	l := filepath.Join(prof, "link.js")
	if err := os.Symlink(p, l); err != nil {
		t.Skip(err)
	}
	if _, err := HashAppFile(u, l); err == nil || !Blocked(err) {
		t.Errorf("hash through a link: %v", err)
	}
	if _, err := ReadAppFile(u, l, 100); err == nil || !Blocked(err) {
		t.Errorf("read through a link: %v", err)
	}
}

func TestBlocked(t *testing.T) {
	for _, c := range []struct {
		err  error
		want bool
	}{
		{fmt.Errorf("x %w (it belongs to user 0)", ErrNotYours), true},
		{fmt.Errorf("x %w: ABA doesn't follow it", ErrRedirect), true},
		{os.ErrNotExist, false},
		{fmt.Errorf("x: %w", os.ErrPermission), false},
		{nil, false},
	} {
		if got := Blocked(c.err); got != c.want {
			t.Errorf("Blocked(%v) = %v", c.err, got)
		}
	}
	if w := BlockedWhy(fmt.Errorf("p %w (it has another name: a hard link): ABA won't use it", ErrRedirect)); w != "the file was given a second name (a hard link)" {
		t.Errorf("BlockedWhy: %q", w)
	}
	if w := BlockedWhy(fmt.Errorf("p %w (it belongs to user 0)", ErrNotYours)); w != "the file was given to another owner" {
		t.Errorf("BlockedWhy: %q", w)
	}
	if !strings.Contains(fmt.Errorf("p %w (it belongs to user 0)", ErrNotYours).Error(), "isn't yours") {
		t.Error("the words changed")
	}
}
