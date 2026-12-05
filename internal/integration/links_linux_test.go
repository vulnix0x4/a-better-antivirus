package integration

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/fanwatch"
)

// A folder on the way to a bait swapped for a link to root's folder, where
// a file of root's has the bait's name: ABA (root) must not watch that file,
// or it would hold every program that reads it as a stealer. A bait of the
// person's own, in the same home, is watched as ever.
func TestWatchRefusesAFileBehindALink(t *testing.T) {
	requireRoot(t)
	cred := player(t)
	home := sandbox(t)
	os.Chmod(home, 0o755)
	os.Chown(home, int(cred.Uid), int(cred.Gid))
	roots := sandbox(t)
	os.Chmod(roots, 0o755)
	theirs := bait(t, roots) // root's passwords.txt

	app := filepath.Join(home, "app")
	if err := os.Symlink(roots, app); err != nil {
		t.Fatal(err)
	}
	os.Lchown(app, int(cred.Uid), int(cred.Gid))
	w := watcher(t)
	through := filepath.Join(app, filepath.Base(theirs))
	if err := w.Watch(through); !errors.Is(err, fanwatch.ErrNotTheirs) {
		t.Errorf("Watch through a link to root's file: %v, want refused", err)
	}
	if errs := w.Sync([]string{through}); len(errs) != 1 || !errors.Is(errs[0], fanwatch.ErrNotTheirs) {
		t.Errorf("Sync through a link to root's file: %v, want refused", errs)
	}
	if w.Watched(through) {
		t.Error("root's file is watched as a bait")
	}

	mine := bait(t, home)
	os.Chown(mine, int(cred.Uid), int(cred.Gid))
	if err := w.Watch(mine); err != nil {
		t.Fatalf("the person's own bait: %v", err)
	}
	if !w.Watched(mine) {
		t.Error("the person's own bait isn't watched")
	}
}
