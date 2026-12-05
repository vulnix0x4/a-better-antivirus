package baits

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Every way a program running as the person can point ABA's work (as SYSTEM
// or an administrator) at a folder of the system's, tried at every step of
// a bait's path, before planting and after: a junction at each folder on the
// way, a symbolic link or hard link at the bait itself, and a folder swapped
// for a junction between ABA's look and its write. Each time, nothing in
// the protected folder ("outside") may change: no file made, deleted or
// written, no audit rule put on or taken off, no folder deleted. (The
// guard: guard_windows.go. guard_windows_test.go has the first cases.)

// treeEntry is what a file or folder in a tree is like (see tree).
type treeEntry struct {
	size     int64
	mod      time.Time
	dir      bool
	tripwire bool
}

// tree lists everything under root, as it is.
func tree(t *testing.T, root string) map[string]treeEntry {
	t.Helper()
	out := map[string]treeEntry{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		e := treeEntry{size: fi.Size(), mod: fi.ModTime(), dir: d.IsDir()}
		if !d.IsDir() {
			e.tripwire, _ = HasTripwire(p)
		}
		out[strings.ToLower(p)] = e
		return nil
	})
	if err != nil {
		t.Fatalf("listing %s: %v", root, err)
	}
	return out
}

// sameTree fails t if what's under root isn't as before.
func sameTree(t *testing.T, what, root string, before map[string]treeEntry) {
	t.Helper()
	after := tree(t, root)
	for p, b := range before {
		a, ok := after[p]
		switch {
		case !ok:
			t.Errorf("%s: %s was deleted", what, p)
		case b.dir != a.dir || b.size != a.size || !b.mod.Equal(a.mod):
			t.Errorf("%s: %s was changed (%+v, was %+v)", what, p, a, b)
		case b.tripwire != a.tripwire:
			t.Errorf("%s: %s had its audit rule changed (now %v)", what, p, a.tripwire)
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok {
			t.Errorf("%s: %s was made", what, p)
		}
	}
}

// walletPath: a bait three folders down the profile, the way most app
// decoys are (and the report's example: a wallet folder ABA made).
var walletDirs = []string{"AppData", "Roaming", "Wallet"}

func walletPath(u config.UserInfo) string {
	return filepath.Join(append([]string{u.Profile}, append(walletDirs, "wallet.dat")...)...)
}

// A junction at each folder on the way to a bait, before it's planted:
// every call that makes, reads, rewrites or deletes a file in someone's
// folders refuses, and the protected folder (which has the rest of the
// path, and a file at the bait's name, so that following the junction would
// work) is left as it was.
func TestJunctionAtEachStepBeforePlanting(t *testing.T) {
	for i := range walletDirs {
		t.Run(strings.Join(walletDirs[:i+1], `\`), func(t *testing.T) {
			u, outside := guardSetup(t)
			step := filepath.Join(append([]string{u.Profile}, walletDirs[:i+1]...)...)
			mirror := filepath.Join(append([]string{outside}, walletDirs[i+1:]...)...)
			p := walletPath(u)
			if err := os.MkdirAll(filepath.Dir(step), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(mirror, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(mirror, "wallet.dat"), []byte("the system's own file"), 0o644); err != nil {
				t.Fatal(err)
			}
			junction(t, step, outside)
			before := tree(t, outside)

			refused := func(what string, err error) {
				t.Helper()
				if !errors.Is(err, ErrRedirect) {
					t.Errorf("%s through a junction at %s: %v, want refused (ErrRedirect)", what, step, err)
				}
			}
			_, err := CustomPath(p, u)
			refused("CustomPath", err)
			_, err = Create(CustomSpec("custom-step", p), u, NewGen())
			refused("Create", err)
			refused("WriteNewFile", WriteNewFile(u, filepath.Join(filepath.Dir(p), "new.json"), []byte("{}")))
			refused("MakeDirFor", MakeDirFor(u, filepath.Join(filepath.Dir(p), "more")))
			refused("RemoveFile", RemoveFile(u, p))
			_, err = RemoveTreeFor(u, filepath.Dir(p))
			refused("RemoveTreeFor", err)
			if RemoveDirFor(u, filepath.Dir(p)) {
				t.Error("RemoveDirFor deleted a folder through a junction")
			}
			_, err = HoldDir(u, filepath.Dir(p))
			refused("HoldDir", err)
			_, err = ReadAppFile(u, p, 1<<20)
			refused("ReadAppFile", err)
			refused("RewriteAppFile", RewriteAppFile(u, p, []byte("Discord's own file")))
			_, err = HashAppFile(u, p)
			refused("HashAppFile", err)
			if _, ok := AppFileChanged(u, p); ok {
				t.Error("AppFileChanged looked through a junction")
			}
			sameTree(t, "through a junction at "+step, outside, before)
		})
	}
}

// A bait planted the honest way, then the folder at each step on its way
// moved (bait and all) into the protected place, and a junction to it put
// in its stead: following it, ABA would find its very bait, unchanged.
// Checking, repairing (the missing file, the missing audit rule) and
// removing it must change nothing there.
func TestJunctionAtEachStepAfterPlanting(t *testing.T) {
	for i := range walletDirs {
		t.Run(strings.Join(walletDirs[:i+1], `\`), func(t *testing.T) {
			u, outside := guardSetup(t)
			p := walletPath(u)
			spec := CustomSpec("custom-later", p)
			bs, err := Create(spec, u, NewGen())
			if err != nil {
				t.Fatal(err)
			}
			step := filepath.Join(append([]string{u.Profile}, walletDirs[:i+1]...)...)
			target := filepath.Join(outside, "moved")
			// (The moved file would keep ABA's audit rule: taken off, so it shows
			// whether ABA puts one on through the junction.)
			ClearTripwire(p)
			if err := os.Rename(step, target); err != nil {
				t.Fatal(err)
			}
			junction(t, step, target)
			before := tree(t, outside)
			victim := filepath.Join(append([]string{target}, append(walletDirs[i+1:], "wallet.dat")...)...)
			if _, ok := before[strings.ToLower(victim)]; !ok {
				t.Fatalf("%s isn't there to be found through the junction", victim)
			}

			g := NewGen()
			Repair(bs, spec, u, g, Check(bs))
			if err := Repair(bs, spec, u, g, []Problem{{File: p, Kind: "missing"}}); err == nil {
				t.Error("Repair of a missing bait through a junction worked")
			}
			if err := Repair(bs, spec, u, g, []Problem{{File: p, Kind: "no-audit"}}); err == nil {
				t.Error("Repair of an audit rule through a junction worked")
			}
			if err := Remove(bs, u); !errors.Is(err, ErrRedirect) {
				t.Errorf("Remove through a junction: %v, want refused", err)
			}
			Remove(bs, u)
			RemoveCreatedDirs(bs.CreatedDirs, u)
			sameTree(t, "after a junction replaced "+step, outside, before)
		})
	}
}

// The bait itself replaced by a symbolic link, then by a hard link, to a
// file of the system's that looks just like it (moved there: same size,
// same time). Nothing is written, deleted or audited there: a hard link's
// own name may go (that deletes nothing else), the file stays.
func TestLinkAtTheBait(t *testing.T) {
	u, outside := guardSetup(t)
	p := filepath.Join(u.Documents, "Taxes", "bank logins.txt")
	spec := CustomSpec("custom-at", p)
	bs, err := Create(spec, u, NewGen())
	if err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(outside, "bank logins.txt")
	ClearTripwire(p)
	if err := os.Rename(p, victim); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"symbolic link", "hard link"} {
		os.Remove(p)
		var err error
		if kind == "symbolic link" {
			err = os.Symlink(victim, p)
		} else {
			err = os.Link(victim, p)
		}
		if err != nil {
			t.Logf("no %s here: %v", kind, err)
			continue
		}
		before := tree(t, outside)
		g := NewGen()
		Repair(bs, spec, u, g, Check(bs))
		Repair(bs, spec, u, g, []Problem{{File: p, Kind: "missing"}})
		Repair(bs, spec, u, g, []Problem{{File: p, Kind: "no-audit"}})
		if err := RewriteAppFile(u, p, []byte("Discord's own file")); err == nil {
			t.Errorf("RewriteAppFile through a %s worked", kind)
		}
		if b, err := ReadAppFile(u, p, 1<<20); err == nil {
			t.Errorf("ReadAppFile through a %s read %q", kind, b)
		}
		if _, err := CustomPath(p, u); !errors.Is(err, ErrRedirect) {
			t.Errorf("CustomPath of a %s: %v, want refused", kind, err)
		}
		if adopted, err := Create(CustomSpec("custom-adopt", p), u, NewGen()); err == nil {
			t.Errorf("a %s was adopted as a bait: %+v", kind, adopted)
		}
		Remove(bs, u)
		sameTree(t, "with a "+kind+" at the bait", outside, before)
	}
}

// A folder on the bait's way swapped for a junction after ABA checked its
// way there and before it acts (between its look and its write: the race
// the report's "TOCTOU" means). ABA works on the folder it opened and
// checked, wherever that went, never on what's at its name now: so the
// swap is tried at each of the calls a repair and a removal make, and the
// protected folder must stay as it was every time.
func TestSwapAfterTheCheck(t *testing.T) {
	defer func() { afterParent = nil }()
	for _, op := range []string{"repair", "remove"} {
		for k := 1; k <= 8; k++ {
			swapped := false
			t.Run(fmt.Sprintf("%s/swap at look %d", op, k), func(t *testing.T) {
				u, outside := guardSetup(t)
				p := walletPath(u)
				wallet := filepath.Dir(p)
				spec := CustomSpec("custom-swap", p)
				bs, err := Create(spec, u, NewGen())
				if err != nil {
					t.Fatal(err)
				}
				// The protected folder has a file just like the bait.
				b, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				fi, _ := os.Stat(p)
				victim := filepath.Join(outside, "wallet.dat")
				os.WriteFile(victim, b, 0o644)
				os.Chtimes(victim, fi.ModTime(), fi.ModTime())
				if op == "repair" {
					ClearTripwire(p)
					os.Remove(p)
					os.Remove(victim) // (what a repair would make there)
				}
				before := tree(t, outside)
				moved := wallet + ".moved"
				n := 0
				afterParent = func(q string) {
					if !strings.EqualFold(q, p) {
						return
					}
					if n++; n != k {
						return
					}
					if err := os.Rename(wallet, moved); err != nil {
						t.Errorf("moving the bait's folder while ABA has it open: %v", err)
						return
					}
					junction(t, wallet, outside)
					swapped = true
				}
				if op == "repair" {
					Repair(bs, spec, u, NewGen(), []Problem{{File: p, Kind: "missing"}})
				} else {
					Remove(bs, u)
				}
				afterParent = nil
				if !swapped {
					t.Skipf("the %s looks at the bait's folder fewer than %d times", op, k)
				}
				sameTree(t, fmt.Sprintf("%s with the folder swapped at look %d", op, k), outside, before)
				if op == "repair" && k == 1 {
					// Made in the folder that was checked, which is where it moved.
					if _, err := os.Lstat(filepath.Join(moved, "wallet.dat")); err != nil {
						t.Errorf("the bait wasn't put back in the folder ABA checked: %v", err)
					}
				}
			})
			if !swapped {
				break
			}
		}
	}
}
