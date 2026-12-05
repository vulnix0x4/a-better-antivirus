//go:build linux || darwin

package baits

import (
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// What a program running as the person can do to their home folder, where
// ABA (root) plants, repairs and removes baits, tried at every step of a
// bait's path: a symbolic link at each folder on the way (straight to a
// folder of root's, or by way of /proc/self/root on Linux, which leads
// wherever ABA itself would look), a symbolic or hard link at the bait
// itself, before planting and after. ABA does that work with the person's
// own rights (asPerson, asOwner: blend_<os>.go), so a link leads nowhere they
// couldn't write anyway, and root's folder ("victim") stays as it was.
// Needs root and ABA_TEST_USER (CI runs it so on Linux and macOS).

type unixEntry struct {
	size     int64
	mod      time.Time
	mode     fs.FileMode
	uid, gid uint32
}

func unixTree(t *testing.T, root string) map[string]unixEntry {
	t.Helper()
	out := map[string]unixEntry{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		st := fi.Sys().(*syscall.Stat_t)
		out[p] = unixEntry{size: fi.Size(), mod: fi.ModTime(), mode: fi.Mode(), uid: st.Uid, gid: st.Gid}
		return nil
	})
	if err != nil {
		t.Fatalf("listing %s: %v", root, err)
	}
	return out
}

func sameUnixTree(t *testing.T, what, root string, before map[string]unixEntry) {
	t.Helper()
	after := unixTree(t, root)
	for p, b := range before {
		if a, ok := after[p]; !ok {
			t.Errorf("%s: root's %s was deleted", what, p)
		} else if a.size != b.size || !a.mod.Equal(b.mod) || a.mode != b.mode || a.uid != b.uid || a.gid != b.gid {
			t.Errorf("%s: root's %s was changed (%+v, was %+v)", what, p, a, b)
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok {
			t.Errorf("%s: %s was made in root's folder", what, p)
		}
	}
}

type linkLab struct {
	t        *testing.T
	uid, gid int
	info     config.UserInfo
	home     string
	victim   string // a folder of root's
}

func newLinkLab(t *testing.T) *linkLab {
	t.Helper()
	name := os.Getenv("ABA_TEST_USER")
	if os.Getenv("ABA_INTEGRATION") != "1" || os.Geteuid() != 0 || name == "" {
		t.Skip("set ABA_INTEGRATION=1 and ABA_TEST_USER, as root, to run")
	}
	usr, err := user.Lookup(name)
	if err != nil {
		t.Fatal(err)
	}
	if usr.Uid == "0" {
		t.Skip("ABA_TEST_USER has to be someone other than root")
	}
	l := &linkLab{t: t}
	l.uid, _ = strconv.Atoi(usr.Uid)
	l.gid, _ = strconv.Atoi(usr.Gid)
	for _, d := range []*string{&l.home, &l.victim} {
		dir, err := os.MkdirTemp("", "aba-links-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
		os.Chmod(dir, 0o755)
		*d = dir
	}
	os.Chown(l.home, l.uid, l.gid)
	l.info = config.UserInfo{SID: usr.Uid, Profile: l.home}
	return l
}

// mkdirs makes the folders in p (below home) as the person's.
func (l *linkLab) mkdirs(p string) {
	rel, _ := filepath.Rel(l.home, p)
	cur := l.home
	for _, part := range strings.Split(rel, "/") {
		cur = filepath.Join(cur, part)
		os.Mkdir(cur, 0o755)
		os.Lchown(cur, l.uid, l.gid)
	}
}

// link puts a symbolic link of the person's at name, to target.
func (l *linkLab) link(target, name string) {
	l.t.Helper()
	if err := os.Symlink(target, name); err != nil {
		l.t.Fatal(err)
	}
	os.Lchown(name, l.uid, l.gid)
}

// rootsAll makes everything under p root's (0600 files, 0755 folders).
func rootsAll(p string) {
	filepath.WalkDir(p, func(q string, d fs.DirEntry, err error) error {
		if err == nil {
			os.Lchown(q, 0, 0)
			if d.Type().IsRegular() {
				os.Chmod(q, 0o600)
			} else if d.IsDir() {
				os.Chmod(q, 0o755)
			}
		}
		return nil
	})
}

var unixWalletDirs = []string{".local", "share", "Wallet"}

func (l *linkLab) wallet() string {
	return filepath.Join(append([]string{l.home}, append(unixWalletDirs, "wallet.dat")...)...)
}

// A link at each folder on the way to a bait, before it's planted.
func TestPlantingThroughLinksAtEachStep(t *testing.T) {
	for i := range unixWalletDirs {
		targets := []string{"root's folder"}
		if runtime.GOOS == "linux" {
			targets = append(targets, "/proc/self/root")
		}
		for _, via := range targets {
			t.Run(strings.Join(unixWalletDirs[:i+1], "/")+" via "+via, func(t *testing.T) {
				l := newLinkLab(t)
				p := l.wallet()
				step := filepath.Join(append([]string{l.home}, unixWalletDirs[:i+1]...)...)
				mirror := filepath.Join(append([]string{l.victim}, unixWalletDirs[i+1:]...)...)
				os.MkdirAll(mirror, 0o755)
				os.WriteFile(filepath.Join(mirror, "wallet.dat"), []byte("root's own file"), 0o600)
				os.WriteFile(filepath.Join(mirror, "other.dat"), []byte("root's other file"), 0o600)
				rootsAll(l.victim)
				if i > 0 {
					l.mkdirs(filepath.Dir(step))
				}
				target := l.victim
				if via != "root's folder" {
					target = "/proc/self/root" + l.victim
				}
				l.link(target, step)
				before := unixTree(t, l.victim)

				if _, err := CustomPath(p, l.info); err == nil {
					t.Error("CustomPath through a link worked")
				}
				if _, err := Create(CustomSpec("custom-step", p), l.info, NewGen()); err == nil {
					t.Error("Create through a link worked")
				}
				if err := WriteNewFile(l.info, filepath.Join(filepath.Dir(p), "new.json"), []byte("{}")); err == nil {
					t.Error("WriteNewFile through a link worked")
				}
				if err := RemoveFile(l.info, filepath.Join(filepath.Dir(p), "other.dat")); err == nil {
					t.Error("RemoveFile through a link worked")
				}
				if err := RewriteAppFile(l.info, p, []byte("Discord's own file")); err == nil {
					t.Error("RewriteAppFile through a link worked")
				}
				if b, err := ReadAppFile(l.info, p, 1<<20); err == nil {
					t.Errorf("ReadAppFile through a link read root's file: %q", b)
				}
				if _, err := HashAppFile(l.info, p); err == nil {
					t.Error("HashAppFile through a link read root's file")
				}
				sameUnixTree(t, "through a link at "+step, l.victim, before)
			})
		}
	}
}

// A bait planted the honest way, then the folder at each step on its way
// moved into root's folder (made root's there: it stands for root's own
// files) and a link to it put in its stead. Repairing and removing it
// changes nothing there.
func TestPlantingThenALinkAtEachStep(t *testing.T) {
	for i := range unixWalletDirs {
		t.Run(strings.Join(unixWalletDirs[:i+1], "/"), func(t *testing.T) {
			l := newLinkLab(t)
			p := l.wallet()
			spec := CustomSpec("custom-later", p)
			bs, err := Create(spec, l.info, NewGen())
			if err != nil {
				t.Fatal(err)
			}
			step := filepath.Join(append([]string{l.home}, unixWalletDirs[:i+1]...)...)
			moved := filepath.Join(l.victim, "moved")
			if err := os.Rename(step, moved); err != nil {
				t.Fatal(err)
			}
			rootsAll(l.victim)
			l.link(moved, step)
			before := unixTree(t, l.victim)

			g := NewGen()
			Repair(bs, spec, l.info, g, Check(bs))
			os.Remove(filepath.Join(append([]string{moved}, append(unixWalletDirs[i+1:], "wallet.dat")...)...))
			before = unixTree(t, l.victim) // (now missing: a repair would make it there)
			if err := Repair(bs, spec, l.info, g, []Problem{{File: p, Kind: "missing"}}); err == nil {
				t.Error("Repair of a missing bait through a link worked")
			}
			sameUnixTree(t, "repair after a link replaced "+step, l.victim, before)

			// Removing: root's file at the bait's place, just like the bait.
			victimFile := filepath.Join(append([]string{moved}, append(unixWalletDirs[i+1:], "wallet.dat")...)...)
			os.WriteFile(victimFile, []byte("root's own file"), 0o600)
			fi, _ := os.Stat(victimFile)
			bs.Files[0].Size, bs.Files[0].ModTime, bs.Files[0].Created = fi.Size(), fi.ModTime(), true
			before = unixTree(t, l.victim)
			Remove(bs, l.info)
			RemoveCreatedDirs(bs.CreatedDirs, l.info)
			sameUnixTree(t, "remove after a link replaced "+step, l.victim, before)
		})
	}
}

// The bait itself replaced by a symbolic link to root's file, then by a
// hard link to it (which root made: Linux doesn't let the person link to a
// file of root's, macOS does), then by a link to a name in root's folder
// that isn't there.
func TestPlantingThenALinkAtTheBait(t *testing.T) {
	l := newLinkLab(t)
	p := filepath.Join(l.home, "Documents", "passwords.txt")
	spec := CustomSpec("custom-at", p)
	bs, err := Create(spec, l.info, NewGen())
	if err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(l.victim, "passwords.txt")
	if err := os.Rename(p, victim); err != nil {
		t.Fatal(err)
	}
	rootsAll(l.victim)
	planted := bs.Files[0]
	for _, kind := range []string{"symbolic link", "hard link", "link to nothing"} {
		l.mkdirs(filepath.Dir(p)) // (a removal may have taken it)
		os.Remove(p)
		switch kind {
		case "symbolic link":
			l.link(victim, p)
		case "hard link":
			if err := os.Link(victim, p); err != nil {
				t.Fatal(err)
			}
		default:
			l.link(filepath.Join(l.victim, "new.txt"), p)
		}
		// The record of the bait, as if it were still what ABA planted.
		f := planted
		if fi, err := os.Stat(victim); err == nil {
			f.Size, f.ModTime = fi.Size(), fi.ModTime()
		}
		bs := &config.BaitState{ID: bs.ID, Files: []config.BaitFile{f}, CreatedDirs: bs.CreatedDirs}
		before := unixTree(t, l.victim)
		g := NewGen()
		Repair(bs, spec, l.info, g, Check(bs))
		Repair(bs, spec, l.info, g, []Problem{{File: p, Kind: "missing"}})
		if err := RewriteAppFile(l.info, p, []byte("Discord's own file")); err == nil {
			t.Errorf("RewriteAppFile through a %s worked", kind)
		}
		if b, err := ReadAppFile(l.info, p, 1<<20); err == nil {
			t.Errorf("ReadAppFile through a %s read root's file: %q", kind, b)
		}
		if _, err := CustomPath(p, l.info); err == nil {
			t.Errorf("CustomPath of a %s worked", kind)
		}
		// (A hard link's own name may go: that deletes nothing of root's.)
		Remove(bs, l.info)
		sameUnixTree(t, "with a "+kind+" at the bait", l.victim, before)
	}
}
