//go:build !windows

package engine

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

const (
	plainNpmrc = "min-release-age=1\n"
	tokenNpmrc = "//registry.npmjs.org/:_authToken=abc\n"
)

func npmrcAt(t *testing.T, text string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), ".npmrc")
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// npmRead is pid reading file, reported as the .npmrc at path, once the files
// have been left alone long enough: as the service hands it on.
func npmRead(t *testing.T, pid uint32, image, path, file string) *detect.Access {
	t.Helper()
	st := devStores(t)["npm"]
	oa := devRead(st, pid, image, time.Now().Add(2*npmrcSettled))
	oa.Path = path
	var s unix.Stat_t
	if err := unix.Lstat(file, &s); err != nil {
		t.Fatal(err)
	}
	oa.Real.FileDev, oa.Real.FileIno = uint64(s.Dev), s.Ino
	if runtime.GOOS == "darwin" {
		oa.Real.FileDev = uint64(uint32(s.Dev))
	}
	if file != path {
		oa.Real.As = file
	}
	oa.Real.First = NpmrcFirst(st.ID, oa.Real.FileDev, oa.Real.FileIno)
	return oa
}

func TestNpmrcNoToken(t *testing.T) {
	p := npmrcAt(t, plainNpmrc)
	read := func(path string) *detect.Access { return npmRead(t, 1, "/usr/bin/node", path, path) }
	if oa := read(p); !npmrcNoToken(oa) || !npmrcSame(oa) {
		t.Error("settings alone taken for a credential")
	}
	doubt := func(what string, oa *detect.Access) {
		t.Helper()
		if npmrcNoToken(oa) {
			t.Error(what + " was believed")
		}
	}
	doubt("a token", read(npmrcAt(t, tokenNpmrc)))
	oa := read(p)
	oa.Time = time.Time{}
	doubt("a read at no known time", oa)
	oa = read(p)
	oa.Real.FileIno = 0
	doubt("a read of a file not named", oa)
	oa = read(p)
	oa.Real.FileDev++
	doubt("a file on another disk", oa)
	oa = read(p)
	oa.Real.As = "/home/bob/.cache/x"
	doubt("a file opened by another name", oa)

	// Changed just before the read, its modified time set back: the change
	// time still tells.
	old := time.Now().Add(-24 * time.Hour)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	oa = read(p)
	oa.Time = time.Now()
	doubt("a modified time set back", oa)

	link := filepath.Join(t.TempDir(), ".npmrc")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	doubt("a link", read(link))
	fifo := filepath.Join(t.TempDir(), ".npmrc")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	doubt("a pipe", read(fifo))

	// Another file put there since the look.
	oa = read(p)
	if err := os.Rename(npmrcAt(t, tokenNpmrc), p); err != nil {
		t.Fatal(err)
	}
	if npmrcSame(oa) {
		t.Error("another file taken for the one read")
	}
	doubt("another file", oa)
}

// webExt is an engine with web-ext, a script inside an installed package, as
// the process pid.
func webExt(t *testing.T, pid uint32) (*Engine, *realOps, *config.Config, string) {
	e, ops, cfg := realLevel(t, config.RealDataStandard)
	node := "/usr/bin/node"
	ops.images[pid] = node
	ops.cmds = map[uint32]string{pid: "node /home/bob/code/ext/node_modules/.bin/web-ext --version"}
	return e, ops, cfg, node
}

// heard hands oa on as the service does: only a first read.
func heard(e *Engine, oa *detect.Access) bool {
	if !e.RealFirst(oa.PID, oa.Real.First) {
		return false
	}
	e.HandleRealRead(oa)
	return true
}

// web-ext --version reads ~/.npmrc for its prefix= setting: quiet with no
// token in it, held with one.
func TestNpmrcReadByAPackagesScript(t *testing.T) {
	const pid = 427101
	t.Run("a token", func(t *testing.T) {
		e, ops, _, node := webExt(t, pid)
		p := npmrcAt(t, tokenNpmrc)
		oa := npmRead(t, pid, node, p, p)
		heard(e, oa)
		if as := ops.alerts(); len(as) != 1 || as[0].Tier != config.TierCritical {
			t.Fatalf("not held: %s", alertWords(as))
		}
		if e.RealFirst(pid, oa.Real.First) {
			t.Error("judged twice")
		}
	})
	t.Run("settings alone, then a token", func(t *testing.T) {
		e, ops, _, node := webExt(t, pid)
		p := npmrcAt(t, plainNpmrc)
		heard(e, npmRead(t, pid, node, p, p))
		if as := ops.alerts(); len(as) != 0 || ops.frozen(pid) {
			t.Fatalf("a false alarm: %s", alertWords(as))
		}
		if strings.Contains(strings.Join(ops.logs, "\n"), "min-release-age") {
			t.Error("what the file holds was logged")
		}
		// The same program reads it again after you sign in to npm.
		if err := os.WriteFile(p, []byte(tokenNpmrc), 0o600); err != nil {
			t.Fatal(err)
		}
		if !heard(e, npmRead(t, pid, node, p, p)) || len(ops.alerts()) != 1 {
			t.Error("the token's read wasn't held")
		}
	})
}

// The .npmrc with the token moved away (still the store's for a day), a plain
// one put in its place, and the moved one read: held, also right after a read
// of the plain one that ABA is still looking into.
func TestNpmrcMovedAway(t *testing.T) {
	const pid = 427201
	e, ops, _, node := webExt(t, pid)
	p := npmrcAt(t, tokenNpmrc)
	moved := filepath.Join(t.TempDir(), "x")
	if err := os.Rename(p, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(plainNpmrc), 0o600); err != nil {
		t.Fatal(err)
	}
	if !e.RealFirst(pid, npmRead(t, pid, node, p, p).Real.First) {
		t.Fatal("not its first read")
	}
	if !heard(e, npmRead(t, pid, node, p, moved)) {
		t.Fatal("dropped as the plain one's read")
	}
	if as := ops.alerts(); len(as) != 1 || !ops.frozen(pid) {
		t.Fatalf("not held: %s", alertWords(as))
	}
}

// What is known to be bad gets no pass, whatever the file holds.
func TestNpmrcPlainReadByWhatIsKnownBad(t *testing.T) {
	const pid = 427301
	p := npmrcAt(t, plainNpmrc)
	passed := func(ops *realOps) bool {
		return strings.Contains(strings.Join(ops.logs, "\n"), "no credential in it")
	}
	t.Run("blocked", func(t *testing.T) {
		e, ops, cfg, node := webExt(t, pid)
		cfg.Blocklist = []config.BlockEntry{{AlertID: "old", Name: "node", Path: node, Since: time.Now().Add(-time.Hour)}}
		e.Configure(cfg, config.NewState())
		heard(e, npmRead(t, pid, node, p, p))
		if passed(ops) || len(ops.alerts()) != 1 {
			t.Errorf("passed: %s", alertWords(ops.alerts()))
		}
	})
	t.Run("on high alert, started by a program nobody vouches for", func(t *testing.T) {
		// (A real cat, started by this test's own program: the chain is read
		// from the system.)
		cat, err := exec.LookPath("cat")
		if err != nil {
			t.Skip(err)
		}
		if cat, err = filepath.EvalSymlinks(cat); err != nil {
			t.Skip(err)
		}
		cmd := exec.Command(cat)
		in, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Skip(err)
		}
		defer func() { in.Close(); cmd.Wait() }()
		pid := uint32(cmd.Process.Pid)
		e, ops, cfg, _ := webExt(t, pid)
		ops.images[pid], ops.cmds[pid] = cat, "cat "+p
		cfg.Blocklist = []config.BlockEntry{{AlertID: "old", Name: "cat", Path: cat, Since: time.Now().Add(-time.Hour), Until: time.Now().Add(time.Hour)}}
		e.Configure(cfg, config.NewState())
		if v := e.classifier.Final(cat, pid, classify.Bait{ID: RealData}, provenance.Result{}); v.Blocked || v.HighAlert || v.Starter == nil {
			t.Skipf("the verdict isn't about what started it here: %q", v.Reasons)
		}
		heard(e, npmRead(t, pid, cat, p, p))
		if passed(ops) {
			t.Error("passed")
		}
	})
	t.Run("known malware", func(t *testing.T) {
		e, ops, _, node := webExt(t, pid)
		e.classifier.Known = func(string) (string, bool) { return "a test", true }
		heard(e, npmRead(t, pid, node, p, p))
		if passed(ops) || len(ops.alerts()) != 1 {
			t.Errorf("passed: %s", alertWords(ops.alerts()))
		}
	})
	t.Run("from an untrusted folder", func(t *testing.T) {
		e, ops, cfg, _ := webExt(t, pid)
		img := "/home/bob/cracked/tool"
		ops.images[pid], ops.cmds[pid] = img, img
		cfg.Untrusted = []config.UntrustedFolder{{Path: "/home/bob/cracked"}}
		e.Configure(cfg, config.NewState())
		// (One kind of key alone is only counted, as with a token in it: held
		// at the third.)
		heard(e, npmRead(t, pid, img, p, p))
		ds, now := devStores(t), time.Now().Add(2*npmrcSettled)
		e.HandleRealRead(devRead(ds["ssh"], pid, img, now))
		e.HandleRealRead(devRead(ds["aws"], pid, img, now))
		if passed(ops) || !ops.frozen(pid) {
			t.Errorf("not counted: %s", alertWords(ops.alerts()))
		}
	})
}

// npmStartOps is realOps with a process start a test sets.
type npmStartOps struct {
	*realOps
	start int64
}

func (s *npmStartOps) CreateTime(uint32) int64 { return s.start }

// The reader ends and its number goes to another process while ABA looks: that
// one's first read is still judged. And a start that can't be told for a
// moment doesn't leave the reader's later reads unheard.
func TestNpmrcReaderGone(t *testing.T) {
	const pid = 427401
	for _, text := range []string{plainNpmrc, tokenNpmrc} {
		for _, after := range []int64{0, 88} {
			ops := &npmStartOps{realOps: newRealOps(), start: 77}
			ops.images[pid] = "/usr/bin/node"
			e := New(ops, 1)
			cfg := config.Default()
			cfg.User = realUser()
			cfg.SetRealDataLevel(config.RealDataStandard)
			e.Configure(cfg, config.NewState())
			p := npmrcAt(t, text)
			oa := npmRead(t, pid, "/usr/bin/node", p, p)
			if !e.RealFirst(pid, oa.Real.First) {
				t.Fatal("not its first read")
			}
			ops.start = after
			e.HandleRealRead(oa)
			if !e.RealFirst(pid, oa.Real.First) {
				t.Errorf("%q: the next process's read (start %d) was dropped", text, after)
			}
			if ops.start = 77; text == plainNpmrc && !e.RealFirst(pid, oa.Real.First) {
				t.Errorf("the reader's next read (its start not told, %d) was dropped", after)
			}
		}
	}
}
