package classify

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

const nowhere = "/dev/null"

// leadsAndForks says which processes lead their session, and which are
// forks of their parent.
func leadsAndForks(leads []uint32, forks ...uint32) {
	in := func(xs []uint32, pid uint32) bool {
		for _, x := range xs {
			if x == pid {
				return true
			}
		}
		return false
	}
	view.Leads = func(pid uint32) bool { return in(leads, pid) }
	view.Forked = func(pid, parent uint32) bool { return in(forks, pid) && view.Parent(pid) == parent }
}

// ble.sh points bash's input at /dev/null while it completes what you type:
// "scp host:D" and a pause has ssh list the files there, from forks of the
// shell. That ssh was started by what you type. A script piped into a shell
// that points its own input there wasn't.
func TestShellLookingAwayFromItsTerminal(t *testing.T) {
	const tty = 34819 // /dev/pts/3
	bash := func(parent uint32, stdin string) proc {
		return proc{parent: parent, image: "/usr/bin/bash", args: []string{"bash"}, stdin: stdin, tty: tty}
	}
	ssh := func(parent uint32) proc {
		return proc{parent: parent, image: "/usr/bin/ssh", args: []string{"ssh", "host", "ls"}, stdin: nowhere, tty: tty}
	}
	cat := func(parent uint32) proc {
		return proc{parent: parent, image: "/usr/bin/cat", args: []string{"cat", "x"}, stdin: nowhere, tty: tty}
	}
	systemd := proc{parent: 1, image: "/usr/lib/systemd/systemd", args: []string{"systemd", "--user"}}
	for _, c := range []struct {
		name  string
		procs map[uint32]proc // added to session(): systemd 1 <- gnome-terminal-server 10 <- bash 20
		leads []uint32
		forks []uint32
		pid   uint32
		typed bool // the read counts as typed
		shell bool // bash 20 is a window someone types into
	}{
		{name: "a completion", procs: map[uint32]proc{20: bash(10, nowhere), 21: bash(20, nowhere), 22: bash(21, nowhere), 23: bash(22, nowhere), 24: cat(23)},
			leads: []uint32{20}, forks: []uint32{21, 22, 23}, pid: 24, typed: true, shell: true},
		{name: "a completion, the shell back at its terminal", procs: map[uint32]proc{21: bash(20, nowhere), 24: cat(21)},
			leads: []uint32{20}, forks: []uint32{21}, pid: 24, typed: true, shell: true},
		{name: "a script piped into bash, then looking away", procs: map[uint32]proc{21: bash(20, nowhere), 24: cat(21)},
			leads: []uint32{20}, pid: 24, shell: true},
		{name: "… while the shell looks away too", procs: map[uint32]proc{20: bash(10, nowhere), 21: bash(20, nowhere), 24: cat(21)},
			leads: []uint32{20}, pid: 24, shell: true},
		{name: "… and a fork of that script's shell", procs: map[uint32]proc{21: bash(20, nowhere), 22: bash(21, nowhere), 24: cat(22)},
			leads: []uint32{20}, forks: []uint32{22}, pid: 24, shell: true},
		{name: "a fork that reads a pipe", procs: map[uint32]proc{21: bash(20, pipe), 24: cat(21)},
			leads: []uint32{20}, forks: []uint32{21}, pid: 24, shell: true},
		{name: "a shell that doesn't lead its session", procs: map[uint32]proc{20: bash(10, nowhere), 24: cat(20)}, pid: 24},
		{name: "a shell the system started on a terminal of its own", procs: map[uint32]proc{9: systemd, 20: bash(9, nowhere), 24: cat(20)},
			leads: []uint32{20}, pid: 24},
		{name: "a shell with no terminal at all", procs: map[uint32]proc{20: {parent: 10, image: "/usr/bin/bash", args: []string{"bash"}, stdin: nowhere}, 24: cat(20)},
			leads: []uint32{20}, pid: 24},
		{name: "in a window a stealer opened", procs: map[uint32]proc{10: {parent: 1, image: "/home/u/Downloads/free-game"}, 20: bash(10, nowhere), 24: cat(20)},
			leads: []uint32{20}, pid: 24},
	} {
		t.Run(c.name, func(t *testing.T) {
			procs := session()
			for pid, p := range c.procs {
				procs[pid] = p
			}
			world(t, procs)
			leadsAndForks(c.leads, c.forks...)
			v, sweeps := verdict(c.pid, procs[c.pid].image)
			if v.Typed != c.typed || sweeps != c.typed || !c.typed && v.Tier != config.TierCritical {
				t.Errorf("typed %v, sweeps %v, %s %q; want typed %v", v.Typed, sweeps, v.Tier, v.Reasons, c.typed)
			}
			if where, ok := (&Classifier{}).TypedWindow(20, procs[20].image); ok != c.shell {
				t.Errorf("typed window %v (%q), want %v", ok, where, c.shell)
			}
		})
	}
	t.Run("ssh itself", func(t *testing.T) {
		procs := session()
		procs[20], procs[21], procs[24] = bash(10, nowhere), bash(20, nowhere), ssh(21)
		world(t, procs)
		leadsAndForks([]uint32{20}, 21)
		if ls := chain(24, "/usr/bin/ssh"); ls[1].terminal != pts || ls[2].terminal != pts {
			t.Fatalf("terminals %q and %q, want %s", ls[1].terminal, ls[2].terminal, pts)
		}
	})
}

func TestTTYName(t *testing.T) {
	for n, want := range map[int]string{0: "", 34816: "/dev/pts/0", 34819: pts, 34816 + 1<<20: "/dev/pts/256", 1025: "/dev/tty1", 1024: "", 1088: "", 1281: ""} {
		if got := ttyName(n); got != want {
			t.Errorf("%d: %q, want %q", n, got, want)
		}
	}
}

// The same with real shells: this test stands in for the terminal app, and
// a shell on a terminal of its own does what ble.sh does, then what a
// script piped into a shell can do.
func TestShellLookingAwayLive(t *testing.T) {
	old := view
	t.Cleanup(func() { view = old; traceCache = map[uint32]traced{} })
	self, _ := os.Executable()
	me := uint32(os.Getpid())
	verify, foreign, parent := view.Verify, view.Foreign, view.Parent
	view.Verify = func(p string) provenance.Result {
		if p == self || filepath.Base(p) == "bash" || filepath.Base(p) == "tail" {
			return provenance.Result{Signed: true, Valid: true, Signer: "pkg"}
		}
		return verify(p)
	}
	view.Foreign = func(pid uint32) (string, bool) {
		if pid == me {
			return "", false
		}
		return foreign(pid)
	}
	view.Parent = func(pid uint32) uint32 {
		if pid == me {
			return 0 // (what runs the test isn't part of it)
		}
		return parent(pid)
	}
	for _, c := range []struct {
		name, typed string
		want        bool
	}{
		{"a completion", "exec 9<&0 </dev/null; x=$(y=$(tail -f /dev/null; :); :); exec <&9\n", true},
		{"a script piped into bash", "printf '{ exec </dev/null; tail -f /dev/null; :; }\\n' | bash\n", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			traceCache = map[uint32]traced{}
			shell, tty := shellOnTerminal(t)
			if _, err := tty.WriteString(c.typed); err != nil {
				t.Fatal(err)
			}
			var reader uint32
			for end := time.Now().Add(10 * time.Second); reader == 0 && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
				for _, p := range descendants(shell) {
					if filepath.Base(view.Image(p)) == "tail" {
						reader = p
					}
				}
			}
			if reader == 0 {
				t.Fatal("no tail started")
			}
			links := chain(reader, view.Image(reader))
			for _, l := range links {
				t.Logf("%d %s stdin %q terminal %q", l.pid, l.image, view.Stdin(l.pid), l.terminal)
			}
			if in := view.Stdin(links[1].pid); in != nowhere {
				t.Fatalf("the shell above reads %q, not %s: not the case tested", in, nowhere)
			}
			if o := judge(links, false); o.typed != c.want || !c.want && o.tier != config.TierCritical {
				t.Fatalf("typed %v, %s %q; want typed %v", o.typed, o.tier, o.reasons, c.want)
			}
			if _, ok := (&Classifier{}).TypedWindow(shell, view.Image(shell)); !ok {
				t.Fatal("the shell itself isn't taken for one typed into")
			}
		})
	}
}
