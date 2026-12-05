package instant

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"testing"
	"time"
)

// readAt is the helper's "read-at" open: wait for the instant in
// ABA_TEST_AT (Unix ns), read path like any reader, stay a moment (as a
// stealer does, sending what it read), and exit.
func readAt(path string) int {
	at, err := strconv.ParseInt(os.Getenv("ABA_TEST_AT"), 10, 64)
	if err != nil {
		return 2
	}
	time.Sleep(time.Until(time.Unix(0, at)))
	b, err := os.ReadFile(path)
	if err != nil {
		return 1
	}
	os.WriteFile(path+".got", b, 0o644)
	time.Sleep(3 * time.Second)
	return 0
}

// burstReaders is how many programs open baits at the same instant in
// TestManyOpenersAtOnceAreEachPinpointed (issue #149 had 15).
const burstReaders = 12

// burstBound is how long after its open the last of them may be reported.
// (Each is held inside its open while the guards before it let go, a few ms
// each; a busy CI runner is slower than a PC.)
const burstBound = 1500 * time.Millisecond

// Issue #149: fifteen programs reading fifteen different baits at once.
// Every opener was paused inside its own open at the same moment, the guards
// let go together, several woke at once and none was named: all of them were
// left to the event log, and caught seconds later, after most had read and
// exited. Each must be reported, by itself (never another reader), within a
// bound, while it's still running.
func TestManyOpenersAtOnceAreEachPinpointed(t *testing.T) {
	dir := t.TempDir()
	var files []string
	for i := 0; i < burstReaders; i++ {
		f := filepath.Join(dir, fmt.Sprintf("passwords-%02d.txt", i))
		if err := os.WriteFile(f, []byte("email / hunter2\r\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	type report struct {
		path string
		pids []uint32
		at   time.Time // the open (the oplock break)
		said time.Time // when it was reported
	}
	got := make(chan report, 8*burstReaders)
	w := &Watcher{Self: uint32(os.Getpid()), Logf: t.Logf,
		OnOpen: func(p string, at time.Time, _ Intent, pids []uint32) {
			got <- report{p, pids, at, time.Now()}
		}}
	w.Sync(files)
	defer w.Stop()
	for deadline := time.Now().Add(10 * time.Second); w.Armed() < burstReaders; {
		if time.Now().After(deadline) {
			t.Fatalf("only %d of %d guards armed", w.Armed(), burstReaders)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Started one by one, they all open their file at the same instant.
	at := time.Now().Add(2 * time.Second)
	reader := map[string]uint32{} // file -> its reader
	readers := map[uint32]string{}
	var cmds []*exec.Cmd
	defer func() {
		for _, c := range cmds {
			c.Process.Kill()
			c.Wait()
		}
	}()
	for _, f := range files {
		c := exec.Command(os.Args[0], f)
		c.Env = append(os.Environ(), "ABA_TEST_OPEN=read-at", "ABA_TEST_AT="+strconv.FormatInt(at.UnixNano(), 10))
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		cmds = append(cmds, c)
		reader[f], readers[uint32(c.Process.Pid)] = uint32(c.Process.Pid), f
	}
	if time.Now().After(at) {
		t.Fatal("starting the readers took longer than the 2 s allowed")
	}

	named := map[string]time.Duration{} // file -> how long after its open its reader was named
	var wrong []string
	timeout := time.After(at.Sub(time.Now()) + 15*time.Second)
	for len(named) < burstReaders {
		var r report
		select {
		case r = <-got:
		case <-timeout:
			goto done
		}
		ours := false
		for _, p := range r.pids {
			ours = ours || readers[p] != ""
		}
		if !ours {
			// (A CI runner's own programs open files in Temp too.)
			t.Logf("%s: reported %v, none of the readers", filepath.Base(r.path), r.pids)
			continue
		}
		if len(r.pids) != 1 || r.pids[0] != reader[r.path] {
			wrong = append(wrong, fmt.Sprintf("%s: reported %v, its reader is %d", filepath.Base(r.path), r.pids, reader[r.path]))
			continue
		}
		named[r.path] = r.said.Sub(r.at)
	}
done:
	var slowest time.Duration
	var order []string
	for f, d := range named {
		order = append(order, fmt.Sprintf("%s %d ms", filepath.Base(f)[10:12], d.Milliseconds()))
		if d > slowest {
			slowest = d
		}
	}
	sort.Strings(order)
	t.Logf("%d of %d readers opening at once named exactly; slowest %d ms after its open (%v)", len(named), burstReaders, slowest.Milliseconds(), order)
	if len(wrong) > 0 {
		t.Fatalf("a reader was blamed for another's open: %v", wrong)
	}
	if len(named) < burstReaders {
		var missed []string
		for _, f := range files {
			if _, ok := named[f]; !ok {
				missed = append(missed, filepath.Base(f))
			}
		}
		t.Fatalf("not named (left to the event log): %v", missed)
	}
	if slowest > burstBound {
		t.Fatalf("the slowest was named %d ms after its open; the bound is %d ms", slowest.Milliseconds(), burstBound.Milliseconds())
	}
}
