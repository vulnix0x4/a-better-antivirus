package procinfo

import (
	"bufio"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

// A shell's fork runs its code; the same shell started anew, with the same
// command line, doesn't.
func TestForkOf(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash here")
	}
	cmd := exec.Command("sh", "-c", `exec 3<&0; exec "$0" -c "$1" "$0" "$1"`, bash, `if [ -z "$AGAIN" ]; then export AGAIN=1; (read x <&3; :) & echo $!; "$0" -c "$1" "$0" "$1" & echo $!; fi; read x <&3; :`)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { in.Close(); cmd.Wait() }()
	r := bufio.NewReader(out)
	pid := func() uint32 {
		l, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		n, err := strconv.ParseUint(strings.TrimSpace(l), 10, 32)
		if err != nil {
			t.Fatal(err)
		}
		return uint32(n)
	}
	shell, fork, anew := uint32(cmd.Process.Pid), pid(), pid()
	if !ForkOf(fork, shell) {
		t.Skip("this system doesn't tell a fork (no random places in memory, or /proc hides them)")
	}
	// (Until it has started bash, the second is a fork too.)
	for i := 0; ForkOf(anew, shell); i++ {
		if i > 5000 {
			t.Fatal("a shell started anew is taken for a fork")
		}
	}
	if ParentPID(anew) != shell {
		t.Fatal("the second shell has gone: nothing tested")
	}
	if ForkOf(shell, fork) || ForkOf(fork, anew) || ForkOf(0, shell) {
		t.Error("a fork of what didn't start it")
	}
	if LeadsSession(fork) {
		t.Error("a background fork leads no session")
	}
}
