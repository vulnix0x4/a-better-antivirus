package procinfo

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// LeadsSession reports whether process pid leads its session: a terminal
// app makes the shell it opens a window with the leader of a new one.
func LeadsSession(pid uint32) bool {
	f := statFields(pid)
	return len(f) > 3 && f[3] == strconv.FormatUint(uint64(pid), 10) // (field 6)
}

// ForkOf reports whether process pid is a fork of parent that has started no
// program since, so it runs the very code parent does. A program started
// anew, the same one with the same command line too, gets places in memory
// of its own that the kernel picks at random; a fork keeps its parent's.
// false where that can't be told: a process that has ended or may not be
// looked at, or a system that doesn't pick them at random.
func ForkOf(pid, parent uint32) bool {
	b, err := os.ReadFile("/proc/sys/kernel/randomize_va_space")
	if v := strings.TrimSpace(string(b)); err != nil || v == "" || v == "0" || unrandomized(parent) {
		return false
	}
	return sameLayout(statFields(pid), statFields(parent), parent)
}

// sameLayout: a, a child of parent by its stat fields, has its program,
// stack, arguments and environment where parent (b) has them.
func sameLayout(a, b []string, parent uint32) bool {
	if len(a) < 49 || len(b) < 49 || a[1] != strconv.FormatUint(uint64(parent), 10) {
		return false
	}
	// startcode, startstack, arg_start, arg_end, env_start, env_end: fields
	// 26, 28 and 48 to 51 of the whole line; the first after ")" is 3. (0 or
	// 1: the kernel doesn't tell ABA.)
	for _, k := range []int{23, 25, 45, 46, 47, 48} {
		if a[k] != b[k] || a[k] == "0" || a[k] == "1" {
			return false
		}
	}
	return true
}

// unrandomized: pid was started with its places in memory not picked at
// random (setarch -R), or ABA can't tell.
func unrandomized(pid uint32) bool {
	const addrNoRandomize = 0x0040000
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/personality", pid))
	if err != nil {
		return true
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 16, 64)
	return err != nil || v&addrNoRandomize != 0
}

// statFields are the fields of /proc/<pid>/stat after the program's name
// (the first is field 3 of the whole line), nil if it can't be read.
func statFields(pid uint32) []string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return nil
	}
	return strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
}
