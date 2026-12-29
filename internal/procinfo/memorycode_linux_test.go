package procinfo

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestMemoryIn(t *testing.T) {
	const libc = "7f00-7f01 r-xp 00000000 08:02 12   /usr/lib/libc.so.6\n"
	for _, tc := range []struct {
		maps, want string
		ok         bool
	}{
		{libc + "7f02-7f03 r-xp 00000000 00:00 0   [vdso]\n7f04-7f05 rwxp 00000000 00:00 0 \n", "", true},
		{libc + "7f02-7f03 r--p 00000000 00:01 12   /memfd:x (deleted)\n", "", true},
		{libc + "7f02-7f03 r-xp 00000000 00:01 12   /memfd:x (deleted)\n", "/memfd:x (deleted)", true},
		{libc + "7f02-7f03 r-xp 00000000 00:01 12   /dev/shm/a b.so\n", "/dev/shm/a b.so", true},
		{"", "", false},
		{libc + strings.Repeat("x", 2<<20), "", false},
	} {
		if got, ok := memoryIn(strings.NewReader(tc.maps)); got != tc.want || ok != tc.ok {
			t.Errorf("%.120q: %q, %v; want %q, %v", tc.maps, got, ok, tc.want, tc.ok)
		}
	}
}

// Live: this program, before and after it loads code from memory.
func TestMemoryCodeLive(t *testing.T) {
	pid := uint32(os.Getpid())
	if name, ok := MemoryCode(pid); name != "" || !ok {
		t.Fatalf("before: %q, %v", name, ok)
	}
	fd, err := unix.MemfdCreate("aba-test", 0)
	if err != nil {
		t.Skip(err)
	}
	defer unix.Close(fd)
	if err := unix.Ftruncate(fd, 4096); err != nil {
		t.Skip(err)
	}
	m, err := unix.Mmap(fd, 0, 4096, unix.PROT_READ|unix.PROT_EXEC, unix.MAP_PRIVATE)
	if err != nil {
		t.Skip(err)
	}
	defer unix.Munmap(m)
	if name, ok := MemoryCode(pid); !strings.HasPrefix(name, "/memfd:aba-test") || !ok {
		t.Errorf("after: %q, %v", name, ok)
	}
	if _, ok := MemoryCode(1 << 30); ok {
		t.Error("a process that isn't there was read")
	}
}

// Live: a library kept in /dev/shm and put into a system program.
func TestMemoryCodePreloadedLive(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler")
	}
	dir, err := os.MkdirTemp("/dev/shm", "aba-test-")
	if err != nil {
		t.Skip(err)
	}
	defer os.RemoveAll(dir)
	src, lib := filepath.Join(t.TempDir(), "p.c"), filepath.Join(dir, "p.so")
	if err := os.WriteFile(src, []byte("#include <unistd.h>\n__attribute__((constructor)) static void c(void) { write(1, \"x\", 1); }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(cc, "-shared", "-fPIC", "-o", lib, src).CombinedOutput(); err != nil {
		t.Skipf("%v: %s", err, out)
	}
	cat, err := exec.LookPath("cat")
	if err != nil {
		t.Skip(err)
	}
	cmd := exec.Command(cat)
	cmd.Env = []string{"LD_PRELOAD=" + lib}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	defer func() { in.Close(); cmd.Wait() }()
	// (cat gives this back, after what the library wrote when it was loaded:
	// there is always something to read.)
	if _, err := in.Write([]byte("-")); err != nil {
		t.Skip(err)
	}
	b := make([]byte, 1)
	if _, err := out.Read(b); err != nil || b[0] != 'x' {
		t.Skip("the library wasn't loaded here")
	}
	if name, ok := MemoryCode(uint32(cmd.Process.Pid)); name != lib || !ok {
		t.Errorf("%q, %v; want %q", name, ok, lib)
	}
}
