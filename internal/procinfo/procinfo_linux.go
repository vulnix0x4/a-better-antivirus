package procinfo

// Processes on Linux, read from /proc. Freezing is in freezer_linux.go.

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// ---- /proc/<pid>/stat ----

// Stat is what ABA reads from a process's stat file.
type Stat struct {
	Comm      string // the kernel's short name for it
	State     byte   // R, S, Z (exited, not yet collected)…
	PPID      uint32
	TTY       int    // its controlling terminal (0: none)
	Flags     uint64 // PF_* flags
	StartTime uint64 // clock ticks after boot
}

const pfKThread = 0x00200000 // a kernel thread: no program behind it

// ReadStat reads /proc/<pid>/stat.
func ReadStat(pid uint32) (Stat, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return Stat{}, err
	}
	return parseStat(string(b))
}

func parseStat(s string) (Stat, error) {
	// "pid (comm) state ppid …": comm may hold spaces and brackets itself, so
	// it ends at the last closing bracket.
	i, j := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if i < 0 || j < i || j+2 > len(s) {
		return Stat{}, errors.New("unreadable stat")
	}
	st := Stat{Comm: s[i+1 : j]}
	f := strings.Fields(s[j+1:])
	if len(f) < 20 {
		return Stat{}, errors.New("short stat")
	}
	st.State = f[0][0]
	num := func(k int) uint64 { v, _ := strconv.ParseUint(f[k], 10, 64); return v }
	st.PPID = uint32(num(1))
	tty, _ := strconv.Atoi(f[4])
	st.TTY = tty
	st.Flags = num(6)
	st.StartTime = num(19) // field 22 of the file
	return st, nil
}

var (
	bootOnce sync.Once
	bootSalt int64
)

// createTime makes a start time that is only ever compared: the ticks after
// boot at which the process started, under a number that differs from boot
// to boot (so a record kept across a restart never matches a new process
// that happens to get the same PID at the same tick).
func createTime(start uint64) int64 {
	bootOnce.Do(func() {
		b, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
		h := fnv.New32a()
		h.Write(bytes.TrimSpace(b))
		bootSalt = int64(h.Sum32()&0xFFFFF) << 42
	})
	return bootSalt | int64(start&(1<<42-1))
}

// ---- looking at processes ----

// Snapshot lists all processes.
func Snapshot() (map[uint32]Entry, error) {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	out := map[uint32]Entry{}
	for _, e := range ents {
		n, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil {
			continue
		}
		st, err := ReadStat(uint32(n))
		if err != nil || st.State == 'Z' || st.State == 'X' {
			continue
		}
		out[uint32(n)] = Entry{PID: uint32(n), PPID: st.PPID, Exe: st.Comm, CreateTime: createTime(st.StartTime)}
	}
	return out, nil
}

// CreateTime says when a process started (see Entry.CreateTime). Together
// with the PID it identifies a process for good: PIDs get reused.
func CreateTime(pid uint32) (int64, error) {
	st, err := ReadStat(pid)
	if err != nil {
		return 0, err
	}
	if st.State == 'Z' || st.State == 'X' {
		return 0, errors.New("process has exited")
	}
	return createTime(st.StartTime), nil
}

// ImagePath returns the full path of the process executable: the file that
// is really running, wherever the process says it is.
//
// A process in a container or sandbox names its program by a path that means
// something else outside (its /usr/bin/python3 isn't this system's). So the
// path only counts if the file there is the very file that's running; if
// not, ABA looks for where that file is on this system (a flatpak's /app is a
// folder under /var/lib/flatpak), and failing that names it through the
// process's own view, /proc/<pid>/root/…, which no package ever vouches for.
func ImagePath(pid uint32) (string, error) {
	link := fmt.Sprintf("/proc/%d/exe", pid)
	p, err := os.Readlink(link)
	if err != nil {
		return "", err
	}
	var running, named unix.Stat_t
	statOK := unix.Stat(link, &running) == nil
	// Deleted while running (a package upgrade does that to every running
	// program, and a stealer may do it to itself): the name it had, when
	// the running file itself earns it (see keepDeletedName); otherwise its
	// own view's name, which nothing vouches for. A program run from memory
	// keeps its "/memfd:" name (that is what says so). A file whose real
	// name ends in " (deleted)" isn't deleted: it still has a name on disk.
	if name, ok := strings.CutSuffix(p, " (deleted)"); ok && (!statOK || running.Nlink == 0 || strings.HasPrefix(p, "/memfd:")) {
		if strings.HasPrefix(p, "/memfd:") {
			return name, nil
		}
		if statOK && keepDeletedName(name, &running, sameView(pid), false, startedAtName(pid, name, &running)) {
			return name, nil
		}
		return fmt.Sprintf("/proc/%d/root%s", pid, name), nil
	}
	if !statOK {
		return p, nil
	}
	if unix.Stat(p, &named) == nil && running.Dev == named.Dev && running.Ino == named.Ino {
		return p, nil
	}
	if hp := hostPath(pid, p, &running); hp != "" {
		return hp, nil
	}
	return fmt.Sprintf("/proc/%d/root%s", pid, p), nil
}

// keepDeletedName: a program or library, deleted since it was started or
// loaded under name, is still judged by that name (and by the folder it was
// in) only when the running file itself earns it:
//   - a system file: it belongs to root, nobody else can write to it, it is
//     on the system disk, in the folder name is in, and that folder is
//     root's (what a package upgrade leaves running). Only root can make
//     such a file, so nothing else can be passed off as one: not a file of
//     its own run through a view of its own, nor one renamed to look like it.
//     A program also has to see the files as ABA does (same), and ABA's
//     record of its start must have seen it at that very name (atStart):
//     a root-owned program held through a view of its own where it sits at
//     another program's name, until an update deletes it, was never at that
//     name, and with no record nothing says it was. A library (anyView) is
//     vouched for by what it is, in whatever view.
//   - anything else, only in ABA's own view and outside root's folders,
//     where the name is no better than the file was.
//
// Never through a link: what is at the name now, if anything, must be a
// plain file on the running file's disk, and the folder must be the one
// name says (no folder on the way turned into a link since).
func keepDeletedName(name string, running *unix.Stat_t, same, anyView, atStart bool) bool {
	dir := filepath.Dir(name)
	var now, folder unix.Stat_t
	there := unix.Lstat(name, &now) == nil
	if there && (now.Mode&unix.S_IFMT != unix.S_IFREG || now.Dev != running.Dev) {
		return false
	}
	if real, err := filepath.EvalSymlinks(dir); err != nil || real != dir || unix.Stat(dir, &folder) != nil {
		return false
	}
	rootDir, _ := provenance.RootOnly(dir)
	system := running.Uid == 0 && running.Mode&0o022 == 0 && running.Dev == folder.Dev && systemDisk(running.Dev)
	return keepDeletedIn(same, anyView, system, rootDir, atStart)
}

// keepDeletedIn is keepDeletedName's rule once the files are looked at.
func keepDeletedIn(same, anyView, system, rootDir, atStart bool) bool {
	if system && rootDir {
		return anyView || (same && atStart)
	}
	return same && !rootDir
}

// systemDisk: dev holds the system's own folders (/, /usr, /opt, /var), as
// ABA sees them: not a disk someone plugged in or a disk image they mounted.
func systemDisk(dev uint64) bool {
	for _, d := range []string{"/", "/usr", "/usr/local", "/opt", "/var"} {
		var st unix.Stat_t
		if unix.Stat(d, &st) == nil && st.Dev == dev {
			return true
		}
	}
	return false
}

// sameView: process pid sees the files exactly as ABA does (its mount
// namespace is ABA's own). Then the names /proc gives of its files are
// ABA's own names for them.
func sameView(pid uint32) bool {
	theirs, err1 := os.Readlink(fmt.Sprintf("/proc/%d/ns/mnt", pid))
	ours, err2 := os.Readlink("/proc/self/ns/mnt")
	return err1 == nil && err2 == nil && theirs != "" && theirs == ours
}

type mount struct{ dev, root, point string }

func mounts(pid string) []mount {
	f, err := os.Open("/proc/" + pid + "/mountinfo")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []mount
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		// 36 35 98:0 /root /mount/point options… - type source options
		f := strings.Fields(sc.Text())
		if len(f) < 5 {
			continue
		}
		out = append(out, mount{dev: f[2], root: unescape(f[3]), point: unescape(f[4])})
	}
	return out
}

// unescape undoes mountinfo's \040 for a space (and the like).
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func under(p, dir string) (rest string, ok bool) {
	if dir == "/" {
		return p, true
	}
	if p == dir {
		return "", true
	}
	if strings.HasPrefix(p, dir+"/") {
		return p[len(dir):], true
	}
	return "", false
}

// hostPath finds the file a process in another mount namespace runs (p, in
// its own view) on this system: through the mount it's on. "" if it isn't
// reachable here, or isn't the same file.
func hostPath(pid uint32, p string, running *unix.Stat_t) string {
	return hostPathIn(mounts(strconv.Itoa(int(pid))), mounts("self"), p, running)
}

// hostPathIn is hostPath on the process's mount table (theirs) and ABA's
// own (ours).
func hostPathIn(theirs, ours []mount, p string, running *unix.Stat_t) string {
	var best mount
	found := false
	for _, m := range theirs {
		if _, ok := under(p, m.point); ok && (!found || len(m.point) >= len(best.point)) {
			best, found = m, true
		}
	}
	if !found {
		return ""
	}
	rest, _ := under(p, best.point)
	inFS := filepath.Join(best.root, rest) // the path inside that file system
	for _, m := range ours {
		if m.dev != best.dev {
			continue
		}
		rest, ok := under(inFS, m.root)
		if !ok {
			continue
		}
		cand := filepath.Join(m.point, rest)
		var st unix.Stat_t
		if unix.Stat(cand, &st) == nil && st.Dev == running.Dev && st.Ino == running.Ino {
			return cand
		}
	}
	return ""
}

// HereName is the name on this system of the file process pid knows as p,
// in its own view. A sandboxed app sees its files under names that mean
// something else here, or nothing: a flatpak's /app/bin/borg is a file
// under /var/lib/flatpak, and its /usr/bin/python3.13 is the flatpak
// runtime's, not this system's. Judged by the name it gave, such a file
// "isn't root's" (no such file here) and a genuine sandboxed app looked like
// one running code anything running as you could have put there (Pika
// Backup frozen as a stealer for opening its folder picker, 2026-12-10).
//
// p itself when that's the same file here, when it can't be reached from
// here (judged by the name it gave, as before), or when there's no telling.
func HereName(pid uint32, p string) string {
	if p == "" || !filepath.IsAbs(p) {
		return p
	}
	var theirs unix.Stat_t
	if unix.Stat(fmt.Sprintf("/proc/%d/root%s", pid, p), &theirs) != nil {
		return p
	}
	var t mountTables
	return t.here(pid, p, &theirs)
}

// mountTables are a process's mount table and ABA's own, read once for
// every file of it looked at.
type mountTables struct {
	theirs, ours   []mount
	read           bool
	same, viewRead bool
}

// here is the name on this system of the file running (p in process pid's
// own view): see HereName.
func (t *mountTables) here(pid uint32, p string, running *unix.Stat_t) string {
	var named unix.Stat_t
	if unix.Stat(p, &named) == nil && named.Dev == running.Dev && named.Ino == running.Ino {
		return p
	}
	if !t.read {
		t.theirs, t.ours, t.read = mounts(strconv.Itoa(int(pid))), mounts("self"), true
	}
	if hp := hostPathIn(t.theirs, t.ours, p, running); hp != "" {
		return hp
	}
	return p
}

// Args returns a process's arguments as it was started with them.
func Args(pid uint32) ([]string, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return nil, err
	}
	b = bytes.TrimRight(b, "\x00")
	if len(b) == 0 {
		return nil, nil
	}
	return strings.Split(string(b), "\x00"), nil
}

// Environ returns the environment a process was started with (NAME=value),
// or nil if it can't be read (an empty one is empty, not nil).
func Environ(pid uint32) []string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(int(pid)) + "/environ")
	if err != nil {
		return nil
	}
	if len(b) == 0 {
		return []string{}
	}
	return strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
}

// CommandLine returns the process command line, the way you'd type it.
//
// A short-lived reader (tar, cat) has often exited by the time its read is
// judged in full, a moment after it was let through: what it was started
// with is kept for a couple of minutes, from when it was last seen running.
func CommandLine(pid uint32) (string, error) {
	args, err := Args(pid)
	if err != nil {
		cmdMu.Lock()
		c, ok := cmdSeen[pid]
		cmdMu.Unlock()
		if ok && time.Since(c.at) < 2*time.Minute && !Alive(pid, 0) {
			return c.line, nil
		}
		return "", err
	}
	line := JoinArgs(args)
	cmdMu.Lock()
	if len(cmdSeen) > 4096 {
		for p, c := range cmdSeen {
			if time.Since(c.at) > 2*time.Minute {
				delete(cmdSeen, p)
			}
		}
	}
	cmdSeen[pid] = seenLine{line: line, at: time.Now()}
	cmdMu.Unlock()
	return line, nil
}

type seenLine struct {
	line string
	at   time.Time
}

var (
	cmdMu   sync.Mutex
	cmdSeen = map[uint32]seenLine{}
)

// JoinArgs writes arguments as one command line, quoting what needs it.
func JoinArgs(args []string) string {
	out := make([]string, len(args))
	for i, a := range args {
		if a == "" || strings.ContainsAny(a, " \t\n'\"\\$`!*?[]{}()<>|&;#~") {
			a = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
		out[i] = a
	}
	return strings.Join(out, " ")
}

// Alive reports whether pid exists and (if createTime != 0) is the same process.
func Alive(pid uint32, createTime int64) bool {
	ct, err := CreateTime(pid)
	if err != nil {
		return false
	}
	return createTime == 0 || ct == createTime
}

// RunningImage lists the processes running the executable at path.
func RunningImage(path string) []uint32 {
	snap, err := Snapshot()
	if err != nil {
		return nil
	}
	var out []uint32
	for pid := range snap {
		if systemPID(pid) {
			continue
		}
		if img, err := ImagePath(pid); err == nil && img == path {
			out = append(out, pid)
		}
	}
	return out
}

// BaseName is the file name of a program's path, for display.
func BaseName(p string) string {
	if p == "" {
		return ""
	}
	return filepath.Base(p)
}

// systemPID reports whether pid is one ABA must never touch whatever it is:
// init, and the kernel's own threads.
func systemPID(pid uint32) bool {
	if pid <= 2 {
		return true
	}
	st, err := ReadStat(pid)
	return err == nil && (st.PPID == 2 || st.Flags&pfKThread != 0)
}

// coreProcess reports whether pid is init, a kernel thread, or systemd's
// own (the system's systemd-journald, -logind, -udevd..., and each person's
// `systemd --user`, which the whole desktop runs under): ABA never freezes
// or ends one, whatever tree it's found in. (Windows' version, PC round 4:
// csrss, winlogon and dwm were frozen with a hidden Edge that had a reused
// parent number. A Linux parent number is always the live parent, so no
// tree should reach these: this is the last line. The desktop's compositor
// isn't here: a stealer's own headless gnome-shell or weston, its hidden
// desktop, is frozen with it; yours is never in its tree.)
func coreProcess(pid uint32) bool {
	if systemPID(pid) {
		return true
	}
	img, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	return err == nil && coreImage(strings.TrimSuffix(img, " (deleted)"))
}

// coreImage: img is systemd's own program, in a system folder.
func coreImage(img string) bool {
	base := filepath.Base(img)
	if base != "systemd" && !strings.HasPrefix(base, "systemd-") {
		return false
	}
	for _, d := range []string{"/usr/lib/systemd/", "/lib/systemd/", "/usr/lib64/systemd/", "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"} {
		if strings.HasPrefix(img, d) {
			return true
		}
	}
	return false
}

// ---- who a process runs as ----

type cred struct {
	uid, euid, fsuid uint32
	gid              uint32
	capEff           uint64
}

func creds(pid uint32) (cred, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return cred{}, err
	}
	var c cred
	seen := 0
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		switch {
		case len(f) >= 5 && f[0] == "Uid:":
			u := func(k int) uint32 { v, _ := strconv.ParseUint(f[k], 10, 32); return uint32(v) }
			c.uid, c.euid, c.fsuid = u(1), u(2), u(4)
			seen++
		case len(f) >= 2 && f[0] == "Gid:":
			v, _ := strconv.ParseUint(f[1], 10, 32)
			c.gid = uint32(v)
		case len(f) >= 2 && f[0] == "CapEff:":
			c.capEff, _ = strconv.ParseUint(f[1], 16, 64)
		}
	}
	if seen == 0 {
		return c, errors.New("unreadable status")
	}
	return c, nil
}

// SelfElevated reports whether this process has administrator (root) rights.
func SelfElevated() bool { return os.Geteuid() == 0 }

// Elevated reports whether pid runs with root's rights: as root, or with
// capabilities that count on this system. When it can't tell it says yes: ABA
// is careful with those.
//
// "Root" inside a user namespace of its own making (unshare -r) doesn't
// count: that takes no rights at all, and a stealer would only have to do it
// to be treated as an administrator's tool.
func Elevated(pid uint32) bool {
	c, err := creds(pid)
	if err != nil {
		return true
	}
	if c.euid == 0 || c.fsuid == 0 {
		return true
	}
	return c.capEff != 0 && sameUserNS(pid)
}

func sameUserNS(pid uint32) bool {
	mine, err1 := os.Readlink("/proc/self/ns/user")
	theirs, err2 := os.Readlink(fmt.Sprintf("/proc/%d/ns/user", pid))
	return err1 != nil || err2 != nil || mine == theirs
}

var (
	uidMinOnce sync.Once
	uidMin     uint32 = 1000
)

// person reports whether uid is an account people log in with, going by the
// line the system itself draws (UID_MIN in /etc/login.defs, 1000 by default).
func person(uid uint32) bool {
	uidMinOnce.Do(func() {
		b, err := os.ReadFile("/etc/login.defs")
		if err != nil {
			return
		}
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) == 2 && f[0] == "UID_MIN" {
				if v, err := strconv.ParseUint(f[1], 10, 32); err == nil && v > 0 {
					uidMin = uint32(v)
				}
			}
		}
	})
	return uid >= uidMin && uid != 65534 && uid != 65535
}

// UserSession reports whether pid is an ordinary user's program rather than
// a system service: it runs as an account people log in with.
func UserSession(pid uint32) bool {
	c, err := creds(pid)
	return err == nil && person(c.uid) && person(c.euid)
}

// UserID returns the account a process runs as, in the form ServiceAccount
// and config.UserInfo.SID use: its numeric user ID.
func UserID(pid uint32) (string, error) {
	c, err := creds(pid)
	if err != nil {
		return "", err
	}
	return strconv.FormatUint(uint64(c.uid), 10), nil
}

// ServiceProcess reports whether pid runs as root or another system
// account, not as a person. false when it can't be told.
func ServiceProcess(pid uint32) bool {
	u, err := UserID(pid)
	return err == nil && ServiceAccount(u)
}

// ServiceAccount reports whether the account with this ID is one that system
// services run as (root included), not a person.
func ServiceAccount(id string) bool {
	v, err := strconv.ParseUint(id, 10, 32)
	return err != nil || !person(uint32(v))
}

// ---- what a process is attached to (for classify's rules) ----

// TTY returns the terminal a process is controlled from (0: none).
func TTY(pid uint32) int {
	st, err := ReadStat(pid)
	if err != nil {
		return 0
	}
	return st.TTY
}

// ParentPID returns the process that started pid (0 if unknown).
func ParentPID(pid uint32) uint32 {
	st, err := ReadStat(pid)
	if err != nil {
		return 0
	}
	return st.PPID
}

// Stdin says what a process reads its input from: a path such as /dev/pts/3,
// or "pipe:[…]", "socket:[…]".
func Stdin(pid uint32) string {
	p, _ := os.Readlink(fmt.Sprintf("/proc/%d/fd/0", pid))
	return p
}

// Cwd returns the folder a process is working in.
func Cwd(pid uint32) string {
	p, _ := os.Readlink(fmt.Sprintf("/proc/%d/cwd", pid))
	return strings.TrimSuffix(p, " (deleted)")
}

// ---- forensics ----

// ForeignCode looks at the program code a process has loaded and returns the
// first file among it that sits where a program running as you could have put
// it: a library slipped into an otherwise genuine program (LD_PRELOAD, a
// library path pointed at your folders, a plug-in).
//
// Code without a file behind it is left alone: language runtimes generate
// code as they go, and that looks the same.
func ForeignCode(pid uint32) (file string, found bool) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return "", false
	}
	defer f.Close()
	var t mountTables
	here := func(rng, p string, deleted bool) string { return t.mapped(pid, rng, p, deleted) }
	return foreignIn(f, here, foreignLib)
}

// mapped is the name on this system of the file process pid has loaded at
// rng ("7f1c…-7f1d…", as /proc/<pid>/maps gives it) under the name p, in
// its own view (see HereName). Of a file deleted since, the name here of
// the folder it was in, with its own name.
func (t *mountTables) mapped(pid uint32, rng, p string, deleted bool) string {
	lo, hi, ok := strings.Cut(rng, "-")
	a, err1 := strconv.ParseUint(lo, 16, 64)
	b, err2 := strconv.ParseUint(hi, 16, 64)
	if !ok || err1 != nil || err2 != nil {
		return p
	}
	// The very file it has loaded (map_files: root only), whatever its name.
	var running unix.Stat_t
	statOK := unix.Stat(fmt.Sprintf("/proc/%d/map_files/%x-%x", pid, a, b), &running) == nil
	if deleted {
		return deletedLib(pid, p, statOK && keepDeletedName(p, &running, t.sameView(pid), true, false))
	}
	if !statOK {
		return p
	}
	return t.here(pid, p, &running)
}

// deletedLib is the name to judge a library by that process pid loaded as
// p and that was deleted since (see foreignLib: the folder it was in
// vouches for it): p when the loaded file earns it (keep, see
// keepDeletedName); otherwise its own view's name, which counts as
// foreign code.
func deletedLib(pid uint32, p string, keep bool) string {
	if keep {
		return p
	}
	return fmt.Sprintf("/proc/%d/root%s", pid, p)
}

// sameView, read once for every file of a process looked at.
func (t *mountTables) sameView(pid uint32) bool {
	if !t.viewRead {
		t.same, t.viewRead = sameView(pid), true
	}
	return t.same
}

// foreignIn is ForeignCode on a process's maps (r); here names a loaded
// file on this system (see mapped), foreign judges it (foreignLib).
func foreignIn(r io.Reader, here func(rng, p string, deleted bool) string, foreign func(p string, deleted bool) bool) (file string, found bool) {
	seen := map[string]bool{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		// 7f1c…-7f1c… r-xp 00000000 08:02 1234  /usr/lib/x86_64-linux-gnu/libc.so.6
		line := sc.Text()
		f := strings.Fields(line)
		if len(f) < 6 || !strings.Contains(f[1], "x") {
			continue
		}
		p := line[strings.Index(line, f[5]):]
		deleted := strings.HasSuffix(p, " (deleted)")
		p = strings.TrimSuffix(p, " (deleted)")
		if !strings.HasPrefix(p, "/") || seen[p] {
			continue
		}
		seen[p] = true
		if fromMemory(p) {
			continue
		}
		if p = here(f[0], p, deleted); foreign(p, deleted) {
			return p, true
		}
	}
	return "", false
}

// fromMemory: p, a name in a process's maps, is no file on a disk.
func fromMemory(p string) bool {
	return strings.HasPrefix(p, "/memfd:") || strings.HasPrefix(p, "/dev/") || strings.HasPrefix(p, "/SYSV") ||
		strings.HasPrefix(p, "/proc/") || strings.HasPrefix(p, "/anon_hugepage") || strings.HasPrefix(p, "/[")
}

// MemoryCode names the first code a process has loaded from a file kept only
// in memory (memfd_create, /dev/shm), which ForeignCode leaves alone. A
// library can be loaded from one like from any file (LD_PRELOAD=/proc/…/fd/N).
// ok: its maps could be read. Code with no name at all isn't reported:
// libraries that compile as they go (PCRE2) make it.
func MemoryCode(pid uint32) (name string, ok bool) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return "", false
	}
	defer f.Close()
	return memoryIn(f)
}

// memoryIn is MemoryCode on a process's maps (r).
func memoryIn(r io.Reader) (name string, ok bool) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		ok = true // (a process that has ended has empty maps)
		line := sc.Text()
		f := strings.Fields(line)
		if len(f) < 6 || !strings.Contains(f[1], "x") {
			continue
		}
		if p := line[strings.Index(line, f[5]):]; fromMemory(p) {
			return p, true
		}
	}
	return "", ok && sc.Err() == nil
}

// foreignLib says whether the loaded library p (deleted: gone from its
// folder since it was loaded) could have been put there by something running
// as you. A system update deletes the old version of every library it
// replaces (libpng16.so.16.58.0 gives way to …16.59.0), and the programs
// already running keep the old one until they restart: the file is gone, so
// the folder it was in is what vouches for it. Only root can add or remove
// files in a root-only folder; a library loaded from your folders and then
// deleted stays foreign.
func foreignLib(p string, deleted bool) bool {
	if strings.HasPrefix(p, "/proc/") {
		return true // (a deleted file of a view of its own: see deletedLib)
	}
	if ok, _ := provenance.RootOnly(p); ok {
		return false
	}
	if deleted {
		if _, err := os.Lstat(p); os.IsNotExist(err) {
			ok, _ := provenance.RootOnly(filepath.Dir(p))
			return !ok
		}
	}
	return true
}

// InjectedCode looks inside a running process for code nobody vouches for
// (see ForeignCode) and describes what it found.
func InjectedCode(pid uint32) (detail string, found bool) {
	// A process in a container sees its own files under the same names: its
	// libraries can't be judged by this system's folders.
	if img, err := ImagePath(pid); err != nil || strings.HasPrefix(img, "/proc/") {
		return "", false
	}
	if p, ok := ForeignCode(pid); ok {
		return "it's running code from " + p + ", a file anything running as you could have put there (a library loaded into it)", true
	}
	return "", false
}

// SideLoaded looks for a library that nobody vouches for, loaded by pid from
// its own program's folder. On Linux InjectedCode covers that, wherever the
// library is.
func SideLoaded(pid uint32, image string, signed func(path string) bool) (lib string, found bool) {
	return "", false
}

// WorkingDir is the folder a process runs in.
func WorkingDir(pid uint32) string { return Cwd(pid) }

// Siblings: only Windows has the loaders that hollow out programs and exit
// (see siblingsIn); elsewhere there is nothing to add.
func Siblings(pid uint32, within time.Duration) []Ancestor { return nil }

// CodePutIn looks inside a running app for code put into it from outside:
// a library loaded from a place anything running as you could have put it
// (see foreignLib), other than the app's own folder (an app installed in
// your folders brings its own libraries). The same judgement as
// InjectedCode, deleted libraries included.
func CodePutIn(pid uint32, image string) (detail string, found bool) {
	if image == "" || strings.HasPrefix(image, "/proc/") {
		return "", false
	}
	f, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return "", false
	}
	defer f.Close()
	var t mountTables
	here := func(rng, p string, deleted bool) string { return t.mapped(pid, rng, p, deleted) }
	if p, ok := foreignIn(f, here, func(p string, deleted bool) bool {
		return foreignLib(p, deleted) && !inAppFolder(p, image)
	}); ok {
		return "it's running code from " + p + ", loaded into it from outside its own folder", true
	}
	return "", false
}

// inAppFolder: p is in the folder of the app's program image, or below it.
func inAppFolder(p, image string) bool {
	dir := filepath.Dir(image)
	return dir != "/" && dir != "." && strings.HasPrefix(p, dir+"/")
}
