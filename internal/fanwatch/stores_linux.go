package fanwatch

// Watching the real stores for the flight recorder (package recorder).
//
// Unlike a bait, a real store's files are replaced all the time: a browser
// writes "Local State" to a new file and renames it over the old one,
// LevelDB folders make and delete files constantly. A mark on a file goes
// with that file. So the marks are on the folders the files are in, asking
// for opens of anything in them (FAN_EVENT_ON_CHILD): whatever file has the
// name now is covered. Only opens are asked for, never reads (a browser
// reads its databases thousands of times a minute), and nothing is held:
// these are notifications, in a group of their own, and the opener never
// waits.
//
// The kernel hands over a descriptor of each file opened; its name, and the
// opener's PID, are what's reported. The files themselves are marked too, so
// that one opened through a second name it was given elsewhere (a hard link)
// is still reported, under its own path. Marks are on the file and the
// folder themselves, not their names: a file or folder renamed or moved
// first and read after is still reported, under the name it was watched by
// (a file the last sync didn't see, in a watched folder that was renamed,
// by the folder's identity). A file of a store's made anew under its name
// (a browser renames a new Login Data over the old) is marked the first
// moment it appears (the folder's own create / moved-in event, from a second
// group that reports names: FAN_REPORT_DFID_NAME, Linux 5.9), so a link made
// to it right after, and read only through the link, is heard; and again the
// first time it's seen opened. The old file and a renamed folder count as
// the store's for a day.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// StoreOpen is one open of a file in a watched folder.
type StoreOpen struct {
	Path string
	// Alias is the name it was opened by when that isn't Path (a hard
	// link, the file or its folder renamed since).
	Alias string
	// Dev and Ino are the file opened, whatever its name (0: not known).
	Dev, Ino uint64
	PID      uint32 // 0 if the kernel couldn't name the opener (another PID namespace)
	At       time.Time
}

// Stores watches the folders of the real stores.
type Stores struct {
	// OnOpen is called for every open by another process, on the reading
	// goroutine: it must be quick.
	OnOpen func(StoreOpen)
	// OnLost is told when the kernel dropped events.
	OnLost func(at time.Time)
	Logf   func(format string, args ...any)

	group
	// names: the group that hears files made in or moved into the watched
	// folders (-1 when the kernel can't: before Linux 5.9); byHandle: each
	// watched folder's file handle (as handleKey) -> its path.
	byHandle map[string]string

	dirs   map[string]bool
	files  map[fileID]string // marked file -> its path when marked
	byPath map[string]fileID
	// real: each watched folder's own path (symbolic links followed: /home
	// is a link to /var/home on Fedora's atomic desktops) -> its path as
	// given. The kernel names an open by the former; the stores are kept
	// by the latter.
	real map[string]string
	// former: files and folders that were a store's (replaced, renamed
	// away), and until when they count as theirs; dirIDs: each watched
	// folder's identity -> its path.
	former map[fileID]formerFile
	dirIDs map[fileID]string
}

// formerFile is a file or folder that was path's.
type formerFile struct {
	path  string
	until time.Time
}

// formerFor is how long a file or folder that stopped being a store's
// counts as one.
const formerFor = 24 * time.Hour

const storeMask = unix.FAN_OPEN | unix.FAN_EVENT_ON_CHILD

// nameMask: a file made in a watched folder, or moved (renamed) into it.
const nameMask = unix.FAN_CREATE | unix.FAN_MOVED_TO

// NewStores opens the fanotify group for the real stores. It needs root.
func NewStores() (*Stores, error) {
	fd, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK|unix.FAN_UNLIMITED_QUEUE|unix.FAN_UNLIMITED_MARKS,
		unix.O_RDONLY|unix.O_CLOEXEC|unix.O_LARGEFILE|unix.O_NOATIME)
	if err != nil {
		return nil, fmt.Errorf("fanotify: %w", err)
	}
	s := &Stores{dirs: map[string]bool{}, files: map[fileID]string{}, byPath: map[string]fileID{},
		former: map[fileID]formerFile{}, dirIDs: map[fileID]string{}, byHandle: map[string]string{}}
	if err := s.group.init(fd); err != nil {
		return nil, err
	}
	// (without it, a store file made anew is marked when it's first opened
	// by name, or at the next sync)
	if n, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK|unix.FAN_UNLIMITED_QUEUE|unix.FAN_UNLIMITED_MARKS|unix.FAN_REPORT_DFID_NAME,
		unix.O_RDONLY|unix.O_CLOEXEC); err == nil {
		s.names = n
	}
	return s, nil
}

// Sync makes dirs the watched folders and files the marked files. It
// returns, per folder, why it couldn't be watched.
func (s *Stores) Sync(dirs, files []string) map[string]error {
	failed := map[string]error{}
	want := map[string]bool{}
	for _, d := range dirs {
		want[d] = true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		for _, d := range dirs {
			failed[d] = errors.New("the watcher is closed")
		}
		return failed
	}
	for d := range s.dirs {
		if !want[d] {
			unix.FanotifyMark(s.fd, unix.FAN_MARK_REMOVE|unix.FAN_MARK_ONLYDIR, storeMask, unix.AT_FDCWD, d)
			if s.names >= 0 {
				unix.FanotifyMark(s.names, unix.FAN_MARK_REMOVE|unix.FAN_MARK_ONLYDIR, nameMask, unix.AT_FDCWD, d)
			}
			delete(s.dirs, d)
		}
	}
	now := time.Now()
	for id, p := range s.dirIDs {
		s.retire(id, p, now)
	}
	s.real, s.dirIDs, s.byHandle = map[string]string{}, map[fileID]string{}, map[string]string{}
	for _, d := range dirs {
		if r, err := filepath.EvalSymlinks(d); err == nil && r != d {
			s.real[r] = d
		}
		if id, _, ok := idOf(unix.AT_FDCWD, d); ok {
			s.dirIDs[id] = d
			delete(s.former, id)
		}
		// Marked again every time: a folder deleted and made again under the
		// same name is a new folder, without the mark.
		if err := unix.FanotifyMark(s.fd, unix.FAN_MARK_ADD|unix.FAN_MARK_ONLYDIR, storeMask, unix.AT_FDCWD, d); err != nil {
			failed[d] = err
			delete(s.dirs, d)
			continue
		}
		s.dirs[d] = true
		if s.names >= 0 && unix.FanotifyMark(s.names, unix.FAN_MARK_ADD|unix.FAN_MARK_ONLYDIR, nameMask, unix.AT_FDCWD, d) == nil {
			if h, err := dirHandle(d); err == nil {
				s.byHandle[h] = d
			}
		}
	}
	keep := map[string]bool{}
	for _, f := range files {
		keep[f] = true
		fd, id, err := identify(f)
		if err != nil {
			continue
		}
		s.mark(fd, f, id, now)
		unix.Close(fd)
	}
	for p, id := range s.byPath {
		if !keep[p] {
			delete(s.byPath, p)
			delete(s.files, id)
			s.retire(id, p, now)
		}
	}
	for id, f := range s.former {
		if now.After(f.until) {
			delete(s.former, id)
		}
	}
	return failed
}

// mark marks the file open as fd (id) as the store file path; the file
// that was path before counts as path's for formerFor. (s.mu held.)
func (s *Stores) mark(fd int, path string, id fileID, now time.Time) bool {
	if unix.FanotifyMark(s.fd, unix.FAN_MARK_ADD, unix.FAN_OPEN, unix.AT_FDCWD, "/proc/self/fd/"+strconv.Itoa(fd)) != nil {
		return false
	}
	if old, ok := s.byPath[path]; ok && old != id {
		delete(s.files, old)
		s.retire(old, path, now)
	}
	s.files[id], s.byPath[path] = path, id
	delete(s.former, id)
	return true
}

// retire: the file or folder id was path's until now. (s.mu held.)
func (s *Stores) retire(id fileID, path string, now time.Time) {
	if len(s.former) < 4096 {
		s.former[id] = formerFile{path: path, until: now.Add(formerFor)}
	}
}

func (s *Stores) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

// Run reads events until Close.
func (s *Stores) Run() {
	if !s.begin() {
		return
	}
	defer s.end()
	self := int32(os.Getpid())
	buf, nbuf := make([]byte, 256*metaLen), make([]byte, 64<<10)
	fds := []unix.PollFd{{Fd: int32(s.fd), Events: unix.POLLIN}, {Fd: int32(s.wake[0]), Events: unix.POLLIN}}
	if s.names >= 0 {
		fds = append(fds, unix.PollFd{Fd: int32(s.names), Events: unix.POLLIN})
	}
	for {
		if _, err := unix.Poll(fds, -1); err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			s.logf("fanotify (stores): poll: %v", err)
			return
		}
		if fds[1].Revents != 0 {
			return
		}
		// (names first: a file moved in and opened at once is marked before
		// its open is looked at)
		if len(fds) > 2 && fds[2].Revents != 0 {
			s.readNames(nbuf)
		}
		if fds[0].Revents == 0 {
			continue
		}
		n, err := unix.Read(s.fd, buf)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			s.logf("fanotify (stores): read: %v", err)
			return
		}
		now := time.Now()
		ne := binary.NativeEndian
		for off := 0; off+metaLen <= n; {
			evLen := int(ne.Uint32(buf[off:]))
			if evLen < metaLen || off+evLen > n {
				break
			}
			mask := ne.Uint64(buf[off+8:])
			fd := int32(ne.Uint32(buf[off+16:]))
			pid := int32(ne.Uint32(buf[off+20:]))
			off += evLen
			if mask&unix.FAN_Q_OVERFLOW != 0 && s.OnLost != nil {
				s.OnLost(now)
			}
			if fd < 0 {
				continue
			}
			if pid != self && s.OnOpen != nil {
				if p, alias, id := s.pathOf(int(fd)); p != "" {
					op := StoreOpen{Path: p, Alias: alias, Dev: id.dev, Ino: id.ino, At: now}
					if pid > 0 {
						op.PID = uint32(pid)
					}
					s.OnOpen(op)
				}
			}
			unix.Close(int(fd))
		}
	}
}

// readNames reads what the names group has: each file made in or moved into
// a watched folder under a store file's name is marked at once.
func (s *Stores) readNames(buf []byte) {
	n, err := unix.Read(s.names, buf)
	if err != nil {
		return
	}
	ne := binary.NativeEndian
	now := time.Now()
	for off := 0; off+metaLen <= n; {
		evLen := int(ne.Uint32(buf[off:]))
		if evLen < metaLen || off+evLen > n {
			break
		}
		mask := ne.Uint64(buf[off+8:])
		ev := buf[off : off+evLen]
		off += evLen
		if mask&unix.FAN_Q_OVERFLOW != 0 || mask&unix.FAN_ONDIR != 0 {
			continue
		}
		h, name, ok := dfidName(ev[metaLen:])
		if !ok {
			continue
		}
		s.mu.Lock()
		if d := s.byHandle[h]; d != "" {
			s.markNew(filepath.Join(d, name), now)
		}
		s.mu.Unlock()
	}
}

// markNew marks the file now at path when path is a store file's name and
// the file there is a new one of the person's. (s.mu held.)
func (s *Stores) markNew(path string, now time.Time) bool {
	was, known := s.byPath[path]
	if !known {
		return false
	}
	fd, id, err := identify(path) // (the person's ordinary file, or nothing)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	return id != was && s.mark(fd, path, id, now)
}

// pathOf is the path of the file an event's descriptor is open on: the name
// it was opened by, or, when that isn't one of the marked files' (a second
// name made elsewhere, renamed since), the marked file's own; a file in a
// watched folder that was renamed, under the folder's watched name. An open
// of a store file's own name that is another file than the marked one (made
// anew) marks the new one. id is which file it is (zero: not known).
func (s *Stores) pathOf(fd int) (path, alias string, id fileID) {
	id, _, idOK := idOf(fd, "") // (the descriptor the kernel gave: no open, no path walk)
	path, opened := s.pathAs(fd, id, idOK)
	if path != opened {
		alias = opened
	}
	return path, alias, id
}

// pathAs is pathOf for the file id (idOK: known), and the name the descriptor
// was opened by.
func (s *Stores) pathAs(fd int, id fileID, idOK bool) (string, string) {
	p, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
	if err != nil {
		return "", ""
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if was, known := s.byPath[p]; known {
		if idOK && id != was && s.theirs(fd, p) {
			s.mark(fd, p, id, now)
		}
		return p, p
	}
	if idOK {
		if own := s.files[id]; own != "" {
			return own, p
		}
		if f, ok := s.former[id]; ok && now.Before(f.until) {
			return f.path, p
		}
	}
	d := filepath.Dir(p)
	if !s.dirs[d] && s.real[d] == "" {
		// Not in a watched folder by name: a watched folder renamed (its
		// mark went with it), or reached by another name.
		if did, _, ok := idOf(unix.AT_FDCWD, d); ok {
			if w := s.dirIDs[did]; w != "" {
				return filepath.Join(w, filepath.Base(p)), p
			}
			if f, ok := s.former[did]; ok && now.Before(f.until) {
				return filepath.Join(f.path, filepath.Base(p)), p
			}
		}
	}
	// (a file made since the last sync, in a folder reached through a link)
	r := respell(p, s.real) // (the same name, through the folder link it was watched by: not another name)
	return r, r
}

// theirs says whether the file open as fd is the person's whose folder
// path is in (as identify asks of a file it marks).
func (s *Stores) theirs(fd int, path string) bool {
	var st unix.Stat_t
	return unix.Fstat(fd, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFREG && st.Uid == homeOwner(path)
}

// respell is p named through the folder it was watched as (real: see
// Stores.real), or p.
func respell(p string, real map[string]string) string {
	if g, ok := real[filepath.Dir(p)]; ok {
		return filepath.Join(g, filepath.Base(p))
	}
	return p
}
