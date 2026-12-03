//go:build !windows

package baits

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// ErrRedirect is what a link on the way to a bait gets (on Windows: see
// guard_windows.go; here the work is done with the person's own rights
// instead, see asOwner, so a link leads nowhere they couldn't go).
var ErrRedirect = errors.New("leads somewhere else (a link)")

// bfs does the file work for baits. Here it's the plain file calls: asOwner
// runs them with the rights of whoever controls the folder.
type bfs struct{ userID string }

func newFS(u config.UserInfo) *bfs { return &bfs{userID: u.SID} }

func (*bfs) mkdirAll(dir string) (string, error) {
	top := topMissingDir(dir)
	return top, os.MkdirAll(dir, 0o755)
}

func (*bfs) exists(p string) (bool, error) {
	_, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func (*bfs) readOwn(p string, max int64) ([]byte, int64, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, 0, err
	}
	if !fi.Mode().IsRegular() {
		return nil, 0, &os.PathError{Op: "read", Path: p, Err: ErrRedirect}
	}
	if fi.Size() > max {
		return nil, fi.Size(), nil
	}
	file, err := paths.OpenRegular(p)
	if err != nil {
		return nil, 0, err
	}
	defer file.Close()
	b, err := io.ReadAll(io.LimitReader(file, max+1))
	if err != nil {
		return nil, 0, err
	}
	if int64(len(b)) > max {
		return nil, int64(len(b)), nil
	}
	return b, int64(len(b)), nil
}

func (*bfs) writeNew(p string, data []byte) error {
	file, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if e := file.Close(); err == nil {
		err = e
	}
	return err
}

func (*bfs) rewrite(p string, data []byte) error { return os.WriteFile(p, data, 0o644) }
func (*bfs) remove(p string) error               { return os.Remove(p) }
func (*bfs) removeDir(p string) bool             { return os.Remove(p) == nil }
func (*bfs) plainDir(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.IsDir()
}
func (*bfs) setTimes(p string, c, a, w time.Time) { setTimes(p, c, a, w) }
func (f *bfs) ownedBy(p string)                   { ownedBy(p, f.userID) }
func (f *bfs) ownedNew(p string)                  { ownedBy(p, f.userID) } // (see Windows' writeNew)
func (*bfs) indexedLikeFolder(p string)           { indexedLikeFolder(p) }
func (*bfs) setTripwire(p string) error           { return SetTripwire(p) }
func (*bfs) clearTripwire(p string) error         { return ClearTripwire(p) }

// CustomPath checks file p (a full path) before it's made a bait. As on
// Windows: it has to be in your own home folder, reached from there without
// links, not a folder, and if it's there already, an ordinary file of yours
// with no other name (a hard link). The planting itself is done with your
// own rights (see asOwner), so a link put on the way later leads nowhere you
// couldn't go anyway; this keeps a bait from being somewhere else's file to
// begin with.
func CustomPath(p string, u config.UserInfo) (string, error) {
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("%s isn't a full path", p)
	}
	p = filepath.Clean(p)
	home := filepath.Clean(u.Profile)
	if u.Profile == "" || home == "/" {
		return "", errors.New("ABA doesn't know your home folder")
	}
	rel, err := filepath.Rel(home, p)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", fmt.Errorf("it isn't in your home folder (%s)", home)
	}
	cur := home
	parts := strings.Split(rel, "/")
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			return p, nil // made when it's planted (as you, see asOwner)
		}
		if err != nil {
			return "", err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%s %w: use the place it leads to, if that's yours", cur, ErrRedirect)
		}
		last := i == len(parts)-1
		switch {
		case !last && !fi.IsDir():
			return "", fmt.Errorf("%s isn't a folder", cur)
		case last && fi.IsDir():
			return "", fmt.Errorf("%s is a folder: a bait is a file", cur)
		case last && !fi.Mode().IsRegular():
			return "", fmt.Errorf("%s isn't an ordinary file", cur)
		}
		if last {
			st, ok := fi.Sys().(*syscall.Stat_t)
			if !ok {
				return "", fmt.Errorf("%s: can't tell whose it is", cur)
			}
			if u.SID != "" && strconv.FormatUint(uint64(st.Uid), 10) != u.SID {
				return "", fmt.Errorf("%s %w (it belongs to user %d)", cur, ErrNotYours, st.Uid)
			}
			if uint64(st.Nlink) > 1 {
				return "", fmt.Errorf("%s %w (it has another name: a hard link): ABA won't use it", cur, ErrRedirect)
			}
		}
	}
	return p, nil
}

// busy: a delete that failed with err may work in a moment.
func busy(err error) bool { return !errors.Is(err, ErrRedirect) }

// WriteNewFile makes file p with data, never over something that's there
// already (os.ErrExist), with the person's own rights, never root's (see
// asPerson): ABA runs as root, the folder is theirs, so a link on the way
// leads nowhere they couldn't write anyway, and the file is theirs.
// (Windows: see guard_windows.go.)
func WriteNewFile(u config.UserInfo, p string, data []byte) error {
	var err error
	if e := asPerson(u, p, func() { err = newFS(u).writeNew(p, data) }); e != nil {
		return e
	}
	return err
}

// RemoveFile deletes file p, with the same rights.
func RemoveFile(u config.UserInfo, p string) error {
	var err error
	if e := asPerson(u, p, func() { err = os.Remove(p) }); e != nil {
		return e
	}
	return err
}

// Downloads is u's Downloads folder.
func Downloads(u config.UserInfo) string {
	if u.Downloads != "" {
		return u.Downloads
	}
	if u.Profile != "" {
		return filepath.Join(u.Profile, "Downloads")
	}
	return ""
}

// asPerson runs fn, which makes or removes files for the person u (their
// baits, an export into their Downloads), with u's own file rights, never
// root's. asOwner goes by who controls the place, which is root for a place
// that's all root's: a folder setting of theirs pointing at /etc/cron.d would
// then have root write there. Without a known person (tests), it's whoever
// controls the place, and still never root.
func asPerson(u config.UserInfo, path string, fn func()) error {
	if os.Geteuid() != 0 {
		fn()
		return nil
	}
	uid, gid := personIDs(u, path)
	if uid == 0 {
		return fmt.Errorf("%s: ABA won't make or remove files there with root's rights (it isn't in a folder of yours)", path)
	}
	return asIDs(uid, gid, path, fn)
}

// personIDs is the user and group the person's files are made with.
func personIDs(u config.UserInfo, path string) (uid, gid uint32) {
	n, err := strconv.ParseUint(u.SID, 10, 32)
	if err != nil || n == 0 {
		return controller(path)
	}
	uid, gid = uint32(n), uint32(n)
	if usr, err := user.LookupId(u.SID); err == nil {
		if g, err := strconv.ParseUint(usr.Gid, 10, 32); err == nil {
			gid = uint32(g)
		}
	} else if cu, cg := controller(path); cu == uid {
		gid = cg
	}
	return uid, gid
}

// OpenUserFile opens the ordinary file at p in someone's folders, to read
// it: with the rights of whoever controls the place (see asOwner), never a
// device or a pipe (see paths.OpenRegular), wherever links lead. ABA runs as
// root, and the names in your folders are yours to point anywhere.
func OpenUserFile(p string) (*os.File, error) {
	var f *os.File
	var err error
	if e := asOwner(p, func() { f, err = paths.OpenRegular(p) }); e != nil {
		return nil, e
	}
	return f, err
}

// OpenCaughtFile opens a file a caught program chose, to read it (see
// guard_windows.go): as OpenUserFile here.
func OpenCaughtFile(p string) (*os.File, error) { return OpenUserFile(p) }

// ReadUserFile reads at most max bytes of the file at p (see OpenUserFile).
func ReadUserFile(p string, max int64) ([]byte, error) {
	f, err := OpenUserFile(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max))
}
