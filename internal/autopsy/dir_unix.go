//go:build !windows

package autopsy

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// openStagingDir opens a folder the search for staged files starts from,
// to list it: a folder only (never a pipe made to look like one, whose open
// would wait for a writer for ever), wherever links in its path lead (the
// starting folders are the system's: /tmp is a link on a Mac).
func openStagingDir(p string) (*os.File, error) {
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	return dirFile(p, fd, err)
}

// openSubdir opens the folder name in dir, to list it: through dir (nothing
// on the way swapped since), a folder only, and not a link (the caught
// program's names lead nowhere else).
func openSubdir(dir *os.File, name string) (*os.File, error) {
	p := filepath.Join(dir.Name(), name)
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	return dirFile(p, fd, err)
}

func dirFile(p string, fd int, err error) (*os.File, error) {
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: p, Err: err}
	}
	unix.SetNonblock(fd, false) // (a plain file to Go)
	return os.NewFile(uintptr(fd), p), nil
}
