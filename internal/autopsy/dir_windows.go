package autopsy

import (
	"os"

	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
)

// openStagingDir opens a folder the search for staged files starts from,
// to list it: the safe way (safefile.OpenDir: a local drive, no link,
// never waiting on an oplock the caught program holds on it).
func openStagingDir(p string) (*os.File, error) { return safefile.OpenDir(p) }

// openSubdir opens the folder name in dir, to list it, the same way,
// through dir's handle.
func openSubdir(dir *os.File, name string) (*os.File, error) { return safefile.OpenDirAt(dir, name) }
