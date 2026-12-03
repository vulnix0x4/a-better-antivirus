//go:build !windows

package classify

import "github.com/vulnix0x4/a-better-antivirus/internal/procinfo"

// The ways around the administrator prompt are Windows' (see
// elevation_windows.go). macOS and Linux ask for a password, which no
// program can skip; nothing is judged for it here.

// ElevatedByTrick: never, here.
func (c *Classifier) ElevatedByTrick(pid uint32, image string) (Trick, bool) { return Trick{}, false }

// TaskCreator: Windows' scheduled tasks only.
func (c *Classifier) TaskCreator(chain []procinfo.Ancestor) (string, bool) { return "", false }

func (c *Classifier) byTrick(image string, pid uint32, sigNote string) (Verdict, bool) {
	return Verdict{}, false
}

func (c *Classifier) byTask(image, name string, pid uint32, sigNote string) (Verdict, bool) {
	return Verdict{}, false
}
