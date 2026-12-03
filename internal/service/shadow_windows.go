package service

import (
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/evtlog"
)

// unshadow turns an audited open of a file's copy in a shadow copy into one
// of the file itself, when the file is a bait or in one of the flight
// recorder's folders (see shadow.go). It returns the copy's name ("" if the
// event wasn't one).
func (s *server) unshadow(oa *evtlog.ObjectAccess) string {
	live, ok := fromShadow(oa.ObjectName, func(p string) bool {
		if _, bait := s.eng.IsBait(p); bait {
			return true
		}
		s.mu.Lock()
		_, rec := s.recDirs[strings.ToLower(filepath.Dir(p))]
		s.mu.Unlock()
		return rec
	})
	if !ok {
		return ""
	}
	shadow := oa.ObjectName
	oa.ObjectName = live
	return shadow
}
