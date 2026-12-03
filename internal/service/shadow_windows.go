package service

import (
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/evtlog"
)

// unshadowRecorded turns an audited open of a file's copy in a shadow copy
// into one of the file itself, when the file is in one of the flight
// recorder's folders (see shadow.go), for recordAudit. It runs where the
// event is heard: the recorder's folders are read under s.mu. A bait's copy
// is left as it is here: see unshadowBait.
func (s *server) unshadowRecorded(oa *evtlog.ObjectAccess) {
	live, ok := fromShadow(oa.ObjectName, func(p string) bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		_, rec := s.recDirs[strings.ToLower(filepath.Dir(p))]
		return rec
	})
	if ok {
		oa.ObjectName = live
	}
}

// unshadowBait turns an access to a bait's copy in a shadow copy into one of
// the bait itself, noting the copy's name in a.Shadow. It runs on the main
// loop (see admitAudited): whether a path is a bait is asked there, against
// the list as it is now, never one from before a reload.
func (s *server) unshadowBait(a *detect.Access) bool {
	live, ok := fromShadow(a.Path, func(p string) bool {
		_, bait := s.eng.IsBait(p)
		return bait
	})
	if !ok {
		return false
	}
	a.Shadow, a.Path = a.Path, live
	return true
}
