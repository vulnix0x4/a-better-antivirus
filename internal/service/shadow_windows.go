package service

import (
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/evtlog"
	"github.com/vulnix0x4/a-better-antivirus/internal/undo"
)

// shadowDisks is which disk each shadow copy was taken of (see
// undo.ShadowDrives), asked again when a copy isn't in it, at most every
// shadowAsk.
var shadowDisks struct {
	mu     sync.Mutex
	drives map[string]string
	at     time.Time
}

const shadowAsk = 10 * time.Second

func shadowDrives(p string) map[string]string {
	dev, _, ok := shadowRest(p)
	if !ok {
		return nil
	}
	shadowDisks.mu.Lock()
	defer shadowDisks.mu.Unlock()
	if _, known := shadowDisks.drives[strings.ToLower(dev)]; !known && time.Since(shadowDisks.at) >= shadowAsk {
		if d, err := undo.ShadowDrives(); err == nil {
			shadowDisks.drives = d
		}
		shadowDisks.at = time.Now()
	}
	return shadowDisks.drives
}

// unshadow turns an audited open of a file's copy in a shadow copy into one
// of the file itself, on the disk the copy was taken of (see shadow.go), and
// returns the copy's name ("" if the event wasn't one, or the disk isn't
// known). Whether that's a bait is asked on the main loop (admitAudited),
// as for any other open. When Windows doesn't say which disk the copy is of,
// only the recorder's folders are matched here (read under s.mu), and a
// bait's copy is left to unshadowBait.
func (s *server) unshadow(oa *evtlog.ObjectAccess) string {
	if live, ok := onDrive(oa.ObjectName, shadowDrives(oa.ObjectName)); ok {
		shadow := oa.ObjectName
		oa.ObjectName = live
		return shadow
	}
	live, ok := fromShadow(oa.ObjectName, func(p string) bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		_, rec := s.recDirs[strings.ToLower(filepath.Dir(p))]
		return rec
	})
	if ok {
		oa.ObjectName = live
	}
	return ""
}

// unshadowBait turns an access to a bait's copy in a shadow copy, of a disk
// Windows didn't say (see unshadow), into one of the bait itself, noting the
// copy's name in a.Shadow. It runs on the main loop (see admitAudited):
// whether a path is a bait is asked there, against the list as it is now,
// never one from before a reload.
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
