package engine

import (
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

var (
	procMemoryCode  = procinfo.MemoryCode
	procForeignCode = procinfo.ForeignCode
)

// keyringTampered says why the password store's own daemon, the reader oa,
// may be running code that isn't its own, "" when nothing says so: a library
// loaded from memory or from a folder of yours, or one named for it to load at
// its start. What can't be read counts too: no pass then, only the usual
// judgement.
//
// (The maps are what counts. Code already in the daemon can clear its
// environment.)
func (e *Engine) keyringTampered(cls *classify.Classifier, oa *detect.Access) string {
	if oa.Exited {
		return "it has ended, so what it had loaded isn't known"
	}
	code, ok := procMemoryCode(oa.PID)
	if !ok {
		return "what it has loaded can't be read"
	}
	if code != "" {
		return "it runs code loaded from memory (" + code + ")"
	}
	// (The verdict looked for this too, but may go by what it saw up to three
	// seconds ago: traceKept.)
	if lib, found := procForeignCode(oa.PID); found {
		return "it runs code from " + lib
	}
	if cls.Environ == nil {
		return "its environment can't be read"
	}
	env := cls.Environ(oa.PID)
	if env == nil {
		return "its environment can't be read"
	}
	for _, kv := range env {
		if k, v, _ := strings.Cut(kv, "="); v != "" && (k == "LD_PRELOAD" || k == "LD_AUDIT") {
			return "it was started with " + k
		}
	}
	return ""
}
