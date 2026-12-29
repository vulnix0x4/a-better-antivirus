package service

// "Protect my real data" in the service: the flight recorder's watch on the
// real stores (recorder.go, service_<os>.go) passes each open on to the
// engine as well, while the switch is on (see engine's realread.go and
// docs/real-data-guard.md). With it off, nothing here does anything: the
// watches and what's noted are the recorder's, exactly as before.

import (
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/engine"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/recorder"
)

// noteStore notes an open of a real store's file (recorder.Note), and
// passes it on to the real-data guard.
func (s *server) noteStore(op recorder.Open) {
	st, ok := s.rec.Match(op.Path)
	if !ok {
		return
	}
	s.rec.NoteStore(st.ID, op)
	s.realRead(st, op)
}

// realRead hands a read of st's file to the engine when the switch is on.
// It runs on the watcher's own goroutine, for every open: one atomic load
// when the switch is off; when on, a look-up that lets every open but a
// process's first of each store go at once (the browser at work on its
// own files). The judging runs on a goroutine of its own.
func (s *server) realRead(st baits.Store, op recorder.Open) { s.realReadVia(st, op, realFeed) }

// realReadVia is realRead for a read heard through via (the system's watch,
// realFeed, or the fast watch on Windows, viaFast): said in the guard's
// lines, and counted for the cross-check of the two on Windows.
func (s *server) realReadVia(st baits.Store, op recorder.Open, via string) {
	heard := time.Now() // (the watcher calls this as the system's report comes in)
	// (Developer keys too: only a burst of them is acted on, see the
	// engine's devkeys.go.)
	dev := engine.DevKind(st)
	if s.eng == nil || op.PID == 0 || (!engine.Guarded(st) && dev == "") {
		return
	}
	// On for everything with the switch; for a program from a folder you
	// marked untrusted, always (see untrusted.go).
	if !s.eng.RealGuardOn() {
		return
	}
	fast := s.fast.on()
	if fast && via != viaFast {
		s.fast.logHeard(op.PID, st.ID)
	}
	// (A wallet add-on's files in a browser's profile: the wallet's, named
	// as such, and judged apart from the browser's own files.)
	real, first := engine.RealStoreOf(st, op.Path)
	if dev == "npm" {
		first = engine.NpmrcFirst(first, op.Dev, op.Ino)
	}
	if !s.eng.RealFirst(op.PID, first) {
		return // (heard already: by the other watch, or an earlier open)
	}
	if fast {
		if via == viaFast {
			s.fast.firstFast.Add(1)
			s.fast.heardFirst(op.PID, st.ID, op.Image, op.Path, op.At)
		} else {
			// The fast watch missed this one, or was behind: the Security
			// log told the guard first (said, so a gap shows).
			s.fast.firstLog.Add(1)
			s.log.Printf("fast real-data watch: %s (pid %d) read %s at %s and the Security log told the guard first", op.Image, op.PID, op.Path, op.At.Local().Format("15:04:05.000"))
		}
	}
	oa := realAccess(real, first, dev, op, heard, via)
	go s.safe("real data guard", func() {
		if u, err := procinfo.UserID(op.PID); err == nil {
			oa.UserID = u
		}
		s.eng.HandleRealRead(oa)
	})
}

// realAccess is op, a read of the store real, as the engine judges it: with
// which file it was and the name it was opened by, which can be another file
// than the one at op.Path now (moved away, and still the store's for a day).
func realAccess(real detect.RealStore, first, dev string, op recorder.Open, heard time.Time, via string) *detect.Access {
	return &detect.Access{Time: op.At, Op: detect.OpRead, Path: op.Path, PID: op.PID, Image: op.Image,
		Real: &detect.RealStore{ID: real.ID, Name: real.Name, Kind: real.Kind, In: real.In, Dev: dev, Heard: heard, Via: via,
			First: first, As: op.Alias, FileDev: op.Dev, FileIno: op.Ino}}
}
