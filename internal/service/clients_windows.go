package service

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/clientfix"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/evtlog"
	"github.com/vulnix0x4/a-better-antivirus/internal/winsec"
)

// The live watch on Discord's startup file: an audit rule on each Discord
// version's modules folder (winsec.SetClientAudit) names in the Security log
// every program that writes below it. Discord's own updater does, when it
// installs a module, and writes Discord's own file; a stealer writes its
// code. So after a write the file is looked at, and only code (or a loader of
// an unknown file) makes the writer a catch.
var clientLive struct {
	mu sync.Mutex
	// armed are the modules folders with ABA's rule (lower case), and whose
	// they are.
	armed map[string]config.UserInfo
	// due are the startup files to look at soon, with the events that said
	// they were written (the latest last, at most dueKeep).
	due map[string][]*evtlog.ObjectAccess
}

// dueKeep is how many writes of one file are kept for its look.
const dueKeep = 16

// clientSettle is how long the look waits, once it has found what was
// written, for the Security log to name every program that wrote the file
// until then (it does, a few milliseconds to about a second after): the one
// to blame is the last of them, not the first that set the look going.
const clientSettle = 1500 * time.Millisecond

// lastWriter is the latest of writes whose open came at or before at (the
// moment the look found what it found); the earliest if none did.
func lastWriter(writes []*evtlog.ObjectAccess, at time.Time) *evtlog.ObjectAccess {
	var best *evtlog.ObjectAccess
	for _, oa := range writes {
		if !oa.Time.After(at) && (best == nil || !oa.Time.Before(best.Time)) {
			best = oa
		}
	}
	if best == nil && len(writes) > 0 {
		best = writes[0]
	}
	return best
}

// clientLooks are when a startup file is looked at after a write is seen
// (from when the write was heard): the event is logged as the file is
// opened, before the program writes, and a program can take a moment to.
var clientLooks = []time.Duration{400 * time.Millisecond, 1500 * time.Millisecond, 4 * time.Second}

// armClient makes sure ABA's audit rule is on the modules folder of the
// person u: at every health check, so a folder made again at the same path
// (Discord reinstalled, as ABA tells people to) or a rule someone took off
// gets it back.
func (s *server) armClient(u config.UserInfo, modules string) {
	key := strings.ToLower(modules)
	clientLive.mu.Lock()
	_, before := clientLive.armed[key]
	clientLive.mu.Unlock()
	put := false
	// (Held while the rule goes on: never set through a link someone swapped
	// in for the folder. See baits.HoldDir.)
	err := baits.OnHeldDir(u, modules, func(d string) error {
		if ok, err := winsec.HasClientAudit(d); err == nil && ok {
			return nil
		}
		put = true
		return winsec.SetClientAudit(d)
	})
	if err != nil {
		s.log.Printf("discord watch: %s: %v", modules, err)
		return
	}
	if put && before {
		s.log.Printf("discord watch: the audit rule was gone from %s (Discord reinstalled, or the rule taken off): put back", modules)
	}
	if before {
		return
	}
	clientLive.mu.Lock()
	if clientLive.armed == nil {
		clientLive.armed = map[string]config.UserInfo{}
	}
	clientLive.armed[key] = u
	clientLive.mu.Unlock()
	addClientDir(modules, u.SID)
}

// addClientDir puts dir (the person sid's) on record (state), so
// uninstalling takes its rule off.
func addClientDir(dir, sid string) {
	config.UpdateState(func(st *config.State) error {
		for _, d := range st.ClientDirs {
			if strings.EqualFold(d.Path, dir) {
				return nil
			}
		}
		st.ClientDirs = append(st.ClientDirs, config.ClientDir{Path: dir, SID: sid})
		return nil
	})
}

// pruneClients drops what ABA keeps about modules folders the health check
// didn't find (found: lower case): one gone with its Discord version is
// dropped from the record; one still there (a person ABA no longer protects)
// has ABA's rule taken off first. So neither the record nor the watched
// folders grow with every Discord update.
func (s *server) pruneClients(found map[string]bool, people []config.UserInfo) {
	clientLive.mu.Lock()
	for k := range clientLive.armed {
		if !found[k] {
			delete(clientLive.armed, k)
		}
	}
	clientLive.mu.Unlock()
	st, err := config.LoadState()
	if err != nil || st == nil {
		return
	}
	drop := map[string]bool{}
	for _, d := range st.ClientDirs {
		k := strings.ToLower(d.Path)
		if found[k] {
			continue
		}
		if _, err := os.Lstat(d.Path); errors.Is(err, fs.ErrNotExist) {
			drop[k] = true
			continue
		}
		if err := baits.OnHeldDir(baits.DirOwner(d, people), d.Path, winsec.ClearClientAudit); err != nil {
			s.log.Printf("discord watch: %s isn't watched any more, but its rule couldn't be taken off: %v", d.Path, err)
			continue
		}
		s.log.Printf("discord watch: %s isn't watched any more: its rule taken off", d.Path)
		drop[k] = true
	}
	if len(drop) == 0 {
		return
	}
	config.UpdateState(func(st *config.State) error {
		keep := st.ClientDirs[:0]
		for _, d := range st.ClientDirs {
			if !drop[strings.ToLower(d.Path)] {
				keep = append(keep, d)
			}
		}
		st.ClientDirs = keep
		return nil
	})
}

// clientBusy says whether startup file p has a look coming at a write just
// seen (see clientfix.Watch.Busy).
func clientBusy(p string) bool {
	clientLive.mu.Lock()
	defer clientLive.mu.Unlock()
	_, due := clientLive.due[strings.ToLower(p)]
	return due
}

// clientAudit takes an audited access below a watched modules folder: it
// reports whether the event was one (and so dealt with: never a bait's). A
// write of a startup file (or into its folder: a new file there) has the
// file looked at soon.
func (s *server) clientAudit(ctx context.Context, oa *evtlog.ObjectAccess) bool {
	name := oa.ObjectName
	low := strings.ToLower(name)
	clientLive.mu.Lock()
	defer clientLive.mu.Unlock()
	var u config.UserInfo
	ours := false
	for dir, who := range clientLive.armed {
		if strings.HasPrefix(low, dir+`\`) {
			u, ours = who, true
			break
		}
	}
	if !ours {
		return false
	}
	if oa.ProcessID == uint32(os.Getpid()) || oa.AccessMask&winsec.ClientAuditMask == 0 {
		return true // ABA putting the file back; or not a write
	}
	core, start := strings.ToLower(clientfix.CoreName()), strings.ToLower(clientfix.StartName())
	var file string
	switch {
	case filepath.Base(low) == start && strings.ToLower(filepath.Base(filepath.Dir(name))) == core:
		file = name
	case filepath.Base(low) == core:
		file = filepath.Join(name, clientfix.StartName()) // a file made in the folder
	default:
		return true // another of the module's files (Discord's updater at work)
	}
	if clientLive.due == nil {
		clientLive.due = map[string][]*evtlog.ObjectAccess{}
	}
	key := strings.ToLower(file)
	list, waiting := clientLive.due[key]
	cp := *oa
	if len(list) >= dueKeep {
		list = list[1:]
	}
	clientLive.due[key] = append(list, &cp)
	if !waiting {
		go s.safe("discord watch", func() { s.clientWritten(ctx, u, file, key) })
	}
	return true
}

// clientWritten looks at a startup file a program wrote, and makes the
// writer a catch if it put code there (put back first, with a copy kept), or
// made the file so that ABA won't read it, or (a warning) made it load a file
// ABA doesn't know.
func (s *server) clientWritten(ctx context.Context, u config.UserInfo, file, key string) {
	heard := time.Now()
	modules := filepath.Dir(filepath.Dir(filepath.Dir(file)))
	f := clientfix.File{Client: clientName(u, file), Path: file, Modules: modules, Mods: clientfix.ModFiles(u, "windows")}
	o := clientIO(u)
	w := s.clientWatch()
	taken := false
	writes := func() []*evtlog.ObjectAccess {
		clientLive.mu.Lock()
		defer clientLive.mu.Unlock()
		list := clientLive.due[key]
		delete(clientLive.due, key)
		taken = true
		return list
	}
	defer func() {
		// Left early (the service stopping, a panic): the file mustn't stay
		// "being looked at" (see clientBusy), or no look would start again.
		if !taken {
			writes()
		}
	}()
	// writer is the program that wrote what was found at found: picked once
	// the Security log has had time to name every writer up to then.
	writer := func(found time.Time) *evtlog.ObjectAccess {
		select {
		case <-ctx.Done():
		case <-time.After(clientSettle):
		}
		return lastWriter(writes(), found)
	}
	var got clientfix.Seen
	for _, at := range clientLooks {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(heard.Add(at))):
		}
		var fix alerts.ClientFix
		var fixed bool
		found := time.Now()
		got, fix, fixed = w.Written(f, o)
		if fixed {
			// Put back at once, before anything else: the stealing would go
			// on from the next time Discord starts. Then whose doing it was.
			oa := writer(found)
			w.Note(fix, oa.ProcessID)
			s.log.Printf("discord watch: %s (pid %d) wrote code into %s (sha256 %s); put back: %v %s; evidence %s",
				oa.ProcessName, oa.ProcessID, file, fix.SHA256, fix.Restored, fix.Problem, fix.Evidence)
			s.clientCatch(oa, fix, got)
			if !fix.Restored {
				// Changed again as it was put back: now that the writer is
				// frozen, once more.
				if again, fix2, ok := w.Written(f, o); ok {
					w.Note(fix2, oa.ProcessID)
					s.log.Printf("discord watch: %s put back again: %v %s", file, fix2.Restored, fix2.Problem)
				} else if again.Err == nil {
					s.log.Printf("discord watch: %s is now %s", file, again.Kind)
				}
			}
			return
		}
		if got.Err == nil && got.Kind == clientfix.Loader {
			break
		}
	}
	var oa *evtlog.ObjectAccess
	if got.Err != nil && baits.Blocked(got.Err) || got.Err == nil && got.Kind == clientfix.Loader {
		oa = writer(time.Now()) // (a catch: whose, once every writer is named)
	} else {
		writes := writes()
		oa = writes[len(writes)-1]
	}
	switch {
	case got.Err != nil && baits.Blocked(got.Err):
		// Written, then made so that ABA won't read it: hiding what was
		// written. Discord never does that.
		s.log.Printf("discord watch: %s (pid %d) wrote %s, and it can't be read the safe way now: %v", oa.ProcessName, oa.ProcessID, file, got.Err)
		s.clientCatch(oa, clientfix.Unread(f, baits.BlockedWhy(got.Err), time.Now()), got)
	case got.Err != nil:
		s.log.Printf("discord watch: %s written by %s; couldn't look at it: %v (the health check looks again)", file, oa.ProcessName, got.Err)
	case got.Kind == clientfix.Loader:
		s.log.Printf("discord watch: %s (pid %d) made %s load %s", oa.ProcessName, oa.ProcessID, file, strings.Join(got.Loads, ", "))
		w.Told(file, got.Sum()) // (alerted about now: not by the health check again)
		s.clientCatch(oa, clientfix.Fix(got, time.Now()), got)
	case got.Kind == clientfix.Mod:
		s.log.Printf("discord watch: %s written by %s: %s's loader and Discord's own line, left alone", file, oa.ProcessName, got.Mod)
	case got.Kind == clientfix.Stock:
		s.log.Printf("discord watch: %s written by %s: Discord's own", file, oa.ProcessName)
	default:
		s.log.Printf("discord watch: %s written by %s: still %s; the health check looks again", file, oa.ProcessName, got.Kind)
	}
}

// clientCatch hands the writer to the engine: frozen and reported like a
// program caught at a bait (see engine's injectVerdict).
func (s *server) clientCatch(oa *evtlog.ObjectAccess, fix alerts.ClientFix, got clientfix.Seen) {
	in := &detect.Inject{Client: fix.Client, Code: got.Kind == clientfix.Injected, Loads: got.Loads, Links: got.Links,
		Restored: fix.Restored, Evidence: fix.Evidence, Problem: fix.Problem}
	if got.Err != nil {
		in.Hidden = baits.BlockedWhy(got.Err)
	}
	s.eng.HandleAccess(&detect.Access{Time: oa.Time, Op: detect.OpInject, PID: oa.ProcessID, Image: oa.ProcessName,
		User: oa.User, UserID: oa.UserSID, Path: fix.Path, Inject: in})
}

// clientName is which Discord app file is in.
func clientName(u config.UserInfo, file string) string {
	for _, f := range clientfix.Find(u, "windows", nil) {
		if strings.EqualFold(f.Path, file) {
			return f.Client
		}
	}
	for name, root := range clientfix.Roots(u, "windows") {
		if strings.HasPrefix(strings.ToLower(file), strings.ToLower(root)+`\`) {
			return name
		}
	}
	return "Discord"
}
