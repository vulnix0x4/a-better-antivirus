package service

import (
	"context"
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
	// due are the startup files to look at soon, with the event that said
	// they were written.
	due map[string]*evtlog.ObjectAccess
}

// clientLooks are when a startup file is looked at after a write is seen:
// the event is logged as the file is opened, before the program writes, and
// a program can take a moment to.
var clientLooks = []time.Duration{400 * time.Millisecond, 1500 * time.Millisecond, 4 * time.Second}

// armClient puts ABA's audit rule on the modules folder of the person u (once
// per service run; the rule stays on the folder, and Discord deletes the
// folder with the version it belongs to).
func (s *server) armClient(u config.UserInfo, modules string) {
	key := strings.ToLower(modules)
	clientLive.mu.Lock()
	_, done := clientLive.armed[key]
	clientLive.mu.Unlock()
	if done {
		return
	}
	// (Held while the rule goes on: never set through a link someone swapped
	// in for the folder. See baits.HoldDir.)
	err := baits.OnHeldDir(u, modules, func(d string) error {
		if ok, err := winsec.HasClientAudit(d); err == nil && ok {
			return nil
		}
		return winsec.SetClientAudit(d)
	})
	if err != nil {
		s.log.Printf("discord watch: %s: %v", modules, err)
		return
	}
	clientLive.mu.Lock()
	if clientLive.armed == nil {
		clientLive.armed = map[string]config.UserInfo{}
	}
	clientLive.armed[key] = u
	clientLive.mu.Unlock()
	addClientDir(modules)
}

// addClientDir puts dir on record (state), so uninstalling takes its rule off.
func addClientDir(dir string) {
	config.UpdateState(func(st *config.State) error {
		for _, d := range st.ClientDirs {
			if strings.EqualFold(d, dir) {
				return nil
			}
		}
		st.ClientDirs = append(st.ClientDirs, dir)
		return nil
	})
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
		clientLive.due = map[string]*evtlog.ObjectAccess{}
	}
	key := strings.ToLower(file)
	_, waiting := clientLive.due[key]
	cp := *oa
	clientLive.due[key] = &cp // the latest writer
	if !waiting {
		go s.safe("discord watch", func() { s.clientWritten(ctx, u, file, key) })
	}
	return true
}

// clientWritten looks at a startup file a program wrote, and makes the
// writer a catch if it put code there (put back first, with a copy kept), or
// a loader of a file ABA doesn't know.
func (s *server) clientWritten(ctx context.Context, u config.UserInfo, file, key string) {
	modules := filepath.Dir(filepath.Dir(filepath.Dir(file)))
	f := clientfix.File{Client: clientName(u, file), Path: file, Modules: modules}
	o := clientIO(u)
	var got clientfix.Seen
	var oa *evtlog.ObjectAccess
	for _, wait := range clientLooks {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		clientWork.mu.Lock()
		got = clientfix.Look(f, o)
		if got.Err == nil && got.Kind == clientfix.Injected {
			// Put back at once, before anything else: the stealing would go
			// on from the next time Discord starts.
			clientLive.mu.Lock()
			oa = clientLive.due[key]
			delete(clientLive.due, key)
			clientLive.mu.Unlock()
			fix := clientfix.Restore(got, o)
			noteRecent(fix, oa.ProcessID)
			clientWork.mu.Unlock()
			s.log.Printf("discord watch: %s (pid %d) wrote code into %s (sha256 %s); put back: %v %s; evidence %s",
				oa.ProcessName, oa.ProcessID, file, fix.SHA256, fix.Restored, fix.Problem, fix.Evidence)
			s.clientCatch(oa, fix, got)
			if !fix.Restored {
				// Changed again as it was put back: now that the writer is
				// frozen, once more.
				clientWork.mu.Lock()
				if again := clientfix.Look(f, o); again.Err == nil && again.Kind == clientfix.Injected {
					fix = clientfix.Restore(again, o)
					noteRecent(fix, oa.ProcessID)
					s.log.Printf("discord watch: %s put back again: %v %s", file, fix.Restored, fix.Problem)
				}
				clientWork.mu.Unlock()
			}
			return
		}
		clientWork.mu.Unlock()
		if got.Err == nil && got.Kind == clientfix.Loader {
			break
		}
	}
	clientLive.mu.Lock()
	oa = clientLive.due[key]
	delete(clientLive.due, key)
	clientLive.mu.Unlock()
	switch {
	case got.Err != nil:
		s.log.Printf("discord watch: %s written by %s; couldn't look at it: %v", file, oa.ProcessName, got.Err)
	case got.Kind == clientfix.Loader:
		s.log.Printf("discord watch: %s (pid %d) made %s load %s", oa.ProcessName, oa.ProcessID, file, strings.Join(got.Loads, ", "))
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
