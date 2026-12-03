package service

import (
	"errors"
	"fmt"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/netguard"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/people"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// errStale ends a state update that has nothing to write (see healthCheck).
var errStale = errors.New("nothing to save")

// healthCheck keeps the tripwire armed: auditing on, baits present with their
// audit rules, decoys retired when the real app appears, Recent files clean.
func (s *server) healthCheck(startup bool) {
	s.mu.Lock()
	cfg, sec := s.cfg, s.secrets
	s.mu.Unlock()
	if cfg == nil {
		return
	}
	// Before the browsers get to a fake profile's name for one you add.
	if s.moveCrowdedProfiles(cfg) {
		s.mu.Lock()
		cfg = s.cfg
		s.mu.Unlock()
	}
	// Baits macOS or Windows didn't let setup plant: now, if it lets the service.
	if s.plantWaiting() {
		s.mu.Lock()
		cfg, sec = s.cfg, s.secrets
		s.mu.Unlock()
	}
	// Decoys whose real app had them open when they were to be retired: now,
	// unless it still runs (see RetireDecoy).
	s.mu.Lock()
	later := map[string]string{}
	for id, why := range s.retireLater {
		later[id] = why
	}
	s.mu.Unlock()
	for id, why := range later {
		s.RetireDecoy(id, why)
	}
	var health []config.HealthItem
	add := func(name string, ok bool, detail string) {
		health = append(health, config.HealthItem{Name: name, OK: ok, Detail: detail})
	}

	// 1. What the operating system needs switched on to notice bait reads at
	// all (on Windows, the system audit policy).
	s.detectionHealth(startup, add)

	// 2. Baits.
	var retire []string
	var raised []func()
	formerIDs := map[string]string{} // bait files moved away: file ID -> bait path
	g := (*baits.Gen)(nil)
	ok, total := 0, 0
	// Work on a snapshot: checking and repairing ~40 files is slow (each open
	// also passes through instant freeze), and holding the state lock that long
	// once made `aba release` time out. Results are saved briefly at the end.
	st, err := config.LoadState()
	if err != nil {
		st = config.NewState()
	}
	if _, known := st.BaitOwners[cfg.User.SID]; people.FillOwners(st, cfg.User) || (!known && cfg.User.SID != "") {
		// Whose each bait is, on record (baits from before it was: see
		// people.FillOwners), so each is put right in its own person's folders.
		config.UpdateState(func(cur *config.State) error {
			people.FillOwners(cur, cfg.User)
			cur.RecordOwner(cfg.User)
			return nil
		})
		st.RecordOwner(cfg.User)
	}
	{
		g = baits.GenFromPersona(st.Persona)
		if sec != nil {
			for _, t := range sec.Canary.Tokens {
				g.Canary[t.Kind] = t.Data
			}
		}
		retiring := baits.RecentlyRetired(st, retireLimit)
		for id, bs := range st.Baits {
			if bs.Status == "retired" {
				continue
			}
			total++
			spec, known := baits.SpecByID(cfg, id)
			u := st.OwnerOf(bs, cfg.User) // whose folders it's in
			// A fake profile inside a real browser that the browser has now taken
			// as one of its own (it reached that profile number): out of its way.
			if known && baits.Adopted(spec, u) && s.mayRetire(retiring, id, bs.Name) {
				retiring++
				retire = append(retire, id)
				name := bs.Name
				raised = append(raised, func() {
					s.eng.SystemAlert(alerts.KindDecoyRetired, config.TierWarn, "Retired bait: "+name,
						"The browser now uses that profile folder itself, so ABA removed its fake data from it. If you didn't just create a browser profile, something else registered it, to switch this bait off.", nil)
				})
				continue
			}
			if known && spec.Kind != baits.KindFile {
				if m, genuine := baits.Installed(spec, u); m != "" {
					name := bs.Name
					switch {
					case !genuine:
						// Something that looks like the app's program but isn't: the
						// cheap way to get ABA to remove a decoy by itself. Keep it.
						if s.once("fake|"+strings.ToLower(m), 24*time.Hour) {
							raised = append(raised, func() {
								s.eng.SystemAlert(alerts.KindTamper, config.TierCritical, "Something tried to get a decoy retired: "+name,
									m+" appeared, but it isn't the genuine app (it isn't signed by its publisher). A file like that is what you'd plant to make ABA remove its fake "+name+" data by itself, so ABA kept the decoy. If it's a build of the app you installed yourself, remove the decoy with `aba configure`.", nil)
							})
						}
					case appRunning(spec):
						// The real app is running with the decoy's files as its own
						// (it moved into it): retired once it has closed, not from
						// under it. Not checked or put right meanwhile either: it's
						// the app's to change.
						ok++
						continue
					case !s.mayRetire(retiring, id, name):
						// A second one within a day: refused, and said so.
					default:
						retiring++
						retire = append(retire, id)
						raised = append(raised, func() {
							// A warning, so it reaches you (popup and phone): a bait is gone.
							s.eng.SystemAlert(alerts.KindDecoyRetired, config.TierWarn, "Retired decoy: "+name,
								"The real app is now installed ("+m+"), so ABA removed its fake data to stay out of its way. If you didn't install it, something else did, to switch this bait off.", nil)
						})
						continue
					}
				}
			}
			if startup && known {
				baits.Blend(bs, spec, u, g) // installs from older versions: see baits.Blend
			}
			probs := baits.Check(bs)
			bs.LastCheck = time.Now()
			if len(probs) > 0 {
				// Something's wrong: put it right, but only if it's still on record
				// as it was when this check took its snapshot. A bait removed (or
				// planted anew) since isn't this check's to put back: doing that
				// left a decoy on disk that nothing knew about. Decided under the
				// state lock, which `aba bait remove` holds while it deletes.
				var rerr error
				stale := false
				err := config.UpdateState(func(cur *config.State) error {
					c := cur.Baits[id]
					if c == nil || !c.CreatedAt.Equal(bs.CreatedAt) {
						stale = true
						return errStale
					}
					c.LastCheck = bs.LastCheck
					if probs = baits.Check(c); len(probs) == 0 || !known {
						st.Baits[id], bs = c, c // put right meanwhile, or nothing to repair it from
						return errStale
					}
					rerr = baits.Repair(c, spec, st.OwnerOf(c, cfg.User), g, probs)
					st.Baits[id], bs = c, c // what's saved with the rest below
					return nil
				})
				switch {
				case stale:
					total--
					continue
				case err != nil && !errors.Is(err, errStale):
					bs.Status, bs.StatusNote = "error", err.Error()
					continue
				case rerr != nil:
					bs.Status, bs.StatusNote = "error", rerr.Error()
					continue
				}
			}
			if len(probs) == 0 {
				bs.Status, bs.StatusNote = "ok", ""
				ok++
				continue
			}
			var hits []alerts.BaitHit
			kind, title := "", ""
			for _, p := range probs {
				switch p.Kind {
				case "missing":
					kind, title = alerts.KindBaitMissing, "A bait disappeared: "+bs.Name
				case "no-audit":
					if kind == "" {
						kind, title = alerts.KindAuditRemoved, "A bait lost its tripwire: "+bs.Name
					}
				}
				hits = append(hits, alerts.BaitHit{ID: id, Name: bs.Name, Path: p.File, Access: p.Kind, Time: time.Now()})
			}
			bs.Status, bs.StatusNote = "ok", "repaired "+time.Now().Format("Jan 2 15:04")
			ok++
			// Where the files that disappeared went: a file moved away is
			// still the bait to read (see FormerFileIDs).
			var movedTo []string
			followed := false
			for _, p := range probs {
				if p.Kind != "missing" {
					continue
				}
				for _, c := range s.formerCopies(p.File) {
					followed = true
					formerIDs[c.id] = p.File
					if c.exists && !paths.InRecycleBin(c.where) {
						movedTo = append(movedTo, c.where)
					}
				}
			}
			own := kind == alerts.KindBaitMissing && s.eng.OwnDeleted(id)
			if own && followed && len(movedTo) == 0 {
				// You deleted it yourself, in Explorer, for good or to the
				// Recycle Bin: put back without a word (the delete is in the
				// history).
				s.log.Printf("bait %s: put back (its person deleted it in Explorer)", id)
				bs.StatusNote = "put back " + time.Now().Format("Jan 2 15:04") + " after you deleted it"
				continue
			}
			summary := "ABA restored it. If you didn't delete or edit it, something else did."
			if len(movedTo) > 0 && kind == alerts.KindBaitMissing {
				title = "A bait was moved: " + bs.Name
				summary = "ABA put a new one in its place. The moved file is now " + movedTo[0] + ": reading it there is still caught. If you didn't move it, something else did (a program can have Explorer move files for it)."
				hits = append(hits, alerts.BaitHit{ID: id, Name: bs.Name, Path: movedTo[0], Access: "moved", Time: time.Now()})
			}
			if kind != "" && !startup {
				k, t, h, sm := kind, title, hits, summary
				raised = append(raised, func() {
					s.eng.SystemAlert(k, config.TierWarn, t, sm, h)
				})
			}
		}
		if len(retire) > 0 {
			s.guard(nil) // let go of the files about to be removed; reload re-arms the rest
		}
		for _, id := range retire {
			baits.Retire(st, st.OwnerOf(st.Baits[id], cfg.User), id, "real app installed")
		}
	}
	checked := st
	config.UpdateState(func(st *config.State) error {
		for fid, p := range formerIDs {
			st.KeepFormerID(fid, p)
		}
		for id, bs := range checked.Baits {
			// Skip baits added, removed or replaced while we were checking.
			if cur := st.Baits[id]; cur != nil && cur.CreatedAt.Equal(bs.CreatedAt) {
				st.Baits[id] = bs
			}
		}
		// Forget frozen processes that no longer exist.
		var live []config.FrozenProcess
		for _, f := range st.Frozen {
			if procinfo.Alive(f.PID, f.CreateTime) {
				live = append(live, f)
			}
		}
		st.Frozen = live
		if st.Persona == nil {
			st.Persona = g.Persona()
		}
		return nil
	})
	for _, f := range raised {
		f()
	}
	if len(retire) > 0 {
		s.reload()
	} else {
		s.baitsChanged(checked) // a repaired bait is a new file
		s.syncRecorder(checked) // new browser profiles, a wallet installed…
	}
	s.watchHealth(add)
	s.recorderHealth(add)
	add("Baits", ok == total, fmt.Sprintf("%d of %d healthy", ok, total))
	if names := baits.WaitingNames(checked); len(names) > 0 {
		// Not baits yet (see baits.Wait): said apart from the ones in place.
		list := fmt.Sprintf("%d not planted yet (%s)", len(names), strings.Join(names, ", "))
		ok, why := s.waitingHealth(cfg, checked)
		add("Baits waiting", ok, list+": "+why)
	}
	if cfg.InstantFreeze {
		// A guard is down for a moment after each open (and during this check),
		// so "most of them" is healthy; one that stays down is reported by onBlocked.
		armed, want := s.guardCounts()
		add("Instant freeze", want > 0, fmt.Sprintf("on, guarding %d of %d bait files", armed, want))
	} else {
		add("Instant freeze", true, "off")
	}

	// 3. Recent files: shortcuts to baits invite apps like Copilot to read them.
	if cfg.CleanRecent {
		st, _ := config.LoadState()
		if st != nil {
			if removed := baits.CleanRecent(cfg.User, baits.Index(st)); len(removed) > 0 {
				s.log.Printf("removed %d Recent-files shortcut(s) to baits", len(removed))
			}
		}
	}

	// 4. Network guard visibility.
	if ns, err := netguard.GetStatus(); err != nil {
		add("Network guard", false, err.Error())
	} else if ns.Isolated {
		add("Network guard", true, platform.Capital(platform.PC)+" is ISOLATED (when it's safe, reconnect it "+hint("Settings > Upkeep, Let go of everything", "aba release")+")")
	} else {
		add("Network guard", true, fmt.Sprintf("ready (%d active rules)", ns.Rules))
	}
	if cfg.MinerTrap {
		s.minerHealth(add)
	}
	if cfg.NetShield.On {
		s.netShieldHealth(add)
	}
	s.undoHealth(add)
	s.clientHealth(cfg, add)

	config.UpdateState(func(st *config.State) error {
		st.Health = health
		st.Heartbeat = time.Now()
		return nil
	})
	s.reconcileHolds()
	s.publish()
}
