// Package install puts ABA on the machine (and takes it off again).
// Every step is idempotent, so re-running install reconfigures in place.
//
// The plan (program files, settings, baits, service) is the same on every
// operating system and lives in this file. install_<os>.go has the steps and
// lookups that aren't: who the user is and where their folders are, what has
// to be switched on for bait opens to be noticed, putting `aba` on the PATH,
// and deleting a program that's still running.
package install

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/canary"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/minertrap"
	"github.com/vulnix0x4/a-better-antivirus/internal/netguard"
	"github.com/vulnix0x4/a-better-antivirus/internal/netshield"
	"github.com/vulnix0x4/a-better-antivirus/internal/notify"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/people"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/respond"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
	"github.com/vulnix0x4/a-better-antivirus/internal/sysenv"
	"github.com/vulnix0x4/a-better-antivirus/internal/undo"
	"github.com/vulnix0x4/a-better-antivirus/internal/watchdog"
	"github.com/vulnix0x4/a-better-antivirus/internal/whatsnew"
)

// Options chosen in the wizard (or flags).
type Options struct {
	Baits        []string // catalog IDs
	CustomBaits  []string // extra file paths
	Preset       string
	Responses    map[config.Tier][]config.Action // when Preset == "custom"
	LearningDays int
	Phone        config.PhoneConfig
	PhoneMinTier config.Tier
	CanaryEmail  string // non-empty: create canary tokens
	CleanRecent  bool
	KeepLearning bool // reconfigure: don't reset an active learning period
	AutoUpdate   bool // install signed releases automatically
	// ClipboardBait and MinerTrap switch those traps on or off. nil leaves
	// them as they are (off on a first install): nothing switches one on
	// unless someone chose it.
	ClipboardBait *bool
	MinerTrap     *bool
	// NetShield is the block lists to switch on (netshield.Categories' IDs;
	// empty: NetShield off). nil leaves it as it is (off on a first install).
	NetShield *[]string
	// Undo switches ransomware undo on or off (package undo). nil leaves it
	// as it is (off on a first install): it takes disk space, so it's only
	// on when someone chose it.
	Undo    *bool
	Version string // this build's version, shown where the system lists installed programs
	// User names the person to protect (`aba install --user`, Setup's
	// /USER=): an administrator's choice. "": the person at this computer,
	// or whom ABA protects already (see Person).
	User string
	// Tour is what the app's welcome tour is to ask the first time it opens
	// (package tour's items: what a first install left undecided). nil
	// leaves it as it is: an upgrade, a repair or a change of settings never
	// brings the tour back. Only with the app: without it, nothing would ask.
	Tour *[]string
}

// Step is one unit of work, shown with a spinner by the UI.
type Step struct {
	Name string
	Run  func() (string, error) // returns an optional detail line
	Soft bool                   // failure is a warning, not fatal
}

// InstalledVersion is the version of this aba (the CLI sets it): what the
// macOS app bundle it makes says.
var InstalledVersion = "dev"

// CustomID derives a stable ID for a custom bait path.
func CustomID(path string) string {
	h := sha1.Sum([]byte(strings.ToLower(filepath.Clean(path))))
	return "custom-" + hex.EncodeToString(h[:4])
}

// Steps returns the install plan.
func Steps(o Options) []Step {
	var u config.UserInfo
	var switched bool // protection moves to u from someone else (see Person)
	var cfg *config.Config
	var sec *config.Secrets
	self, _ := os.Executable()
	// What phone alerts were set to before, to only send a test when they change.
	var prevPhone config.PhoneConfig
	if old, err := config.LoadSecrets(); err == nil {
		prevPhone = old.Phone
	}

	steps := []Step{
		{Name: "Checking this " + platform.PC, Run: func() (string, error) {
			if !procinfo.SelfElevated() {
				return "", errors.New("installing needs administrator rights")
			}
			ch, err := Person(o.User)
			if err != nil {
				return "", err
			}
			u, switched = ch.User, ch.Switched
			out := "protecting " + u.Name + " · " + u.Profile
			if ch.Note != "" {
				out += " · " + ch.Note
			}
			return out, nil
		}},
	}
	steps = append(steps, cleanupSteps()...)
	steps = append(steps, []Step{
		{Name: "Stopping the running service", Run: func() (string, error) {
			if st, _ := svcctl.Status(); st == svcctl.NotInstalled {
				return "first install", nil
			}
			return "paused while files are replaced", svcctl.Stop()
		}},
		{Name: "Installing program files", Run: func() (string, error) {
			if err := os.MkdirAll(paths.InstallDir(), 0o755); err != nil {
				return "", err
			}
			for _, dst := range []string{paths.InstalledCLI(), paths.InstalledService()} {
				if paths.Same(self, dst) {
					continue
				}
				if err := CopyFile(self, dst); err != nil {
					return "", fmt.Errorf("%s: %w", dst, err)
				}
			}
			if err := installPools(self); errors.Is(err, errNotOurPools) {
				// Left out: the service fetches this release's own.
				return paths.InstallDir() + " (" + err.Error() + ")", nil
			} else if err != nil {
				return "", err
			}
			return paths.InstallDir(), nil
		}},
		{Name: "Locking down the data folder", Run: func() (string, error) {
			// SYSTEM + Administrators only: it lists every bait (see config.LockDataDir).
			return "only admins can read or change it", config.LockDataDir()
		}},
		{Name: "Saving your settings", Run: func() (string, error) {
			old, err := config.LoadConfig()
			if err != nil {
				old = nil
			}
			cfg = config.Default()
			if old != nil {
				*cfg = *old
			}
			// This install's own bait names: chosen once, when the first baits are
			// planted. An install that already has baits keeps the names it has.
			variant, embedded, names := cfg.User.Variant, cfg.User.Embedded, cfg.User.Names
			if switched {
				// Where the baits inside real apps go, and which names were
				// in the way, were settled in the other person's folders:
				// settled again in u's (their baits move: see plantBaits).
				embedded, names = nil, nil
			}
			if variant == "" && !anyPlanted() {
				b := make([]byte, 8)
				rand.Read(b)
				variant = hex.EncodeToString(b)
				names = nil // picked for the old variant's names
			}
			cfg.User = u
			cfg.User.Variant, cfg.User.Embedded, cfg.User.Names = variant, embedded, names
			if cfg.InstalledAt.IsZero() {
				cfg.InstalledAt = time.Now()
			}
			if o.Preset == "custom" {
				cfg.Preset, cfg.Responses = "custom", o.Responses
			} else if err := cfg.ApplyPreset(o.Preset); err != nil {
				return "", err
			}
			if !(o.KeepLearning && cfg.Learning(time.Now())) {
				cfg.LearningUntil = time.Time{}
				if o.LearningDays > 0 {
					cfg.LearningUntil = time.Now().Add(time.Duration(o.LearningDays) * 24 * time.Hour)
				}
			}
			if o.PhoneMinTier != "" {
				cfg.PhoneMinTier = o.PhoneMinTier
			}
			cfg.CleanRecent = o.CleanRecent
			cfg.AutoUpdate = o.AutoUpdate
			if o.ClipboardBait != nil {
				cfg.ClipboardBait = *o.ClipboardBait
			}
			if o.MinerTrap != nil {
				cfg.MinerTrap = *o.MinerTrap
			}
			if !minertrap.Supported() {
				cfg.MinerTrap = false
			}
			if !cfg.MinerTrap {
				// The service puts the redirect in place when the trap is on;
				// off, there must be none, service or not. (The service
				// removes it too, and `aba doctor` says if any is left.)
				minertrap.Remove()
			}
			if o.NetShield != nil {
				if cats := netshield.NormalizeCategories(*o.NetShield); len(cats) > 0 {
					cfg.NetShield.On, cfg.NetShield.Categories = true, cats
				} else {
					cfg.NetShield.On = false
				}
			}
			if !netshield.Supported() {
				cfg.NetShield.On = false
			}
			if o.Undo != nil {
				if *o.Undo && !cfg.Undo.On {
					cfg.Undo.OnSince = time.Now()
				}
				if !*o.Undo && cfg.Undo.On && undo.Sys().Supported() == nil {
					// Off, as `aba undo off` does it: no new copies; ABA's
					// copies age out (the service lets them go and says it
					// went off), the storage limit goes back where it safely can.
					undo.Off(undo.Sys())
				}
				cfg.Undo.On = *o.Undo
			}
			if undo.Sys().Supported() != nil {
				cfg.Undo.On = false
			}
			if !cfg.NetShield.On {
				netshield.Disengage() // the same as the miner trap's redirect above
			}
			cfg.Version = config.CurrentConfigVersion
			cfg.Baits = nil
			selected := map[string]bool{}
			for _, id := range o.Baits {
				selected[id] = true
			}
			cfg.User.DecoyBrowser = baits.ChooseHost(selected)
			planted := OurBaits(cfg.User.SID)
			for _, a := range baits.Plan(cfg.User, planted) {
				if selected[a.Spec.ID] && a.Available {
					cfg.Baits = append(cfg.Baits, config.BaitConfig{ID: a.Spec.ID})
					placeEmbedded(cfg, a.Spec, planted)
					settleNames(cfg, a.Spec, planted)
				}
			}
			// A file you made a bait under an older version may not be one ABA
			// takes any more (outside your home folder, reached through a
			// link): left out, with a word, rather than setup failing. Planting
			// then takes it off ABA's list (a file you had is kept).
			custom, leftOut := customBaits(o.CustomBaits, cfg.User)
			cfg.Baits = append(cfg.Baits, custom...)
			sec, _ = config.LoadSecrets()
			if sec == nil {
				sec = &config.Secrets{}
			}
			sec.Phone = o.Phone
			if err := config.SaveSecrets(sec); err != nil {
				return "", err
			}
			upd := "manual updates"
			if cfg.AutoUpdate {
				upd = "automatic updates"
			}
			detail := fmt.Sprintf("%s · %d baits · %s%s", cfg.PresetName(), len(cfg.Baits), upd, TrapsSummary(cfg))
			if len(leftOut) > 0 {
				detail += " · " + strings.Join(leftOut, " · ")
			}
			return detail, config.SaveConfig(cfg)
		}},
	}...)
	// What the system's security policy needs to let the service do its work
	// (SELinux: the program's label), once the files are in place.
	steps = append(steps, labelSteps()...)
	steps = append(steps, detectionSteps()...)
	if o.CanaryEmail != "" {
		steps = append(steps, Step{Name: "Creating canary tokens", Soft: true, Run: func() (string, error) {
			if _, err := MakeCanaryTokens(cfg, sec, o.CanaryEmail); err != nil {
				return "", err
			}
			return fmt.Sprintf("%d token(s), alerts go to %s", len(sec.Canary.Tokens), o.CanaryEmail), nil
		}})
	}
	steps = append(steps, Step{Name: "Downloading NetShield's block lists", Soft: true, Run: func() (string, error) {
		if !cfg.NetShield.On {
			return "NetShield is off", nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		if _, err := netshield.Update(ctx, cfg.NetShield.Categories, false, nil); err != nil {
			return "", fmt.Errorf("%v (the service tries again by itself)", err)
		}
		set, _ := netshield.LoadSet(cfg.NetShield.Categories)
		return fmt.Sprintf("%d names to block", set.Len()), nil
	}})
	steps = append(steps,
		Step{Name: "Planting baits", Run: func() (string, error) { return plantBaits(cfg, sec) }},
		Step{Name: "Starting the background service", Run: func() (string, error) {
			// Start fresh in the event log: reads made by this installer must not be replayed as alerts.
			// (And no health report from before: the new service's first check says.)
			// (and no "ABA has an app now" notification: whoever ran this saw it)
			config.UpdateState(func(st *config.State) error {
				st.Bookmark = ""
				st.Health = nil
				if st.AppNews != config.AppNewsSent {
					st.AppNews = config.AppNewsDropped
				}
				return nil
			})
			if err := svcctl.InstallOrUpdate(paths.InstalledService()); err != nil {
				return "", AppControlHint(err)
			}
			return "\"" + paths.ServiceDisplayName + "\", starts with " + platform.OSName(), AppControlHint(svcctl.Start())
		}},
		Step{Name: "Adding aba to your PATH", Soft: true, Run: func() (string, error) { return "", AddToPath(paths.InstallDir()) }},
		// Says so on the screen if the service ever isn't running (stopped,
		// removed, its program quarantined): see package watchdog.
		Step{Name: "Setting up the \"ABA isn't running\" warning", Soft: true, Run: watchdog.Install},
	)
	steps = append(steps, permissionSteps()...)
	steps = append(steps, appSteps(o.Version)...)
	if o.Tour != nil {
		left := *o.Tour
		version := o.Version
		steps = append(steps, Step{Name: "Optional extras", Soft: true, Run: func() (string, error) {
			// A first install: the app's "What's new" card has nothing new
			// to tell (the welcome tour shows the app as it is).
			if err := whatsnew.MarkFresh(version); err != nil {
				// (the service tries again: a brand-new install never gets the card)
				config.UpdateState(func(st *config.State) error { st.WhatsNewBase = version; return nil })
			}
			return leaveTour(left)
		}})
	}
	if o.Phone.Enabled() && o.Phone != prevPhone {
		steps = append(steps, Step{Name: "Sending a test to your phone", Soft: true, Run: func() (string, error) {
			if err := SendTest(o.Phone); err != nil {
				return "", fmt.Errorf("couldn't reach %s: %v (check the settings with `aba configure`, retry with `aba phone test`)", o.Phone.Describe(), err)
			}
			return "sent via " + o.Phone.Describe() + ": check your phone", nil
		}})
	}
	return steps
}

// MakeCanaryTokens makes the canary tokens sec doesn't have yet, emailing
// email, and saves them (and cfg, marked as using them). It returns how many
// it made; err says what failed (some may have been made all the same).
func MakeCanaryTokens(cfg *config.Config, sec *config.Secrets, email string) (int, error) {
	cfg.CanaryEnabled = true
	sec.Canary.Email = email
	have := map[string]bool{}
	for _, t := range sec.Canary.Tokens {
		have[t.Kind] = true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	made := 0
	var warnings []string
	want := []struct{ kind, memo, bait string }{
		{"aws_keys", "A Better Antivirus: someone used the AWS keys from a decoy ~/.aws/credentials file. Treat that " + platform.PC + " as compromised.", "aws"},
		{"web", "A Better Antivirus: someone opened the link from a decoy passwords.txt. Treat that " + platform.PC + " as compromised.", "passwords"},
	}
	for _, w := range want {
		if have[w.kind] {
			continue
		}
		t, err := canary.Create(ctx, w.kind, email, w.memo, w.bait)
		if err != nil {
			warnings = append(warnings, err.Error())
			continue
		}
		sec.Canary.Tokens = append(sec.Canary.Tokens, t)
		made++
	}
	if err := config.SaveSecrets(sec); err != nil {
		return made, err
	}
	if err := config.SaveConfig(cfg); err != nil {
		return made, err
	}
	if len(warnings) > 0 {
		return made, errors.New(strings.Join(warnings, "; "))
	}
	return made, nil
}

// ClipboardBaitSupported reports whether the clipboard bait works here
// (package clipbait: Windows only for now). The miner trap's is
// minertrap.Supported.
func ClipboardBaitSupported() bool { return runtime.GOOS == "windows" }

// TrapsSummary is " · clippers and miners caught" (or one of them, or
// nothing), for the "Saving your settings" line.
func TrapsSummary(cfg *config.Config) string {
	out := ""
	switch {
	case cfg.ClipboardBait && cfg.MinerTrap:
		out = " · clipper and miner traps on"
	case cfg.ClipboardBait:
		out = " · clipper trap on"
	case cfg.MinerTrap:
		out = " · miner trap on"
	}
	if cfg.NetShield.On {
		out += " · NetShield on"
	}
	return out
}

// SendTest sends a test alert through the given phone settings.
func SendTest(p config.PhoneConfig) error {
	var cache map[string][]string
	if st, err := config.LoadState(); err == nil {
		cache = st.DialCache
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return notify.NewSender(p, notify.NewDialCache(cache)).Send(ctx, notify.Message{
		Title: "A Better Antivirus is set up", Body: "Phone alerts work: if something takes the bait on your " + platform.PC + ", you'll hear about it here.", Priority: 3})
}

// anyPlanted reports whether any bait is on record (not retired), whoever's.
func anyPlanted() bool {
	if st, err := config.LoadState(); err == nil {
		for _, b := range st.Baits {
			if b.Status != "retired" {
				return true
			}
		}
	}
	return false
}

// placeEmbedded settles which folder a bait inside a real app gets (one the
// app isn't using), unless it's planted already.
func placeEmbedded(cfg *config.Config, spec baits.Spec, planted map[string]bool) {
	if spec.Inside == nil || (planted[spec.ID] && cfg.User.Embedded[spec.ID] != "") {
		return
	}
	if cfg.User.Embedded == nil {
		cfg.User.Embedded = map[string]string{}
	}
	cfg.User.Embedded[spec.ID] = baits.FreeProfile(spec, cfg.User)
}

// settleNames gives a bait that isn't planted yet file names nothing of yours
// has (see baits.Settle): a file of your own is never taken for a bait.
func settleNames(cfg *config.Config, spec baits.Spec, planted map[string]bool) {
	if !planted[spec.ID] {
		baits.Settle(spec, &cfg.User, nil)
	}
}

// AddCatalogBait switches on one bait from the catalog (`aba bait add
// chrome-profile`) without going through setup again.
func AddCatalogBait(cfg *config.Config, id string) error {
	spec, ok := baits.ByID(id)
	if !ok {
		return fmt.Errorf("no bait %q in the catalog (see `aba bait catalog`)", id)
	}
	selected := map[string]bool{id: true}
	for _, b := range cfg.Baits {
		if b.ID == id {
			return fmt.Errorf("%s is already planted", id)
		}
		selected[b.ID] = true
	}
	planted := OurBaits(cfg.User.SID)
	if cfg.User.DecoyBrowser == "" {
		cfg.User.DecoyBrowser = baits.ChooseHost(selected)
	}
	for _, a := range baits.Plan(cfg.User, planted) {
		if a.Spec.ID != id {
			continue
		}
		if !a.Available {
			return fmt.Errorf("%s doesn't fit this "+platform.PC+": %s", spec.Name, a.Reason)
		}
	}
	placeEmbedded(cfg, spec, planted)
	settleNames(cfg, spec, planted)
	cfg.Baits = append(cfg.Baits, config.BaitConfig{ID: id})
	// (cfg.Version stays as it is: it says which baits setup has offered you,
	// and adding one by hand doesn't mean you've seen the others.)
	return config.SaveConfig(cfg)
}

// RenameBaits gives this install a new set of bait names (see baits: every
// install has its own), removes the baits whose names changed and plants
// them again under the new ones. Baits you added yourself keep their path.
func RenameBaits(cfg *config.Config) (string, error) {
	b := make([]byte, 8)
	rand.Read(b)
	cfg.User.Variant = hex.EncodeToString(b)
	// The new names, kept off files of your own (see baits.Settle). ABA's own
	// baits, still under their old names, aren't in the way.
	cfg.User.Names = nil
	ours := map[string]bool{}
	if st, err := config.LoadState(); err == nil {
		for _, bs := range st.Baits {
			for _, f := range bs.Files {
				ours[paths.Key(f.Path)] = true
			}
		}
	}
	custom := map[string]bool{}
	for _, bc := range cfg.Baits {
		custom[bc.ID] = bc.Path != ""
		if spec, ok := baits.ByID(bc.ID); ok && bc.Path == "" {
			baits.Settle(spec, &cfg.User, ours)
		}
	}
	if err := config.SaveConfig(cfg); err != nil {
		return "", err
	}
	moved := 0
	err := config.UpdateState(func(st *config.State) error {
		people.FillOwners(st, cfg.User)
		// Baits that live inside another one first (see plantBaits).
		for _, dependentsFirst := range []bool{true, false} {
			for id, bs := range st.Baits {
				spec, ok := baits.ByID(id)
				if !ok || custom[id] || bs.Status == "retired" || (len(spec.RequiresAny) > 0) != dependentsFirst || !baits.Moved(bs, spec, cfg.User) {
					continue
				}
				if baits.Remove(bs, st.OwnerOf(bs, cfg.User)) != nil {
					continue // stays where it is, and on record: see plantBaits
				}
				delete(st.Baits, id)
				moved++
			}
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if _, err := SyncBaits(cfg); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d baits renamed", moved), nil
}

// ReplantBait plants bait id again with fresh fake content: the same fake
// person as every bait, new passwords, keys and tokens, under the same
// names. It's taken away and planted again the way any bait is (package
// baits' guard: each file through the person's own folders, never over a
// file that isn't ABA's), so only a bait whose files are all ABA's, as ABA
// left them, is replanted (baits.Replantable). Baits that live inside it
// (a wallet inside a fake browser) are replanted with it.
func ReplantBait(cfg *config.Config, id string) (string, error) {
	listed := false
	for _, b := range cfg.Baits {
		listed = listed || b.ID == id
	}
	if !listed {
		return "", fmt.Errorf("no bait %q", id)
	}
	var names []string
	var removeErr error // a removal that went part of the way (saved as it is: see below)
	err := config.UpdateState(func(st *config.State) error {
		people.FillOwners(st, cfg.User)
		bs := st.Baits[id]
		if why := baits.Replantable(bs); why != "" {
			return fmt.Errorf("%s wasn't replanted: %s", id, why)
		}
		order := []string{}
		for oid, obs := range st.Baits {
			spec, ok := baits.ByID(oid)
			if oid == id || !ok || len(spec.RequiresAny) == 0 || obs.Status == "retired" || len(obs.Files) == 0 {
				continue
			}
			for _, d := range bs.CreatedDirs {
				if paths.Under(obs.Files[0].Path, d) {
					if why := baits.Replantable(obs); why != "" {
						return fmt.Errorf("%s wasn't replanted: %s, which lives inside it: %s", id, oid, why)
					}
					order = append(order, oid)
					break
				}
			}
		}
		order = append(order, id)
		for _, x := range order {
			if err := baits.Remove(st.Baits[x], st.OwnerOf(st.Baits[x], cfg.User)); err != nil {
				// Part of it may be gone already: Remove keeps on record only
				// the files still there. That's saved, as plantBaits does, so
				// the record never claims files (or tripwires) that aren't
				// there: the health check doesn't report a bait that went
				// missing because ABA took it away.
				removeErr = fmt.Errorf("couldn't take %s away to plant it again (%v); what's left of it stays as it is, try again in a moment", x, err)
				return nil
			}
			names = append(names, st.Baits[x].Name)
			delete(st.Baits, x)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	// Plant what was taken away (all of it, or what came off before the
	// error), and put right what's left of a bait that came off only in part.
	if _, err := SyncBaits(cfg); err != nil {
		if removeErr != nil {
			return "", fmt.Errorf("%v; and planting again: %w", removeErr, err)
		}
		return "", err
	}
	if removeErr != nil {
		return "", removeErr
	}
	st, err := config.LoadState()
	if err != nil {
		return "", err
	}
	if bs := st.Baits[id]; bs == nil || bs.Status != "ok" {
		return "", fmt.Errorf("%s was taken away but couldn't be planted again: aba doctor --fix tries once more", id)
	}
	return "planted again with fresh fake content: " + strings.Join(names, ", "), nil
}

// SyncBaits makes the planted baits match cfg.Baits (create new, remove deselected).
func SyncBaits(cfg *config.Config) (string, error) {
	sec, err := config.LoadSecrets()
	if err != nil {
		sec = &config.Secrets{}
	}
	return plantBaits(cfg, sec)
}

func plantBaits(cfg *config.Config, sec *config.Secrets) (string, error) {
	var r planting
	err := config.UpdateState(func(st *config.State) error {
		r = syncBaitsIn(st, cfg, sec)
		return nil
	})
	if err != nil {
		return "", err
	}
	if len(r.errs) > 0 {
		return "", errors.New(strings.Join(r.errs, "; "))
	}
	return r.words(cfg.User.Name), nil
}

// words is the planting step's line: what's in place, what changed, and
// which baits wait for macOS or Windows to let ABA plant them.
func (r planting) words(name string) string {
	out := fmt.Sprintf("%d in place", r.n)
	if len(r.waiting) > 0 {
		out = fmt.Sprintf("%d of %d in place", r.n, r.n+len(r.waiting))
	}
	if r.created > 0 && r.created != r.n {
		out += fmt.Sprintf(", %d new", r.created)
	}
	if r.removed > 0 {
		out += fmt.Sprintf(", %d removed", r.removed)
	}
	if r.moved > 0 {
		out += fmt.Sprintf(", %d moved to %s's folders", r.moved, name)
	}
	if len(r.waiting) > 0 {
		out += "; " + waitingWords(r.waiting, r.waitWhy)
	}
	if len(r.notes) > 0 {
		out += "; " + strings.Join(r.notes, "; ")
	}
	return out
}

// waitingWords says which baits macOS or Windows didn't let ABA plant (see
// baits.Wait), why (on Windows: baits.SetupWaitingWhy) and what happens to
// them.
func waitingWords(names []string, why string) string {
	n := "1 bait waits"
	if len(names) > 1 {
		n = fmt.Sprintf("%d baits wait", len(names))
	}
	if why != "" {
		return n + " (" + strings.Join(names, ", ") + "): " + why
	}
	return n + " for Full Disk Access (" + strings.Join(names, ", ") + "): macOS didn't let setup make their folders. ABA plants them by itself once it's allowed"
}

// planting is what syncBaitsIn did.
type planting struct {
	created, removed, moved, n int
	errs, notes                []string
	waiting                    []string // names of the baits macOS or Windows refused: on the waiting list
	waitWhy                    string   // why they wait, where the system says more than macOS's words
}

// syncBaitsIn makes the baits on record in st match cfg.Baits (see
// plantBaits, which saves st).
func syncBaitsIn(st *config.State, cfg *config.Config, sec *config.Secrets) planting {
	created, removed, moved, n := 0, 0, 0, 0
	var errs, notes, waiting []string
	{
		// Whose each bait is (see BaitState.Owner): every one is changed and
		// taken away through its own person's folders.
		people.FillOwners(st, cfg.User)
		g := baits.GenFromPersona(st.Persona)
		st.Persona = g.Persona()
		for _, t := range sec.Canary.Tokens {
			g.Canary[t.Kind] = t.Data
		}
		want := map[string]config.BaitConfig{}
		for _, b := range cfg.Baits {
			want[b.ID] = b
		}
		// Remove baits that are no longer selected, and dependents (MetaMask)
		// whose host browser changed. Dependents go first so their files don't
		// keep the host's folders alive.
		host := baits.BrowserUserData(cfg.User, cfg.User.DecoyBrowser)
		// A bait from the catalog in someone else's folders: protection moved
		// to cfg.User (see Person), or an older version's re-run from another
		// account left it there. It moves to cfg.User's folders. (A bait you
		// made of a file of your own stays where it is, whoever's it is.)
		elsewhere := func(id string) bool {
			bs := st.Baits[id]
			return bs.Owner != "" && !strings.EqualFold(bs.Owner, cfg.User.SID) && want[id].Path == ""
		}
		drop := func(id string) bool {
			bs := st.Baits[id]
			if _, ok := want[id]; !ok {
				return true
			}
			if elsewhere(id) {
				return true
			}
			if spec, ok := baits.ByID(id); ok && len(spec.RequiresAny) > 0 && len(bs.Files) > 0 {
				return !paths.Under(bs.Files[0].Path, host)
			}
			return false
		}
		for _, dependentsFirst := range []bool{true, false} {
			for id, bs := range st.Baits {
				spec, _ := baits.ByID(id)
				if (len(spec.RequiresAny) > 0) != dependentsFirst || !drop(id) {
					continue
				}
				away := elsewhere(id)
				if bs.Status == "retired" && away {
					delete(st.Baits, id) // the other person's real app: nothing to take away
					continue
				}
				if err := baits.Remove(bs, st.OwnerOf(bs, cfg.User)); err != nil {
					// Keep it on record (and watched) rather than leave a decoy
					// nobody knows about: the next change to the baits, or
					// `aba bait remove` again, tries once more.
					if away {
						// Still watched where it is, and put right there.
						notes = append(notes, fmt.Sprintf("%s stays in the other account's folders for now (%v)", bs.Name, err))
						continue
					}
					if baits.Refused(err) {
						// macOS's privacy protection (see baits.Refused): not
						// a reason to fail setup. It stays on record, and the
						// next change to the baits tries again.
						notes = append(notes, fmt.Sprintf("macOS didn't let setup take away %s yet (%v): it stays for now", bs.Name, err))
						continue
					}
					errs = append(errs, fmt.Sprintf("couldn't take away bait %s (%v); it stays in place for now, try again in a moment", id, err))
					continue
				}
				delete(st.Baits, id)
				if away {
					moved++
				} else if _, still := want[id]; !still {
					removed++
				}
			}
		}
		// Create new ones (and re-assert existing ones).
		for _, b := range cfg.Baits {
			spec, ok := baits.SpecFor(b)
			if !ok {
				continue
			}
			if old := st.Baits[b.ID]; old != nil {
				if old.Status == "retired" {
					continue // the real app moved in: never plant fake data over it again
				}
				if probs := baits.Check(old); len(probs) > 0 {
					baits.Repair(old, spec, st.OwnerOf(old, cfg.User), g, probs)
				}
				continue
			}
			if baits.InstalledMarker(spec, cfg.User) != "" {
				delete(st.Waiting, b.ID)
				continue // installed since the plan was made
			}
			bs, err := baits.Create(spec, cfg.User, g)
			if err != nil && baits.Refused(err) && baits.Discard(bs, cfg.User) {
				// macOS's privacy protection kept setup out of its folder
				// (issue #102), or Windows didn't let it make the file
				// (Controlled folder access, or a Documents that isn't there:
				// issue #116): not a reason to fail. It waits, and the
				// service plants it once it may (baits.PlantWaiting).
				baits.Wait(st, spec, cfg.User, err, time.Now())
				waiting = append(waiting, spec.Name)
				continue
			}
			if err != nil {
				errs = append(errs, err.Error())
				if bs != nil && len(bs.Files) == 0 {
					continue
				}
			}
			st.Baits[b.ID] = bs
			delete(st.Waiting, b.ID)
			created++
		}
		baits.TidyWaiting(st, cfg)
		for _, b := range cfg.Baits {
			if bs := st.Baits[b.ID]; bs != nil && bs.Status != "retired" {
				n++
			}
		}
		st.RecordOwner(cfg.User)
		st.Protected = cfg.User.SID // see Person
	}
	r := planting{created: created, removed: removed, moved: moved, n: n, errs: errs, notes: notes, waiting: waiting}
	if len(waiting) > 0 {
		r.waitWhy = baits.SetupWaitingWhy(st, cfg.User)
	}
	return r
}

// errNotOurPools: the list next to aba.exe isn't this version's.
var errNotOurPools = errors.New("left out a list of mining pools that isn't this release's (ABA fetches its own)")

// installPools installs the miner trap's list of mining pools that came with
// the program (next to it: ABA-Setup.exe and a release's download put it
// there), only if it's this version's own (minertrap.PoolsSHA256): read
// once, checked, and those very bytes installed. Without one, or with
// another, an install keeps the list it has, or the service fetches its own
// release's, checked against the signed checksum list (see
// minertrap.PoolsFileName).
func installPools(self string) error {
	if !minertrap.Supported() {
		return nil
	}
	src := filepath.Join(filepath.Dir(self), minertrap.PoolsFileName)
	if paths.Same(src, minertrap.PoolsFile()) {
		return nil
	}
	b, err := ourPools(src)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return copyInto(bytes.NewReader(b), minertrap.PoolsFile())
}

// ourPools reads the list at src once and gives its bytes if it's this
// version's own (errNotOurPools if not).
func ourPools(src string) ([]byte, error) {
	f, err := os.Open(src)
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	f.Close()
	if err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != minertrap.PoolsSHA256 {
		return nil, errNotOurPools
	}
	if _, err := minertrap.ParsePools(b); err != nil {
		return nil, fmt.Errorf("%s: %w", src, err)
	}
	return b, nil
}

// CopyFile installs src at dst, moving a running dst out of the way first.
func CopyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	return copyInto(in, dst)
}

// copyInto puts what in holds at dst, the way CopyFile does.
func copyInto(in io.Reader, dst string) error {
	tmp := dst + ".new"
	os.Remove(tmp)
	// A program: executable, where the operating system keeps track of that.
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	// The old binary may be running (e.g. this is `aba install` from PATH);
	// it can be renamed out of the way while it runs (Windows allows that too).
	// Old copies can still be in use (e.g. an alert popup nobody clicked), so
	// each gets a unique name and is deleted now or at the next reboot.
	if olds, _ := filepath.Glob(dst + ".old*"); len(olds) > 0 {
		for _, o := range olds {
			os.Remove(o)
		}
	}
	if _, err := os.Stat(dst); err == nil {
		old := fmt.Sprintf("%s.old-%d", dst, time.Now().UnixNano())
		if err := os.Rename(dst, old); err != nil {
			return err
		}
		scheduleDelete(old)
	}
	return os.Rename(tmp, dst)
}

// customBaits checks the files you made baits (see baits.CustomPath). One
// that isn't taken any more (made a bait under an older version, outside
// your home folder or reached through a link) is left out, and said why.
func customBaits(files []string, u config.UserInfo) (keep []config.BaitConfig, leftOut []string) {
	for _, p := range files {
		cp, err := baits.CustomPath(filepath.Clean(p), u)
		if err != nil {
			leftOut = append(leftOut, fmt.Sprintf("%s is no longer a bait (%v)", p, err))
			continue
		}
		keep = append(keep, config.BaitConfig{ID: CustomID(cp), Path: cp})
	}
	return keep, leftOut
}

// ---- Uninstall ----

// CanaryLinks are the pages where the canary tokens ABA made are turned off:
// to show the person (privately: each link manages its token) before
// uninstalling deletes them with the secrets file.
func CanaryLinks() []string {
	var out []string
	if s, err := config.LoadSecrets(); err == nil {
		for _, t := range s.Canary.Tokens {
			if t.ManageURL != "" {
				out = append(out, t.ManageURL)
			}
		}
	}
	return out
}

// What uninstalling does to the system, swapped in tests.
var (
	stopService = svcctl.Delete
	// netShieldOn: NetShield is switched on in ABA's settings.
	netShieldOn = func() bool {
		cfg, err := config.LoadConfig()
		return err == nil && cfg.NetShield.On
	}
	// takeNetShieldOut removes NetShield's DNS setting, its lists and (macOS)
	// ABA's address on the loopback interface: removed is whether anything
	// was still there.
	takeNetShieldOut = func() (removed bool, err error) {
		removed, err = netshield.Disengage()
		netshield.RemoveLists()
		alias, err2 := netshield.ReleaseAddr(netip.MustParseAddr(netshield.Addr))
		if err == nil {
			err = err2
		}
		return removed || alias, err
	}
)

// UninstallSteps removes ABA. Alerts and logs are kept unless purge. (The
// canary tokens' links: CanaryLinks, beforehand.)
func UninstallSteps(purge bool) []Step {
	// Whether NetShield was on, read before the service stops: it takes
	// NetShield out as it stops, and the step below would then find
	// nothing and say "it wasn't on" (0.11 release test).
	shieldWasOn := false
	steps := []Step{
		{Name: "Stopping and removing the service", Run: func() (string, error) {
			shieldWasOn = netShieldOn()
			return "", stopService()
		}},
		// Only once the service is gone (if removing it fails, the warning
		// stays). A check waiting meanwhile says nothing: it looks first
		// whether it's still installed.
		{Name: "Removing the \"ABA isn't running\" warning", Soft: true, Run: func() (string, error) { return "", watchdog.Remove() }},
		{Name: "Removing the miner trap", Run: func() (string, error) {
			n, err := minertrap.Remove()
			if n == 0 && err == nil {
				return "it wasn't on", nil
			}
			return "mining pools' names resolve normally again", err
		}},
		{Name: "Taking NetShield out", Run: func() (string, error) {
			removed, err := takeNetShieldOut()
			if !removed && !shieldWasOn && err == nil {
				return "it wasn't on", nil
			}
			return "name lookups go straight to your DNS servers again", err
		}},
		{Name: "Deleting ABA's ransomware-undo copies", Soft: true, Run: func() (string, error) {
			if undo.Sys().Supported() != nil {
				return "", nil
			}
			if unlock, err := undo.Lock(2 * time.Minute); err == nil {
				defer unlock()
			}
			lines, err := undo.TurnOff(undo.Sys())
			return strings.Join(lines, "; "), err
		}},
		{Name: "Releasing frozen processes and network blocks", Soft: true, Run: func() (string, error) {
			rep, err := respond.Release("")
			if err != nil {
				return "", err
			}
			netguard.RemoveAll()
			return strings.Join(rep.Lines, "; "), nil
		}},
		{Name: "Removing baits", Run: func() (string, error) {
			n := 0
			var left []string     // baits that couldn't be deleted (all or in part)
			refused := false      // by macOS's privacy protection (baits.Refused)
			var u config.UserInfo // whose baits (no config: they stay, see baits.Remove)
			if cfg, err := config.LoadConfig(); err == nil {
				u = cfg.User
			}
			err := config.UpdateState(func(st *config.State) error {
				// Each through its own person's folders (see BaitState.Owner):
				// none is left behind in an account ABA protected before.
				people.FillOwners(st, u)
				// Baits that live inside another one (MetaMask inside a fake
				// browser) first: a folder ABA made is only removed once it's
				// empty, so the browser's goes after what's inside it.
				ids := make([]string, 0, len(st.Baits))
				for id := range st.Baits {
					ids = append(ids, id)
				}
				inside := func(id string) bool { s, ok := baits.ByID(id); return ok && len(s.RequiresAny) > 0 }
				sort.SliceStable(ids, func(i, j int) bool { return inside(ids[i]) && !inside(ids[j]) })
				dirs := map[string][]string{} // folders ABA made, by whose they are
				owners := map[string]config.UserInfo{}
				for _, id := range ids {
					o := st.OwnerOf(st.Baits[id], u)
					dirs[o.SID] = append(dirs[o.SID], st.Baits[id].CreatedDirs...)
					owners[o.SID] = o
					if err := baits.Remove(st.Baits[id], o); err != nil {
						// Said, not kept quiet: what's left is fake data
						// nothing watches any more.
						left = append(left, fmt.Sprintf("%s (%v)", st.Baits[id].Name, err))
						refused = refused || baits.Refused(err)
					} else {
						n++
					}
					delete(st.Baits, id)
				}
				for sid, ds := range dirs {
					if o := owners[sid]; o.Profile != "" || o.SID != u.SID {
						baits.RemoveCreatedDirs(ds, o)
					}
				}
				st.Waiting = nil // never planted: nothing to take away
				return nil
			})
			out := removedWords(n, left, refused)
			if len(left) > 0 && !refused {
				out += baits.LeftBehindHint() // (Windows: Controlled folder access, #116)
			}
			return out, err
		}},
	}
	steps = append(steps, restoreSteps()...)
	steps = append(steps, []Step{
		{Name: "Removing from PATH", Soft: true, Run: func() (string, error) { return "", RemoveFromPath(paths.InstallDir()) }},
	}...)
	steps = append(steps, removeAppSteps()...)
	steps = append(steps, []Step{
		{Name: "Deleting program files", Soft: true, Run: deleteProgramFiles},
		{Name: "Cleaning up data", Run: func() (string, error) {
			if purge {
				err := os.RemoveAll(paths.DataDir())
				tidyAfterData()
				return "everything deleted", err
			}
			for _, f := range []string{paths.ConfigFile(), paths.StateFile(), paths.SecretsFile(), paths.TestFile(), paths.ClipboardTestFile(), paths.PublicStatusFile(),
				paths.AppWelcomedFile(), paths.TourFile(), paths.WhatsNewFile()} { // (a new install has its welcome tour again)
				os.Remove(f)
			}
			// The state's backup copy, and any damaged state file set aside
			// (see config.LoadState).
			os.Remove(paths.StateFile() + ".bak")
			if old, _ := filepath.Glob(paths.StateFile() + ".damaged-*"); len(old) > 0 {
				for _, f := range old {
					os.Remove(f)
				}
			}
			return "kept alert history in " + paths.DataDir(), nil
		}},
	}...)
	return steps
}

// removedWords says how removing the baits went: n removed, and the ones
// left (in part) with why. Uninstalling goes on: what's left is fake data.
func removedWords(n int, left []string, refused bool) string {
	out := fmt.Sprintf("%d removed", n)
	if len(left) == 0 {
		return out
	}
	out += fmt.Sprintf("; left behind (fake data, safe to delete yourself): %s", strings.Join(left, "; "))
	if refused {
		out += ". macOS didn't let ABA delete these files: delete them in Finder"
	}
	return out
}

// AppControlHint adds to err why it most likely happened when Windows
// refuses programs it doesn't know (Smart App Control on, S mode): ABA's
// aren't signed yet.
func AppControlHint(err error) error {
	switch {
	case err == nil:
		return nil
	case sysenv.SMode():
		return fmt.Errorf("%w. Windows is in S mode, which only runs apps from the Microsoft Store, so ABA can't run here", err)
	case sysenv.SmartAppControl() == "on":
		return fmt.Errorf("%w. Smart App Control is on: it blocks programs that aren't signed or known to Microsoft, and ABA's aren't signed yet (see `aba doctor`)", err)
	}
	return err
}

// Reload asks the running service to re-read its configuration.
func Reload() error { return svcctl.Send(svcctl.Reload) }

// ScheduleDelete deletes p now or, if it can't be (a program still open on
// Windows), when the PC next starts.
func ScheduleDelete(p string) { scheduleDelete(p) }
