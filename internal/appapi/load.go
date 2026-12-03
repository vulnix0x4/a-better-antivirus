package appapi

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/activity"
	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
)

// The app stays clear of the packages that freeze, cut off and update
// (package update brings install, respond and the firewall code with it):
// what does those things is the CLI. So the two version checks are here,
// the same as update.Newer and update.Updatable (a test keeps them so).

// Newer reports whether release tag is newer than version current (only
// vX.Y.Z and vX.Y.Z-beta.N compare; a beta comes before its release).
func Newer(current, tag string) bool {
	c, ok1 := parseVersion(current)
	t, ok2 := parseVersion(tag)
	return ok1 && ok2 && compareVersions(t, c) > 0
}

// Updatable reports whether a build of version v updates itself.
func Updatable(v string) bool { _, ok := parseVersion(v); return ok }

// isBeta: v is a beta version (vX.Y.Z-beta.N).
func isBeta(v string) bool { p, ok := parseVersion(v); return ok && p[3] < releaseRank }

// releaseRank is a release's 4th number: after any of its betas.
const releaseRank = 1 << 30

// parseVersion reads vX.Y.Z (4th number releaseRank) or vX.Y.Z-beta.N
// (4th number N, from 1), as update.ParseVersion does.
func parseVersion(v string) ([4]int, bool) {
	var out [4]int
	plain := func(s string) bool {
		return s != "" && len(s) <= 6 && strings.Trim(s, "0123456789") == "" && (s == "0" || s[0] != '0')
	}
	v, ok := strings.CutPrefix(strings.TrimSpace(v), "v")
	if !ok {
		return out, false
	}
	out[3] = releaseRank
	if core, pre, ok := strings.Cut(v, "-"); ok {
		n, ok := strings.CutPrefix(pre, "beta.")
		if !ok || !plain(n) || n == "0" {
			return out, false
		}
		out[3], _ = strconv.Atoi(n)
		v = core
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		if !plain(p) {
			return out, false
		}
		out[i], _ = strconv.Atoi(p)
	}
	return out, true
}

func compareVersions(a, b [4]int) int {
	for i := range a {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// maxAlerts is how many alerts the app reads (newest first): the ones the
// status file's counts are of too (alerts.Window).
const maxAlerts = alerts.Window

// Load reads everything the screens are built from (administrators only:
// the data folder is closed to everyone else). version is the app's.
func Load(version string) (*Source, error) {
	cfg, err := config.LoadConfig()
	if err != nil {
		return nil, err
	}
	st, err := config.LoadState()
	if err != nil {
		return nil, err
	}
	list, err := alerts.List(maxAlerts)
	if err != nil {
		return nil, err
	}
	s := &Source{Version: version, Now: time.Now(), Config: cfg, State: st, Alerts: list,
		ClipboardSupported: runtime.GOOS == "windows", MinersSupported: runtime.GOOS == "windows", TraySupported: runtime.GOOS == "windows",
		Updatable: Updatable(version), Newer: Newer, Shield: LoadShield()}
	if svc, err := svcctl.Status(); err == nil && svc == svcctl.Running {
		s.ServiceRunning = true
	}
	if sec, err := config.LoadSecrets(); err == nil {
		s.Secrets = sec
		if sec.Phone.Enabled() {
			s.PhoneVia = sec.Phone.Kind
		}
	}
	if l, err := activity.Load(activity.File()); err == nil {
		s.Activity = l
	}
	if st.ServiceVersion != "" && version == "dev" {
		s.Version = st.ServiceVersion
	}
	return s, nil
}

// LoadAlert reads one alert by its exact ID (no prefixes: the page passes
// IDs it was given).
func LoadAlert(id string) (*alerts.Alert, error) {
	if !ValidAlertID(id) {
		return nil, fmt.Errorf("not an alert: %q", id)
	}
	if !AlertExists(id) {
		return nil, fmt.Errorf("no alert %s", id)
	}
	return alerts.Load(id)
}

// AlertExists reports whether alert id has a file (exactly that name).
func AlertExists(id string) bool {
	if !ValidAlertID(id) {
		return false
	}
	fi, err := os.Lstat(filepath.Join(paths.AlertsDir(), id+".json"))
	return err == nil && fi.Mode().IsRegular()
}

// BaitExists reports whether bait id is planted.
func BaitExists(id string) bool {
	if !ValidBaitID(id) {
		return false
	}
	st, err := config.LoadState()
	if err != nil {
		return false
	}
	b := st.Baits[id]
	return b != nil && b.Status != "retired"
}

// InCatalog reports whether id is a bait of this system's catalog.
func InCatalog(id string) bool {
	_, ok := baits.ByID(id)
	return ok && ValidBaitID(id)
}

// RuleExists reports whether an ignore rule has ID id.
func RuleExists(id string) bool {
	if !ValidRuleID(id) {
		return false
	}
	cfg, err := config.LoadConfig()
	if err != nil {
		return false
	}
	for _, r := range cfg.Ignore {
		if r.ID() == id {
			return true
		}
	}
	return false
}

// DiskExists checks IDs against the files on disk.
var DiskExists = Exists{Alert: AlertExists, Bait: BaitExists, Catalog: InCatalog, Rule: RuleExists}

// LoadLocked builds the locked view from the status file anyone may read.
func LoadLocked(version, alertID string) *Locked {
	p, err := config.LoadPublic()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		p = nil
	}
	if !ValidAlertID(alertID) {
		alertID = ""
	}
	return LockedView(p, version, alertID, time.Now())
}

// LoadPlan adds the bait catalog for this PC to s (for Catalog): which
// baits fit, from what's installed. It only looks at whether files and
// folders are there, never into them.
func (s *Source) LoadPlan() {
	ours := map[string]bool{}
	for id, b := range s.state().Baits {
		if b.Status != "retired" {
			ours[id] = true
		}
	}
	s.Plan = baits.Plan(s.cfg().User, ours)
}
