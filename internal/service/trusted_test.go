package service

import (
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// The owner's own PC: copilotapp.exe opened the password-list bait (an alert
// that stopped nothing), the program was trusted afterwards from the app's
// Trusted page, and the alert stayed open: the app opened "Caught." on it
// every time it started.
func TestTrustedProgramClosesItsOpenAlerts(t *testing.T) {
	root := "/opt"
	if runtime.GOOS == "windows" {
		root = `C:\Program Files`
	}
	img := filepath.Join(root, "WindowsApps", "copilotapp.exe")
	other := filepath.Join(root, "Other", "other.exe")
	mk := func(id, image string, baits ...string) *alerts.Alert {
		a := &alerts.Alert{ID: id, Status: "open", Kind: alerts.KindRead, Tier: config.TierWarn,
			Process: &alerts.Process{Image: image, Signature: provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Corporation"}}}
		for _, b := range baits {
			a.Baits = append(a.Baits, alerts.BaitHit{ID: b})
		}
		return a
	}
	copilot := mk("a1", img, "desktop-passwords")
	twoBaits := mk("a2", img, "desktop-passwords", "chrome-profile")
	untrusted := mk("a3", other, "desktop-passwords")
	frozen := mk("a4", img, "desktop-passwords")
	answered := mk("a5", img, "desktop-passwords")
	answered.Status = "resolved"
	st := config.NewState()
	st.Frozen = []config.FrozenProcess{{AlertID: "a4", PID: 9}}
	cfg := &config.Config{Ignore: []config.IgnoreRule{{Path: img, Signer: "Microsoft Corporation", Baits: []string{"desktop-passwords"}}}}

	var updated []string
	old := updateAlert
	updateAlert = func(id string, fn func(*alerts.Alert)) (*alerts.Alert, error) {
		updated = append(updated, id)
		return nil, nil
	}
	defer func() { updateAlert = old }()

	closed := closeTrusted(cfg, st, []*alerts.Alert{copilot, twoBaits, untrusted, frozen, answered})
	if !slices.Equal(closed, []string{"a1"}) || !slices.Equal(updated, []string{"a1"}) {
		t.Fatalf("closed %v: want only the trusted program's alert that waits for nothing but that answer (not one on a bait the rule doesn't cover, another program's, a frozen one or an answered one)", closed)
	}

	// A rule pinned to a file's hash covers only that file.
	cfg.Ignore = []config.IgnoreRule{{Path: img, SHA256: "aa"}}
	copilot.Process.SHA256 = "bb"
	if closed := closeTrusted(cfg, st, []*alerts.Alert{copilot}); len(closed) != 0 {
		t.Fatalf("another file's hash: closed %v", closed)
	}
}
