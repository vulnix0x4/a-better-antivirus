package service

import (
	"slices"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// trustedNote is what an alert says once its program was trusted.
const trustedNote = "you trusted this program"

// closeTrusted answers the open alerts whose program you've trusted since
// some other way (the app's Trusted page, `aba ignore add`), and that only
// wait for that answer: nothing of theirs is frozen, cut off or isolated.
// Before, such an alert stayed open for good, and the app opened it again
// every time it started.
func closeTrusted(cfg *config.Config, st *config.State, list []*alerts.Alert) []string {
	var closed []string
	for _, a := range list {
		if !slices.Equal(alerts.Answers(a, st), []string{"trust"}) || !trustedBy(cfg.Ignore, a) {
			continue
		}
		if _, err := updateAlert(a.ID, func(x *alerts.Alert) {
			if x.Status == "open" {
				x.Status, x.Note = "resolved", trustedNote
			}
		}); err == nil {
			closed = append(closed, a.ID)
		}
	}
	return closed
}

// updateAlert is alerts.Update (a test swaps it).
var updateAlert = alerts.Update

// trustedBy reports whether one of rules covers a's program for every bait
// it touched, going by what the alert recorded about it.
func trustedBy(rules []config.IgnoreRule, a *alerts.Alert) bool {
	p := a.Process
	if p == nil || p.Image == "" {
		return false
	}
	for _, r := range rules {
		if r.Path == "" && r.Signer == "" && r.SHA256 == "" {
			continue
		}
		if r.Path != "" && !classify.Glob(r.Path, p.Image) {
			continue
		}
		if r.Signer != "" && (!p.Signature.Valid || !strings.Contains(strings.ToLower(p.Signature.Signer), strings.ToLower(r.Signer))) {
			continue
		}
		if r.SHA256 != "" && !strings.EqualFold(r.SHA256, p.SHA256) {
			continue
		}
		if r.CommandLine != "" && !classify.SameCommandLine(r.CommandLine, p.CommandLine) {
			continue
		}
		if r.Dir != "" && r.Dir != p.Dir {
			continue
		}
		all := len(a.Baits) > 0
		for _, b := range a.Baits {
			all = all && r.CoversBait(b.ID)
		}
		if all {
			return true
		}
	}
	return false
}
