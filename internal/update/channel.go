package update

// Update channels (docs/beta.md). Everyone is on "stable" unless they ask
// for "beta": a beta PC also takes pre-releases, a few days before
// everyone else. Both are signed with the same key and checked the same
// way (signedSums, fetchListed); the channel only decides which release
// is offered.
//
// Versions:
//
//	v1.2.3          a release (GitHub's "Latest")
//	v1.2.3-beta.4   a beta of v1.2.3 (a GitHub pre-release, never "Latest")
//
// A beta comes before its release (v1.2.3-beta.4 < v1.2.3), so a beta PC
// moves on to the release when it ships, and a PC switched back to stable
// waits for a release at least as new as the beta it runs. Nothing else
// (v1.2.3-rc1, pre-0.8.0-1, dev builds) is a version the updater offers or
// takes.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	Stable = "stable"
	Beta   = "beta"
)

// Channel is the channel a config value means ("" or anything unknown is
// stable).
func Channel(v string) string {
	if strings.EqualFold(strings.TrimSpace(v), Beta) {
		return Beta
	}
	return Stable
}

// Version is a release version: Core, and Beta (0 for the release itself).
type Version struct {
	Core [3]int
	Beta int
}

// ParseVersion reads vX.Y.Z or vX.Y.Z-beta.N (N from 1): the "v" is
// required and numbers have no leading zeros. Nothing else is allowed.
func ParseVersion(v string) (Version, bool) {
	var out Version
	v, ok := strings.CutPrefix(strings.TrimSpace(v), "v")
	if !ok {
		return out, false
	}
	if core, pre, ok := strings.Cut(v, "-"); ok {
		n, ok := strings.CutPrefix(pre, "beta.")
		if !ok || !plainNumber(n) || n == "0" {
			return out, false
		}
		out.Beta, _ = strconv.Atoi(n)
		v = core
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		if !plainNumber(p) {
			return out, false
		}
		out.Core[i], _ = strconv.Atoi(p)
	}
	return out, true
}

// plainNumber: digits only, at most 6, no leading zero (no sign, no
// spaces, no overflow, one way to write each number).
func plainNumber(s string) bool {
	return s != "" && len(s) <= 6 && strings.Trim(s, "0123456789") == "" && (s == "0" || s[0] != '0')
}

// Compare orders versions: -1, 0 or 1. A beta comes before its release.
func (a Version) Compare(b Version) int {
	for i := range a.Core {
		if a.Core[i] != b.Core[i] {
			if a.Core[i] < b.Core[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case a.Beta == b.Beta:
		return 0
	case a.Beta == 0: // the release, after any of its betas
		return 1
	case b.Beta == 0:
		return -1
	case a.Beta < b.Beta:
		return -1
	}
	return 1
}

// IsBeta reports whether tag is a beta version (vX.Y.Z-beta.N).
func IsBeta(tag string) bool { v, ok := ParseVersion(tag); return ok && v.Beta > 0 }

// IsStable reports whether tag is a release version (vX.Y.Z).
func IsStable(tag string) bool { v, ok := ParseVersion(tag); return ok && v.Beta == 0 }

// Allowed reports whether a PC on channel may install release r: a
// release it accepts at all, and a beta only on the beta channel.
func Allowed(channel string, r *Release) error {
	if err := consistent(r); err != nil {
		return err
	}
	if IsBeta(r.Tag) && Channel(channel) != Beta {
		return fmt.Errorf("refusing %s: a beta, and this PC is on the stable channel", r.Tag)
	}
	return nil
}

// consistent: a release the updater may take at all. Not a draft; a
// release version published as a release, a beta published as a
// pre-release. A beta tag published as a release (it would be everyone's
// "Latest") or a release tag left as a pre-release is a mistake, and taken
// by nobody.
func consistent(r *Release) error {
	switch {
	case r.Draft:
		return fmt.Errorf("refusing %s: a draft", r.Tag)
	case IsStable(r.Tag) && !r.Prerelease, IsBeta(r.Tag) && r.Prerelease:
		return nil
	case IsBeta(r.Tag):
		return fmt.Errorf("refusing %s: a beta that isn't marked as a pre-release", r.Tag)
	case IsStable(r.Tag):
		return fmt.Errorf("refusing %s: a release marked as a pre-release", r.Tag)
	}
	return fmt.Errorf("refusing %s: not a release version", r.Tag)
}

// Installable reports why channel can't take r now (nil if it can): what
// Allowed checks, and r having this system's files.
func Installable(channel string, r *Release) error {
	if err := Allowed(channel, r); err != nil {
		return err
	}
	if !complete(r) {
		return fmt.Errorf("%s has no files for this system", r.Tag)
	}
	return nil
}

// offers reports whether channel takes release r.
func offers(channel string, r *Release) bool {
	if consistent(r) != nil {
		return false
	}
	return IsStable(r.Tag) || Channel(channel) == Beta
}

// complete: r has this system's program and its signed checksum list. A
// release still being published (the Linux and macOS files come last), or
// a beta made without this system's files, isn't one this PC can take.
func complete(r *Release) bool {
	for _, name := range []string{AssetName(r.Tag), sumsName, sumsName + ".sig"} {
		if _, ok := r.asset(name); !ok {
			return false
		}
	}
	return true
}

// listPage and maxList: how many releases the beta channel reads, and how
// big that list may be. GitHub lists every file of each release (about
// 60 KB a release with all systems' files), far over maxSmall.
const (
	listPage = 20
	maxList  = 8 << 20
)

// Find asks GitHub for the newest release channel offers: on stable the
// "Latest" release, on beta the newest of the releases and betas (of the
// last listPage) that has this system's files.
func Find(ctx context.Context, channel string) (*Release, error) {
	if Channel(channel) == Stable {
		r, err := Latest(ctx)
		if err != nil {
			return nil, err
		}
		if !offers(Stable, r) {
			return nil, fmt.Errorf("check for updates: the latest release %s is not a release version", r.Tag)
		}
		return r, nil
	}
	b, err := get(ctx, ReleasesAPI+"?per_page="+strconv.Itoa(listPage), maxList)
	if err != nil {
		return nil, fmt.Errorf("check for updates: %w", err)
	}
	var list []Release
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("check for updates: %w", err)
	}
	best := Newest(Beta, list)
	if best == nil {
		return nil, errors.New("check for updates: no release found")
	}
	return best, nil
}

// Newest picks the newest release channel offers from list that has this
// system's files (nil if none).
func Newest(channel string, list []Release) *Release {
	var best *Release
	var bestV Version
	for i := range list {
		r := &list[i]
		if !offers(channel, r) || !complete(r) {
			continue
		}
		v, _ := ParseVersion(r.Tag)
		if best == nil || v.Compare(bestV) > 0 {
			best, bestV = r, v
		}
	}
	return best
}
