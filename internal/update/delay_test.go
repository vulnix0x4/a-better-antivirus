package update

import (
	"fmt"
	"testing"
	"time"
)

func TestOldEnough(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	cases := []struct {
		name      string
		published time.Time
		firstSeen time.Time
		delay     time.Duration
		want      bool
	}{
		{"no delay", now, now, 0, true},
		{"seen today", now.Add(-time.Hour), now, 3 * day, false},
		{"seen long enough ago", now.Add(-5 * day), now.Add(-3 * day), 3 * day, true},
		{"seen not quite long enough ago", now.Add(-5 * day), now.Add(-3*day + time.Minute), 3 * day, false},
		// An old date on a release this PC only just saw (an old release
		// given a new tag) doesn't skip the wait.
		{"old date, seen just now", now.Add(-300 * day), now, 3 * day, false},
		// A date in the future doesn't help or hurt.
		{"future date", now.Add(10 * day), now.Add(-4 * day), 3 * day, true},
		{"no date", time.Time{}, now.Add(-4 * day), 3 * day, true},
		{"no date, seen now", time.Time{}, now, 3 * day, false},
	}
	for _, c := range cases {
		r := &Release{Tag: "v1.0.0", PublishedAt: c.published}
		got, ready := r.OldEnough(c.delay, c.firstSeen, now)
		if got != c.want {
			t.Errorf("%s: OldEnough = %v (ready %s), want %v", c.name, got, ready, c.want)
		}
	}
}

func TestAged(t *testing.T) {
	day := 24 * time.Hour
	t0 := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	seen := map[string]time.Time{}
	rel := func(tag string) *Release { return &Release{Tag: tag, PublishedAt: t0.Add(-time.Hour)} }

	// Day 0: v1.0.1 comes out. Nothing is ready; it will be in 3 days.
	ready, next := Aged(seen, "v1.0.0", rel("v1.0.1"), 3*day, t0)
	if len(ready) != 0 || !next.Equal(t0.Add(3*day)) {
		t.Fatalf("day 0: ready %v, next %v", ready, next)
	}
	// Day 1 and 2: a release a day. The first one's wait doesn't restart.
	Aged(seen, "v1.0.0", rel("v1.0.2"), 3*day, t0.Add(day))
	ready, _ = Aged(seen, "v1.0.0", rel("v1.0.3"), 3*day, t0.Add(2*day))
	if len(ready) != 0 {
		t.Fatalf("day 2: %v ready already", ready)
	}
	// Day 3: v1.0.1 has been known for 3 days, the others not yet.
	ready, next = Aged(seen, "v1.0.0", rel("v1.0.3"), 3*day, t0.Add(3*day))
	if len(ready) != 1 || ready[0] != "v1.0.1" || !next.Equal(t0.Add(4*day)) {
		t.Fatalf("day 3: ready %v, next %v", ready, next)
	}
	// Day 5, still on v1.0.0: newest first.
	ready, _ = Aged(seen, "v1.0.0", rel("v1.0.3"), 3*day, t0.Add(5*day))
	if len(ready) != 3 || ready[0] != "v1.0.3" || ready[2] != "v1.0.1" {
		t.Fatalf("day 5: %v", ready)
	}
	// Once on v1.0.2, what's no newer is forgotten.
	Aged(seen, "v1.0.2", rel("v1.0.3"), 3*day, t0.Add(5*day))
	if _, ok := seen["v1.0.1"]; ok || len(seen) != 1 {
		t.Fatalf("old versions kept: %v", seen)
	}
}

// A release given an old publication date (an old release re-tagged by
// whoever took over the account) still waits from when this PC saw it.
func TestAgedIgnoresOldDate(t *testing.T) {
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	seen := map[string]time.Time{}
	r := &Release{Tag: "v9.0.0", PublishedAt: now.Add(-400 * 24 * time.Hour)}
	if ready, _ := Aged(seen, "v1.0.0", r, 72*time.Hour, now); len(ready) != 0 {
		t.Fatalf("installed at once: %v", ready)
	}
}

func TestAgedNoDelay(t *testing.T) {
	seen := map[string]time.Time{}
	ready, _ := Aged(seen, "v1.0.0", &Release{Tag: "v1.1.0"}, 0, time.Now())
	if len(ready) != 1 || ready[0] != "v1.1.0" {
		t.Fatalf("%v", ready)
	}
}

// At most maxSeen versions are kept, the newest.
func TestAgedCap(t *testing.T) {
	now := time.Now()
	seen := map[string]time.Time{}
	for i := 1; i <= maxSeen+5; i++ {
		seen[fmt.Sprintf("v1.0.%d", i)] = now
	}
	Aged(seen, "v1.0.0", nil, time.Hour, now)
	if len(seen) != maxSeen {
		t.Fatalf("%d kept", len(seen))
	}
	if _, ok := seen["v1.0.1"]; ok {
		t.Fatal("kept the oldest instead of the newest")
	}
	if _, ok := seen[fmt.Sprintf("v1.0.%d", maxSeen+5)]; !ok {
		t.Fatal("dropped the newest")
	}
}

// Betas wait like releases, and come before their release.
func TestAgedWithBetas(t *testing.T) {
	day := 24 * time.Hour
	t0 := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	seen := map[string]time.Time{}
	Aged(seen, "v1.0.0", &Release{Tag: "v1.1.0-beta.1"}, 3*day, t0)
	Aged(seen, "v1.0.0", &Release{Tag: "v1.1.0-beta.2"}, 3*day, t0.Add(day))
	ready, _ := Aged(seen, "v1.0.0", &Release{Tag: "v1.1.0"}, 3*day, t0.Add(2*day))
	if len(ready) != 0 {
		t.Fatalf("ready before waiting: %v", ready)
	}
	ready, _ = Aged(seen, "v1.0.0", &Release{Tag: "v1.1.0"}, 3*day, t0.Add(5*day))
	if len(ready) != 3 || ready[0] != "v1.1.0" || ready[1] != "v1.1.0-beta.2" || ready[2] != "v1.1.0-beta.1" {
		t.Fatalf("order: %v", ready)
	}
	Aged(seen, "v1.1.0-beta.2", &Release{Tag: "v1.1.0"}, 3*day, t0.Add(5*day))
	if _, ok := seen["v1.1.0-beta.1"]; ok || len(seen) != 1 {
		t.Fatalf("kept: %v", seen)
	}
}

// The urgent mark: only a backup key makes one, and it holds for one
// version's one checksum list.
func TestUrgentMark(t *testing.T) {
	ciPub, ciPriv := newKey(t)
	backupPub, backupPriv := newKey(t)
	withKeys(t, ciPub, []string{backupPub}, nil)

	sums := []byte("abc  aba_v1.2.3_windows_amd64.exe\n")
	mark := sign(backupPriv, UrgentMessage("v1.2.3", sums))
	if err := VerifyUrgent("v1.2.3", sums, mark); err != nil {
		t.Fatalf("backup key's mark refused: %v", err)
	}
	// The key CI signs with can't mark anything urgent.
	if err := VerifyUrgent("v1.2.3", sums, sign(ciPriv, UrgentMessage("v1.2.3", sums))); err == nil {
		t.Fatal("the CI key marked a version urgent")
	}
	// A mark is for one version and one list.
	if err := VerifyUrgent("v1.2.4", sums, mark); err == nil {
		t.Fatal("a mark moved to another version")
	}
	if err := VerifyUrgent("v1.2.3", []byte("def  aba_v1.2.3_windows_amd64.exe\n"), mark); err == nil {
		t.Fatal("a mark moved to another checksum list")
	}
	// A checksum-list signature, even the backup key's, isn't a mark.
	if err := VerifyUrgent("v1.2.3", sums, sign(backupPriv, sums)); err == nil {
		t.Fatal("a plain signature counted as an urgent mark")
	}
	// And a mark isn't a checksum-list signature.
	if err := VerifySignature(sums, mark); err == nil {
		t.Fatal("an urgent mark counted as a checksum-list signature")
	}
	_, stranger := newKey(t)
	if err := VerifyUrgent("v1.2.3", sums, sign(stranger, UrgentMessage("v1.2.3", sums))); err == nil {
		t.Fatal("a key ABA doesn't know marked a version urgent")
	}
	if err := VerifyUrgent("v1.2.3", sums, []byte("not base64!")); err == nil {
		t.Fatal("a malformed mark was accepted")
	}
}

// A revoked backup key marks nothing; without a backup key, nothing is urgent.
func TestUrgentNeedsAGoodBackupKey(t *testing.T) {
	ciPub, _ := newKey(t)
	backupPub, backupPriv := newKey(t)
	sums := []byte("x")
	mark := sign(backupPriv, UrgentMessage("v1.0.0", sums))

	withKeys(t, ciPub, []string{backupPub}, []string{backupPub})
	if err := VerifyUrgent("v1.0.0", sums, mark); err == nil {
		t.Fatal("a revoked backup key's mark was accepted")
	}
	withKeys(t, ciPub, nil, nil)
	if len(UrgentKeys()) != 0 {
		t.Fatal("urgent keys without a backup key")
	}
	if err := VerifyUrgent("v1.0.0", sums, mark); err == nil {
		t.Fatal("a mark was accepted with no backup key")
	}
}

// After a rotation (the backup key becomes PublicKey), the new backup key is
// the one that marks urgent, not the one CI now signs with.
func TestUrgentAfterRotation(t *testing.T) {
	oldPub, _ := newKey(t)
	wasBackupPub, wasBackupPriv := newKey(t)
	newBackupPub, newBackupPriv := newKey(t)
	withKeys(t, wasBackupPub, []string{newBackupPub}, []string{oldPub})
	sums := []byte("y")
	if err := VerifyUrgent("v2.0.0", sums, sign(newBackupPriv, UrgentMessage("v2.0.0", sums))); err != nil {
		t.Fatalf("new backup key refused: %v", err)
	}
	if err := VerifyUrgent("v2.0.0", sums, sign(wasBackupPriv, UrgentMessage("v2.0.0", sums))); err == nil {
		t.Fatal("the key CI signs with now still marks urgent")
	}
}

// The built-in keys: there is a backup key, so urgent marks can be made.
func TestBuiltInBackupKeyCanMarkUrgent(t *testing.T) {
	if len(UrgentKeys()) == 0 {
		t.Fatal("no built-in backup key: no version could be marked urgent")
	}
}
