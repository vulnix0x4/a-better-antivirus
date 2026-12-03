package update

// A version marked urgent installs at once on PCs that would otherwise wait
// (Config.UpdateDelay): a fix for something being exploited shouldn't sit
// for days. The mark is a second signature over the release's signed
// checksum list, made with a backup key (NextKeys), which is kept offline:
// never with the key CI signs with (PublicKey). Whoever steals the CI key, or
// takes over the account, can publish a version but can't mark it urgent, so
// the wait still holds against exactly them (docs/release-security.md).

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
)

// urgentDomain starts every message an urgent mark signs, so that a mark and
// a checksum-list signature can never stand in for each other.
const urgentDomain = "aba urgent release\n"

// UrgentMessage is what an urgent mark for release tag signs: the tag and
// the release's checksum list for one system, so a mark can't be moved to
// another version or another list.
func UrgentMessage(tag string, sums []byte) []byte {
	msg := make([]byte, 0, len(urgentDomain)+len(tag)+1+len(sums))
	msg = append(msg, urgentDomain...)
	msg = append(msg, tag...)
	msg = append(msg, '\n')
	return append(msg, sums...)
}

// UrgentKeys are the keys that may mark a version urgent: the trusted keys
// (TrustedKeys) other than PublicKey. Empty when there is no backup key.
func UrgentKeys() []ed25519.PublicKey {
	cur, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(PublicKey))
	var out []ed25519.PublicKey
	for _, k := range TrustedKeys() {
		if !k.Equal(ed25519.PublicKey(cur)) {
			out = append(out, k)
		}
	}
	return out
}

// VerifyUrgent checks sig (base64 ed25519, optional trailing newline), an
// urgent mark for release tag over its checksum list sums, against
// UrgentKeys.
func VerifyUrgent(tag string, sums, sig []byte) error {
	keys := UrgentKeys()
	if len(keys) == 0 {
		return errors.New("no backup release key built in: nothing can be marked urgent")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || len(raw) != ed25519.SignatureSize {
		return errors.New("urgent mark is malformed")
	}
	msg := UrgentMessage(tag, sums)
	for _, pub := range keys {
		if ed25519.Verify(pub, msg, raw) {
			return nil
		}
	}
	return errors.New("urgent mark is not signed with a backup release key")
}

// Urgent reports whether release r is marked urgent for this system: its
// checksum list is signed with a trusted release key, and its
// <list>.urgent.sig is a valid urgent mark over that list.
func Urgent(ctx context.Context, r *Release) bool {
	a, ok := r.asset(sumsName + ".urgent.sig")
	if !ok {
		return false
	}
	sums, err := signedSums(ctx, r)
	if err != nil {
		return false
	}
	sig, err := get(ctx, a.URL, maxSmall)
	if err != nil {
		return false
	}
	return VerifyUrgent(r.Tag, sums, sig) == nil
}
