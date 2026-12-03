// Command sign signs a release's SHA256SUMS.txt with the release key.
//
//	ABA_SIGNING_KEY=<base64 ed25519 seed> go run ./scripts/sign SHA256SUMS.txt SHA256SUMS.txt.sig
//
// It refuses to sign with a key ABA doesn't trust (update.TrustedKeys: the
// current key or a next key, never a revoked one), so a wrong or revoked
// secret fails the release instead of shipping updates nobody can install.
//
// The seed can also come from a file (ABA_SIGNING_KEY_FILE), for signing
// on the maintainer's own machine instead of in CI (docs/release-security.md).
//
// With -urgent it marks a release urgent instead: PCs install it without
// waiting (update.Urgent). Only a backup key (update.UrgentKeys) can, never
// the key CI signs with:
//
//	ABA_SIGNING_KEY_FILE=next.key go run ./scripts/sign -urgent v1.2.3 SHA256SUMS.txt SHA256SUMS.txt.urgent.sig
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/update"
)

func main() {
	args := os.Args[1:]
	urgentTag := ""
	if len(args) == 4 && args[0] == "-urgent" {
		urgentTag, args = args[1], args[2:]
		if !update.Updatable(urgentTag) {
			fail(urgentTag + " is not a version tag (vX.Y.Z or vX.Y.Z-beta.N)")
		}
	}
	if len(args) != 2 {
		fail("usage: sign [-urgent <tag>] <file> <signature-out>")
	}
	secret := os.Getenv("ABA_SIGNING_KEY")
	if f := os.Getenv("ABA_SIGNING_KEY_FILE"); f != "" && secret == "" {
		b, err := os.ReadFile(f)
		if err != nil {
			fail(err.Error())
		}
		secret = string(b)
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(secret))
	if err != nil || len(seed) != ed25519.SeedSize {
		fail("ABA_SIGNING_KEY is missing or not a base64 ed25519 seed")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	trusted := false
	for _, k := range update.TrustedKeys() {
		trusted = trusted || k.Equal(pub)
	}
	if !trusted {
		fail("ABA_SIGNING_KEY is not a release key built into ABA (internal/update: PublicKey or NextKeys, and not revoked)")
	}
	file, err := os.ReadFile(args[0])
	if err != nil {
		fail(err.Error())
	}
	msg := file
	if urgentTag != "" {
		backup := false
		for _, k := range update.UrgentKeys() {
			backup = backup || k.Equal(pub)
		}
		if !backup {
			fail("only a backup release key (internal/update: NextKeys) can mark a version urgent, never the key CI signs with")
		}
		msg = update.UrgentMessage(urgentTag, file)
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg)) + "\n"
	check := update.VerifySignature(msg, []byte(sig))
	if urgentTag != "" {
		check = update.VerifyUrgent(urgentTag, file, []byte(sig))
	}
	if check != nil {
		fail("self-check failed: " + check.Error())
	}
	if err := os.WriteFile(args[1], []byte(sig), 0o644); err != nil {
		fail(err.Error())
	}
	if urgentTag != "" {
		fmt.Println("marked", urgentTag, "urgent over", args[0])
		return
	}
	fmt.Println("signed", args[0])
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "sign:", msg)
	os.Exit(1)
}
