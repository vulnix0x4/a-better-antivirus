# Release security

How ABA's releases are protected, and what the maintainer has to set up for it. The short version: **the release
key is the most valuable secret ABA has.** Whoever can sign with it can make every PC with automatic updates on run
their code as SYSTEM. Everything here is about making that key hard to use for anyone but the maintainer, and
survivable if it leaks.

## What protects a release

| Step | What it stops |
|---|---|
| `SHA256SUMS*.txt` signed with the ed25519 release key; the public half is compiled into ABA | a swapped file on GitHub's CDN, a mirror, a TLS-intercepting proxy |
| Versions are in the signed file names; `Newer()` refuses anything not strictly newer | replaying an old signed release, downgrades |
| Next keys and revoked keys (`update.NextKeys`, `update.RevokedKeys`) | a lost or leaked key being the end of automatic updates |
| Automatic updates wait (`aba update delay`, 3 days by default) from when a PC first sees a version, release or beta; one taken down meanwhile is never installed | a version made with a stolen CI key or from a taken-over account reaching every PC on day one |
| Only a backup key (offline) can mark a version urgent, so it skips the wait | a real emergency fix waiting three days, without giving the same shortcut to whoever has the CI key |
| Every job that can read `ABA_SIGNING_KEY` runs in the `release` environment (Windows, Linux and macOS) | a workflow or job outside the release path reaching the key |
| No default token permissions in `release.yml`; each job asks for what it needs; checkouts don't keep the token | a step (or a compromised dependency) using the token for more than its job |
| Third-party actions pinned by full commit SHA, the tag in a comment (Dependabot keeps them current) | a moved or hijacked tag of an action running with the signing key in its environment |
| Build provenance (SLSA) for every file in each signed checksum list | a binary that wasn't built by `release.yml` from the tagged commit passing unnoticed |
| `security.yml`: govulncheck, CodeQL, OpenSSF Scorecard | known-vulnerable dependencies, common bug classes, supply-chain hygiene slipping |

What none of this stops on its own: someone who can push a `v*` tag **and** get the release jobs to run with
`ABA_SIGNING_KEY`. That is what the GitHub settings below are for.

## GitHub settings the maintainer must make

These live in the repository's settings, not in the code, so a pull request can't make them.

1. **Make `ABA_SIGNING_KEY` an environment secret of `release`**, and delete any repository secret of the same
   name. All three signing jobs now run in the `release` environment; a repository secret is readable by any
   workflow, whatever environment it runs in.
2. **`release` environment → Required reviewers:** the maintainer (and anyone else trusted to ship). A pushed tag
   then waits for an approval before anything is signed. With more than one reviewer, tick *Prevent
   self-review*.
3. **`release` environment → Deployment branches and tags:** *Selected*, tag pattern `v*`.
4. **Rulesets → Tags:** protect `v*` (no deletion, no update, only the maintainer may create).
5. **Branch protection on `main`:** require pull requests and the CI, Security and Installer checks.
6. **Account:** a hardware security key (WebAuthn) as the second factor; no SMS.

Steps 1 to 3 together mean a stolen GitHub token, or a contributor with write access, can push a tag but can't
get it signed.

## Making the next key (once, offline)

A next key is made ahead of time and kept on no computer that's online; its public half ships in ABA already. If
the current key leaks, the release that rotates is signed with the next one, which every PC already trusts.

```sh
# On an offline machine (a live USB with no network is enough), from a checkout of the repository:
go run ./scripts/keygen next.key
# prints the public half (base64): put it in update.NextKeys
# Copy next.key to two encrypted USB drives kept in different places. Then wipe it from the machine.
```

Then, in a normal release:

```go
// internal/update/update.go
var NextKeys = []string{"<base64 public half of next.key>"}
```

From that version on, PCs accept releases signed with either key.

## If the release key leaks

1. **Take the bad version(s) down** at once: delete them on GitHub, so no more PCs install them. PCs with
   automatic updates on wait three days from when they first saw a version, so most haven't installed it yet, and
   a version taken down is never installed. (Unless it was marked urgent: that takes the backup key, which never
   leaves the maintainer's offline machine.)
2. **Revoke and rotate**, in one release signed with the next key:

   ```go
   var PublicKey = "<the next key's public half>"
   var NextKeys = []string{"<a new next key, made offline as above>"}
   var RevokedKeys = []string{"<the leaked key's public half>"}
   ```

   Sign its checksum lists on the offline machine, for example
   `ABA_SIGNING_KEY_FILE=next.key go run ./scripts/sign SHA256SUMS.txt SHA256SUMS.txt.sig` (the same for the Linux
   and macOS lists), and upload the `.sig` files to the release.
3. Update `$releaseKey` in `install.ps1` and `RELEASE_KEY` in `install.sh` to the new key in the same commit.
4. Replace the `ABA_SIGNING_KEY` environment secret with the new current key, or stop keeping it on GitHub at all
   (below).
5. Publish an advisory saying which versions were affected, and asking people who updated by hand to reinstall.

A PC still on a version from before `NextKeys` had a key can only be moved to the new key by hand (reinstalling
with the updated `install.ps1` or `install.sh`).

## Shipping an urgent fix

Automatic updates wait three days (`aba update delay`) before installing a new version. For a fix that can't
wait (something being exploited), mark the release urgent: PCs then install it at their next check (once a day,
an hour or two apart from one PC to the next).

The mark is a second signature, made with the **backup key** on the offline machine, over the release's checksum
list for each system, bound to the tag. The key CI signs with can't make one (ABA refuses it, and `scripts/sign`
won't), so a stolen CI key or a taken-over account can't use the shortcut; that is the case the wait is for.

```sh
# On the offline machine, with the three published checksum lists of the release:
for l in SHA256SUMS.txt SHA256SUMS-linux.txt SHA256SUMS-macos.txt; do
  ABA_SIGNING_KEY_FILE=next.key go run ./scripts/sign -urgent vX.Y.Z "$l" "$l.urgent.sig"
done
# Then upload the three .urgent.sig files to the release (Edit release → attach files).
```

A mark covers one version and its lists only: it can't be moved to another release, and re-uploading the
checksum lists breaks it. Each use brings the backup key out, so keep it for real emergencies.

## Moving signing off GitHub (a next step)

With the settings above, signing needs an approved run, but the key still sits on GitHub. To take it off:

1. CI builds and publishes the release **as a draft**, with the unsigned checksum lists and their attestations.
2. The maintainer downloads the lists, checks their attestations
   (`gh attestation verify SHA256SUMS.txt --repo vulnix0x4/a-better-antivirus`), signs them on their own machine
   with `ABA_SIGNING_KEY_FILE` (ideally from a hardware token), uploads the `.sig` files and publishes the draft.

`scripts/sign` already reads the key from a file. What's left is splitting `release.yml` into "build a draft" and
"check the published release" (`installer/verify.ps1` and `scripts/packages-linux.sh` need the signatures), which
changes how every release is made, so it's left to the maintainer.

## Checking a release yourself

```sh
gh release download vX.Y.Z --repo vulnix0x4/a-better-antivirus -p 'ABA-Setup.exe' -p 'SHA256SUMS.txt*'
sha256sum -c --ignore-missing SHA256SUMS.txt
gh attestation verify ABA-Setup.exe --repo vulnix0x4/a-better-antivirus
```

The attestation says which workflow, commit and tag built the file. It doesn't replace the signature check (that
is what ABA itself relies on), but it shows whether a signed file really came out of `release.yml`.
