package defblind

import (
	"sort"
	"strings"
	"time"
)

// PoliciesKey is where policies live (under HKLM): Defender's and the
// browsers'. ABA watches all of it with one change notice.
const PoliciesKey = `SOFTWARE\Policies`

// DefenderPolicy is Defender's policy key, under HKLM.
const DefenderPolicy = PoliciesKey + `\Microsoft\Windows Defender`

// PolicyKeys are the keys (under HKLM) whose values the policy watch reads.
// The exclusion lists' keys: every value in them is an exclusion.
var PolicyKeys = []string{
	DefenderPolicy,
	DefenderPolicy + `\Real-Time Protection`,
	DefenderPolicy + `\Spynet`,
	DefenderPolicy + `\Exclusions\Paths`,
	DefenderPolicy + `\Exclusions\Processes`,
	DefenderPolicy + `\Exclusions\Extensions`,
	DefenderPolicy + `\Exclusions\IpAddresses`,
}

// abeName is the browser policy that switches App-Bound Encryption off when
// it's 0 (chromeenterprise.google/policies/#ApplicationBoundEncryptionEnabled).
const abeName = "ApplicationBoundEncryptionEnabled"

// Browsers are the Chromium browsers with App-Bound Encryption: their
// policy key (under HKLM) and their install folders (environment variables
// expanded by the caller), and who signs their programs.
var Browsers = []Browser{
	{Name: "Chrome", Policy: PoliciesKey + `\Google\Chrome`, Signer: "Google LLC",
		Dirs: []string{`%ProgramFiles%\Google\Chrome\Application`, `%ProgramFiles(x86)%\Google\Chrome\Application`}},
	// (Edge ships Google's Widevine, signed by Google, in its install
	// folder: WidevineCdm\_platform_specific\<arch>\widevinecdm.dll.)
	{Name: "Edge", Policy: PoliciesKey + `\Microsoft\Edge`, Signer: "Microsoft Corporation", Also: []string{"Google LLC"},
		Dirs: []string{`%ProgramFiles(x86)%\Microsoft\Edge\Application`, `%ProgramFiles%\Microsoft\Edge\Application`}},
	{Name: "Brave", Policy: PoliciesKey + `\BraveSoftware\Brave`, Signer: "Brave Software, Inc.",
		Dirs: []string{`%ProgramFiles%\BraveSoftware\Brave-Browser\Application`, `%ProgramFiles(x86)%\BraveSoftware\Brave-Browser\Application`}},
}

// Browser is one of Browsers.
type Browser struct {
	Name   string
	Policy string
	Signer string
	// Also are other makers whose signed programs the browser ships in its
	// install folder.
	Also []string
	Dirs []string
}

// Values are policy values read at one moment: "HKLM\key\name" (as written
// in PolicyKeys and Browsers) to the value (a number in decimal, or the
// text).
type Values map[string]string

// Watched reports whether the value at path (HKLM\key\name) is one the
// policy watch reads.
func Watched(path string) bool {
	key, name := splitPath(path)
	if name == "" {
		return false
	}
	for _, k := range PolicyKeys {
		if strings.EqualFold(key, `HKLM\`+k) {
			return true
		}
	}
	for _, b := range Browsers {
		if strings.EqualFold(key, `HKLM\`+b.Policy) && strings.EqualFold(name, abeName) {
			return true
		}
	}
	return false
}

// splitPath splits HKLM\key\name. A value's name may hold backslashes
// (an excluded folder's path is the name of its value), so it's split after
// the longest key the watch reads that path is in; anything else at its
// last backslash.
func splitPath(path string) (key, name string) {
	low := strings.ToLower(path)
	best := ""
	keys := append([]string(nil), PolicyKeys...)
	for _, b := range Browsers {
		keys = append(keys, b.Policy)
	}
	for _, k := range keys {
		k = `HKLM\` + k
		if strings.HasPrefix(low, strings.ToLower(k)+`\`) && len(k) > len(best) {
			best = k
		}
	}
	if best != "" {
		return path[:len(best)], path[len(best)+1:]
	}
	i := strings.LastIndex(path, `\`)
	if i < 0 {
		return path, ""
	}
	return path[:i], path[i+1:]
}

// Diff is what changed from old to now that ABA reports: values set to
// something that blinds Defender or a browser, which weren't so before. In
// a stable order.
func Diff(old, now Values, at time.Time) []Change {
	var paths []string
	for p := range now {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	var out []Change
	for _, p := range paths {
		v := now[p]
		if was, ok := old[p]; ok && was == v {
			continue
		}
		if c, ok := policyChange(p, v, at); ok {
			if was, ok := old[p]; ok {
				if c0, bad := policyChange(p, was, at); bad && c0.Kind == c.Kind {
					continue // (bad before too: one value for another)
				}
			}
			out = append(out, c)
		}
	}
	return out
}

// Bad is the changes values make as they are (what's already in place: for
// the log when the watch starts).
func Bad(values Values) []Change { return Diff(nil, values, time.Now()) }

// policyChange is the change the policy value at path set to v makes, if
// it's one ABA reports.
func policyChange(path, v string, at time.Time) (Change, bool) {
	key, name := splitPath(path)
	lowKey := strings.ToLower(key)
	if rest, ok := strings.CutPrefix(lowKey, strings.ToLower(`HKLM\`+DefenderPolicy+`\Exclusions\`)); ok {
		if strings.Contains(rest, `\`) {
			return Change{}, false
		}
		return exclusionChange(rest, name, path, true, at)
	}
	for _, b := range Browsers {
		if strings.EqualFold(key, `HKLM\`+b.Policy) && strings.EqualFold(name, abeName) {
			if strings.TrimSpace(v) != "0" {
				return Change{}, false
			}
			return Change{Kind: KindABE, At: at, Key: "policy " + strings.ToLower(path), Target: b.Name, Browser: b.Name, Setting: path, Policy: true,
				What: "switched off " + b.Name + "'s App-Bound Encryption (a browser policy), which keeps other programs from decrypting its saved passwords and cookies"}, true
		}
	}
	for _, k := range PolicyKeys {
		if strings.EqualFold(key, `HKLM\`+k) {
			n := int64(-1)
			if x := parseNum(v); x != 0 || strings.TrimSpace(v) == "0" {
				n = int64(x)
			}
			return protectionChange(name, n, path, true, false, at)
		}
	}
	return Change{}, false
}
