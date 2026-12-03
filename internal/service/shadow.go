package service

import "strings"

// Shadow copies (Windows): a snapshot of a drive, kept by Volume Shadow Copy
// for System Restore, backups and ABA's own ransomware undo. Each file in one
// is a copy of the file as it was, with the same audit rules, so a program
// that reads a bait's copy there is named in the Security log, by the copy's
// name: \Device\HarddiskVolumeShadowCopy3\Users\you\...\seed.seco. Some
// stealers read files that way: what's locked or watched on the drive isn't
// in the snapshot. Such a read is taken as a read of the bait itself.
//
// (Reading the whole drive raw, sector by sector, names no file at all: no
// audit rule sees that. It takes an administrator, and making sense of what's
// read takes parsing the file system: see docs/discord-injection.md.)

var shadowPrefixes = []string{`\\?\globalroot\device\`, `\\.\globalroot\device\`, `\device\`}

// shadowRest splits p, a path inside a shadow copy, into the copy's device
// name (HarddiskVolumeShadowCopy3) and the rest of the path (Users\you\...).
func shadowRest(p string) (device, rest string, ok bool) {
	low := strings.ToLower(p)
	for _, pre := range shadowPrefixes {
		if !strings.HasPrefix(low, pre) {
			continue
		}
		dev := low[len(pre):]
		const name = "harddiskvolumeshadowcopy"
		if !strings.HasPrefix(dev, name) {
			return "", "", false
		}
		n := len(name)
		for n < len(dev) && dev[n] >= '0' && dev[n] <= '9' {
			n++
		}
		if n == len(name) || n >= len(dev) || dev[n] != '\\' {
			return "", "", false
		}
		start := len(pre) + n + 1
		rest = strings.TrimLeft(p[start:], `\`)
		if rest == "" {
			return "", "", false
		}
		return p[len(pre) : len(pre)+n], rest, true
	}
	return "", "", false
}

// onDrive is the file that p, a path inside a shadow copy, is a copy of, on
// the disk the copy was taken of (drives: by the copy's device name in lower
// case, see undo.ShadowDrives).
func onDrive(p string, drives map[string]string) (string, bool) {
	dev, rest, ok := shadowRest(p)
	if !ok || strings.Contains(rest, `..`) {
		return "", false
	}
	d, ok := drives[strings.ToLower(dev)]
	if !ok || len(d) != 2 || d[1] != ':' {
		return "", false
	}
	return d + `\` + rest, true
}

// fromShadow is the file on a drive that p, a path inside a shadow copy, is a
// copy of, when which disk the copy was taken of isn't known (see onDrive:
// Windows wouldn't say): the first drive where that path is a file known()
// (a bait, or in one of the flight recorder's folders).
func fromShadow(p string, known func(string) bool) (string, bool) {
	_, rest, ok := shadowRest(p)
	if !ok || strings.Contains(rest, `..`) {
		return "", false
	}
	for c := 'C'; c <= 'Z'; c++ {
		if live := string(c) + `:\` + rest; known(live) {
			return live, true
		}
	}
	for _, c := range "AB" {
		if live := string(c) + `:\` + rest; known(live) {
			return live, true
		}
	}
	return "", false
}
