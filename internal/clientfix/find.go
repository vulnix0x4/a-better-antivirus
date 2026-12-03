package clientfix

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// File is one Discord startup file found on disk.
type File struct {
	// Client is the app's name ("Discord", "Discord PTB"…).
	Client string
	// Path is the startup file; Modules the modules folder it's in (where
	// a stealer would add a module folder of its own, see Raid).
	Path, Modules string
	// Mods are the client mods' own files of the person it belongs to (see
	// ModFiles): what its startup file may load and still be a Mod.
	Mods []string
}

// ModFiles are the client mods' own files of the person u on goos that a
// startup file may load and be left alone: BetterDiscord's, in their own
// BetterDiscord data folder (Roaming AppData on Windows, Application Support
// on macOS, ~/.config on Linux).
func ModFiles(u config.UserInfo, goos string) []string {
	asar := strings.Join(bdAsarParts, "")
	switch goos {
	case "windows":
		roaming := u.RoamingAppData
		if roaming == "" && u.Profile != "" {
			roaming = u.Profile + `\AppData\Roaming`
		}
		if roaming == "" {
			return nil
		}
		return []string{strings.TrimRight(roaming, `\`) + `\BetterDiscord\data\` + asar}
	case "darwin":
		if u.Profile == "" {
			return nil
		}
		return []string{strings.TrimRight(u.Profile, "/") + "/Library/Application Support/BetterDiscord/data/" + asar}
	}
	if u.Profile == "" {
		return nil
	}
	return []string{strings.TrimRight(u.Profile, "/") + "/.config/BetterDiscord/data/" + asar}
}

// client is one Discord channel: its name, and its folder's name on each
// system (Windows in Local AppData; macOS in Application Support; Linux
// in ~/.config).
type client struct{ name, win, unix string }

var clients = []client{
	{"Discord", "Discord", "discord"},
	{"Discord PTB", "DiscordPTB", "discordptb"},
	{"Discord Canary", "DiscordCanary", "discordcanary"},
	{"Discord Development", "DiscordDevelopment", "discorddevelopment"},
}

// Roots is where the person u's Discord apps are on goos: each app's folder
// (that may not exist), by its name.
func Roots(u config.UserInfo, goos string) map[string]string {
	out := map[string]string{}
	for _, c := range clients {
		switch goos {
		case "windows":
			if u.LocalAppData != "" {
				out[c.name] = filepath.Join(u.LocalAppData, c.win)
			}
		case "darwin":
			if u.Profile != "" {
				out[c.name] = filepath.Join(u.Profile, "Library", "Application Support", c.unix)
			}
		default:
			if u.Profile != "" {
				out[c.name] = filepath.Join(u.Profile, ".config", c.unix)
			}
		}
	}
	return out
}

// ReadDir lists a folder (os.ReadDir; tests swap it).
type ReadDir func(dir string) ([]fs.DirEntry, error)

// Find lists every Discord core startup file of the person u on goos: in
// every version folder of every channel, in every core module folder (the
// one Discord made and any copy beside it). Only real folders are followed
// (never a link or junction: entries that aren't plain folders are skipped),
// and nothing is opened.
func Find(u config.UserInfo, goos string, list ReadDir) []File {
	if list == nil {
		list = os.ReadDir
	}
	dirs := func(dir string, keep func(string) bool) []string {
		ents, err := list(dir)
		if err != nil {
			return nil
		}
		var out []string
		for _, e := range ents {
			if e.IsDir() && e.Type()&fs.ModeSymlink == 0 && keep(e.Name()) {
				out = append(out, filepath.Join(dir, e.Name()))
			}
		}
		return out
	}
	core := strings.ToLower(CoreName())
	mods := ModFiles(u, goos)
	var out []File
	roots := Roots(u, goos)
	names := make([]string, 0, len(roots))
	for n := range roots {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		version := func(n string) bool { return n != "" && n[0] >= '0' && n[0] <= '9' }
		if goos == "windows" {
			version = func(n string) bool { return strings.HasPrefix(strings.ToLower(n), "app-") }
		}
		for _, v := range dirs(roots[name], version) {
			modules := filepath.Join(v, "modules")
			for _, m := range dirs(modules, func(n string) bool { return strings.HasPrefix(strings.ToLower(n), core) }) {
				// Windows: modules\discord_desktop_core-1\discord_desktop_core\;
				// macOS and Linux: modules/discord_desktop_core/ itself.
				inner := dirs(m, func(n string) bool { return strings.EqualFold(n, CoreName()) })
				if len(inner) == 0 {
					inner = []string{m}
				}
				for _, d := range inner {
					p := filepath.Join(d, StartName())
					if hasFile(list, d, StartName()) {
						out = append(out, File{Client: name, Path: p, Modules: modules, Mods: mods})
					}
				}
			}
		}
	}
	return out
}

func hasFile(list ReadDir, dir, name string) bool {
	ents, err := list(dir)
	if err != nil {
		return false
	}
	for _, e := range ents {
		if strings.EqualFold(e.Name(), name) && e.Type().IsRegular() {
			return true
		}
	}
	return false
}
