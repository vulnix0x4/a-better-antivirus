package clientfix

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
)

// MaxRead is the most of a startup file that's read: Discord's is 42 bytes,
// a stealer's code a few dozen kilobytes. A bigger one is code all the same.
const MaxRead = 4 << 20

// ErrTooBig is what IO.Read gives for a file bigger than it was asked to
// read.
var ErrTooBig = errors.New("bigger than ABA reads")

// IO is the file work, done the safe way by the caller (as SYSTEM or root in
// the person's folders: see baits.ReadAppFile).
type IO struct {
	GOOS string
	List ReadDir
	// Read reads at most max bytes of p (more: an error, or the first max).
	Read func(p string, max int64) ([]byte, error)
	// Rewrite replaces what p holds with b.
	Rewrite func(p string, b []byte) error
	// Changed is when p was last written (false: unknown).
	Changed func(p string) (time.Time, bool)
	// Hash is the SHA-256 of all of p, read a piece at a time (for a file
	// too big to Read; nil: not known).
	Hash func(p string) (string, error)
	// Blocked says whether a Read error means the file was made so that ABA
	// won't read it the safe way (see baits.Blocked; nil: never).
	Blocked func(error) bool
	// Why says what a Read error means, in a few words (nil: its text).
	Why func(error) string
	// Evidence is the folder changed files are kept in ("" to keep none).
	Evidence string
	Now      func() time.Time
}

func (o IO) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

// Seen is one startup file and what it holds.
type Seen struct {
	File
	Judgement
	Data    []byte
	Changed time.Time
	// Hash is the file's SHA-256 when it was too big to read whole (else
	// it's Data's: see Sum).
	Hash string
	// Err: it couldn't be read (then it's judged on nothing).
	Err error
}

// Sum is the file's SHA-256.
func (s Seen) Sum() string {
	if s.Hash != "" {
		return s.Hash
	}
	return Sum(s.Data)
}

// Scan reads every Discord startup file of the person u and judges each.
func Scan(u config.UserInfo, o IO) []Seen {
	var out []Seen
	for _, f := range Find(u, o.GOOS, o.List) {
		out = append(out, Look(f, o))
	}
	return out
}

// Look reads and judges one startup file.
func Look(f File, o IO) Seen {
	s := Seen{File: f}
	if o.Changed != nil {
		s.Changed, _ = o.Changed(f.Path)
	}
	b, err := o.Read(f.Path, MaxRead)
	if errors.Is(err, ErrTooBig) {
		// Discord's own is 42 bytes: one this big is code, whatever it is
		// (and too big to keep a copy of).
		s.Judgement = Judgement{Kind: Injected, Size: MaxRead + 1}
		if o.Hash != nil {
			s.Hash, _ = o.Hash(f.Path)
		}
		return s
	}
	if err != nil {
		s.Err = err
		return s
	}
	s.Data = b
	s.Judgement = JudgeFor(b, f.Mods)
	return s
}

// Fix is s as the alert tells it, without changing anything.
func Fix(s Seen, now time.Time) alerts.ClientFix {
	return alerts.ClientFix{Client: s.Client, Path: s.Path, Found: string(s.Kind), Mod: s.Mod, Loads: s.Loads,
		Links: s.Links, Changed: s.Changed, SHA256: s.Sum(), Time: now}
}

// Restore keeps a copy of the changed file as evidence, then puts the file
// Discord ships back in its place. The evidence is kept first: a file that
// can't be put back is still on record.
func Restore(s Seen, o IO) alerts.ClientFix {
	now := o.now()
	f := Fix(s, now)
	if o.Evidence != "" && s.Data != nil {
		if dir, err := keep(s, o.Evidence, now); err != nil {
			f.Problem = "couldn't keep a copy of it: " + err.Error()
		} else {
			f.Evidence = dir
		}
	}
	if err := o.Rewrite(s.Path, StockFor(o.GOOS)); err != nil {
		f.Problem = strings.TrimPrefix(f.Problem+"; ", "; ") + "couldn't put Discord's own file back: " + err.Error()
		return f
	}
	// Read back: what's there now is what Discord ships.
	if b, err := o.Read(s.Path, MaxRead); err != nil || Judge(b).Kind != Stock {
		f.Problem = strings.TrimPrefix(f.Problem+"; ", "; ") + "Discord's own file was written, but something changed it again"
		return f
	}
	f.Restored = true
	return f
}

// keep saves the changed file in a folder of its own under dir; or, when
// the very same file (its path and SHA-256) is kept there already, gives
// that folder: a file put back and written again the same way (a restore
// that keeps failing, a stealer that keeps rewriting it) is kept once.
func keep(s Seen, dir string, now time.Time) (string, error) {
	sum := Sum(s.Data)
	if d := kept(dir, s.Path, sum); d != "" {
		return d, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	// A folder of its own, never one already there (two files changed the
	// same way are found in the same second).
	base := filepath.Join(dir, "discord-"+now.Format("20060102-150405")+"-"+sum[:8])
	d := base
	for n := 2; ; n++ {
		err := os.Mkdir(d, 0o700)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrExist) || n > 99 {
			return "", err
		}
		d = fmt.Sprintf("%s-%d", base, n)
	}
	// (As text: nobody should run it by double-clicking it.)
	if err := os.WriteFile(filepath.Join(d, "startup-file.txt"), s.Data, 0o600); err != nil {
		return "", err
	}
	about := fmt.Sprintf("What a stealer wrote into %s's startup file, as ABA found it.\n\nFile: %s\nSHA-256: %s\nSize: %d bytes\nLast changed: %s\nFound: %s\n",
		s.Client, s.Path, sum, len(s.Data), stamp(s.Changed), now.Format(time.RFC3339))
	if len(s.Links) > 0 {
		about += "Web addresses in it: " + strings.Join(s.Links, ", ") + "\n"
	}
	if len(s.Loads) > 0 {
		about += "Files it loads: " + strings.Join(s.Loads, ", ") + "\n"
	}
	if err := os.WriteFile(filepath.Join(d, "about.txt"), []byte(about), 0o600); err != nil {
		return "", err
	}
	return d, nil
}

// kept is the evidence folder under dir that holds file p with SHA-256
// sum already ("" if none): one ABA made (its about.txt says so).
func kept(dir, p, sum string) string {
	ds, _ := filepath.Glob(filepath.Join(dir, "discord-*-"+sum[:8]+"*"))
	for _, d := range ds {
		b, err := os.ReadFile(filepath.Join(d, "about.txt"))
		if err != nil || len(b) > 64<<10 {
			continue
		}
		about := string(b)
		if strings.Contains(about, "\nFile: "+p+"\n") && strings.Contains(about, "\nSHA-256: "+sum+"\n") {
			if fi, err := os.Lstat(filepath.Join(d, "startup-file.txt")); err == nil && fi.Mode().IsRegular() {
				return d
			}
		}
	}
	return ""
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return "unknown"
	}
	return t.Format(time.RFC3339)
}

// Steps are what the person should do about fixes, first things first.
func Steps(fixes []alerts.ClientFix) []string {
	var apps []string
	seen := map[string]bool{}
	for _, f := range fixes {
		if (f.Found == string(Injected) || f.Found == string(Loader)) && !seen[f.Client] {
			seen[f.Client] = true
			apps = append(apps, f.Client)
		}
	}
	if len(apps) == 0 {
		return nil
	}
	steps := []string{"Change your Discord password now, from your phone or another device, and turn on two-factor authentication if it's off. " +
		"Then in Discord: User Settings › Devices › Log out all known devices. " + strings.Join(apps, " and ") +
		" on this " + platform.PC + " had been changed to send your login, password changes and payment details to the attacker."}
	for _, f := range fixes {
		if !f.Restored && f.Found == string(Loader) && f.Problem == "" {
			steps = append(steps, f.Client+" was set to load "+strings.Join(f.Loads, ", ")+", which ABA doesn't know and left in place: if you didn't just install a Discord mod, uninstall "+
				f.Client+", delete its folder, and install it again from discord.com before you log in to it.")
			break
		}
		if !f.Restored && (f.Found == string(Injected) || f.Found == string(Loader)) {
			steps = append(steps, "ABA couldn't put "+f.Client+"'s own file back ("+f.Problem+"). Uninstall "+f.Client+
				", delete its folder, and install it again from discord.com before you log in to it.")
			break
		}
	}
	return steps
}

// Line says in one sentence what was found in f and done about it.
func Line(f alerts.ClientFix) string {
	where := f.Client + "'s startup file (" + f.Path + ")"
	switch Kind(f.Found) {
	case Injected:
		s := where + " had code added to it: that's how stealers keep taking your Discord login after they're gone."
		if len(f.Links) > 0 {
			s += " It sends to " + strings.Join(f.Links, ", ") + "."
		}
		return s + done(f)
	case Loader:
		return where + " was changed to load " + strings.Join(f.Loads, ", ") + ", which isn't a Discord mod ABA knows." + done(f)
	case Mod:
		return where + " loads " + f.Mod + ", a Discord mod: left as it is."
	case Unreadable:
		return where + " can't be checked: " + f.Problem + "."
	}
	return where + " is Discord's own."
}

func done(f alerts.ClientFix) string {
	switch {
	case f.Restored && f.Evidence != "":
		return " ABA put Discord's own file back, and kept the changed one as evidence (" + f.Evidence + ")."
	case f.Restored:
		return " ABA put Discord's own file back."
	case f.Problem != "":
		return " ABA couldn't put Discord's own file back: " + f.Problem + "."
	}
	return " ABA left it as it is."
}

// Changed reports whether a fix is about a file that was changed to steal
// (code in it, or a loader of an unknown file): what the person must act on.
func Changed(f alerts.ClientFix) bool {
	return f.Found == string(Injected) || f.Found == string(Loader)
}

// Apply puts what was found in the Discord apps (fixes) into a caught
// program's report: the fixes themselves, what to do first, and what it
// left behind. A Discord app changed to steal is a theft in progress, so the
// report's answer says so, whatever else it found: its login is the
// attacker's until the password is changed.
func Apply(ap *alerts.Autopsy, fixes []alerts.ClientFix) {
	if ap == nil || len(fixes) == 0 {
		return
	}
	ap.Clients = append(ap.Clients, fixes...)
	var lines []string
	changed := false
	for _, f := range fixes {
		lines = append(lines, Line(f))
		changed = changed || Changed(f)
	}
	ap.Left = append(ap.Left, lines...)
	if !changed {
		return
	}
	ap.Steps = append(Steps(fixes), ap.Steps...)
	ap.Answer = alerts.AnswerRead
	ap.Headline = "It changed your Discord app to go on stealing your Discord login: change your Discord password now"
	for _, f := range fixes {
		if Changed(f) && !f.Restored {
			ap.Headline += ", and reinstall Discord before you log in to it"
			break
		}
	}
	ap.Summary = append([]string{"It changed the Discord app on this " + platform.PC + " so that Discord itself sends your login, password changes and payment details to the attacker, even after the program is gone."}, ap.Summary...)
}
