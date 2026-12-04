package netshield

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// Hash is a name's 64-bit FNV-1a hash (lower case, no final dot). Lists are
// kept as these only: 8 bytes a name instead of ~20, and no list of malware
// names on disk or in memory for a scanner to mistake ABA for malware by.
// (A false block needs two names to share all 64 bits: about one chance in
// 10^12 per question with two million names listed.)
func Hash(name string) uint64 {
	const (
		offset = 14695981039346656037
		prime  = 1099511628211
	)
	h := uint64(offset)
	for i := 0; i < len(name); i++ {
		h ^= uint64(name[i])
		h *= prime
	}
	return h
}

// ValidName reports whether s is a full DNS name ABA may list: two labels
// or more (never a whole top-level domain), letters, digits, hyphens and
// underscores, lower case.
func ValidName(s string) bool {
	if len(s) < 3 || len(s) > 253 {
		return false
	}
	labels := 0
	start := 0
	for i := 0; i <= len(s); i++ {
		if i < len(s) && s[i] != '.' {
			c := s[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
			continue
		}
		l := s[start:i]
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		labels++
		start = i + 1
	}
	if labels < 2 {
		return false
	}
	// The last label is a top-level domain: never only digits (an address).
	tld := s[strings.LastIndexByte(s, '.')+1:]
	return strings.Trim(tld, "0123456789") != ""
}

// List is one source's names, as hashes, sorted, each once.
type List struct {
	Hashes  []uint64
	Invalid int // lines that weren't a name (skipped)
	// Suffixes is how many entries were whole public suffixes (skipped).
	Suffixes int
	Version  string // the list's "# Version:" or "# Last modified:" line, if any
	// TLDs: how many of its names are under each top-level domain.
	TLDs map[string]int
}

// ErrBadList is wrapped by every reason a downloaded list is refused.
var ErrBadList = errors.New("the list is refused")

// ParseList reads a block list: one name per line (HaGeZi's domains form),
// or a hosts file ("0.0.0.0 name"), or "||name^" adblock rules; "#" and "!"
// start comments. A name blocks itself and every name under it.
//
// It refuses a list (ErrBadList) that has more than maxEntries names, where
// more than 2% of the lines aren't names (an error page, a different format),
// or that lists a name ABA must never block (Critical): a list that would
// block Windows Update or GitHub is broken, whatever else is in it.
func ParseList(r io.Reader, maxEntries int) (*List, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	out := &List{TLDs: map[string]int{}}
	lines := 0
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		if line[0] == '#' || line[0] == '!' {
			if out.Version == "" {
				for _, p := range []string{"# Version:", "# Last modified:"} {
					if bytes.HasPrefix(line, []byte(p)) {
						out.Version = strings.TrimSpace(string(line[len(p):]))
					}
				}
			}
			continue
		}
		lines++
		name, ok := lineName(line)
		if !ok {
			out.Invalid++
			continue
		}
		if name == "" {
			continue // a hosts file's own entries (localhost and the like)
		}
		if publicSuffix(name) {
			// A whole public suffix (co.uk, github.io, …): it would block
			// every site under it, whoever's they are. Left out.
			out.Suffixes++
			continue
		}
		if why := critical(name); why != "" {
			return nil, fmt.Errorf("%w: it would block %s (%s)", ErrBadList, name, why)
		}
		out.Hashes = append(out.Hashes, Hash(name))
		out.TLDs[name[strings.LastIndexByte(name, '.')+1:]]++
		if len(out.Hashes) > maxEntries {
			return nil, fmt.Errorf("%w: more than %d names", ErrBadList, maxEntries)
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, fmt.Errorf("%w: %v", ErrBadList, err)
		}
		return nil, err // the download broke off: the mirror may do better
	}
	if lines > 0 && out.Invalid*50 > lines {
		return nil, fmt.Errorf("%w: %d of its %d lines aren't names", ErrBadList, out.Invalid, lines)
	}
	slices.Sort(out.Hashes)
	out.Hashes = slices.Compact(out.Hashes)
	return out, nil
}

// lineName is the name on one line ("" for a line to skip quietly), or
// false when the line isn't one.
func lineName(line []byte) (string, bool) {
	if i := bytes.IndexByte(line, '#'); i >= 0 {
		line = bytes.TrimSpace(line[:i])
	}
	s := strings.ToLower(string(line))
	switch {
	case strings.HasPrefix(s, "||"):
		s = strings.TrimPrefix(s, "||")
		s = strings.TrimSuffix(s, "^")
	case strings.HasPrefix(s, "0.0.0.0 ") || strings.HasPrefix(s, "127.0.0.1 ") || strings.HasPrefix(s, ":: ") || strings.HasPrefix(s, "0.0.0.0\t") || strings.HasPrefix(s, "127.0.0.1\t"):
		f := strings.Fields(s)
		if len(f) < 2 {
			return "", false
		}
		s = f[1]
		switch s {
		case "localhost", "localhost.localdomain", "local", "broadcasthost", "0.0.0.0", "ip6-localhost", "ip6-loopback":
			return "", true
		}
	case strings.HasPrefix(s, "*."):
		s = s[2:]
	}
	s = strings.TrimSuffix(s, ".")
	if !ValidName(s) {
		return "", false
	}
	return s, true
}

// publicSuffix reports whether name is a suffix under which anyone can
// register names (the Public Suffix List, ICANN and private sections).
func publicSuffix(name string) bool {
	ps, _ := publicsuffix.PublicSuffix(name)
	return ps == name
}

// Set is every listed name of the switched-on categories: hashes sorted,
// and for each the categories that list it (a bit each).
type Set struct {
	hashes []uint64
	cats   []uint8
}

// Build merges lists (one per source, with the category bit it's for).
// Each list is sorted already, so this is a merge: no copy of everything
// on the side while it's built.
func Build(lists []TaggedList) *Set {
	srcs := make([]*listReader, len(lists))
	for i, l := range lists {
		srcs[i] = &listReader{block: l.Hashes, bit: l.Bit, n: uint64(len(l.Hashes))}
	}
	return merge(srcs)
}

// merge is Build over readers: from memory, or from the list files (a
// reader that stops at damage just ends; LoadSet looks at its err).
func merge(srcs []*listReader) *Set {
	var n uint64
	for _, l := range srcs {
		n += l.n
	}
	s := &Set{hashes: make([]uint64, 0, n), cats: make([]uint8, 0, n)}
	blocks := make([][]uint64, len(srcs)) // each source's hashes not merged yet
	for i, l := range srcs {
		blocks[i] = l.next()
	}
	for {
		best, found := uint64(0), false
		for _, b := range blocks {
			if len(b) > 0 && (!found || b[0] < best) {
				best, found = b[0], true
			}
		}
		if !found {
			break
		}
		var c uint8
		for i, b := range blocks {
			for len(b) > 0 && b[0] == best {
				c |= srcs[i].bit
				if b = b[1:]; len(b) == 0 {
					b = srcs[i].next()
				}
			}
			blocks[i] = b
		}
		s.hashes = append(s.hashes, best)
		s.cats = append(s.cats, c)
	}
	// Shrink to what's used (names listed by several sources count once).
	if len(s.hashes) < cap(s.hashes)*9/10 {
		s.hashes, s.cats = slices.Clone(s.hashes), slices.Clone(s.cats)
	}
	return s
}

// TaggedList is a source's hashes and its category's bit.
type TaggedList struct {
	Hashes []uint64
	Bit    uint8
}

// Len is how many distinct names are listed.
func (s *Set) Len() int {
	if s == nil {
		return 0
	}
	return len(s.hashes)
}

// Bytes is about how much memory the set takes.
func (s *Set) Bytes() int {
	if s == nil {
		return 0
	}
	return cap(s.hashes)*8 + cap(s.cats)
}

func (s *Set) find(h uint64) uint8 {
	lo, hi := 0, len(s.hashes)
	for lo < hi {
		m := int(uint(lo+hi) >> 1)
		if s.hashes[m] < h {
			lo = m + 1
		} else {
			hi = m
		}
	}
	if lo < len(s.hashes) && s.hashes[lo] == h {
		return s.cats[lo]
	}
	return 0
}

// Lookup says which categories list name or a name above it (its parent
// domains, down to two labels), and which of those names it was. name is
// lower case, without the final dot.
func (s *Set) Lookup(name string) (cats uint8, listed string) {
	if s == nil || len(s.hashes) == 0 {
		return 0, ""
	}
	for {
		if strings.IndexByte(name, '.') < 0 {
			return 0, "" // a top-level domain alone is never listed
		}
		if c := s.find(Hash(name)); c != 0 {
			return c, name
		}
		i := strings.IndexByte(name, '.')
		name = name[i+1:]
	}
}

// Under reports whether name is suffix or a name under it.
func Under(name, suffix string) bool {
	return name == suffix || strings.HasSuffix(name, "."+suffix)
}
