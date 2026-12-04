package netshield

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// Where NetShield keeps its lists, its counters and its recent blocks: in
// ABA's data folder, which only administrators (and the service) can read.
// (A variable so tests can point it at a folder of their own.)
var Dir = func() string { return filepath.Join(paths.DataDir(), "netshield") }

func listsDir() string { return filepath.Join(Dir(), "lists") }

// IndexFile records, per source, the copy in use and the last try.
func IndexFile() string { return filepath.Join(Dir(), "lists.json") }

// ForgetFile asks the service to forget the recent blocks (`aba netshield
// forget`).
func ForgetFile() string { return filepath.Join(Dir(), "forget-recent") }

// StatsFile holds today's counts and the recent blocks.
func StatsFile() string { return filepath.Join(Dir(), "stats.json") }

// SourceState is what ABA knows about one source.
type SourceState struct {
	Count     int       `json:"count"`             // names in the copy in use (0: none yet)
	Version   string    `json:"version,omitempty"` // the list's own version line
	Fetched   time.Time `json:"fetched,omitempty"` // when the copy in use was fetched
	From      string    `json:"from,omitempty"`    // which address it came from
	SHA256    string    `json:"sha256,omitempty"`  // of the list as downloaded
	LastTry   time.Time `json:"lastTry,omitempty"`
	LastError string    `json:"lastError,omitempty"` // why the last try's copy wasn't taken ("" if it was)
	// TLDs: its most common top-level domains (at most keepTLDs), with how
	// many names are under each (RouteTLDs).
	TLDs map[string]int `json:"tlds,omitempty"`
	// TLDOthers: how many of its names are under the top-level domains
	// TLDs doesn't keep.
	TLDOthers int `json:"tldOthers,omitempty"`
}

// keepTLDs is how many top-level domains a source's state keeps.
const keepTLDs = 300

// Index is IndexFile.
type Index struct {
	Sources map[string]SourceState `json:"sources"`
}

// LoadIndex reads the index (empty when there's none).
func LoadIndex() Index {
	ix := Index{Sources: map[string]SourceState{}}
	b, err := os.ReadFile(IndexFile())
	if err == nil {
		json.Unmarshal(b, &ix)
	}
	if ix.Sources == nil {
		ix.Sources = map[string]SourceState{}
	}
	return ix
}

// SaveIndex writes the index.
func SaveIndex(ix Index) error {
	b, _ := json.MarshalIndent(ix, "", "  ")
	return writeFile(IndexFile(), b)
}

func writeFile(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	// A temp file of its own: the service and `aba netshield update` may
	// write the same list at once (the last rename wins, whole).
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.part")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp, 0o644)
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	// The service may be reading the list (checking it, or building the set
	// from it), and Windows won't replace an open file: tried again for a
	// moment.
	for try := 0; ; try++ {
		if err = os.Rename(tmp, path); err == nil || try == 40 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// HaveList reports whether a source's copy is on disk and intact. The
// service asks every minute: it reads the file without keeping it.
func HaveList(id string) bool {
	l, err := openList(id)
	if err != nil {
		return false
	}
	defer l.f.Close()
	for len(l.next()) > 0 {
	}
	return l.err == nil
}

// The list file: "ABANS1\n\x00", the count (uint64), the hashes (uint64
// each, sorted), then the SHA-256 of all that. Little-endian.
var magic = []byte("ABANS1\n\x00")

func listFile(id string) string { return filepath.Join(listsDir(), id+".bin") }

// ListsStamp changes whenever one of the categories' stored lists is written
// or removed (not when a download fails or brings the same list).
func ListsStamp(ids []string) string {
	var b strings.Builder
	for _, src := range Sources(ids) {
		if fi, err := os.Stat(listFile(src.ID)); err == nil {
			fmt.Fprintf(&b, "%s %d %d;", src.ID, fi.Size(), fi.ModTime().UnixNano())
		}
	}
	return b.String()
}

// SaveList writes a source's hashes.
func SaveList(id string, hashes []uint64) error {
	b := make([]byte, 0, 16+8*len(hashes)+32)
	b = append(b, magic...)
	b = binary.LittleEndian.AppendUint64(b, uint64(len(hashes)))
	for _, h := range hashes {
		b = binary.LittleEndian.AppendUint64(b, h)
	}
	sum := sha256.Sum256(b)
	return writeFile(listFile(id), append(b, sum[:]...))
}

// LoadList reads a source's hashes (an error if there are none, or the file
// is damaged).
func LoadList(id string) ([]uint64, error) {
	l, err := openList(id)
	if err != nil {
		return nil, err
	}
	defer l.f.Close()
	var out []uint64
	for b := l.next(); len(b) > 0; b = l.next() {
		out = append(out, b...)
	}
	return out, l.err
}

// listReader hands out a list's hashes a block at a time, checking them as
// it goes (a list can have millions of names). Build's readers have no
// file: their hashes are in memory.
type listReader struct {
	block   []uint64 // Build's hashes, until handed out
	bit     uint8
	n, left uint64 // hashes in the file; bytes of them not read yet
	id      string
	f       *os.File
	r       io.Reader // the hashes, through h
	h       hash.Hash
	buf     []byte // nil once read to the end
	dec     []uint64
	prev    uint64
	err     error // damaged (seen only once read up to it)
}

func openList(id string) (*listReader, error) {
	f, err := os.Open(listFile(id))
	if err != nil {
		return nil, err
	}
	l := &listReader{id: id, f: f, h: sha256.New()}
	fi, err := f.Stat()
	if err != nil || fi.Size() < 16+32 {
		f.Close()
		return nil, l.damaged()
	}
	size := fi.Size()
	l.r = io.TeeReader(io.LimitReader(f, size-32), l.h)
	var head [16]byte
	_, err = io.ReadFull(l.r, head[:])
	l.n = binary.LittleEndian.Uint64(head[8:])
	if err != nil || string(head[:8]) != string(magic) || (size-48)%8 != 0 || l.n != uint64(size-48)/8 {
		f.Close()
		return nil, l.damaged()
	}
	l.left = l.n * 8
	l.buf = make([]byte, min(l.left, 64<<10))
	l.dec = make([]uint64, len(l.buf)/8)
	return l, nil
}

func (l *listReader) damaged() error { return fmt.Errorf("%s: the list file is damaged", l.id) }

// next is the next hashes (valid until the next call). It's empty at the
// end, with err set if the file turned out damaged (out of order, or its
// checksum, checked once all is read).
func (l *listReader) next() []uint64 {
	if l.f == nil {
		b := l.block
		l.block = nil
		return b
	}
	if l.buf == nil {
		return nil
	}
	c := l.buf[:min(l.left, uint64(len(l.buf)))]
	_, err := io.ReadFull(l.r, c)
	l.left -= uint64(len(c))
	d := l.dec[:len(c)/8]
	for i := range d {
		if d[i] = binary.LittleEndian.Uint64(c[8*i:]); d[i] < l.prev {
			err = l.damaged()
		}
		l.prev = d[i]
	}
	if l.left == 0 && err == nil {
		var sum [32]byte
		if _, err = io.ReadFull(l.f, sum[:]); err == nil && string(l.h.Sum(nil)) != string(sum[:]) {
			err = l.damaged()
		}
		l.buf = nil
	}
	if err != nil {
		l.buf, l.err = nil, l.damaged()
		return nil
	}
	return d
}

// RemoveLists deletes every list, the counters and the recent blocks
// (uninstall, and `aba netshield off --forget`).
func RemoveLists() error { return os.RemoveAll(Dir()) }

// ---- fetching ----

// MaxDownload is the most a list may weigh as downloaded.
const MaxDownload = 64 << 20

// RefreshEvery is how often the lists are fetched again (HaGeZi's are
// rebuilt several times a day; once a day is plenty).
const RefreshEvery = 24 * time.Hour

// StaleAfter: a copy this old is replaced by any new one that's sane on its
// own (the shrink/grow check against the old copy no longer applies).
const StaleAfter = 7 * 24 * time.Hour

var httpClient = &http.Client{
	Timeout: 3 * time.Minute,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return errors.New("refusing a redirect away from HTTPS")
		}
		if len(via) > 3 {
			return errors.New("too many redirects")
		}
		return nil
	},
}

// Fetched is one download's result.
type Fetched struct {
	List   *List
	From   string
	SHA256 string
}

// Fetch downloads a source (the first of its addresses that works) and
// checks it. prev is the copy in use (for the shrink/grow check).
func Fetch(ctx context.Context, src Source, prev SourceState) (*Fetched, error) {
	var errs []error
	for _, u := range src.URLs {
		f, err := fetchFrom(ctx, u, src, prev)
		if err == nil {
			return f, nil
		}
		errs = append(errs, err)
		if errors.Is(err, ErrBadList) {
			// The list itself is wrong: the mirror has the same one.
			break
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errors.Join(errs...)
}

func fetchFrom(ctx context.Context, raw string, src Source, prev SourceState) (*Fetched, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" {
		return nil, fmt.Errorf("refusing to download from %q", raw)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "aba-netshield")
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", u.Host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", u.Host, resp.Status)
	}
	h := sha256.New()
	lr := &io.LimitedReader{R: resp.Body, N: MaxDownload + 1}
	l, err := ParseList(bufio.NewReader(io.TeeReader(lr, h)), src.MaxEntries)
	if err != nil {
		return nil, err
	}
	if lr.N <= 0 {
		return nil, fmt.Errorf("%w: bigger than %d MB", ErrBadList, MaxDownload>>20)
	}
	if err := Sane(len(l.Hashes), src, prev, time.Now()); err != nil {
		return nil, err
	}
	return &Fetched{List: l, From: u.Host, SHA256: fmt.Sprintf("%x", h.Sum(nil))}, nil
}

// Sane checks a new copy's size: within the source's bounds, and (while the
// copy in use is recent) neither less than half nor more than three times it.
func Sane(n int, src Source, prev SourceState, now time.Time) error {
	if n < src.MinEntries {
		return fmt.Errorf("%w: only %d names (a real copy has at least %d)", ErrBadList, n, src.MinEntries)
	}
	if n > src.MaxEntries {
		return fmt.Errorf("%w: %d names (a real copy has at most %d)", ErrBadList, n, src.MaxEntries)
	}
	if prev.Count > 0 && now.Sub(prev.Fetched) < StaleAfter {
		if n*2 < prev.Count {
			return fmt.Errorf("%w: it shrank from %d to %d names since %s", ErrBadList, prev.Count, n, prev.Fetched.Format("Jan 2"))
		}
		if n > prev.Count*3 {
			return fmt.Errorf("%w: it grew from %d to %d names since %s", ErrBadList, prev.Count, n, prev.Fetched.Format("Jan 2"))
		}
	}
	return nil
}

// Sources is every source the categories ids need, each once.
func Sources(ids []string) []Source {
	var out []Source
	seen := map[string]bool{}
	for _, id := range ids {
		c, ok := CategoryByID(id)
		if !ok {
			continue
		}
		for _, s := range c.Sources {
			if !seen[s.ID] {
				seen[s.ID] = true
				out = append(out, s)
			}
		}
	}
	return out
}

// Due reports whether a source should be fetched now.
func Due(st SourceState, now time.Time) bool {
	if st.Count == 0 {
		// None yet: try often (every 10 minutes), the PC may be offline.
		return st.LastTry.IsZero() || now.Sub(st.LastTry) > 10*time.Minute
	}
	if st.TLDs == nil && now.Sub(st.LastTry) > time.Hour {
		// A copy from before ABA kept its top-level domains: fetched again
		// (once; and not more than every hour while that fails).
		return true
	}
	if now.Sub(st.Fetched) < RefreshEvery {
		return false
	}
	// A failed try waits an hour before the next.
	return st.LastTry.IsZero() || now.Sub(st.LastTry) > time.Hour || !st.LastTry.After(st.Fetched)
}

// Update fetches every source of ids that's due (all of them when force),
// stores the good ones and records every try. It says how many changed.
func Update(ctx context.Context, ids []string, force bool, logf func(string, ...any)) (changed int, err error) {
	ix := LoadIndex()
	now := time.Now()
	var errs []error
	for _, src := range Sources(ids) {
		st := ix.Sources[src.ID]
		if !force && !Due(st, now) && HaveList(src.ID) {
			continue
		}
		if !HaveList(src.ID) && !force && !st.LastTry.IsZero() && now.Sub(st.LastTry) < 10*time.Minute {
			continue // gone or damaged: fetched again, but not more than every 10 minutes
		}
		st.LastTry = time.Now()
		f, ferr := Fetch(ctx, src, st)
		if ferr != nil {
			st.LastError = oneLine(ferr.Error())
			ix.Sources[src.ID] = st
			errs = append(errs, fmt.Errorf("%s: %w", src.Name, ferr))
			if logf != nil {
				logf("netshield: %s: kept the copy in use (%d names): %v", src.Name, st.Count, st.LastError)
			}
			continue
		}
		if f.SHA256 != st.SHA256 || st.Count == 0 || !HaveList(src.ID) {
			if err := SaveList(src.ID, f.List.Hashes); err != nil {
				st.LastError = err.Error()
				ix.Sources[src.ID] = st
				errs = append(errs, err)
				continue
			}
			changed++
		}
		st.Count, st.Version, st.Fetched, st.From, st.SHA256, st.LastError = len(f.List.Hashes), f.List.Version, st.LastTry, f.From, f.SHA256, ""
		st.TLDs = topTLDs(f.List.TLDs, keepTLDs)
		st.TLDOthers = 0
		for t, c := range f.List.TLDs {
			if _, kept := st.TLDs[t]; !kept {
				st.TLDOthers += c
			}
		}
		ix.Sources[src.ID] = st
		if logf != nil {
			logf("netshield: %s: %d names from %s (%s)", src.Name, st.Count, f.From, st.Version)
		}
	}
	if err := SaveIndex(ix); err != nil {
		errs = append(errs, err)
	}
	return changed, errors.Join(errs...)
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\n", "; ")
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

// LoadSet builds the set of the categories ids from the stored lists. It
// says which sources had no copy yet.
//
// The lists are merged straight from their files: only the new set is in
// memory, beside the one in use.
func LoadSet(ids []string) (*Set, []string) {
	bad := map[string]bool{} // damaged further in than their start
	for {
		var srcs []*listReader
		var missing []string
		for _, id := range ids {
			c, _ := CategoryByID(id) // an unknown one has no sources
			for _, s := range c.Sources {
				if bad[s.ID] {
					missing = append(missing, s.ID)
					continue
				}
				l, err := openList(s.ID)
				if err != nil {
					missing = append(missing, s.ID)
					continue
				}
				l.bit = 1 << catIndex(id)
				srcs = append(srcs, l)
			}
		}
		set, again := merge(srcs), false
		for _, l := range srcs {
			l.f.Close()
			if l.err != nil {
				bad[l.id], again = true, true // built again without it
			}
		}
		if !again {
			return set, missing
		}
	}
}

// rankTLDs is the top-level domains of counts, most names first.
func rankTLDs(counts map[string]int) []string {
	out := make([]string, 0, len(counts))
	for t := range counts {
		out = append(out, t)
	}
	slices.SortFunc(out, func(a, b string) int {
		if counts[a] != counts[b] {
			return counts[b] - counts[a]
		}
		return strings.Compare(a, b)
	})
	return out
}

// topTLDs is the n top-level domains of counts with the most names.
func topTLDs(counts map[string]int, n int) map[string]int {
	out := map[string]int{}
	for i, t := range rankTLDs(counts) {
		if i >= n {
			break
		}
		out[t] = counts[t]
	}
	return out
}

// neverRouteTLDs are never routing domains of NetShield's (RouteTLDs):
// names a system resolves by itself or on the local network.
var neverRouteTLDs = map[string]bool{"local": true, "arpa": true, "localhost": true, "lan": true, "home": true,
	"internal": true, "test": true, "invalid": true, "example": true, "onion": true, "localdomain": true, "corp": true}

// RouteTLDs is the n top-level domains with the most blocked names in the
// lists of the categories ids, most names first. On Linux, while a network
// (a full-tunnel VPN) claims every name for its own DNS server, NetShield's
// setting names these as its own: more specific than the VPN's "every
// name", so systemd-resolved asks only NetShield about names under them,
// not the VPN's server as well (whose answer, cached, would win over
// NetShield's block). routed and total: how many listed names are under
// them, and in all (names under other top-level domains still go to both
// at once then, and the first answer wins).
func RouteTLDs(ids []string, n int) (tlds []string, routed, total int) {
	ix := LoadIndex()
	sum := map[string]int{}
	for _, src := range Sources(ids) {
		st := ix.Sources[src.ID]
		total += st.TLDOthers
		for t, c := range st.TLDs {
			total += c
			if ValidName("x."+t) && !neverRouteTLDs[t] {
				sum[t] += c
			}
		}
	}
	tlds = rankTLDs(sum)
	if len(tlds) > n {
		tlds = tlds[:n]
	}
	for _, t := range tlds {
		routed += sum[t]
	}
	return tlds, routed, total
}
