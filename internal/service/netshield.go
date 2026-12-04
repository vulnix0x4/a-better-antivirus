package service

// NetShield (package netshield) in the service: the DNS listener it shares
// with the miner trap, the resolver, the lists, and the system's switch that
// sends lookups to it. The order things happen in is the whole point:
//
//   - The switch (Windows' "." rule, Linux's resolved setting) goes in only
//     once the listener answers, the PC's own DNS servers are known and the
//     lists are loaded; and it's checked right after: when a lookup through
//     the system doesn't reach NetShield, it's taken out again.
//   - It comes out before the listener closes (off, a stop, an update), and
//     whenever NetShield can't do its job (no DNS server known, another
//     program in charge of DNS), so lookups never wait on it.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/minertrap"
	"github.com/vulnix0x4/a-better-antivirus/internal/netshield"
	"github.com/vulnix0x4/a-better-antivirus/internal/notify"
)

// The shared DNS listener on minertrap.Addr port 53.
var dns struct {
	sync.Mutex
	srv *netshield.Server
	err string
	// miner answers pool names while the miner trap is on (isPool false:
	// not a pool's name, resp is the trap's REFUSED).
	miner atomic.Pointer[func(m []byte) (resp []byte, isPool bool)]
}

var shield struct {
	sync.Mutex
	res *netshield.Resolver
	// live is res, for the listener: answers never wait on the lock (the
	// lists loading, macOS's guard asking the resolver while it switches in).
	live     atomic.Pointer[netshield.Resolver]
	cats     []string  // the categories the set in use was built for
	index    time.Time // lists.json's time when the routes were worked out
	lists    string    // the stored lists' ListsStamp when the set was built
	missing  []string  // sources without a copy yet
	engaged  bool
	why      string // why it isn't working ("" when it is)
	checked  time.Time
	checkOK  bool
	fails    int
	backoff  time.Time // after the check failed: don't switch in again before
	checking bool      // a check is under way
	conflict bool      // standing back for another program (Conflict)
	fetching atomic.Bool
	watching bool
	cancel   context.CancelFunc
}

// dnsHandle answers one DNS message on the shared listener.
func (s *server) dnsHandle(ctx context.Context, m []byte, tcp bool) []byte {
	if h := dns.miner.Load(); h != nil {
		resp, isPool := (*h)(m)
		if isPool || resp == nil {
			return resp
		}
	}
	if res := shield.live.Load(); res != nil {
		return res.Handle(ctx, m, tcp)
	}
	return netshield.Refuse(m)
}

// dnsListen makes the shared listener run when need is true, and closes it
// when nothing needs it. It says where it listens ("" when it doesn't).
func (s *server) dnsListen(need bool) string {
	dns.Lock()
	if !need {
		srv := dns.srv
		dns.srv = nil
		dns.Unlock()
		if srv != nil {
			srv.Stop() // (it waits for the answers under way: not under the lock)
			s.log.Printf("DNS listener on %s: closed", minertrap.Addr)
		}
		// macOS: the listener's loopback address, also one a killed service
		// left behind.
		if removed, err := netshield.ReleaseAddr(minertrap.AddrIP); err != nil {
			s.log.Printf("netshield: %v", err)
		} else if removed && srv == nil {
			s.log.Printf("netshield: took %s off the loopback interface (left by an earlier run)", minertrap.Addr)
		}
		return ""
	}
	defer dns.Unlock()
	if dns.srv == nil {
		srv := &netshield.Server{Addr: minertrap.AddrIP, Port: 53, Handle: s.dnsHandle, Logf: s.log.Printf}
		if err := srv.Start(); err != nil {
			if dns.err != err.Error() {
				s.log.Printf("DNS listener on %s port 53: %v", minertrap.Addr, err)
			}
			dns.err = err.Error()
			return ""
		}
		dns.srv, dns.err = srv, ""
		s.log.Printf("DNS listener on %s", srv.AddrPort())
	}
	return dns.srv.AddrPort().String()
}

// dnsAt is where the listener listens ("" when it doesn't).
func (s *server) dnsAt() string {
	dns.Lock()
	defer dns.Unlock()
	if dns.srv == nil {
		return ""
	}
	return dns.srv.AddrPort().String()
}

// dnsNeeded: the miner trap or NetShield is on.
func (s *server) dnsNeeded() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg != nil && ((s.cfg.MinerTrap && minertrap.Supported()) || (s.cfg.NetShield.On && netshield.Supported()))
}

// netShield brings NetShield in line with cfg. Called on every reload and
// every minute.
func (s *server) netShield(cfg *config.Config) {
	if cfg.NetShield.On {
		netshield.Conflict() // (before the lock: see watchUpstreams)
	}
	shield.Lock()
	defer shield.Unlock()
	on := cfg.NetShield.On && netshield.Supported() && len(cfg.NetShield.Categories) > 0
	if !on {
		s.shieldOffLocked("off")
		s.dnsListen(s.dnsNeeded())
		return
	}
	if shield.res == nil {
		netshield.GuardLog = s.log.Printf
		shield.res = netshield.NewResolver(minertrap.AddrIP)
		if u, err := netshield.Discover(); err == nil {
			shield.res.SetUpstreams(u) // (the watcher follows changes from here)
		}
		if b, err := os.ReadFile(netshield.StatsFile()); err == nil {
			var v netshield.StatsView
			if json.Unmarshal(b, &v) == nil {
				shield.res.Stats.Restore(v)
			}
		}
	}
	res := shield.res
	shield.live.Store(res)
	if _, err := os.Stat(netshield.ForgetFile()); err == nil {
		res.Stats.Clear()
		os.Remove(netshield.ForgetFile())
		s.saveShieldStatsLocked()
	}
	res.SetOn(true)
	res.SetAllow(cfg.NetShield.Allow)
	res.SetPausedUntil(cfg.NetShield.PausedUntil)
	s.mu.Lock()
	sec := s.secrets
	s.mu.Unlock()
	if sec != nil {
		netshield.Protect(notify.NewSender(sec.Phone, nil).Hosts())
	}

	// The lists: (re)built when the categories or the stored copies changed.
	// The index changes on every try, failed ones too: it only moves the routes.
	cats := netshield.NormalizeCategories(cfg.NetShield.Categories)
	var ixTime time.Time
	if fi, err := os.Stat(netshield.IndexFile()); err == nil {
		ixTime = fi.ModTime()
	}
	stamp := netshield.ListsStamp(cats)
	rebuild := !slices.Equal(cats, shield.cats) || stamp != shield.lists || res.CurrentSet() == nil
	if rebuild {
		set, missing := netshield.LoadSet(cats)
		res.SetSet(set)
		shield.lists, shield.missing = stamp, missing
		s.log.Printf("netshield: %d names blocked (%s); %.1f MB", set.Len(), fmt.Sprint(cats), float64(set.Bytes())/1e6)
	}
	if rebuild || !ixTime.Equal(shield.index) {
		tlds, routed, total := netshield.RouteTLDs(cats, netshield.MaxRouteTLDs)
		netshield.SetRouteTLDs(tlds)
		if runtime.GOOS == "linux" && total > 0 {
			s.log.Printf("netshield: while a VPN claims every name, %d top-level domains come here only: %.2f%% of the listed names (the rest go to NetShield and the VPN's server at once)", len(tlds), 100*float64(routed)/float64(total))
		}
		shield.cats, shield.index = cats, ixTime
	}
	s.fetchLists(cats, len(shield.missing) > 0)

	if !shield.watching {
		ctx, cancel := context.WithCancel(context.Background())
		shield.cancel, shield.watching = cancel, true
		go s.watchUpstreams(ctx)
	}
	at := s.dnsListen(true)
	s.engageLocked(at)
}

// engageLocked puts the system's switch in place when everything it needs
// is there, and takes it out when not.
func (s *server) engageLocked(at string) {
	res := shield.res
	why := ""
	up := res.CurrentUpstreams()
	shield.conflict = false
	switch {
	case at == "":
		dns.Lock()
		e := dns.err
		dns.Unlock()
		why = "its DNS listener couldn't start on " + minertrap.Addr + " port 53 (" + e + ")"
	case res.CurrentSet().Len() == 0:
		why = "its block lists aren't downloaded yet"
	case len(up.Default) == 0:
		why = "no DNS server is known for this network yet"
	case time.Now().Before(shield.backoff):
		why = "lookups through the system didn't reach it; it tries again at " + shield.backoff.Local().Format("15:04")
	default:
		why = netshield.Conflict()
		shield.conflict = why != ""
	}
	if why != "" {
		s.disengageLocked(why)
		return
	}
	var fallback []netip.Addr
	for _, a := range up.Default {
		fallback = append(fallback, a.Addr())
	}
	changed, err := netshield.Engage(fallback)
	if err != nil {
		s.disengageLocked("couldn't switch it on: " + err.Error())
		return
	}
	if changed || !shield.engaged {
		s.log.Printf("netshield: lookups now go through NetShield (then to %v)", up.Default)
		shield.checked = time.Time{} // check it again now
	}
	shield.engaged, shield.why = true, ""
	if (time.Since(shield.checked) > 5*time.Minute || !shield.checkOK) && !shield.checking {
		shield.checking = true
		go s.checkPath()
	}
}

func (s *server) disengageLocked(why string) {
	if why != shield.why && s.once("netshield-why|"+why, time.Hour) {
		s.log.Printf("netshield: not filtering: %s", why)
	}
	shield.why = why
	if removed, err := netshield.Disengage(); removed || err != nil {
		s.log.Printf("netshield: lookups go straight to this PC's DNS servers again (%v)", err)
	}
	shield.engaged = false
}

func (s *server) shieldOffLocked(why string) {
	if shield.cancel != nil {
		shield.cancel()
		shield.cancel, shield.watching = nil, false
	}
	shield.why = why
	if removed, err := netshield.Disengage(); removed || err != nil {
		s.log.Printf("netshield: switched out (%v)", err)
	}
	shield.engaged = false
	if shield.res != nil {
		shield.res.SetOn(false)
		s.saveShieldStatsLocked()
		shield.res = nil
		shield.live.Store(nil)
		shield.cats = nil
		s.log.Printf("netshield: off")
	}
}

// checkPath looks the check name up the way every program does: through
// the system. Three misses in a row and NetShield steps out of the way.
func (s *server) checkPath() {
	// A few tries, a second apart: right after switching in, the system may
	// not use the new setting yet (macOS's mDNSResponder takes a moment).
	var addrs []string
	var err error
	ok := false
	for try := 0; try < 3 && !ok; try++ {
		if try > 0 {
			time.Sleep(time.Second)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		addrs, err = net.DefaultResolver.LookupHost(ctx, netshield.CheckName)
		cancel()
		ok = err == nil && slices.Contains(addrs, minertrap.Addr)
	}
	shield.Lock()
	defer shield.Unlock()
	shield.checking = false
	shield.checked, shield.checkOK = time.Now(), ok
	if ok {
		shield.fails = 0
		return
	}
	shield.fails++
	s.log.Printf("netshield: a lookup through the system didn't reach NetShield (%v, %v); try %d of 3", addrs, err, shield.fails)
	if shield.fails >= 3 && shield.engaged {
		shield.backoff = time.Now().Add(30 * time.Minute)
		shield.fails = 0
		s.disengageLocked(netshield.CheckFailed)
	}
}

// watchUpstreams follows the PC's own DNS servers as networks come and go
// (Wi-Fi, a VPN connecting), every few seconds.
func (s *server) watchUpstreams(ctx context.Context) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		u, err := netshield.Discover()
		// Asked before the lock (on Windows it may ask NetShield's own
		// address: up to 0.8 s behind a firewall that drops silently); the
		// calls under the lock below get the same answer from its cache.
		netshield.Conflict()
		shield.Lock()
		if shield.res != nil && ctx.Err() == nil && shield.engaged {
			if why := netshield.Lost(); why != "" {
				// (macOS's guard ended: the service was stopped for a moment,
				// or someone took the setting out.) Back in at once, unless
				// NetShield was switched off meanwhile (`aba netshield off`
				// takes the setting out before the service hears of it).
				s.log.Printf("netshield: its DNS setting went away (%s)", why)
				shield.engaged = false
				if shieldWanted() {
					s.engageLocked(s.dnsAt())
				}
			} else if c := netshield.Conflict(); c != "" {
				// Another program took over every name meanwhile (a VPN
				// connecting): step back now, not at the next minute.
				s.engageLocked(s.dnsAt())
			}
		} else if shield.res != nil && ctx.Err() == nil && shield.conflict && netshield.Conflict() == "" && shieldWanted() {
			// The program it stood back for is gone (the VPN disconnected):
			// back in now, not at the next minute.
			s.log.Printf("netshield: the other program's DNS setting is gone; switching back in")
			s.engageLocked(s.dnsAt())
		}
		if shield.res != nil && ctx.Err() == nil {
			cur := shield.res.CurrentUpstreams()
			if err != nil && s.once("netshield-discover|"+err.Error(), time.Hour) {
				s.log.Printf("netshield: %v", err)
			}
			if err == nil && len(u.Default) > 0 && !u.Equal(cur) {
				shield.res.SetUpstreams(u)
				s.log.Printf("netshield: this PC's DNS servers: %v", shield.res.CurrentUpstreams().Default)
				if shieldWanted() {
					s.engageLocked(s.dnsAt())
				}
			}
		}
		shield.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// shieldWanted: NetShield is on in the settings on disk (`aba netshield
// off` takes the system's switch out and saves "off" before the service
// hears of it: the switch mustn't go back in meanwhile).
func shieldWanted() bool {
	cfg, err := config.LoadConfig()
	return err == nil && cfg.NetShield.On && len(cfg.NetShield.Categories) > 0
}

// fetchLists downloads the lists that are due, in the background, and
// rebuilds the set when any changed.
func (s *server) fetchLists(cats []string, missing bool) {
	ix := netshield.LoadIndex()
	due := false
	for _, src := range netshield.Sources(cats) {
		// Due, or its copy gone or damaged (LoadSet skipped it): fetched now,
		// whatever the last fetch's date says.
		if netshield.Due(ix.Sources[src.ID], time.Now()) || !netshield.HaveList(src.ID) {
			due = true
		}
	}
	if !due || !shield.fetching.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer shield.fetching.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		changed, err := netshield.Update(ctx, cats, false, s.log.Printf)
		if err != nil && s.once("netshield-fetch|"+err.Error(), 6*time.Hour) {
			s.log.Printf("netshield: lists: %v", err)
		}
		if changed > 0 {
			s.mu.Lock()
			cfg := s.cfg
			s.mu.Unlock()
			if cfg != nil {
				s.netShield(cfg)
			}
		}
	}()
}

// saveShieldStats writes today's counts and the recent blocks (every
// minute, when they changed).
// shieldToday is NetShield's day and how many lookups it blocked that day
// (ok false: it isn't running).
func shieldToday() (day string, n int, ok bool) {
	shield.Lock()
	defer shield.Unlock()
	if shield.res == nil {
		return "", 0, false
	}
	v := shield.res.Stats.Snapshot()
	return v.Day, v.BlockedTotal, true
}

func (s *server) saveShieldStats() {
	shield.Lock()
	defer shield.Unlock()
	s.saveShieldStatsLocked()
}

func (s *server) saveShieldStatsLocked() {
	if shield.res == nil || !shield.res.Stats.TakeDirty() {
		return
	}
	b, _ := json.Marshal(shield.res.Stats.Snapshot())
	if err := os.MkdirAll(netshield.Dir(), 0o755); err == nil {
		tmp := netshield.StatsFile() + ".part"
		if os.WriteFile(tmp, b, 0o644) == nil {
			os.Rename(tmp, netshield.StatsFile())
		}
	}
}

// netShieldStop takes the switch out as the service stops: until it's back,
// lookups go straight to the PC's own servers.
func (s *server) netShieldStop() {
	shield.Lock()
	defer shield.Unlock()
	if shield.cancel != nil {
		shield.cancel()
		shield.cancel, shield.watching = nil, false
	}
	if removed, err := netshield.Disengage(); removed || err != nil {
		s.log.Printf("netshield: switched out as the service stops (%v)", err)
	}
	shield.engaged = false
	s.saveShieldStatsLocked()
}

// dnsAlive is what the Linux service's watchdog asks: false only while
// NetShield is switched in and its resolver doesn't answer (systemd then
// stops the service, which takes the switch out, and starts it again).
func (s *server) dnsAlive() bool {
	shield.Lock()
	engaged := shield.engaged
	shield.Unlock()
	if !engaged {
		return true
	}
	at := s.dnsAt()
	if at == "" {
		return false
	}
	return netshield.Probe(at, 2*time.Second) == nil
}

// netShieldHealth is NetShield's line in the health check.
func (s *server) netShieldHealth(add func(name string, ok bool, detail string)) {
	shield.Lock()
	defer shield.Unlock()
	switch {
	case !netshield.Supported():
		add("NetShield", false, netshield.Unsupported())
	case shield.res == nil:
		add("NetShield", false, "not running (see the service log)")
	case !shield.engaged:
		add("NetShield", false, "not filtering: "+shield.why)
	case !shield.checkOK && !shield.checked.IsZero():
		add("NetShield", false, "lookups through the system don't reach it yet")
	default:
		st := shield.res.Stats.Snapshot()
		add("NetShield", true, fmt.Sprintf("%d names blocked; %d lookups blocked today", shield.res.CurrentSet().Len(), st.BlockedTotal))
	}
}
