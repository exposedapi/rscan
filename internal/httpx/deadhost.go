package httpx

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ErrHostUnresolvable means this hostname was already confirmed to "not exist" (an authoritative DNS
// answer of NXDOMAIN), and this time it failed outright without sending any request. It wraps a
// *net.DNSError with IsNotFound set, so a caller that wants to handle it as a DNS error still gets it.
var ErrHostUnresolvable = errors.New("the domain was already confirmed non-existent, no further attempt")

// The overall approach for remembering dead domains (grace period + half-open probing):
//
//  1. NXDOMAIN is still retried as before (the same as before the change): only three clean
//     NXDOMAINs in a row count as one "confirmation", and one confirmation pays the full three
//     attempts and two backoffs (about 0.6 seconds by default), which is the first line of defence
//     against a "false NXDOMAIN".
//  2. The grace period: one confirmation only records the host as a "suspect". As long as this run of
//     consecutive confirmations has not yet spanned deadHostGrace from the first one to now, every
//     request to it still follows exactly the before-the-change behaviour (the full three attempts,
//     backoff as usual, no fail fast).
//     This point is aimed specifically at the usage where "a queue is drained continuously by a
//     single worker goroutine" (which is what the crawler does): once the host is remembered,
//     requests fail within microseconds, so a false NXDOMAIN lasting a few seconds (network jitter, a
//     VPN dropping out) would drain the whole queue before the network recovers, whereas before the
//     change each failing request blocked for about 0.6 seconds and only the few that happened to
//     arrive during the outage were lost. Nothing is remembered inside the grace period, so a short
//     outage behaves the same as before the change.
//  3. Only confirmations that are still consecutive once the grace period has been spanned get the
//     host recorded as "confirmed non-existent": after that most requests to it fail outright (only
//     the ledger is charged, no traffic is sent) -- this is where the speed-up comes from. A false
//     NXDOMAIN lasting longer than the grace period will still lose the queued requests under the
//     closed-loop draining usage (a residual risk, see deadHostGrace).
//  4. But the memory is not a judgement: every deadHostProbeGap, one request is let out as a "probe".
//     A probe sends only one attempt and does no backoff (NXDOMAIN is an immediate answer, a matter
//     of a few milliseconds), and its result decides whether the memory stays:
//     it answered -> forget it and record it as a "host that has answered"; still a clean NXDOMAIN ->
//     refresh the memory; any other error -> forget it, and that request goes on to use up its
//     remaining retries. So once a false NXDOMAIN recovers, requests arriving at a steady rhythm are
//     usable again after at most one more probe interval, instead of being dropped for a whole
//     minute.
//
// A probe is never more expensive than before the change: it is the first attempt of an ordinary
// request, and before the change the same request paid for three.
// A request inside the grace period costs the same as before the change -- but that stretch applies
// only to the few seconds while the same dead domain keeps being requested, and the speed-up comes
// after it.

// deadHostGrace is the confirmation span a "suspect" needs in order to become "confirmed
// non-existent": if the first confirmation for the same hostname and the current one (both being
// complete requests in which every attempt is a clean NXDOMAIN) are less than this apart, nothing is
// recorded yet and the request follows the before-the-change behaviour.
//
// Why 2 seconds: once the memory is established, the remaining requests in the queue fail within
// microseconds, so the grace period has to cover the outages that are "worth waiting for the network
// to recover". A confirmation completes at the moment its last attempt fails, and the first
// confirmation has already taken about 0.6 seconds by itself, so for a host to be recorded as
// non-existent the outage has to last at least deadHostGrace plus about 0.6 seconds: with 2 seconds,
// any outage within 2.6 seconds of the first contact behaves exactly as before the change under
// closed-loop draining (the review's 1-second and 2-second outages and the 1.5-second crawler fixture
// are all inside this range). Any longer and every worker goroutine would pay several more complete
// 0.6-second requests for a genuinely dead domain (with 2 seconds, a dead domain that keeps being
// requested pays about 5 extra rounds), which eats further into the speed-up.
// Closed-loop draining with an outage beyond this bound is a residual risk: before the change it also
// failed during the outage, but each failing request blocked for about 0.6 seconds, so the queue
// drained slowly and everything was usable the moment the network recovered; a host that is already
// remembered is picked back up by a probe at most one probe interval after the recovery, but by then
// the queue is already empty.
// This residual risk only shrinks when the resolver drops packets, it does not disappear: an attempt
// during the outage gets a clean NXDOMAIN with probability p and a DNS timeout otherwise, and a
// timeout invalidates the suspect record (see forgetSuspect), so only a run of clean confirmations
// that happens to line up consecutively across the grace period gets recorded -- with a single worker
// goroutine draining a closed loop a high p (0.9 or thereabouts) still loses the whole queue, while
// with eight worker goroutines the other goroutines' timeouts almost always break the run
// (deadhost_lossy_test.go records this grid row by row). Treating a DNS timeout as neutral was tried
// once and made every one of these rows worse instead, so it was reverted.
const deadHostGrace = 2 * time.Second

// DeadHostGrace exposes the grace period to tests in other packages: they need to span the grace
// period under the real clock and should not keep their own copy of this number (with a copy, a later
// change to the constant would silently make those tests meaningless).
const DeadHostGrace = deadHostGrace

// suspectTTL is the lifetime of a suspect record, counted from the most recent confirmation: if two
// adjacent confirmations are further apart than this, the suspect record is invalidated and the next
// confirmation starts counting the grace period over again. It is also the memory bound on suspect
// records (an expired record can be cleared out at any time).
//
// 10 minutes, rather than the few seconds that "adjacent confirmations are only about 0.6 seconds
// apart under closed-loop draining" would suggest: archive seeds and hosts found by a wildcard are
// fed in in batches, requests for the same dead domain often arrive two or three at a time (each
// paying for one complete confirmation), and then it has to wait for every other host to take its
// turn before coming round again (measured: about 18 seconds apart with 10 dead hosts, about 70
// seconds with 40). If the TTL were only a dozen seconds or so, every batch would be treated as a
// "fresh start", the host would never survive the grace period, and the whole speed-up for dead hosts
// would be lost: measured on archive seeds with 40 dead hosts, a 10-second TTL gives 1071 requests /
// 196 seconds / 2000 DNS queries (before the change: 1226 / 246 seconds / 2400), while a 10-minute
// TTL gives 751 / 99 seconds / 1040.
// The price of a long TTL is that two independent outages far apart get stitched together: that can
// only happen on a host that has never answered, where both outages are clean NXDOMAINs over the full
// three attempts, less than 10 minutes apart, and the second outage happens to coincide with a
// closed-loop draining that has a long queue behind it -- the loss then is the same as V4 / BASE
// (still no worse than them), just without the protection of the grace period.
const suspectTTL = 10 * time.Minute

// maxSuspectHosts is the capacity cap on suspect records, of the same order as the list of domains
// confirmed non-existent.
//
// Once it is full the expired records are cleared out first; if it is still full after that, new hosts
// are no longer tracked -- when it cannot tell whether a host is "consecutive", falling back to the
// original behaviour is preferable (every request still pays the full three attempts, the same as
// before the change), and memory is bounded either way. A host that gets remembered trades its own
// suspect record for an entry in the list.
const maxSuspectHosts = 2000

// deadHostProbeGap is the minimum interval between two probes for the same dead domain.
//
// It decides two things at once: at most how long requests are lost after a false NXDOMAIN recovers
// (the smaller the better), and at most how many extra DNS queries per second a genuinely dead domain
// costs (the larger the cheaper). 100 milliseconds: at most 10 single attempts per second for a
// genuinely dead domain (before the change, one worker goroutine alone made about 5 attempts per
// second against it, plus the backoff waits on top), while the recovery delay is only of the order of
// one request interval.
// A probe takes up no extra budget: it stands in for the request that was going to be failed fast
// anyway, and is charged the same 1 unit.
const deadHostProbeGap = 100 * time.Millisecond

// maxDeadHosts is the capacity cap on the set of "domains confirmed non-existent".
//
// Subdomains in archive seeds that have gone offline are usually a few dozen to a few hundred, so
// 2000 leaves ample headroom.
// Once it is full the expired entries are cleared out first; if it is still full after that, no new
// ones are registered, and the entries that have not expired are not squeezed out either: a domain
// beyond the cap only loses the "later requests fail outright" layer of acceleration (every request
// still pays the full three attempts, the same as before the change), while memory is bounded either
// way.
const maxDeadHosts = 2000

// maxAnsweredHosts is the capacity cap on the set of "hosts that have answered".
//
// A host that has answered (and the scan target itself) never enters the list of "domains confirmed
// non-existent": one false NXDOMAIN should not get a host that has been answering all along thrown
// away entirely. Once the set is full no new dead domain is registered -- when it cannot tell "who
// answered", falling back to the original behaviour (every request retried as usual) is preferable to
// risking the false killing of a live host.
// The number of hosts one scan meets is usually a few dozen to a few hundred, so 4096 leaves ample
// headroom.
const maxAnsweredHosts = 4096

// maxAuthoritativeHosts is the capacity cap on the set of "the scan target's own hosts".
//
// The starting targets are usually one to a few dozen; the seeds (--url-file, hosts found by a
// wildcard scan) come to only a few dozen to a few hundred hosts.
// This set used to be unbounded, so a million seed URLs wasted 53 MiB (one hostname per URL).
// It takes the same 4096 as the answered list. Once it is full it can no longer tell "who is the
// target", so markDeadIfConfirmed simply stops registering dead domains altogether (the same
// behaviour as when the answered list is full): from then on every host falls back to the
// before-the-change behaviour (every request still pays the full three attempts), what is lost is only
// the speed-up, and no target is wrongly recorded; the memories already in the list still have probes
// as their backstop. Memory is bounded either way.
const maxAuthoritativeHosts = 4096

// deadHostTTL is the lifetime of a "the domain does not exist" memory when no probe refreshes it.
//
// It is now only a bound on memory and on staleness, no longer the recovery window for a false
// NXDOMAIN (deadHostProbeGap takes care of that): while requests keep coming for a remembered host,
// every NXDOMAIN probe renews it; if no request touches it for longer than one lifetime, the memory is
// invalidated and the next request pays the full three attempts again (with backoff retries as usual)
// to confirm it.
// One minute: archive seeds are fed in in batches, and one minute is enough to cover the repeated
// requests for the same dead domain within one wave; it is also short enough that a name nobody asks
// about any more does not keep occupying a slot.
const deadHostTTL = time.Minute

// hostSet is a bounded, concurrency-safe set of hostnames that only grows. The zero value is usable
// (the capacity defaults to maxAnsweredHosts).
type hostSet struct {
	mu   sync.RWMutex
	m    map[string]struct{}
	full atomic.Bool
	// limit is the capacity cap; zero means maxAnsweredHosts.
	limit int
}

func (h *hostSet) capacity() int {
	if h.limit > 0 {
		return h.limit
	}
	return maxAnsweredHosts
}

func (h *hostSet) has(host string) bool {
	h.mu.RLock()
	_, ok := h.m[host]
	h.mu.RUnlock()
	return ok
}

// add registers a hostname; it returns false when the set is full (and full stays true from then on).
func (h *hostSet) add(host string) bool {
	if host == "" {
		return true
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.m[host]; ok {
		return true
	}
	if len(h.m) >= h.capacity() {
		h.full.Store(true)
		return false
	}
	if h.m == nil {
		h.m = make(map[string]struct{})
	}
	h.m[host] = struct{}{}
	return true
}

func (h *hostSet) size() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.m)
}

// deadEntry is the memory of a domain confirmed non-existent.
type deadEntry struct {
	// until is when the memory expires; it is invalidated unless an NXDOMAIN probe refreshes it
	// before then.
	until time.Time
	// nextProbe is the earliest time the next probe can go out: a request that arrives before then
	// fails outright, and the first request after it becomes the probe (sending it also pushes this
	// forward by deadHostProbeGap, so concurrent requests do not all turn into probes).
	nextProbe time.Time
}

// deadVerdict is the disposition of one request.
type deadVerdict int

const (
	hostNotDead  deadVerdict = iota // no memory (or it has expired): go through the full retry flow
	hostFailFast                    // the memory is valid and it is not probe time yet: fail outright
	hostProbe                       // the memory is valid and it is probe time: this request is the probe
)

// suspectEntry is the record of a "suspect" host: the start and end moments of a run of consecutive
// complete confirmations (in which every attempt is a clean NXDOMAIN).
type suspectEntry struct {
	first time.Time // the moment of the first confirmation in this run
	last  time.Time // the moment of the most recent confirmation
}

// deadHosts is a bounded, concurrency-safe set of "domains confirmed non-existent" whose entries are
// invalidated when they expire. The zero value is usable.
// It also manages the "suspect" records (sm) that have not yet spanned the grace period; the two share
// one lock and the same clock.
type deadHosts struct {
	// n mirrors the size of the set: in the vast majority of scans this set is always empty, and n
	// lets a query on an "empty set" neither contend for the lock nor parse the URL.
	n  atomic.Int32
	mu sync.Mutex
	m  map[string]deadEntry
	// sn mirrors the number of suspect records, playing the same role as n: when there is no suspect
	// record (the vast majority of scans) a successful request does not contend for the lock.
	sn atomic.Int32
	// sm holds the suspect records: hostname -> the start and end moments of a run of consecutive
	// confirmations. See deadHostGrace.
	sm map[string]suspectEntry
	// sweepAt is when the next bulk clear-out of expired suspect records happens, which amortises the
	// clearing to O(1).
	sweepAt time.Time
	// now lets tests inject a clock; when it is nil, time.Now is used.
	now func() time.Time
}

func (d *deadHosts) clock() time.Time {
	if d.now != nil {
		return d.now()
	}
	return time.Now()
}

// has reports whether host has a memory that has not expired (read-only, it does not change the probe
// state).
func (d *deadHosts) has(host string) bool {
	if host == "" || d.n.Load() == 0 {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	e, ok := d.m[host]
	if !ok {
		return false
	}
	if !d.clock().Before(e.until) {
		delete(d.m, host)
		d.n.Store(int32(len(d.m)))
		return false
	}
	return true
}

// admit decides how one request to host is handled. When there is a memory and it is probe time, this
// one call also takes the probe slot (pushing the next probe time forward by one interval), so at most
// one of any number of concurrent requests is the probe.
func (d *deadHosts) admit(host string) deadVerdict {
	if host == "" || d.n.Load() == 0 {
		return hostNotDead
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	e, ok := d.m[host]
	if !ok {
		return hostNotDead
	}
	now := d.clock()
	if !now.Before(e.until) {
		delete(d.m, host)
		d.n.Store(int32(len(d.m)))
		return hostNotDead
	}
	if now.Before(e.nextProbe) {
		return hostFailFast
	}
	e.nextProbe = now.Add(deadHostProbeGap)
	d.m[host] = e
	return hostProbe
}

// add remembers a hostname (the first confirmation, or a re-confirmation after expiry), with the
// lifetime counted from now.
// A name just recorded is allowed to send a probe immediately: the confirmation itself spent a few
// hundred milliseconds on backoff retries, so letting the very next request ask once more picks up a
// domain that "recovered right after the confirmation" straight away, at the cost of only one more
// attempt.
func (d *deadHosts) add(host string) {
	if host == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.addLocked(host, d.clock())
}

// addLocked is the body of add (the caller holds d.mu); it returns false when the list is full (still
// full after the expired entries are cleared out).
func (d *deadHosts) addLocked(host string, now time.Time) bool {
	if _, ok := d.m[host]; !ok && len(d.m) >= maxDeadHosts {
		for h, e := range d.m {
			if !now.Before(e.until) {
				delete(d.m, h)
			}
		}
		if len(d.m) >= maxDeadHosts {
			d.n.Store(int32(len(d.m)))
			return false
		}
	}
	if d.m == nil {
		d.m = make(map[string]deadEntry)
	}
	d.m[host] = deadEntry{until: now.Add(deadHostTTL), nextProbe: now}
	d.n.Store(int32(len(d.m)))
	return true
}

// confirmed records one complete confirmation for host (every attempt of one request is a clean
// NXDOMAIN) and returns whether it has been registered in the list.
//
// It is registered (returning true) only once this run of consecutive confirmations (adjacent ones no
// more than suspectTTL apart) has spanned deadHostGrace from the first one to now; otherwise it only
// records or extends this suspect record (returning false) and the caller's later requests keep paying
// the full three attempts, following the before-the-change behaviour.
// A host already in the list (registered first by another goroutine) gets no suspect record. When the
// suspect records are full and no slot can be cleared, this host is not tracked.
func (d *deadHosts) confirmed(host string) bool {
	if host == "" {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.clock()
	if e, ok := d.m[host]; ok && now.Before(e.until) {
		return false
	}
	e, ok := d.sm[host]
	if ok && now.Sub(e.last) > suspectTTL {
		ok = false // there is a gap: the evidence is not consecutive, count the grace period again from this one
	}
	if !ok {
		if _, had := d.sm[host]; !had && len(d.sm) >= maxSuspectHosts {
			d.sweepLocked(now)
			if len(d.sm) >= maxSuspectHosts {
				return false
			}
		}
		if d.sm == nil {
			d.sm = make(map[string]suspectEntry)
		}
		d.sm[host] = suspectEntry{first: now, last: now}
		d.sn.Store(int32(len(d.sm)))
		return false
	}
	e.last = now
	if now.Sub(e.first) < deadHostGrace || !d.addLocked(host, now) {
		d.sm[host] = e
		return false
	}
	delete(d.sm, host)
	d.sn.Store(int32(len(d.sm)))
	return true
}

// forgetSuspect invalidates host's suspect record: either it answered, or this request's result was
// not "every attempt is a clean NXDOMAIN" (connection refused, TLS failure, DNS timeout, a temporary
// DNS fault... all of them alike, with no distinction over "whether the name resolved or not").
//
// Invalidating on a DNS timeout / temporary fault too is deliberate (R5G): a genuinely dead host
// behind a resolver that drops packets therefore never gets recorded (every request still pays the
// full three attempts, the same as before the change, so it is no worse, just without the speed-up);
// treating them as neutral instead means that a false-NXDOMAIN outage behind a resolver that drops
// packets gets strung into one run by the clean NXDOMAINs scattered through the outage, spans the grace
// period and is recorded, so a closed-loop draining queue is emptied within microseconds, which is
// worse than before the change (the review R5F proved it). A genuinely dead host and this kind of
// false outage look exactly alike until the outage ends, so not recording is preferable.
// When there is no suspect record (the vast majority of scans) one atomic read returns without
// contending for the lock. Along the way, records that have expired per suspectTTL are cleared out in
// bulk.
func (d *deadHosts) forgetSuspect(host string) {
	if host == "" || d.sn.Load() == 0 {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if now := d.clock(); !now.Before(d.sweepAt) {
		d.sweepLocked(now)
	}
	delete(d.sm, host)
	d.sn.Store(int32(len(d.sm)))
}

// sweepLocked clears out the suspect records whose most recent confirmation is more than suspectTTL
// old (the caller holds d.mu).
func (d *deadHosts) sweepLocked(now time.Time) {
	for h, e := range d.sm {
		if now.Sub(e.last) > suspectTTL {
			delete(d.sm, h)
		}
	}
	d.sn.Store(int32(len(d.sm)))
	d.sweepAt = now.Add(suspectTTL)
}

// suspectSize returns the number of suspect records (for tests).
func (d *deadHosts) suspectSize() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.sm)
}

// confirm renews the lifetime after a probe gets a clean NXDOMAIN again; if the memory is already gone
// (forgotten after another probe succeeded) it is not revived.
func (d *deadHosts) confirm(host string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if e, ok := d.m[host]; ok {
		e.until = d.clock().Add(deadHostTTL)
		d.m[host] = e
	}
}

// remove forgets a hostname (the probe got an answer, or got a result that is not a clean NXDOMAIN).
func (d *deadHosts) remove(host string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.m, host)
	d.n.Store(int32(len(d.m)))
}

func (d *deadHosts) size() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.m)
}

// normHost normalises a hostname to the DNS comparison form: case-insensitive, and a trailing dot does
// not count.
func normHost(h string) string {
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

// requestHost takes the normalised hostname of the request URL; when the URL cannot be parsed it
// returns empty and the original path is taken.
func requestHost(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return normHost(u.Hostname())
}

// MarkAuthoritative registers the hosts of these URLs as "the scan target's own hosts": they never
// enter the list of "domains confirmed non-existent" -- an unreachable target should be a failure the
// user can see, rather than something silently remembered.
//
// New already registers the starting targets and cfg.SeedURLs; seeds that only arrive later (hosts
// found by wildcard scan liveness probing are written into cfg.SeedURLs only after New) have to be
// registered after the fact through this method. Only URLs in scope are registered (a request out of
// scope is refused before the transport layer, so registering it would be pointless), the number
// registered is capped at maxAuthoritativeHosts, and once it is full the extra hosts are simply
// unprotected, not an error.
// Concurrency-safe.
func (c *Client) MarkAuthoritative(urls ...string) {
	for _, raw := range urls {
		if c.authoritative.full.Load() {
			return // full: no need to parse the rest (the seed table may hold hundreds of thousands of entries)
		}
		if !c.cfg.InScope(raw) {
			continue
		}
		c.authoritative.add(requestHost(raw))
	}
}

// markTargets registers the hosts of the starting targets. A target is always within the allowed range
// (Compile guarantees it), so it does not go through the scope regexps again: when the user uses
// --include to exclude the target's root path, that host is still the target.
func (c *Client) markTargets(targets []string) {
	for _, raw := range targets {
		c.authoritative.add(requestHost(raw))
	}
}

// noSuchHost judges whether err is the definitive conclusion
// that "the domain definitely does not exist", and if so also gives back the hostname that was queried.
//
// It accepts only a clean DNS conclusion: a *net.DNSError with IsNotFound and without IsTimeout /
// IsTemporary. Everything else is not one -- a timeout, a temporary DNS fault, connection refused,
// connection reset by peer and a TLS failure are all still retried.
// Nor does it guess from the error text: the words "no such host" appearing in some other error prove
// nothing.
func noSuchHost(err error) (name string, ok bool) {
	var de *net.DNSError
	if !errors.As(err, &de) || !de.IsNotFound || de.IsTimeout || de.IsTemporary {
		return "", false
	}
	return normHost(de.Name), true
}

// markDeadIfConfirmed decides whether to remember this hostname after every attempt of one Do has
// ended in "the domain does not exist".
//
// It is remembered only when all of these hold at once: every attempt is a clean NXDOMAIN (the two
// backoff retries are about 0.6 seconds apart in total: by default the two retries are 0.2 seconds plus
// 0.4 seconds, and a momentary flicker does not last that long); this host has never answered; it is
// not the scan target itself; neither the answered list nor the target list is full (when they are it
// cannot tell "who is the target, who answered", and rather than risk the false killing of a live host
// it falls back to the before-the-change behaviour); and confirmations like this have already spanned
// the grace period deadHostGrace consecutively (see deadHosts.confirmed).
// When they do not hold it falls back to the original behaviour -- every request retried as usual,
// nothing recorded (inside the grace period only one suspect record is kept).
// This way a false NXDOMAIN (on Windows, Go often gets "no such host" during network jitter or when a
// VPN drops out) that does not survive one complete round of retries cannot hurt a live host, and one
// that does not survive the grace period behaves the same as before the change; one that does survive
// is picked back up by a probe at most one probe interval after the recovery; while a subdomain that
// genuinely went offline pays only one unit after the few seconds in which it keeps being requested.
func (c *Client) markDeadIfConfirmed(name string) {
	if c.answered.full.Load() || c.authoritative.full.Load() || c.answered.has(name) {
		return
	}
	if c.authoritative.has(name) {
		return
	}
	c.dead.confirmed(name)
}

// noteAnswered records that a host has answered (any HTTP response was received). host is the hostname
// of the request URL (it does not have to be normalised already).
//
// A host that has answered also has its suspect record invalidated (registering the answer first and
// invalidating second: the other way round, another request confirming once more in the gap between
// the two would record it as a suspect again).
func (c *Client) noteAnswered(host string) {
	if host = normHost(host); host != "" {
		if !c.answered.has(host) {
			c.answered.add(host)
		}
		c.dead.forgetSuspect(host)
	}
}

// admitDeadHost handles a domain confirmed non-existent and returns the request's hostname and the
// disposition:
//   - no memory: returns (host, false, nil) and the request goes through the full retry flow;
//   - the memory is valid and it is not probe time yet: fail outright, returning ErrHostUnresolvable;
//   - the memory is valid and it is probe time: returns (host, true, nil) and the caller treats this
//     request's first attempt as the probe.
//
// Failing outright is still charged to the ledger as "one attempt, one failure", consistent with the
// treatment of other transport errors: the budget is a hard cap on the number of Do calls, and it must
// not be defeated just because no traffic was sent. But it takes no rate limit token and no concurrency
// gate -- nothing at all goes out.
// Here the lookup is by hostname only, never an inference from "how many failures in a row": something
// like a WAF that resets connections makes a live host fail repeatedly, and a circuit breaker would
// then silently throw those hosts away entirely.
func (c *Client) admitDeadHost(rawURL string) (host string, probe bool, err error) {
	if c.dead.n.Load() == 0 {
		return "", false, nil
	}
	host = requestHost(rawURL)
	switch c.dead.admit(host) {
	case hostProbe:
		return host, true, nil
	case hostFailFast:
		if err := c.spend(); err != nil {
			return host, false, err
		}
		c.failures.Add(1)
		return host, false, fmt.Errorf("%w: %w", ErrHostUnresolvable, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true})
	}
	return host, false, nil
}
