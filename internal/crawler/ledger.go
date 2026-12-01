package crawler

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"sync"
	"syscall"
	"unicode/utf8"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/report"
)

// This layer only "sees" and "says it out loud": nothing but counts and bounded lists, it sends no
// request at all and takes part in no decision about what to crawl or not to crawl (for the one
// exception see Crawler.SkipOffsiteStubRender, off by default).
//
// What it has to answer is the question users fear most -- just how trustworthy that
// closing "no vulnerabilities found" is:
//   - did the entry get into the site at all (302'd to single sign-on? connection refused?
//     blocked by the WAF?);
//   - is the crawl healthy (failures classified by cause, response statuses counted by bucket);
//   - why discovered URLs were not fetched (folded by template, off-site, skipped as dangerous,
//     the various caps, the ones still queued when interrupted);
//   - how much the browser rendered, and how many requests the browser sent itself that are not
//     counted against --max-requests.

const (
	// maxEntryOutcomes is how many entry landings (initial targets + fed URLs) are recorded at
	// most.
	// There are usually only one or two entries; when a URL list of several thousand lines is fed
	// in, looking at the first 16 is already enough to recognise "the whole batch cannot get in".
	maxEntryOutcomes = 16
	// maxLedgerSigs is the capacity of the "folded endpoint shapes" table; once it is full, new
	// shapes only count towards the total (FoldOverflow).
	//
	// Memory ledger (measured heap usage): with the shape key and the example at full length each
	// entry is about 320 bytes, so 4096 entries are about 1.3 MB; at typical lengths (about 100
	// bytes each) about 1.2 MB. The 20 thousand entries originally settled on measured 5.6 MB, far
	// beyond the 2 MB total budget estimated at design time (measured in review).
	// The three tables (shapes + hosts + the dedup set) together: about 1.9 MB typically, about
	// 2.4 MB in the worst case with every one of them full.
	// In real scans the number of shapes that got folded has been in the tens to hundreds
	// (franceinfo's 5002 pages correspond to only 235 endpoints), so 4096 is more than enough for a
	// single site; when several dozen hosts in a wildcard scan together exceed it, all that
	// overflows is the precision of the ranking and of "how many shapes in all" (the total
	// SigFolded is not lost, and the report says outright that the shape table is full), which
	// affects no crawl decision.
	maxLedgerSigs = 4096
	// maxLedgerHosts is the capacity of the "off-site hosts pointed at by links" table. The
	// third-party hosts one page links to rarely exceed a few hundred, so 2048 is enough; once it
	// is full, new hosts only count towards the total (HostsOverflow). Each entry is a hostname of
	// at most 253 bytes (see maxHostNameLen), about 0.7 MB in the worst case.
	maxLedgerHosts = 2048
	// maxHostNameLen is the length cap for a hostname: DNS limits a fully qualified domain name to
	// at most 253 bytes.
	// A longer "hostname" can only come from a malformed or malicious link in a target page (a
	// 50 KB hostname passes url.Parse too), and is not recorded as a host -- otherwise 500 links
	// like that would make the ledger take 27 MB more, and then be written verbatim into the web
	// version's history.
	maxHostNameLen = 253
	// maxLedgerSeen is the capacity of the dedup set (it stores only 64-bit hashes, not the URLs
	// themselves, about 0.4 MB).
	// Off-site links and dangerous links recur on nearly every page, and without dedup the counts
	// would be magnified in proportion to the page count; once the set is full, new URLs are no
	// longer deduplicated (the counts come out slightly high), but the memory is still bounded.
	maxLedgerSeen = 20000
	// ledgerTopK is how many items each kind of ranking lists at most.
	ledgerTopK = 10
	// maxDangerSamples is how many samples a dangerous skip keeps at most (with the keyword that
	// matched).
	maxDangerSamples = 20
	// maxLedgerKeyLen / maxLedgerURLLen / maxErrExampleLen are the length caps for the various kinds
	// of string in the ledger.
	// Every string stored here is copied with strings.Clone: otherwise a truncated substring would
	// drag the whole original URL along in memory for good.
	maxLedgerKeyLen  = 120
	maxLedgerURLLen  = 120
	maxErrExampleLen = 160
	// maxRuntimeLeadNames is the capacity of the table of names of non-GET leads discovered at
	// runtime.
	maxRuntimeLeadNames = 256
)

// Response status buckets.
const (
	bucket2xxHTML    = "2xx_html"
	bucket2xxNonHTML = "2xx_nonhtml"
	bucket3xxIn      = "3xx_inscope"
	bucket3xxOut     = "3xx_outscope"
	bucket401403     = "401_403"
	bucket404        = "404"
	bucketOther4xx   = "other_4xx"
	bucket429        = "429"
	bucket5xx        = "5xx"
	bucketBlocked    = "blocked"
	bucketOther      = "other"
)

// statusBucketOrder is the fixed order of the status buckets in the report.
var statusBucketOrder = []string{
	bucket2xxHTML, bucket2xxNonHTML, bucket3xxIn, bucket3xxOut, bucket401403,
	bucket404, bucketOther4xx, bucket429, bucket5xx, bucketBlocked, bucketOther,
}

// RenderStat is the statistics left behind by one browser render. The Crawler fills it after
// calling the Renderer from what it can see (success or failure, timeout, the number of requests
// captured); the dialog stall and the request/link cap hits have to be reported by the renderer
// itself, and are filled in by the runtime-render path through Ledger.NoteRender.
type RenderStat struct {
	Failed        bool
	Timeout       bool
	DialogStall   bool
	RequestCapHit bool
	LinkCapHit    bool
	// OffsiteStub true means this render was of a "3xx stub redirecting off-site": the browser
	// follows it all the way off-site.
	OffsiteStub bool
	// BrowserRequests is the number of browser requests captured by this render (they do not go
	// through the HTTP client and are not counted against --max-requests).
	BrowserRequests int
}

type foldStat struct {
	n  int
	ex string
}

// Ledger is the crawl ledger. The zero value is usable; every method takes its own lock, so it can
// be called straight from a crawl goroutine.
// The lock order is fixed as Crawler.mu -> Ledger.mu; this ledger layer never goes the other way
// round and takes Crawler.mu.
type Ledger struct {
	mu sync.Mutex

	// entry landing: in registration order, filled in place when the fetch returns.
	entries []report.EntryOutcome
	// entryIdx is keyed by the hash of the complete entry URL: the URL itself can be very long, and
	// only the display copy kept for the report is truncated.
	// With the truncated URL as the key, an entry longer than maxLedgerURLLen could never find its
	// own fetch result (measured in review).
	entryIdx map[uint64]int

	// Crawl health.
	attempts int
	failures int
	errs     map[string]*report.ErrorClass
	status   map[string]int

	// Where the discovered URLs went.
	seen          map[uint64]struct{}
	sigFolded     int
	foldOverflow  int
	folds         map[string]*foldStat
	outOfScope    int
	hosts         map[string]int
	hostsOverflow int
	excluded      int
	nonHTTP       int
	dangerous     int
	readOnly      int
	roSamples     []string
	danger        []report.DangerousSample
	leftover      int
	leftoverSeeds int

	// Render ledger.
	render    report.RenderLedger
	leadNames map[string]int

	// page fetches rate limited by the target (HTTP 429, or a 503 with Retry-After): counted only,
	// taking part in no decision about what to crawl or not to crawl (these pages are still
	// registered and still use up page quota, exactly as if this count did not exist). The key is
	// the lowercase hostname and the table is bounded (see maxLedgerRLHosts).
	rlPages int
	rlHosts map[string]int
}

// maxLedgerRLHosts is the capacity of the host table for rate-limited pages; once it is full, new
// hosts are merged into rlOverflowHost. The total is not lost.
const maxLedgerRLHosts = 1024

// rlOverflowHost is the bucket name for the other hosts beyond the capacity (it is not a valid
// hostname).
const rlOverflowHost = "*"

// Ledger returns this crawler's ledger.
func (c *Crawler) Ledger() *Ledger { return &c.ledger }

// clipClone takes the first n bytes of s (without splitting a multi-byte character), stores a
// separate copy and strips control characters and invalid UTF-8.
//
// Every string in the ledger comes from the target (URLs, hostnames, error text) and goes verbatim
// into the report, the log and the web version's history: a control character (ESC, for example)
// written to a terminal turns into a terminal escape sequence, and invalid UTF-8 makes every byte
// in the JSON swell to 6 bytes.
func clipClone(s string, n int) string {
	if len(s) > n {
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		s = s[:n]
	}
	return cleanText(s)
}

// cleanText returns a copy of s: control characters replaced with a space, invalid UTF-8 bytes
// replaced with U+FFFD.
func cleanText(s string) string {
	clean := utf8.ValidString(s)
	for i := 0; clean && i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			clean = false
		}
	}
	if clean {
		return strings.Clone(s)
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

// entryKey is an entry URL's key in entryIdx.
func entryKey(u string) uint64 { return fnvSeen('e', u) }

// fnvSeen is 64-bit FNV-1a with a category byte, and does not allocate.
func fnvSeen(kind byte, s string) uint64 {
	h := uint64(14695981039346656037)
	h ^= uint64(kind)
	h *= 1099511628211
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return h
}

// firstSeen records (category, URL) and returns true the first time it is seen. The caller holds
// l.mu.
func (l *Ledger) firstSeen(kind byte, s string) bool {
	h := fnvSeen(kind, s)
	if _, ok := l.seen[h]; ok {
		return false
	}
	if l.seen == nil {
		l.seen = map[uint64]struct{}{}
	}
	if len(l.seen) < maxLedgerSeen {
		l.seen[h] = struct{}{}
	}
	return true
}

// ---- entries ----

// markEntry registers an entry URL; its fetch result then goes into EntryOutcome. Only the first
// maxEntryOutcomes are registered.
func (l *Ledger) markEntry(u string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.markEntryLocked(u)
}

func (l *Ledger) markEntryLocked(u string) int {
	k := entryKey(u)
	if i, ok := l.entryIdx[k]; ok {
		return i
	}
	if len(l.entries) >= maxEntryOutcomes {
		return -1
	}
	if l.entryIdx == nil {
		l.entryIdx = map[uint64]int{}
	}
	l.entries = append(l.entries, report.EntryOutcome{URL: clipClone(u, maxLedgerURLLen)})
	l.entryIdx[k] = len(l.entries) - 1
	return len(l.entries) - 1
}

// noteEntrySkipped registers an entry that was never fetched at all (held at the door by the scope
// or by a dangerous keyword).
func (l *Ledger) noteEntrySkipped(u, class string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if i := l.markEntryLocked(u); i >= 0 {
		l.entries[i].Class = class
	}
}

// ---- crawl health ----

// noteCanceled records a fetch interrupted because the scan was stopped: it counts as one attempt,
// not as a fault of the target.
func (l *Ledger) noteCanceled() {
	l.mu.Lock()
	l.attempts++
	l.mu.Unlock()
}

func (l *Ledger) noteFetchErr(target, class string, err error) {
	text := clipClone(err.Error(), maxErrExampleLen)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.attempts++
	l.failures++
	if l.errs == nil {
		l.errs = map[string]*report.ErrorClass{}
	}
	e := l.errs[class]
	if e == nil {
		e = &report.ErrorClass{Class: class, Example: text}
		l.errs[class] = e
	}
	e.Count++
	if i, ok := l.entryIdx[entryKey(target)]; ok {
		l.entries[i].Class = class
		l.entries[i].Error = text
	}
}

func (l *Ledger) noteResponse(target string, resp *httpx.Response, offsiteHost string) {
	b := statusBucket(resp, offsiteHost != "")
	rlHost := ""
	if resp.RateLimited {
		rlHost = limitedHostKey(target)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.attempts++
	if resp.RateLimited {
		l.noteRateLimitedLocked(rlHost)
	}
	if l.status == nil {
		l.status = map[string]int{}
	}
	l.status[b]++
	if i, ok := l.entryIdx[entryKey(target)]; ok {
		e := &l.entries[i]
		e.Status = resp.Status
		e.Blocked = resp.Blocked
		if resp.URL != "" && resp.URL != target {
			e.FinalURL = clipClone(resp.URL, maxLedgerURLLen)
		}
		if offsiteHost != "" {
			e.Redirect = clipClone(offsiteHost, maxHostNameLen)
		}
	}
}

// limitedHostKey takes the lowercase name of the host a rate-limited page belongs to (the
// other-hosts bucket when it cannot be taken).
func limitedHostKey(target string) string {
	if u, err := url.Parse(target); err == nil && u.Hostname() != "" {
		if h := strings.ToLower(u.Hostname()); len(h) <= maxHostNameLen {
			return h
		}
	}
	return rlOverflowHost
}

// noteRateLimitedLocked records one page fetch being rate limited. The caller holds l.mu.
func (l *Ledger) noteRateLimitedLocked(host string) {
	l.rlPages++
	if _, ok := l.rlHosts[host]; !ok && len(l.rlHosts) >= maxLedgerRLHosts-1 {
		host = rlOverflowHost
	}
	if l.rlHosts == nil {
		l.rlHosts = map[string]int{}
	}
	if _, ok := l.rlHosts[host]; !ok {
		host = strings.Clone(host)
	}
	l.rlHosts[host]++
}

// RateLimitedPages returns how many page fetches were rate limited by the target (HTTP 429, or a
// 503 with Retry-After) and the per-host breakdown (the larger first, ties by hostname). These
// pages are still registered and still use up page quota -- this only counts them.
func (c *Crawler) RateLimitedPages() (total int, hosts []report.HostCount) {
	l := &c.ledger
	l.mu.Lock()
	defer l.mu.Unlock()
	for h, n := range l.rlHosts {
		hosts = append(hosts, report.HostCount{Host: h, Count: n})
	}
	sort.Slice(hosts, func(i, j int) bool {
		if hosts[i].Count != hosts[j].Count {
			return hosts[i].Count > hosts[j].Count
		}
		return hosts[i].Host < hosts[j].Host
	})
	return l.rlPages, hosts
}

// statusBucket puts a response into a status bucket.
func statusBucket(resp *httpx.Response, offsiteRedirect bool) string {
	switch s := resp.Status; {
	case resp.Blocked:
		return bucketBlocked
	case s >= 200 && s < 300:
		if resp.IsHTML() {
			return bucket2xxHTML
		}
		return bucket2xxNonHTML
	case s >= 300 && s < 400:
		if offsiteRedirect {
			return bucket3xxOut
		}
		return bucket3xxIn
	case s == 401 || s == 403:
		return bucket401403
	case s == 404:
		return bucket404
	case s == 429:
		return bucket429
	case s >= 400 && s < 500:
		return bucketOther4xx
	case s >= 500 && s < 600:
		return bucket5xx
	}
	return bucketOther
}

// winErrno reports whether the err chain holds a system error number whose value is code.
// Windows connection errors are WSA-series error numbers (10061 refused, 10054 reset), which do not
// line up with constants such as syscall.ECONNREFUSED; comparing the numbers directly saves a
// per-platform build for this (on other platforms these two values are not connection error
// numbers).
func winErrno(err error, code uintptr) bool {
	var en syscall.Errno
	return errors.As(err, &en) && uintptr(en) == code
}

// classifyFetchErr classifies a fetch error as one of report.ErrClass*.
func classifyFetchErr(err error) string {
	low := strings.ToLower(err.Error())
	var dnsErr *net.DNSError
	var netErr net.Error
	var tlsHdr tls.RecordHeaderError
	switch {
	case errors.Is(err, httpx.ErrBudgetExhausted):
		return report.ErrClassBudget
	case errors.Is(err, httpx.ErrHostUnresolvable), errors.As(err, &dnsErr):
		return report.ErrClassDNS
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return report.ErrClassTimeout
	case errors.As(err, &tlsHdr), strings.Contains(low, "tls:"), strings.Contains(low, "x509:"),
		strings.Contains(low, "server gave http response to https client"):
		return report.ErrClassTLS
	case errors.Is(err, syscall.ECONNREFUSED), winErrno(err, 10061),
		strings.Contains(low, "connection refused"), strings.Contains(low, "actively refused"):
		return report.ErrClassRefused
	case errors.Is(err, syscall.ECONNRESET), winErrno(err, 10054),
		errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF),
		strings.Contains(low, "connection reset"), strings.Contains(low, "forcibly closed"),
		strings.Contains(low, "broken pipe"):
		return report.ErrClassReset
	}
	return report.ErrClassOther
}

// offsiteRedirectHost: when resp is a 3xx and its Location, once resolved, falls outside the
// authorised range, it returns that host.
//
// The HTTP client hands a 3xx back verbatim only when the redirect target is out of scope, so
// almost every 3xx that reaches here is a stub that "wants to take us off the site" (single
// sign-on, an off-site domain). Read-only: this Location is neither requested nor queued.
func (c *Crawler) offsiteRedirectHost(resp *httpx.Response) string {
	if resp.Status < 300 || resp.Status > 399 {
		return ""
	}
	loc := strings.TrimSpace(resp.Header.Get("Location"))
	if loc == "" {
		return ""
	}
	base, err := url.Parse(resp.URL)
	if err != nil {
		return ""
	}
	ref, err := url.Parse(loc)
	if err != nil {
		return ""
	}
	abs := base.ResolveReference(ref)
	if abs.Hostname() == "" || (abs.Scheme != "http" && abs.Scheme != "https") {
		return ""
	}
	if c.cfg.InScope(abs.String()) {
		return ""
	}
	// An over-long Location hostname is truncated in noteResponse when it is stored into the entry
	// landing (for display; whether it is off-site has already been decided here).
	return strings.ToLower(abs.Hostname())
}

// noteFetch books the ledger after every page fetch returns, and returns the off-site host a 3xx
// stub points at (empty when there is none).
func (c *Crawler) noteFetch(ctx context.Context, target string, resp *httpx.Response, err error) string {
	if err != nil {
		if ctx.Err() != nil {
			c.ledger.noteCanceled()
			return ""
		}
		c.ledger.noteFetchErr(target, classifyFetchErr(err), err)
		return ""
	}
	off := c.offsiteRedirectHost(resp)
	c.ledger.noteResponse(target, resp, off)
	return off
}

// ---- where the discovered URLs went ----

// noteRejected records a link held back by the scope gate: an off-site host / held back by
// --exclude --include / not http(s).
//
// The same link recurs on nearly every page (navigation, footer), so it is first deduplicated by
// hash and a duplicate returns straight away without parsing the URL again -- this is the most
// frequently called path in the whole ledger.
func (l *Ledger) noteRejected(cfg *config.Config, link string) {
	l.mu.Lock()
	first := l.firstSeen('r', link)
	l.mu.Unlock()
	if !first {
		return
	}
	host := ""
	if u, err := url.Parse(link); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
		host = strings.ToLower(u.Hostname())
		// An over-long "hostname" is not a host: it is counted as a link that cannot be parsed
		// (see maxHostNameLen).
		// host has been through ToLower here and invalid UTF-8 bytes have been replaced with
		// U+FFFD, so whatever goes into the table is certainly valid UTF-8.
		if len(host) > maxHostNameLen {
			host = ""
		}
	}
	hostOK := host != "" && cfg.HostInScope(host)

	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case host == "":
		l.nonHTTP++
	case hostOK:
		l.excluded++
	default:
		l.outOfScope++
		if _, ok := l.hosts[host]; !ok && len(l.hosts) >= maxLedgerHosts {
			l.hostsOverflow++
			return
		}
		if l.hosts == nil {
			l.hosts = map[string]int{}
		}
		if _, ok := l.hosts[host]; !ok {
			host = strings.Clone(host)
		}
		l.hosts[host]++
	}
}

// noteDangerous records a link that was not visited because it matched a destructive keyword.
func (l *Ledger) noteDangerous(link, keyword string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.firstSeen('d', link) {
		return
	}
	l.dangerous++
	if len(l.danger) < maxDangerSamples {
		l.danger = append(l.danger, report.DangerousSample{URL: clipClone(link, maxLedgerURLLen), Keyword: keyword})
	}
}

// noteReadOnly records a write request (a POST form, a JSON body) that was not turned into
// injection points because the scan is read-only.
//
// The count is what lets the report name the number and point at --test-post, instead of the
// endpoint simply vanishing from the results with no explanation.
func (l *Ledger) noteReadOnly(req string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.firstSeen('w', req) {
		return
	}
	l.readOnly++
	if len(l.roSamples) < maxDangerSamples {
		l.roSamples = append(l.roSamples, clipClone(req, maxLedgerURLLen))
	}
}

// noteSigFold records a URL that was folded because "the same endpoint shape already had enough
// instances fetched".
func (l *Ledger) noteSigFold(sig, example string) {
	// The key is only truncated, not copied: every folded URL comes through here, the vast majority
	// match a shape that already exists, and a table lookup should allocate no memory.
	// It is cloned only when it really is to be stored in the table (see below).
	key := sig
	if len(key) > maxLedgerKeyLen {
		n := maxLedgerKeyLen
		for n > 0 && !utf8.RuneStart(key[n]) {
			n--
		}
		key = key[:n]
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sigFolded++
	f := l.folds[key]
	if f == nil {
		if len(l.folds) >= maxLedgerSigs {
			l.foldOverflow++
			return
		}
		if l.folds == nil {
			l.folds = map[string]*foldStat{}
		}
		f = &foldStat{ex: clipClone(example, maxLedgerURLLen)}
		l.folds[strings.Clone(key)] = f
	}
	f.n++
}

// addLeftover records how many URLs were still queued when interrupted and never got their turn to
// be fetched.
func (l *Ledger) addLeftover(n int) {
	if n <= 0 {
		return
	}
	l.mu.Lock()
	l.leftover += n
	l.mu.Unlock()
}

func (l *Ledger) setLeftoverSeeds(n int) {
	l.mu.Lock()
	l.leftoverSeeds = n
	l.mu.Unlock()
}

// ---- render ledger (the runtime-render path fills it through here too) ----

// NoteRender records one browser render.
func (l *Ledger) NoteRender(st RenderStat) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r := &l.render
	r.Rendered++
	if st.Failed {
		r.Failed++
	}
	if st.Timeout {
		r.Timeouts++
	}
	if st.DialogStall {
		r.DialogStalls++
	}
	if st.RequestCapHit {
		r.RequestCapHits++
	}
	if st.LinkCapHit {
		r.LinkCapHits++
	}
	if st.OffsiteStub {
		r.StubRenders++
	}
	if st.BrowserRequests > 0 {
		r.BrowserRequests += st.BrowserRequests
	}
}

// NoteRenderSkipped records an off-site redirect stub whose render was skipped by the settings.
func (l *Ledger) NoteRenderSkipped() {
	l.mu.Lock()
	l.render.StubSkipped++
	l.mu.Unlock()
}

// NoteRuntimeLead records a lead for a non-GET call that was discovered while the page ran but not
// followed up (name is the call's path or name).
func (l *Ledger) NoteRuntimeLead(name string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.render.RuntimeLeadsNonGet++
	if _, ok := l.leadNames[name]; !ok && len(l.leadNames) >= maxRuntimeLeadNames {
		return
	}
	if l.leadNames == nil {
		l.leadNames = map[string]int{}
	}
	if _, ok := l.leadNames[name]; !ok {
		name = clipClone(name, maxLedgerURLLen)
	}
	l.leadNames[name]++
}

// NoteExtract records the fallbacks and the drops of the page extraction stage
// (PageInfo.DroppedForms / ParsedFallback / FallbackTruncated).
func (l *Ledger) NoteExtract(droppedForms int, parsedFallback, fallbackTruncated bool) {
	if droppedForms <= 0 && !parsedFallback && !fallbackTruncated {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if droppedForms > 0 {
		l.render.DroppedForms += droppedForms
	}
	if parsedFallback {
		l.render.FallbackParses++
	}
	if fallbackTruncated {
		l.render.FallbackTruncated++
	}
}

// ---- snapshot ----

// Diagnostics takes a snapshot of the ledger. sibling decides whether an off-site host is a sibling
// host "worth hinting --scope about" (usually one under the same registrable domain as the target),
// and may be nil.
//
// It returns nil when there is nothing at all to report. The cap-related numbers are taken from the
// counts the crawler already keeps (the same source as the coverage record), so nothing is booked
// twice here.
func (c *Crawler) Diagnostics(sibling func(host string) bool) *report.Diagnostics {
	c.mu.Lock()
	cl := report.CrawlLedger{
		FacetSkipped:   c.facetSkipped,
		RouteCollapsed: c.routeCollapsed,
		PageCapped:     c.cappedPages,
		DepthCapped:    c.cappedDepth,
		LateCapped:     c.lateCapped,
	}
	for _, n := range c.cappedByHost {
		cl.HostCapped += n
	}
	c.mu.Unlock()
	return c.ledger.snapshot(cl, sibling)
}

func (l *Ledger) snapshot(cl report.CrawlLedger, sibling func(host string) bool) *report.Diagnostics {
	l.mu.Lock()
	defer l.mu.Unlock()

	d := &report.Diagnostics{}
	for _, e := range l.entries {
		if e.Status == 0 && e.Class == "" && !e.Blocked {
			continue // registered but no result ever arrived (the scan was stopped)
		}
		d.Entry = append(d.Entry, e)
	}

	if l.attempts > 0 {
		fh := &report.FetchHealth{Attempts: l.attempts, Failures: l.failures}
		for _, e := range l.errs {
			fh.Errors = append(fh.Errors, *e)
		}
		sort.Slice(fh.Errors, func(i, j int) bool {
			if fh.Errors[i].Count != fh.Errors[j].Count {
				return fh.Errors[i].Count > fh.Errors[j].Count
			}
			return fh.Errors[i].Class < fh.Errors[j].Class
		})
		for _, b := range statusBucketOrder {
			if n := l.status[b]; n > 0 {
				fh.Status = append(fh.Status, report.StatusCount{Bucket: b, Count: n})
			}
		}
		d.Fetch = fh
	}

	cl.SigFolded = l.sigFolded
	cl.SigFamilies = len(l.folds)
	cl.FoldOverflow = l.foldOverflow
	for k, f := range l.folds {
		cl.TopFolds = append(cl.TopFolds, report.FoldFamily{Shape: k, Count: f.n, Example: f.ex})
	}
	sort.Slice(cl.TopFolds, func(i, j int) bool {
		if cl.TopFolds[i].Count != cl.TopFolds[j].Count {
			return cl.TopFolds[i].Count > cl.TopFolds[j].Count
		}
		return cl.TopFolds[i].Shape < cl.TopFolds[j].Shape
	})
	if len(cl.TopFolds) > ledgerTopK {
		cl.TopFolds = cl.TopFolds[:ledgerTopK]
	}
	for i := range cl.TopFolds {
		// The shape key holds the target's path and parameter names: lookups in the table use it
		// verbatim, and control characters are stripped only on output (see cleanText).
		cl.TopFolds[i].Shape = cleanText(cl.TopFolds[i].Shape)
	}

	cl.OutOfScope = l.outOfScope
	cl.HostsOverflow = l.hostsOverflow
	var all []report.HostCount
	for h, n := range l.hosts {
		all = append(all, report.HostCount{Host: h, Count: n})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Count != all[j].Count {
			return all[i].Count > all[j].Count
		}
		return all[i].Host < all[j].Host
	})
	for _, h := range all {
		if len(cl.TopHosts) < ledgerTopK {
			cl.TopHosts = append(cl.TopHosts, h)
		}
		if sibling != nil && len(cl.SiblingHosts) < ledgerTopK && sibling(h.Host) {
			cl.SiblingHosts = append(cl.SiblingHosts, h)
		}
	}
	cl.Excluded = l.excluded
	cl.NonHTTP = l.nonHTTP
	cl.Dangerous = l.dangerous
	cl.ReadOnlySkipped = l.readOnly
	cl.ReadOnlySamples = append([]string(nil), l.roSamples...)
	cl.DangerSamples = append([]report.DangerousSample(nil), l.danger...)
	cl.LeftoverAtStop = l.leftover
	cl.LeftoverSeeds = l.leftoverSeeds
	if !crawlLedgerEmpty(cl) {
		d.Crawl = &cl
	}

	rl := l.render
	if len(l.leadNames) > 0 {
		for n, c := range l.leadNames {
			rl.RuntimeLeadNames = append(rl.RuntimeLeadNames, report.NameCount{Name: n, Count: c})
		}
		sort.Slice(rl.RuntimeLeadNames, func(i, j int) bool {
			if rl.RuntimeLeadNames[i].Count != rl.RuntimeLeadNames[j].Count {
				return rl.RuntimeLeadNames[i].Count > rl.RuntimeLeadNames[j].Count
			}
			return rl.RuntimeLeadNames[i].Name < rl.RuntimeLeadNames[j].Name
		})
		if len(rl.RuntimeLeadNames) > ledgerTopK {
			rl.RuntimeLeadNames = rl.RuntimeLeadNames[:ledgerTopK]
		}
	}
	if !renderLedgerEmpty(rl) {
		d.Render = &rl
	}

	if d.Entry == nil && d.Fetch == nil && d.Crawl == nil && d.Render == nil {
		return nil
	}
	return d
}

// renderLedgerEmpty decides whether the render ledger has not a single item (RenderLedger contains
// slices, so it cannot be compared with == directly).
func renderLedgerEmpty(r report.RenderLedger) bool {
	return len(r.RuntimeLeadNames) == 0 && reflect.ValueOf(r).IsZero()
}

// crawlLedgerEmpty decides whether the URL ledger has not a single item (it contains slices, so it
// cannot be compared with == directly).
func crawlLedgerEmpty(c report.CrawlLedger) bool {
	return len(c.TopFolds) == 0 && len(c.TopHosts) == 0 && len(c.SiblingHosts) == 0 &&
		len(c.DangerSamples) == 0 && reflect.ValueOf(c).IsZero()
}
