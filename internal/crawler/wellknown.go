package crawler

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/r1s1226/rscan/internal/model"
)

// sitemapLocRe pulls the URLs out of a sitemap.
// No full XML parsing: sitemaps often carry all kinds of namespaces and formatting flaws, so a regex
// is in fact more robust.
var sitemapLocRe = regexp.MustCompile(`(?is)<loc>\s*([^<\s]{1,900})\s*</loc>`)

// sitemapTextLineRe pulls the URLs out of a plain text sitemap: one per line, the whole line being
// that URL.
// Requiring the whole line to be nothing but the URL keeps a link that happens to appear in HTML or
// in a script from being taken for a sitemap entry.
var sitemapTextLineRe = regexp.MustCompile(`(?m)^[ \t]*(https?://[^\s<>"']{1,900})[ \t]*\r?$`)

// robotsPathRe pulls out the paths declared in robots.txt.
var robotsPathRe = regexp.MustCompile(`(?im)^\s*(?:dis)?allow\s*:\s*(\S+)`)

// robotsSitemapRe pulls out the sitemap URLs declared in robots.txt.
var robotsSitemapRe = regexp.MustCompile(`(?im)^\s*sitemap\s*:\s*(\S+)`)

const (
	maxWellKnownURLs  = 500 // the maximum number of URLs adopted from these files for a single site
	maxSitemapFetches = 12  // how many child files to fetch at most when sitemap indexes nest

	// maxWellKnownPool is how many candidate URLs to accumulate at most before picking by shape.
	//
	// To pick with room to spare you first have to see them: the candidate pool must be larger than
	// the adoption cap. Taken as 8 times as large -- a single sitemap file is read to at most 3000
	// entries, so this pool holds the entire contents of the first file or two;
	// any larger only wastes memory, each entry is at most 900 bytes, so 4000 entries is 3.6MB at worst.
	maxWellKnownPool = 4000

	// maxSitemapBytes is how many bytes of a sitemap to read at most after decompression, the same as
	// the transport layer's cap on a single response.
	//
	// A gzip compression ratio can run to a thousand times or more, so an 8MB archive can swell into
	// several GB.
	// The hard limit therefore has to be on the decompressed byte count, not just on how large the
	// response body itself is.
	maxSitemapBytes = 8 << 20
)

// Under a wildcard scan the robots.txt and sitemap of a discovered host (not the target, it appears
// only in cfg.SeedURLs) have to be read too. There can be dozens of these hosts, so every one of the
// caps below has to be worked out on its own.
const (
	// discoveredWorkers is the number of goroutines that read discovered hosts concurrently.
	// The requests still go through the same client, and the global in-flight gate (default 10) is the
	// real ceiling on pressure; 8 here only keeps them from queueing up in one long line, any more
	// would just wait outside the gate for nothing.
	discoveredWorkers = 8

	// maxDiscoveredOrigins is how many discovered hosts to read at most.
	// --max-hosts defaults to 40, so 100 leaves room for raising it. Going higher does not pay off:
	// the total number of slots is fixed (see maxDiscoveredSeedsTotal), with 100 hosts each one gets
	// an even share of 3, so more and more requests are spent and each host gets less and less.
	maxDiscoveredOrigins = 100

	// maxDiscoveredSitemapFiles is how many sitemap files to read at most per discovered host,
	// including the ones declared in robots.txt and the child files expanded out of an index.
	// With robots.txt itself that is at most 5 logical requests per host, or 2 when there is no robots.txt.
	// (A failed request is retried by the client and every attempt takes one budget unit, so a host that
	// cannot be connected to actually costs more; the total spend is backstopped by the
	// discoveredBudgetShare share, see seedDiscovered.)
	// The 12 on the target-source side is there for "a single host has to be scanned through"; here
	// dozens of hosts split one share of the budget, and 4 each is already enough to read the first few
	// child files of the main index.
	maxDiscoveredSitemapFiles = 4

	// maxDiscoveredDeclared is how many Sitemap declarations to adopt at most from robots.txt.
	maxDiscoveredDeclared = 3

	// maxDiscoveredSeedsPerOrigin is how many entries to adopt at most per discovered host.
	//
	// These entries share the one quota with the host's own page quota (--pages-per-host, default 40),
	// and they sit on the first level, ahead of any page reached by following links. Taken as 15: a path
	// the site declares itself deserves priority, but it must not eat the quota to the point where not
	// one link on the home page gets its turn -- which is why seedDiscovered caps it again at half of
	// --pages-per-host.
	maxDiscoveredSeedsPerOrigin = 15

	// maxDiscoveredSeedsTotal is how many entries to adopt at most across all discovered hosts.
	//
	// 40 hosts x 15 each = 600, all crowded onto the first level and taking a large slice of the page
	// budget, while most of those pages are content pages of the same kind of site. The total is capped
	// at 300: handed out round-robin, so with many hosts each gets an even share, and with few hosts
	// each still gets at most 15.
	maxDiscoveredSeedsTotal = 300

	// discoveredSharePercent is the proportion of the request budget that reading discovered hosts may
	// take, written as a percentage: two percent.
	//
	// This step happens before the crawl and spends the same budget the crawl needs, yet originally it
	// paid no attention to how large the budget was: 40 hosts cost a fixed 80 to 200 requests. Under the
	// default budget of sixty thousand that is only three in a thousand, of no consequence;
	// but with --max-requests turned down to 100 it spent the budget outright and the crawl fetched not a
	// single page (the old code without this step fetched 97).
	// Same approach as scriptbudget.go and passivebudget.go: the gate has to pay attention to how large
	// the budget is.
	// Under the default budget the share is 1200, which holds 100 hosts x at most 5 requests each (500),
	// so behaviour is unchanged to the letter.
	discoveredSharePercent = 2

	// discoveredRemainingDiv is the second cap on the share: this fraction of the budget still left when
	// the stage begins (a twentieth).
	// When MaxRequests is large and the earlier stages have already spent most of it, computing the share
	// from MaxRequests alone overestimates it.
	discoveredRemainingDiv = 20

	// discoveredMinHostCost is how many requests a host has to be given before it is worth reading: 3 --
	// one for robots.txt, one for the default sitemap.xml, and one left over for the first child file in
	// case it is an index.
	// When the share does not hold that, the per-host read cap is shrunk first, down to this floor at the
	// lowest, and if that is still not enough fewer hosts are read (see discoveredPlan).
	discoveredMinHostCost = 3
)

// discoveredSeedsTotalFor works out from the request budget how many entries to adopt at most across
// all discovered hosts: a two-hundredth of the budget, capped at maxDiscoveredSeedsTotal (the default
// budget of sixty thousand comes to exactly 300, unchanged to the letter).
//
// These entries sit on the first level, ahead of the pages reached by following links, and each page
// then costs a few reconnaissance requests of its own.
// When the budget is small and they are not scaled down with it, they take a disproportionate bite out
// of the share that should have gone to the linked pages --
// a review measured under a tight budget that "the newly added entries spent the budget up front, and
// the findings that used to be discoverable actually went down".
// With no budget limit (MaxRequests <= 0) the cap value is used.
func discoveredSeedsTotalFor(maxRequests int) int {
	if maxRequests <= 0 {
		return maxDiscoveredSeedsTotal
	}
	return min(maxDiscoveredSeedsTotal, maxRequests/200)
}

// discoveredPhaseTimeout is the overall time limit for reading discovered hosts.
//
// Level 0 waits for this step to finish before it wraps up (the entries read are merged back into
// level 0, see crawlFirstLevel), but the first target request no longer waits for it: the reading is
// queued after the starting targets and the seeds have been fetched. A live host answers in one or two
// hundred milliseconds, and the time limit is only there to backstop the odd host that leaves
// robots.txt hanging without answering: the timeout on a single request is 15 seconds, so dozens of
// hosts hanging in a queue means minutes of a dead screen, whereas their hanging out the whole time
// limit only holds up the start of level 1. It is a variable rather than a constant purely so that a
// test need not really wait 10 seconds; the default is pinned by a test (see
// TestDiscoveredPhaseTimeoutIsPinned), so changing it back to 30 seconds or dropping it would be caught.
var discoveredPhaseTimeout = 10 * time.Second

// WellKnownStats is the ledger of which robots.txt and sitemap entries were kept and which were dropped.
//
// How much the adoption cap truncated and how many child files in an index went unread both have to be
// said out loud: without that, the impression that "every URL in the sitemap was scanned" is false.
type WellKnownStats struct {
	// Target sources: the candidates that passed the scope and destructive filters, the entries finally
	// adopted, and how many were dropped after the candidate pool filled up (not deduplicated, so an
	// upper bound).
	Candidates  int
	Adopted     int
	PoolDropped int
	// UnreadSitemaps is the number of child sitemaps listed in an index but not read because of the
	// read cap.
	UnreadSitemaps int

	// Discovered hosts (wildcard scan): how many were read, how many requests were sent, how many never
	// got their turn because of the time limit, and the number of candidate and adopted entries.
	Hosts        int
	HostRequests int
	HostTimedOut int
	HostCands    int
	HostSeeds    int
	// HostBudgetSkipped is the number of hosts not read because the request budget share was not enough
	// (see discoveredBudgetShare).
	HostBudgetSkipped int
	// HostUnreachable is the number of hosts whose own fetches at level 0 all failed with "the domain
	// does not exist / a dial failure" and whose robots.txt and sitemap were therefore not read at all,
	// see dropUnreachableOrigins.
	HostUnreachable int
	// What was kept and dropped among discovered-host entries is accounted per gate (so that on hitting
	// a cap the user is told whether to adjust --host-entries or --host-entries-total):
	// HostQuota / HostTotalCap are the per-host and total caps actually in effect this time;
	// HostQuotaDropped is the number of candidates dropped by the per-host cap (the sum, over hosts, of
	// the part of each host's candidate count that exceeded the cap), HostQuotaNeed is the candidate
	// count of the host with the most candidates;
	// HostTotalDropped is the number of entries that passed the per-host cap but were kept out by the
	// total cap.
	HostQuota        int
	HostTotalCap     int
	HostQuotaDropped int
	HostQuotaNeed    int
	HostTotalDropped int
	// HostNeedPerHost is the per-host cap needed to "have every host's candidates adopted": the
	// candidate count of the host with the most candidates, clamped within the option's own max value
	// and half of Pages per host (anything filled in beyond half the pages will not take effect anyway).
	// HostNeedTotal is the total need recomputed from HostNeedPerHost: the sum over hosts of
	// min(candidate count, HostNeedPerHost).
	// The suggested values have to be given as a set: a total need worked out from the current per-host
	// cap alone is no longer enough once the per-host cap is raised.
	HostNeedPerHost int
	HostNeedTotal   int
}

// WellKnownStats returns the ledger of which robots.txt and sitemap entries were kept and which were
// dropped.
func (c *Crawler) WellKnownStats() WellKnownStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wk
}

// harvestLimits holds the caps used when reading one source. Target sources and discovered hosts each
// use their own set.
type harvestLimits struct {
	maxFiles int      // how many sitemap files to read at most, including the default names and the child files expanded out of an index
	declared int      // how many Sitemap declarations to adopt at most from robots.txt
	defaults []string // the default files tried when nothing is declared, relative to the source
	// When strict is true, every sitemap URL about to be read passes the destructive gate first.
	//
	// Off for target sources: there the old code did not check a sitemap ending in .xml at all, and only
	// keeping that as it was leaves the existing coverage unchanged. Reading discovered hosts is new,
	// there is no old behaviour to keep, so it is strict throughout.
	strict bool
	// When stopOnNoSuchHost is true and the very first read of robots.txt comes back with a clean
	// "the domain does not exist" (NXDOMAIN), this source's sitemap is not tried any more: the name
	// itself does not exist, so a sitemap under that same name cannot exist either.
	//
	// Turned on only for discovered hosts, not for target sources (the request ledger for target sources
	// has to stay identical to the letter), and it takes effect only for a host with no record of
	// answering at all (see harvestDiscovered): an NXDOMAIN appearing on a host that has answered is
	// false, and later requests should be allowed to try again.
	stopOnNoSuchHost bool
}

var (
	targetLimits = harvestLimits{
		maxFiles: maxSitemapFetches,
		declared: 20,
		defaults: []string{"/sitemap.xml", "/sitemap_index.xml"},
	}
	hostLimits = harvestLimits{
		maxFiles: maxDiscoveredSitemapFiles,
		declared: maxDiscoveredDeclared,
		defaults: []string{"/sitemap.xml"},
		strict:   true,
		// For a host with no record of answering, stop as soon as robots.txt comes back NXDOMAIN, so a
		// dead domain costs only one Do.
		stopOnNoSuchHost: true,
	}
)

// harvestStats is the ledger after one source has been read.
type harvestStats struct {
	requests int // the number of requests sent
	unread   int // the number of child files listed in an index but not read because of the read cap
}

// seedWellKnown collects entries from robots.txt and sitemap.xml.
//
// The target sources are read first (seedTargetWellKnown), then the hosts discovered by a wildcard scan
// (seedDiscovered).
// Run does not go through this one: it reads only the target sources at the start, and discovered hosts
// are read after their own fetch results at level 0 are in, see crawlFirstLevel. This function strings
// the two steps together, for callers (tests) that do not care about the difference.
func (c *Crawler) seedWellKnown(ctx context.Context) []string {
	out := c.seedTargetWellKnown(ctx)
	return append(out, c.seedDiscovered(ctx, out)...)
}

// seedTargetWellKnown collects entries from the target sources' robots.txt and sitemap.xml.
//
// These two files are the most cost-effective reconnaissance source there is, a few requests in all.
// The Disallow entries in robots.txt are especially valuable: a path the site itself writes out to keep
// crawlers away is often exactly the kind of place -- an admin panel, an export endpoint, a debug page
// -- that normally has no entry point to be found.
func (c *Crawler) seedTargetWellKnown(ctx context.Context) []string {
	// The adoption cap and the candidate pool capacity: by default 500 and 4000, as before; when
	// --sitemap-entries is raised the pool grows with it.
	entryCap, poolCap := c.effSitemapEntries(), c.effWellKnownPool()
	seen := map[string]bool{}
	var pool []string
	poolDropped := 0
	add := func(raw string) {
		u := normalizeURL(strings.TrimSpace(raw))
		if u == "" || seen[u] {
			return
		}
		if !c.cfg.InScope(u) || c.cfg.IsDangerous(u) {
			return
		}
		if len(pool) >= poolCap {
			poolDropped++
			return
		}
		seen[u] = true
		pool = append(pool, u)
	}

	unread := 0
	for _, origin := range c.targetOrigins() {
		if ctx.Err() != nil {
			break
		}
		unread += c.harvestOrigin(ctx, origin, targetLimits, add).unread
	}

	// When the candidates do not exceed the cap they are handed out as they are, in an order identical
	// to before, to the letter.
	// Only when they exceed it is the round-robin pick used: the first 500 in document order are often
	// several hundred detail pages of one and the same template, and the few different kinds of entry
	// further down never get a turn.
	out := pickRoundRobin(pool, entryCap, shapeKey)
	if len(out) < len(pool) || poolDropped > 0 {
		c.Log("%d robots and sitemap candidate URLs (%d more never entered the candidate pool), over the cap %d, adopted %d round-robin by shape"+
			" (to adopt more: --sitemap-entries, max %d; the web UI \"site entries\")",
			len(pool), poolDropped, entryCap, len(out), MaxSitemapEntriesOpt)
	}
	c.mu.Lock()
	c.wk.Candidates = len(pool)
	c.wk.Adopted = len(out)
	c.wk.PoolDropped = poolDropped
	c.wk.UnreadSitemaps = unread
	c.mu.Unlock()

	return out
}

// harvestOrigin reads one source's robots.txt and sitemap and hands the URLs it read to add in
// document order.
//
// Target sources and discovered hosts go down the same path; the caps are decided by lim.
func (c *Crawler) harvestOrigin(ctx context.Context, origin string, lim harvestLimits, add func(string)) harvestStats {
	var st harvestStats
	var sitemaps []string

	data, ok, err := c.fetchRawErr(ctx, origin+"/robots.txt", &st.requests)
	if !ok && lim.stopOnNoSuchHost && cleanNoSuchHost(err) {
		// The domain does not exist: a sitemap under that same name cannot exist, and trying again only
		// pays for another round of retries.
		c.Log("robots.txt: %s does not exist, its sitemap is no longer read", origin)
		return st
	}
	if ok {
		body := string(data)
		paths := 0
		for _, m := range robotsPathRe.FindAllStringSubmatch(body, 300) {
			p := robotsPath(m[1])
			if p == "" {
				continue
			}
			if abs, err := url.Parse(origin); err == nil {
				if ref, err := url.Parse(p); err == nil {
					add(abs.ResolveReference(ref).String())
					paths++
				}
			}
		}
		for _, m := range robotsSitemapRe.FindAllStringSubmatch(body, lim.declared) {
			sitemaps = append(sitemaps, m[1])
		}
		c.Log("robots.txt: %s adopted %d paths, declared %d sitemaps", origin, paths, len(sitemaps))
	}

	if len(sitemaps) == 0 {
		for _, d := range lim.defaults {
			sitemaps = append(sitemaps, origin+d)
		}
	}
	// The same sitemap is read only once. Writing the same Sitemap line again under each User-agent
	// group in robots.txt is very common, and an index may list itself or a sibling file over again --
	// reading a duplicate wastes a request and a read slot both.
	queued := map[string]bool{}
	uniq := sitemaps[:0]
	for _, s := range sitemaps {
		if k := normalizeURL(strings.TrimSpace(s)); !queued[k] {
			queued[k] = true
			uniq = append(uniq, s)
		}
	}
	sitemaps = uniq

	// asPage records which positions in the queue are child files in an index that "carry no .xml": the
	// old code treated them as page entries, now they are read as a sitemap first. When what comes back
	// is not a sitemap at all (a badly written index that in fact lists HTML pages), it falls back to
	// the old way and hands them to add as page entries -- otherwise the request is spent and nobody
	// ever looks at the page again.
	asPage := map[int]bool{}
	notSitemap := 0

	fetched := 0
	for i := 0; i < len(sitemaps) && fetched < lim.maxFiles; i++ {
		if ctx.Err() != nil {
			break
		}
		if lim.strict && c.cfg.IsDangerous(sitemaps[i]) {
			continue
		}
		doc, ok := c.fetchSitemap(ctx, sitemaps[i], &st.requests)
		if !ok {
			continue
		}
		fetched++
		if asPage[i] && !doc.isSitemap() {
			add(sitemaps[i])
			notSitemap++
			continue
		}
		n := 0
		for _, loc := range doc.locs {
			// A loc inside an index still points at a sitemap, whatever it is called.
			// Only a .xml ending used to be recognised, so child files like sitemap.php?type=cats or
			// .xml.gz were fetched as ordinary pages and not one of the URLs inside them was read.
			// When it is not an index (urlset, a feed and so on) the old rule carries on: anything
			// ending in .xml is handled as a sitemap.
			if doc.index || strings.HasSuffix(strings.ToLower(loc), ".xml") {
				// A URL out of scope cannot be read, so do not let it take a read slot first: when a
				// batch of out-of-scope child files sits at the front of the index, the in-scope ones
				// behind them get squeezed into "not read".
				// Falling through to add() would have it blocked by the scope anyway, so skipping it
				// outright leaves the result unchanged.
				if !c.cfg.InScope(loc) {
					continue
				}
				// The new spellings that turn up in an index (sitemap.php?..., .xml.gz) were never read
				// by the old code; now that they are, this must not incidentally open a way through to
				// a destructive action: every URL gets a GET, and for a URL like /logout or /purge a
				// GET is enough to take effect.
				if (lim.strict || !strings.HasSuffix(strings.ToLower(loc), ".xml")) && c.cfg.IsDangerous(loc) {
					continue
				}
				k := normalizeURL(loc)
				if queued[k] {
					continue
				}
				if len(sitemaps) < lim.maxFiles {
					queued[k] = true
					if doc.index && !strings.HasSuffix(strings.ToLower(loc), ".xml") {
						asPage[len(sitemaps)] = true
					}
					sitemaps = append(sitemaps, loc)
					continue
				}
				if doc.index {
					// A child file of an index has no value as a page, so do not let it take an entry
					// slot; but do account for it.
					st.unread++
					continue
				}
			}
			add(loc)
			n++
		}
		if n > 0 {
			c.Log("sitemap: %s adopted %d URLs", shortenURL(sitemaps[i]), n)
		}
	}
	if notSitemap > 0 {
		c.Log("sitemap: in the index of %s, %d child URLs turned out not to be sitemaps when read, treated as page entries", origin, notSitemap)
	}
	if st.unread > 0 {
		c.Log("sitemap: in the index of %s, %d more child files were beyond the read cap (%d), not read", origin, st.unread, lim.maxFiles)
	}
	return st
}

// sitemapDoc is one sitemap file after parsing.
type sitemapDoc struct {
	locs  []string
	index bool   // the root element is <sitemapindex>: locs are child sitemaps, not pages
	root  string // the local name of the root element (lowercase), an empty string when not recognised
}

// isSitemap reports whether what was read is a sitemap: the root element is urlset or sitemapindex
// (even with not a single URL in it), or URLs were read out of it (a text sitemap, or one whose root
// element is written irregularly). An HTML page with a 200 status, or a feed, is not.
func (d sitemapDoc) isSitemap() bool {
	return d.index || d.root == "urlset" || len(d.locs) > 0
}

// fetchSitemap fetches and parses one sitemap file. A gzip-compressed one is unpacked by its magic
// number, with no extra request.
func (c *Crawler) fetchSitemap(ctx context.Context, rawURL string, reqs *int) (sitemapDoc, bool) {
	data, ok := c.fetchRaw(ctx, rawURL, reqs)
	if !ok {
		return sitemapDoc{}, false
	}
	data, ok = gunzipSitemap(data)
	if !ok {
		return sitemapDoc{}, false
	}
	return parseSitemap(data), true
}

// gunzipSitemap unpacks a gzip-compressed sitemap and returns anything that is not gzip as it is.
//
// It goes by the magic number 1f 8b rather than by the file name or the Content-Type: the transport
// layer only decompresses a response with Content-Encoding: gzip, while a file like sitemap.xml.gz is
// itself an archive and servers often label it application/x-gzip or even
// application/octet-stream; the other way round, there are URLs ending in .xml that actually return
// compressed content. The decompressed byte count is capped at maxSitemapBytes, to guard against a
// compression bomb.
// When the compressed stream is cut off part way or corrupt, the part already decompressed is kept:
// the regex takes only complete <loc> elements, so a broken tail is harmless.
func gunzipSitemap(data []byte) ([]byte, bool) {
	if len(data) < 2 || data[0] != 0x1f || data[1] != 0x8b {
		return data, true
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, false
	}
	defer zr.Close()
	out, _ := io.ReadAll(io.LimitReader(zr, maxSitemapBytes))
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

// parseSitemap decides the kind of sitemap by its content rather than its file name and pulls the URLs
// out of it.
func parseSitemap(data []byte) sitemapDoc {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")) // UTF-8 BOM
	root := sitemapRootName(data)
	var doc sitemapDoc
	doc.index = root == "sitemapindex"
	doc.root = root

	if root == "" && looksLikeTextSitemap(data) {
		for _, m := range sitemapTextLineRe.FindAllSubmatch(data, 3000) {
			doc.locs = append(doc.locs, string(m[1]))
		}
		return doc
	}
	for _, m := range sitemapLocRe.FindAllSubmatch(data, 3000) {
		doc.locs = append(doc.locs, strings.TrimSpace(string(m[1])))
	}
	return doc
}

// sitemapRootName returns the local name of the XML root element (lowercased, with the namespace
// prefix removed), or an empty string when it is not recognised.
//
// XML declarations, stylesheet processing instructions, comments and the DOCTYPE are skipped. Only a
// short stretch at the start is examined: a normal sitemap has its root element right at the beginning
// of the file, and when none is found it is taken not to be XML (an HTML error page with a 200 status,
// say) and left to the caller to handle the old way.
func sitemapRootName(data []byte) string {
	const scan = 16 << 10
	if len(data) > scan {
		data = data[:scan]
	}
	for {
		i := bytes.IndexByte(data, '<')
		if i < 0 {
			return ""
		}
		data = data[i+1:]
		switch {
		case bytes.HasPrefix(data, []byte("?")):
			j := bytes.Index(data, []byte("?>"))
			if j < 0 {
				return ""
			}
			data = data[j+2:]
		case bytes.HasPrefix(data, []byte("!--")):
			j := bytes.Index(data, []byte("-->"))
			if j < 0 {
				return ""
			}
			data = data[j+3:]
		case bytes.HasPrefix(data, []byte("!")):
			// DOCTYPE. A form with an internal subset is not worth parsing, so give up outright
			j := bytes.IndexByte(data, '>')
			if j < 0 || bytes.IndexByte(data[:j], '[') >= 0 {
				return ""
			}
			data = data[j+1:]
		default:
			end := bytes.IndexAny(data, " \t\r\n/>")
			if end < 0 {
				end = len(data)
			}
			name := strings.ToLower(string(data[:end]))
			if k := strings.LastIndexByte(name, ':'); k >= 0 {
				name = name[k+1:]
			}
			return name
		}
	}
}

// looksLikeTextSitemap decides whether the content is a plain text sitemap (one URL per line).
// Only something starting with http is recognised: neither an HTML error page with a 200 status nor a
// script ever looks like this.
func looksLikeTextSitemap(data []byte) bool {
	t := bytes.TrimLeft(data, "\xef\xbb\xbf \t\r\n")
	return len(t) >= 4 && strings.EqualFold(string(t[:4]), "http")
}

// seedDiscovered reads the robots.txt and sitemap of the hosts discovered by a wildcard scan.
//
// In wildcard mode the target is the apex domain alone and the discovered hosts appear only in
// cfg.SeedURLs, while seedWellKnown looks at the target only: the admin panels and export endpoints
// that dozens of hosts spell out in their own robots.txt, and the entries listed in their sitemaps,
// have never been read by anyone.
//
// Cost and boundaries:
//   - at most 5 requests per host (robots.txt + at most 4 sitemap files), or 2 when there is no
//     robots.txt; they go through the same client, so the budget, the rate limit, the scope and block
//     detection all take effect as usual.
//     What is counted here are logical requests: a failed request is retried by Client.Do
//     (cfg.Retries) and every attempt takes one budget unit, so a host that cannot be connected to, or
//     times out, costs (1+Retries) times as much at worst
//   - in total it takes only a small share of the request budget (discoveredBudgetShare): when the
//     budget is small the per-host read cap is shrunk first and then fewer hosts are read, so the
//     crawl's budget is not eaten up; when retry amplification makes the actual spend overrun the
//     share, no new host is opened for reading
//   - 8 goroutines in parallel, the whole thing within discoveredPhaseTimeout, so the crawl does not
//     sit on a dead screen for minutes because of it
//   - at most 15 entries adopted per host, round-robin by the first path segment, at most 300 in total
//   - the entries adopted count against the per-host page cap (c.hostPages), and may take at most half
//     of it: the other half is left for the pages reached by following links
//   - Run calls it only after the starting targets and the seeds of level 0 have been fetched (see
//     crawlFirstLevel): by then each discovered host's own seed fetch results are in, and a host whose
//     fetches all failed with "the domain does not exist / connection refused" is not read
//     (dropUnreachableOrigins), so a dead host no longer pays for two Do retries for nothing and the
//     first target request does not wait for it either. With no fetch results to go by (a direct call)
//     everything is read as usual
//
// With no discovered hosts it does nothing -- a single-target scan is exactly as before.
func (c *Crawler) seedDiscovered(ctx context.Context, already []string) []string {
	origins, skipped := c.discoveredOrigins()
	origins, unreachable := c.dropUnreachableOrigins(origins)
	if unreachable > 0 {
		c.Log("wildcard hosts: for %d hosts every fetch at level 0 failed on a non-existent domain or a dial failure, their robots.txt and sitemap are no longer read",
			unreachable)
		c.mu.Lock()
		c.wk.HostUnreachable = unreachable
		c.mu.Unlock()
	}
	if len(origins) == 0 || ctx.Err() != nil {
		return nil
	}
	quota := c.effHostEntries()
	if limit := c.MaxPagesPerHost; limit > 0 && limit/2 < quota {
		quota = limit / 2
	}
	if quota <= 0 {
		return nil
	}
	keep := hostKeepOrder(quota, c.MaxPagesPerHost)

	// The reading scale is set from the budget share. When the share holds every host,
	// n == len(origins) and lim == hostLimits, as before.
	share, spent := c.discoveredShare()
	n, lim := discoveredPlan(len(origins), share)
	budgetSkipped := len(origins) - n
	if budgetSkipped > 0 {
		c.Log("wildcard hosts: within the request budget %d this step's share is only %d requests (at most %d%% of the budget), "+
			"of %d hosts only the first %d are read (at most %d requests per host), the other %d are not read (they are crawled as usual)",
			c.cfg.MaxRequests, share, discoveredSharePercent, len(origins), n, 1+lim.maxFiles, budgetSkipped)
		if n == 0 {
			c.mu.Lock()
			c.wk.HostBudgetSkipped = budgetSkipped
			c.mu.Unlock()
			return nil
		}
		origins = origins[:n]
	}
	c.Log("wildcard hosts: reading the robots.txt and sitemap of %d hosts (concurrency %d, at most %d requests per host)",
		len(origins), discoveredWorkers, 1+lim.maxFiles)
	if skipped > 0 {
		c.Log("wildcard hosts: %d more hosts were beyond the read cap (%d), not read", skipped, maxDiscoveredOrigins)
	}

	// A URL that is already a crawl entry (a target, a fed URL, an entry already adopted from the
	// target sources) does not count as a new entry: Run strips them out later, and they should not
	// take up a host's quota for nothing.
	known := map[string]bool{}
	for _, t := range c.cfg.Targets {
		known[normalizeURL(t)] = true
	}
	for _, s := range c.cfg.SeedURLs {
		known[normalizeURL(s)] = true
	}
	for _, s := range already {
		known[s] = true
	}

	phase, cancel := context.WithTimeout(ctx, discoveredPhaseTimeout)
	defer cancel()

	results := make([]*discoveredHarvest, len(origins))
	jobs := make(chan int)
	var wg sync.WaitGroup
	workers := discoveredWorkers
	if workers > len(origins) {
		workers = len(origins)
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if phase.Err() != nil {
					continue
				}
				// The share is counted in logical requests, while every attempt at a failed and
				// retried request takes one budget unit.
				// Once the share is overspent, no new host is opened for reading (the ones already
				// being read finish, each with its own caps).
				// Without retry amplification, what has been spent before a new host is opened is
				// always less than the share (the plan holds), so this never triggers.
				if spent() >= int64(share) {
					results[i] = &discoveredHarvest{overBudget: true}
					continue
				}
				results[i] = c.harvestDiscovered(phase, origins[i], known, quota, keep, lim)
			}
		}()
	}
feed:
	for i := range origins {
		select {
		case jobs <- i:
		case <-phase.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()

	// The total slots are handed out round-robin between hosts, so with many hosts each gets an even
	// share and the ones at the front do not eat everything.
	// The order depends only on the order of SeedURLs and on each host's own read results, never on who
	// finished reading first.
	var out []string
	var st WellKnownStats
	seen := map[string]bool{}
	byHost := map[string]int{}
	capDropped := 0
	c.mu.Lock()
	st.HostBudgetSkipped = budgetSkipped
	st.HostUnreachable = unreachable
	for _, r := range results {
		if r == nil {
			st.HostTimedOut++
			continue
		}
		if r.overBudget {
			st.HostBudgetSkipped++
			continue
		}
		st.Hosts++
		st.HostRequests += r.requests
		st.HostCands += r.candidates
	}
	totalCap := c.effHostTotal()
	visited, offered := 0, 0 // how many entries the round-robin looked at / how many entries passed the per-host cap across all hosts in all: the difference is what the total cap kept out
	for _, r := range results {
		if r != nil && !r.overBudget {
			offered += len(r.seeds)
			if r.candidates > len(r.seeds) { // the part of the candidates beyond the per-host cap: dropped by the per-host cap
				st.HostQuotaDropped += r.candidates - len(r.seeds)
			}
			if r.candidates > st.HostQuotaNeed {
				st.HostQuotaNeed = r.candidates
			}
		}
	}
	// The suggested values are worked out as a set: first settle "how large per-host has to be to hold
	// the host with the most candidates" (clamped within the option's own max value and half of Pages
	// per host), then recompute the total need from that per-host cap. Working out the total from the
	// current per-host cap alone leaves the total still too small once per-host is raised.
	needPer := 0
	for _, r := range results {
		if r != nil && !r.overBudget && r.candidates > needPer {
			needPer = r.candidates
		}
	}
	needPer = min(needPer, MaxHostEntriesOpt)
	if limit := c.MaxPagesPerHost; limit > 0 && limit/2 < needPer {
		needPer = limit / 2
	}
	st.HostNeedPerHost = needPer
	for _, r := range results {
		if r != nil && !r.overBudget {
			st.HostNeedTotal += min(r.candidates, needPer)
		}
	}
	for round, progressed := 0, true; progressed && len(out) < totalCap; round++ {
		progressed = false
		for _, r := range results {
			if r == nil || round >= len(r.seeds) {
				continue
			}
			progressed = true
			visited++
			u := r.seeds[round]
			h := hostOfURL(u)
			if seen[u] || byHost[h] >= quota {
				continue
			}
			// Counted against the per-host page cap. The quota is already capped at half of that cap,
			// and the check here is a second line of defence: should the slots have been taken
			// elsewhere first, a seed still must not push the host over the cap.
			if c.MaxPagesPerHost > 0 {
				if c.hostPages[h] >= c.MaxPagesPerHost {
					c.cappedByHost[h]++
					capDropped++
					continue
				}
				c.hostPages[h]++
			}
			seen[u] = true
			byHost[h]++
			out = append(out, u)
			if len(out) >= totalCap {
				break
			}
		}
	}
	st.HostSeeds = len(out)
	st.HostQuota, st.HostTotalCap = quota, totalCap
	if len(out) >= totalCap { // only a run stopped by the total cap has anything "kept out"; when it did not stop, the number not looked at is zero
		st.HostTotalDropped = offered - visited
	}
	st.Candidates, st.Adopted = c.wk.Candidates, c.wk.Adopted
	st.PoolDropped, st.UnreadSitemaps = c.wk.PoolDropped, c.wk.UnreadSitemaps
	c.wk = st
	c.mu.Unlock()

	c.Log("wildcard hosts: read %d hosts (%d requests in all), %d candidates, adopted %d entries (at most %d per host, at most %d in total)",
		st.Hosts, st.HostRequests, st.HostCands, len(out), quota, totalCap)
	if st.HostQuotaDropped > 0 {
		c.Log("wildcard hosts: %d entries were dropped by the per-host cap (%d) (to adopt more: --host-entries, max %d; the web UI \"host entries · per host\")",
			st.HostQuotaDropped, quota, MaxHostEntriesOpt)
	}
	if st.HostTotalDropped > 0 {
		c.Log("wildcard hosts: %d entries were dropped by the total cap (%d) (to adopt more: --host-entries-total, max %d, and never more than 1/%d of the request budget)",
			st.HostTotalDropped, totalCap, MaxHostEntriesTotalOpt, hostEntriesTotalRaisedDiv)
	}
	if over := st.HostBudgetSkipped - budgetSkipped; over > 0 {
		c.Log("wildcard hosts: after retries the requests actually spent have exceeded the share (%d), %d hosts were not read", share, over)
	}
	if st.HostTimedOut > 0 {
		c.Log("wildcard hosts: %d hosts were not finished (the overall time limit %v, or cancelled), their robots.txt and sitemap were not read this time",
			st.HostTimedOut, discoveredPhaseTimeout)
	}
	if capDropped > 0 {
		c.Log("wildcard hosts: %d entries were not adopted because of the per-host page cap (%d)", capDropped, c.MaxPagesPerHost)
	}
	return out
}

// Whether a discovered host is alive or dead is judged from its own fetch results at level 0.
//
// In a wildcard scan or with --url-file, the hosts in cfg.SeedURLs are fed in and nobody guarantees
// they are alive. Originally each discovered host's robots.txt and sitemap were read before level 0:
// every request to a dead domain has to pay the full (1+Retries) attempts, and these two requests did
// not exist in the old code at all -- 40 dead hosts wasted twice the requests and DNS lookups and tens
// of seconds, and left the first target request waiting behind them.
//
// These hosts' seed URLs were going to be fetched at level 0 anyway (the old code fetched them), and
// the result of that fetch is free: one that answered is alive, one whose fetches all failed with
// "the domain does not exist / a dial failure" is dead. So the robots.txt and sitemap of discovered
// hosts are now read after the starting targets and the seeds of level 0 have been fetched, and the
// dead ones are not read; the entries read from the live ones are merged back into that same level 0
// (crawlFirstLevel), and depth, the page cap and the per-host quota are all accounted for exactly as
// before.

// originOutcome is one discovered host's own fetch results at level 0: it only counts how many times
// each of three cases happened.
type originOutcome struct {
	answered    int // an HTTP response came back (any status code)
	unreachable int // failed, and it is "this source cannot connect at all": the domain does not exist, a dial failure (see originUnreachable)
	other       int // some other failure (a timeout half way through reading the response, too many redirect hops, a TLS failure, cancellation, or a failure on another host one hop further down the redirect chain...), which says nothing about whether the host is alive
}

// originLiveness keeps the fetch results of the discovered hosts (at most maxDiscoveredOrigins of
// them, fixed before recording starts).
// The key set is fixed and any URL not in it is ignored, so memory is bounded.
type originLiveness struct {
	mu sync.Mutex
	m  map[string]*originOutcome
}

// liveSlot is the slot on Crawler that holds originLiveness. The zero value is usable; empty means
// nothing is being recorded (a single-target scan, or after level 0).
type liveSlot struct {
	p atomic.Pointer[originLiveness]
}

// originKey normalises a URL into a "scheme://host:port" key, filling in the default port:
// normalizeURL strips :80 / :443 while the spelling in cfg.SeedURLs may carry them, and both sides
// have to land on the same key. Returns an empty string when it cannot be parsed.
func originKey(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	port := u.Port()
	if port == "" {
		switch scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	return scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// cleanNoSuchHost reports whether err is a clean "the domain does not exist" (NXDOMAIN).
//
// Only a *net.DNSError that is IsNotFound and carries neither the timeout nor the temporary-failure
// flag is recognised -- the same criterion the transport layer uses to call something NXDOMAIN.
// It does not reach into httpx's internals: the error chain the client returns already carries this
// *net.DNSError (including the fast failure for a domain confirmed non-existent).
func cleanNoSuchHost(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound && !de.IsTimeout && !de.IsTemporary
}

// originUnreachable reports whether err is a verdict of "this source cannot connect at all": the
// domain does not exist, or a dial failure (connection refused, the network is unreachable, a dial
// timeout -- a dead host behind a firewall that simply drops packets is this last kind).
//
// If the dial never even got through, robots.txt and sitemap on that same source cannot possibly be
// read.
// Deliberately narrow: a failure after the connection was already up (a timeout reading the response,
// a reset), too many redirect hops (a host that is alive but cannot be fetched, such as a cookie
// portal), a TLS failure, and DNS timeouts and temporary failures all do not count -- they say nothing
// about whether the host is alive, and such a host is read as usual.
func originUnreachable(err error) bool {
	if err == nil {
		return false
	}
	var de *net.DNSError
	if errors.As(err, &de) {
		return cleanNoSuchHost(err)
	}
	var oe *net.OpError
	return errors.As(err, &oe) && oe.Op == "dial"
}

// failedAtOrigin reports whether err happened on the source named by key itself.
//
// Fetches are accounted against the URL that was requested, but the failure may be on another host one
// hop further down the redirect chain: when a live host's home page 302s to an in-scope host whose
// domain has gone offline (or whose port is closed), what the client returns is the NXDOMAIN / refused
// dial of that later hop, and booking it against the requested host name would treat the live host as
// one that "cannot connect" and leave its robots.txt and sitemap entirely unread (both V4 and the
// reading stage before the change read them).
// A *url.Error carries the URL of the hop that failed: only when that lands on this source itself does
// the failure say anything about whether this source is alive.
//
// Without a *url.Error it is the client's fast failure for a domain confirmed non-existent: that
// happens before the request goes out and is judged purely by the requested host name, so it speaks
// about the requested host itself. One that carries a *url.Error but whose hop URL cannot be made out
// (empty, unparseable) cannot be told apart -- so it does not count: when it cannot be told, better to
// read two requests more as V4 did than to risk throwing a live host away entirely.
func failedAtOrigin(err error, key string) bool {
	var ue *url.Error
	if !errors.As(err, &ue) {
		return true
	}
	return originKey(ue.URL) == key
}

// note records one fetch result. A nil err means a response came back.
func (l *originLiveness) note(target string, err error) {
	k := originKey(target)
	if k == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	o := l.m[k]
	if o == nil {
		return
	}
	switch {
	case err == nil:
		o.answered++
	case originUnreachable(err) && failedAtOrigin(err, k):
		o.unreachable++
	default:
		o.other++
	}
}

// verdict returns the clues about whether a source is alive: answered means it has answered (alive);
// unreachable means it was fetched, never answered once, and every failure was "cannot connect"
// (dead). Both false means there is no clue (it was never fetched, or the reasons for the failures say
// nothing).
func (l *originLiveness) verdict(origin string) (answered, unreachable bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	o := l.m[originKey(origin)]
	if o == nil {
		return false, false
	}
	return o.answered > 0, o.answered == 0 && o.unreachable > 0 && o.other == 0
}

// answered reports that this source has answered at level 0. It is false when nothing is being
// recorded (a nil slot).
func (s *liveSlot) answered(origin string) bool {
	l := s.p.Load()
	if l == nil {
		return false
	}
	a, _ := l.verdict(origin)
	return a
}

// noteOriginFetch is called by fetchOne after every fetch: it records a discovered host's own fetch
// result.
// When nothing is being recorded (the vast majority of fetches) it only reads an atomic pointer.
func (c *Crawler) noteOriginFetch(target string, err error) {
	if l := c.wkLive.p.Load(); l != nil {
		l.note(target, err)
	}
}

// trackDiscoveredOrigins registers the discovered hosts before level 0 begins, so noteOriginFetch
// starts recording their fetch results.
// With no discovered hosts (a single-target scan) it does nothing -- Run still goes down the original
// path.
func (c *Crawler) trackDiscoveredOrigins() {
	origins, _ := c.discoveredOrigins()
	if len(origins) == 0 {
		return
	}
	l := &originLiveness{m: make(map[string]*originOutcome, len(origins))}
	for _, o := range origins {
		if k := originKey(o); k != "" {
			l.m[k] = &originOutcome{}
		}
	}
	c.wkLive.p.Store(l)
}

// dropUnreachableOrigins drops the hosts already proven at level 0 to be unable to connect and
// returns the rest along with how many were dropped.
// When nothing is being recorded (a nil slot) it returns everything as it is. The order of the
// remaining hosts is unchanged.
func (c *Crawler) dropUnreachableOrigins(origins []string) ([]string, int) {
	l := c.wkLive.p.Load()
	if l == nil {
		return origins, 0
	}
	kept := origins[:0]
	dropped := 0
	for _, o := range origins {
		if _, dead := l.verdict(o); dead {
			dropped++
			continue
		}
		kept = append(kept, o)
	}
	return kept, dropped
}

// crawlFirstLevel fetches level 0: the starting targets, the fed URLs and the target sources' entries
// (base), then reads the discovered hosts' robots.txt and sitemap, fetches the entries read and the
// seeds that arrived along the way after them, and finally filters level 1 out of all of it together.
//
// Equivalent to the old order of "finish reading the discovered hosts first, then fetch level 0", only
// with the reading moved to after base has been fetched:
//   - the first target request no longer waits behind the discovered hosts (a host that leaves
//     robots.txt hanging without answering no longer holds up the whole opening of the scan);
//   - a dead host (whose own fetches at level 0 all failed on not being able to connect) is no longer
//     read, so not one extra request is spent;
//   - the entries are still level 0, so their descendants get the full depth; they sit after base and
//     before the seeds that arrived along the way, in the same order as the old code;
//   - the per-host page quota is accounted before the filtering (collect), in the same order as the old
//     code's "entries take slots first, links after";
//   - both batches are filtered once by the same collect, and when the page cap is reached the URLs not
//     fetched still count towards cappedPages (see fetchLevel).
//
// A false ran means level 0 had not a single URL (Run wraps up on that basis, as the old code did).
func (c *Crawler) crawlFirstLevel(ctx context.Context, base, already []string) (next []string, ran bool) {
	defer c.wkLive.p.Store(nil)
	if len(base) > 0 {
		c.Log("crawling level 0, %d URLs at this level", len(base))
	}
	found := c.fetchLevel(ctx, base)

	extra := c.admitSeeds(c.seedDiscovered(ctx, already))
	c.wkLive.p.Store(nil) // the results have been used up, later fetches are no longer recorded
	extra = append(extra, c.admitSeeds(c.takePendingSeeds())...)
	if len(base)+len(extra) == 0 {
		return nil, false
	}
	if len(extra) > 0 {
		c.Log("crawling level 0 (continued), %d URLs in total from the entries of discovered hosts and the seeds that arrived along the way", len(extra))
		found = append(found, c.fetchLevel(ctx, extra)...)
	}
	return c.collect(found), true
}

// discoveredUnlimited is the share when there is no budget limit (MaxRequests <= 0): large enough to
// hold any plan.
const discoveredUnlimited = 1 << 30

// discoveredBudgetShare works out how many requests reading the discovered hosts may spend at most:
// two percent of the budget, and never more than a twentieth of the budget left when the stage begins.
// maxRequests <= 0 means there is no budget limit and no share is set.
func discoveredBudgetShare(maxRequests int, remaining int64) int {
	if maxRequests <= 0 {
		return discoveredUnlimited
	}
	share := int64(maxRequests) * discoveredSharePercent / 100
	if r := remaining / discoveredRemainingDiv; r < share {
		share = r
	}
	if share < 0 {
		share = 0
	}
	return int(share)
}

// discoveredShare returns this step's request share, along with a function that reports "how many
// budget units this step has already spent".
// The latter works from the difference in the client's remaining budget, so every attempt of a retry
// is counted in too.
func (c *Crawler) discoveredShare() (share int, spent func() int64) {
	if c.cfg.MaxRequests <= 0 || c.cli == nil {
		return discoveredUnlimited, func() int64 { return 0 }
	}
	start := c.cli.Remaining()
	return discoveredBudgetShare(c.cfg.MaxRequests, start), func() int64 { return start - c.cli.Remaining() }
}

// discoveredPlan works out the reading scale from the request budget share: how many hosts to read
// (the ones earlier in the order of SeedURLs) and the read cap for each host.
//
// When the share holds every host's default cap (1+maxDiscoveredSitemapFiles requests each) it returns
// everything as it is, exactly as if there were no share limit. When it does not, the per-host read
// cap is shrunk first (down to discoveredMinHostCost requests at the lowest, with not one host left
// out), and if that is still not enough fewer hosts are read. Guaranteed: hosts read x max requests
// each <= the share.
//
// The ceiling on requests per host is 1 + maxFiles: the number of URLs in the sitemap queue never
// exceeds maxFiles (the declared ones are squeezed down to within maxFiles, and an index's child files
// are only appended while the queue is not full).
func discoveredPlan(hosts, share int) (int, harvestLimits) {
	lim := hostLimits
	if hosts <= 0 || share < 0 {
		return 0, lim
	}
	if share >= hosts*(1+hostLimits.maxFiles) {
		return hosts, lim
	}
	per, n := share/hosts, hosts
	if per < discoveredMinHostCost {
		per = discoveredMinHostCost
		n = share / per
	}
	lim.maxFiles = per - 1
	if lim.declared > lim.maxFiles {
		lim.declared = lim.maxFiles
	}
	return n, lim
}

// discoveredHarvest is what comes out of reading one discovered host.
type discoveredHarvest struct {
	seeds      []string // the entries picked round-robin by the first path segment, at most quota of them
	candidates int      // the number of candidates before the pick
	requests   int      // the number of requests sent on that host
	overBudget bool     // the share is already overspent, so this host was not read
}

// harvestDiscovered reads one discovered host and picks its candidates round-robin by the first path
// segment down to at most quota of them.
//
// keep is the candidate-count cap for "keep document order": with candidates at or below it they are
// handed out as they are (exactly as by default); above it, it is always round-robin by shape, even
// when the candidate count has not yet passed quota. By default (not raised) keep == quota, so
// behaviour is identical to before, to the letter.
// After --host-entries is raised, keep is still the default allowance: the first keep entries that the
// default would adopt are therefore still at the very front of the list, so when the total cap bites
// it will not end up squeezing out entries the default had adopted (see hostKeepOrder in
// seedDiscovered).
func (c *Crawler) harvestDiscovered(ctx context.Context, origin string, known map[string]bool, quota, keep int, lim harvestLimits) *discoveredHarvest {
	// A host that answered at level 0 is alive: an NXDOMAIN appearing on it is false, and the sitemap
	// must not be given up on that basis.
	if c.wkLive.answered(origin) {
		lim.stopOnNoSuchHost = false
	}
	seen := map[string]bool{}
	var pool []string
	add := func(raw string) {
		u := normalizeURL(strings.TrimSpace(raw))
		if u == "" || seen[u] || known[u] {
			return
		}
		if !c.cfg.InScope(u) || c.cfg.IsDangerous(u) {
			return
		}
		if len(pool) >= maxWellKnownPool {
			return
		}
		seen[u] = true
		pool = append(pool, u)
	}
	st := c.harvestOrigin(ctx, origin, lim, add)
	return &discoveredHarvest{
		seeds:      pickRoundRobinKeep(pool, quota, keep, firstSegmentKey),
		candidates: len(pool),
		requests:   st.requests,
	}
}

// discoveredOrigins returns the sources the scan already knows about but that are not targets, along
// with how many were skipped because of the count cap.
//
// "Already knows about" means it appears in cfg.SeedURLs and is in scope. For one host only the first
// spelling to appear is taken; a host that is already a target does not count, since seedWellKnown has
// already read it on the target side.
func (c *Crawler) discoveredOrigins() (origins []string, skipped int) {
	targets := map[string]bool{}
	for _, o := range c.targetOrigins() {
		if u, err := url.Parse(o); err == nil {
			targets[strings.ToLower(u.Host)] = true
		}
	}
	seen := map[string]bool{}
	for _, s := range c.cfg.SeedURLs {
		u, err := url.Parse(strings.TrimSpace(s))
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			continue
		}
		h := strings.ToLower(u.Host)
		if targets[h] || seen[h] {
			continue
		}
		origin := u.Scheme + "://" + u.Host
		if !c.cfg.InScope(origin + "/") {
			continue
		}
		seen[h] = true
		if len(origins) >= maxDiscoveredOrigins {
			skipped++
			continue
		}
		origins = append(origins, origin)
	}
	return origins, skipped
}

// pickRoundRobin picks at most max of the urls, grouping them by key and then taking one from each
// group in turn.
//
// At or below max it returns everything as it is, in the same order. Above it, the pick goes by "group"
// rather than by document order: the first max in document order are often several hundred detail
// pages of one and the same template, and the few different kinds of entry further down never get a
// turn -- the same number of requests, yet far fewer shapes covered.
//
// Round-robin rather than "take N from each group and drop the rest": when there are fewer groups than
// max, a second round follows the first until the quota is filled, so no group is ever dropped whole
// and a large group is not cut down to just N either.
// Groups are ordered by first appearance and taken in document order within a group -- the result is
// deterministic.
func pickRoundRobin(urls []string, max int, key func(string) string) []string {
	return pickRoundRobinKeep(urls, max, max, key)
}

// pickRoundRobinKeep is the generalisation of pickRoundRobin: with at most keep candidates they are
// handed out as they are (document order), otherwise at most max of them are picked round-robin by
// shape. pickRoundRobin is just the case keep == max.
//
// Why keep is needed: once the per-host cap (--host-entries) is raised, a host whose candidate count
// falls in (the default cap, the new cap] would, if it went back to "handed out as they are", have its
// list order change from "round-robin by shape" to "document order". When the total cap then bites,
// hosts are taken one at a time round by round, the same template sits at the very front in document
// order, and the entries of different shapes that the default had already adopted get squeezed out --
// raising a cap would make coverage worse instead. Fixing keep at the default allowance makes the
// first keep of the round-robin always exactly the ones the default adopts, and raising the cap only
// appends after them. The round-robin output does not depend on max (only on where it is truncated),
// so this prefix relation holds strictly.
func pickRoundRobinKeep(urls []string, max, keep int, key func(string) string) []string {
	if max <= 0 {
		return nil
	}
	if len(urls) <= keep && len(urls) <= max {
		return urls
	}
	index := map[string]int{}
	var groups [][]string
	for _, u := range urls {
		k := key(u)
		g, ok := index[k]
		if !ok {
			g = len(groups)
			index[k] = g
			groups = append(groups, nil)
		}
		groups[g] = append(groups[g], u)
	}
	out := make([]string, 0, min(max, len(urls)))
	for round := 0; len(out) < max; round++ {
		progressed := false
		for _, g := range groups {
			if round >= len(g) {
				continue
			}
			progressed = true
			out = append(out, g[round])
			if len(out) >= max {
				break
			}
		}
		if !progressed {
			break
		}
	}
	return out
}

// shapeKey computes the shape key for a candidate URL: host + the first two folded path segments + the
// extension + the set of parameter names.
//
// Parameter values do not go into the key and numbers in the path are folded away: /blog/post-1000 and
// /blog/post-1007 go through the same handler, while /search and /account/orders are two different
// things.
// Taking only the first two segments is deliberate: the top-level segment distinguishes subsystems
// independent of one another, the second distinguishes a function, and anything beyond that is
// essentially a specific item under that function.
func shapeKey(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	segs := model.SplitPathSegments(u.Path)
	var b strings.Builder
	b.WriteString(strings.ToLower(u.Host))
	for i := 0; i < 2; i++ {
		b.WriteByte('|')
		if i < len(segs) {
			b.WriteString(foldShapeSegment(strings.TrimSuffix(segs[i], path.Ext(segs[i]))))
		}
	}
	b.WriteByte('|')
	if n := len(segs); n > 0 {
		if ext := strings.ToLower(path.Ext(segs[n-1])); len(ext) <= 6 {
			b.WriteString(ext)
		}
	}
	names := make([]string, 0, len(u.Query()))
	for k := range u.Query() {
		names = append(names, k)
	}
	sort.Strings(names)
	b.WriteByte('|')
	b.WriteString(strings.Join(names, ","))
	return b.String()
}

// firstSegmentKey computes the key that groups a candidate URL by its first path segment (host + the
// folded first segment).
// Only a dozen or so entries are adopted per discovered host, and this makes sure they are spread over
// different top-level directories.
func firstSegmentKey(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	first := ""
	if segs := model.SplitPathSegments(u.Path); len(segs) > 0 {
		first = foldShapeSegment(strings.TrimSuffix(segs[0], path.Ext(segs[0])))
	}
	return strings.ToLower(u.Host) + "|" + first
}

// foldShapeSegment folds the numbers in a path segment away so that items of one template land on the
// same key.
//
// A segment that is entirely a number, a hash, a UUID or a random string (see digitsToPlaceholder) is
// folded into a single token;
// a segment with a run of two or more digits embedded in it (post-1000, 2023-05-title) has the digit
// run replaced by #.
// A single digit is not folded: v1 and v2 are different versions.
func foldShapeSegment(seg string) string {
	// Judge whether it is a number before lowercasing: the criteria for a random string include
	// "mixed case", which is unrecognisable once it has been lowercased
	if strings.HasPrefix(digitsToPlaceholder("/"+seg), "/{") {
		return "{id}"
	}
	seg = strings.ToLower(seg)
	var b strings.Builder
	for i := 0; i < len(seg); {
		if seg[i] < '0' || seg[i] > '9' {
			b.WriteByte(seg[i])
			i++
			continue
		}
		j := i
		for j < len(seg) && seg[j] >= '0' && seg[j] <= '9' {
			j++
		}
		if j-i >= 2 {
			b.WriteByte('#')
		} else {
			b.WriteString(seg[i:j])
		}
		i = j
	}
	return b.String()
}

// targetOrigins returns the sources the scan targets involve.
func (c *Crawler) targetOrigins() []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range c.cfg.Targets {
		u, err := url.Parse(t)
		if err != nil || u.Host == "" {
			continue
		}
		o := u.Scheme + "://" + u.Host
		if !seen[o] {
			seen[o] = true
			out = append(out, o)
		}
	}
	return out
}

// fetchText fetches a text file and returns false when it fails or is blocked.
func (c *Crawler) fetchText(ctx context.Context, rawURL string) (string, bool) {
	data, ok := c.fetchRaw(ctx, rawURL, nil)
	return string(data), ok
}

// fetchRaw fetches a file's raw bytes and returns false when it fails or is blocked.
// When reqs is not nil, it is incremented for every request actually sent, to account for the reading.
func (c *Crawler) fetchRaw(ctx context.Context, rawURL string, reqs *int) ([]byte, bool) {
	data, ok, _ := c.fetchRawErr(ctx, rawURL, reqs)
	return data, ok
}

// fetchRawErr is the same as fetchRaw but also hands out the transport-layer error (nil when nothing
// went wrong, or when it was merely a wrong status code, blocked, or empty content), so the caller can
// tell "this source cannot connect" from "this file does not exist".
func (c *Crawler) fetchRawErr(ctx context.Context, rawURL string, reqs *int) ([]byte, bool, error) {
	if !c.cfg.InScope(rawURL) {
		return nil, false, nil
	}
	if reqs != nil {
		*reqs++
	}
	resp, err := c.cli.Do(ctx, &model.Request{
		Method: http.MethodGet, URL: rawURL,
		Headers: http.Header{}, BodyKind: model.BodyNone,
	})
	if err != nil {
		return nil, false, err
	}
	if resp.Blocked || resp.Status >= 400 || len(resp.Body) == 0 {
		return nil, false, nil
	}
	return resp.Body, true, nil
}

// robotsPath turns one robots.txt entry into a path that can be followed, or returns an empty string
// for one that cannot.
//
// A wildcard entry used to be dropped whole, which threw away the most valuable batch of all. A site
// writing
//
//	Disallow: /admin/*
//	Disallow: /export/*.csv
//
// amounts to saying outright that these two directories exist. The part before the asterisk is a real
// path, and following it is a different matter from guessing paths -- the URL was given by the site
// itself.
//
// Every form actually observed in testing is here:
//
//	/admin/*      -> /admin/
//	/x/*.csv      -> /x/
//	/private$     -> /private
//	/*            -> dropped (equivalent to the whole site, no information in it)
//	/             -> dropped
func robotsPath(raw string) string {
	p := strings.TrimSpace(raw)
	p = strings.TrimSuffix(p, "$") // an end-of-line anchor; stripping it gives the original path
	if i := strings.IndexByte(p, '*'); i >= 0 {
		p = p[:i]
	}
	if p == "" || p == "/" {
		return ""
	}
	return p
}
