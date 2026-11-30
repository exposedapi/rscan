package passive

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"sync"
	"time"
)

// Query the archives per host, instead of querying the whole domain in one go.
//
// What this file solves is "why some endpoints can never be scanned at all".
//
// The CDX index is sorted by urlkey, that is, "hostname written backwards + path". The
// records of one host therefore crowd into one continuous interval, and the interval
// lengths differ outrageously. Measured on *.example.com:
//
//     blog.example.com             5563 pages
//     cafe.example.com             2610 pages
//     search.example.com            701 pages
//     sh.game.example.com             1 page
//     gf.game.example.com             1 page
//     isale.land.example.com          1 page
//     api-guestbook.blog.example.com  1 page
//     admin.pay.example.com           2 pages
//
// The whole domain has 40472 pages in all, while sampling takes only 24 points. Those
// 24 points almost inevitably land entirely inside those few giant content sites --
// measured by drawing 4 whole pages, only 5 distinct hosts were met,
// and two whole pages of those landed inside contents.premium and myhome respectively.
//
// So a small host is not "unlucky, not drawn": it systematically has no chance at all.
// The probability of drawing it is roughly its page count divided by forty thousand.
//
// And the small hosts are precisely the most valuable. What are those one-page hosts
// above? Admin back ends,
// all kinds of api subdomains, game campaign sites -- their protection is weaker than
// the main site's, and they have been scanned by others far fewer times.
// Measured, the reflected vulnerabilities this project has obtained came out of the
// sh.game, gf.game and
// isale.land hosts, all of them of the one-page order.
//
// Once they are queried per host, the archives of these hosts can be fetched back in
// full, without a single entry missing.
// Measured, 71% of the hosts in the sample are within 24 pages, which means the
// existing sampling quota is already enough to fill them.
// The remaining few giant sites can still only be sampled -- sixty-odd million records,
// the vast majority of them content pages such as blog articles rather than endpoints,
// so that part really cannot be fetched in full, and there is no need to.

const (
	// perHostFullPages is the page cap for a "small host".
	//
	// Anything not over this number is fetched back whole, without losing a page.
	// Thirty-two is a little higher than the 24 that sampling uses:
	// for a host of this order, fetching it all outright beats drawing 24 pages, and the
	// extra few pages are very cheap.
	perHostFullPages = 32

	// perHostMaxHosts is how many hosts at most one scan queries separately.
	//
	// Forty, aligned with the default value of --max-hosts -- a wildcard scan only scans
	// that many hosts anyway,
	// so querying the archives of more hosts is pointless.
	//
	// The archive services are someone else's free resource, and knocking a hundred-odd
	// times on one domain in one go is not appropriate.
	// Measured, nine hosts took seventy-six seconds (four concurrent), and forty take
	// about five minutes,
	// which falls right inside the six-minute limit given to it.
	perHostMaxHosts = 40

	// perHostWorkers is the concurrency. The same number the domain-level sampling uses --
	// that 4 is the cap measurement produced; raised to 8 the archive service answers
	// 503 outright.
	perHostWorkers = waybackPageWorkers

	// perHostDelay is the interval after each host is queried, to spread the requests
	// out a little.
	perHostDelay = 150 * time.Millisecond
)

// HostArchive is the archive query result for one host.
type HostArchive struct {
	Host     string
	Pages    int      // how many pages this host occupies in CDX
	URLs     []string // the URLs fetched back
	Complete bool     // whether every single entry was fetched back
	Err      error
}

// FetchPerHost queries the archives host by host.
//
// Hosts within perHostFullPages pages are fetched back whole; those over it are left to
// the domain-level sampling to cover --
// sampling the giant sites once more here would be a waste: the domain-level query has
// already spent nearly the whole sampling quota on them.
//
// A failure on any one host affects only itself. This kind of query is bound to have a
// part of it fail (rate limiting, timeouts), and giving up on the other few dozen hosts
// for the sake of one is not worth it.
func FetchPerHost(ctx context.Context, c *http.Client, hosts []string) []HostArchive {
	if len(hosts) > perHostMaxHosts {
		hosts = hosts[:perHostMaxHosts]
	}
	out := make([]HostArchive, len(hosts))

	var wg sync.WaitGroup
	sem := make(chan struct{}, perHostWorkers)
	for i, h := range hosts {
		wg.Add(1)
		go func(i int, h string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				out[i] = HostArchive{Host: h, Err: ctx.Err()}
				return
			}
			defer func() { <-sem }()
			out[i] = fetchOneHost(ctx, c, h)
			select {
			case <-ctx.Done():
			case <-time.After(perHostDelay):
			}
		}(i, h)
	}
	wg.Wait()
	return out
}

// fetchOneHost queries the archives of one host.
func fetchOneHost(ctx context.Context, c *http.Client, host string) HostArchive {
	res := HostArchive{Host: host}
	scope := host + "/*"

	pages, err := waybackNumPages(ctx, c, scope)
	if err != nil {
		res.Err = err
		return res
	}
	res.Pages = pages

	// When the page count is 0 or 1 there is no need to page; one query is enough.
	if pages <= 1 {
		urls, err := hostSinglePass(ctx, c, scope)
		if err != nil {
			res.Err = err
			return res
		}
		res.URLs = urls
		res.Complete = true
		return res
	}
	if pages > perHostFullPages {
		// A giant site is left to the domain-level sampling. Nothing is done here, but
		// the page count must be recorded and reported truthfully --
		// "this host is too big, it can only be sampled" and "this host was queried" are
		// two different things.
		return res
	}

	// A small host: fetch it all, one page at a time.
	var (
		mu     sync.Mutex
		all    []string
		wg     sync.WaitGroup
		sem    = make(chan struct{}, perHostWorkers)
		failed int
	)
	for p := 0; p < pages; p++ {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()

			u := cdxEndpoint() + "?url=" + url.QueryEscape(scope) +
				"&output=text&fl=original&collapse=urlkey&page=" + strconv.Itoa(p)
			body, err := getTextRetry(ctx, c, u)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failed++
				return
			}
			all = append(all, splitLines(body)...)
		}(p)
	}
	wg.Wait()

	res.URLs = all
	// Only if not a single page failed does it count as "not one entry missing". This
	// mark is reported to the user truthfully,
	// so it must not be vague -- one page short is not complete coverage.
	res.Complete = failed == 0
	if failed == pages {
		// All of them failing is a failure, not "this host has no archive record".
		// Returning an empty slice would make the two look exactly alike, while their
		// meanings are worlds apart.
		res.Err = fmt.Errorf("fetching all %d pages failed", failed)
		res.URLs = nil
	}
	return res
}

// hostSinglePass is the one-shot query for a single-page host.
func hostSinglePass(ctx context.Context, c *http.Client, scope string) ([]string, error) {
	u := cdxEndpoint() + "?url=" + url.QueryEscape(scope) +
		"&output=text&fl=original&collapse=urlkey&limit=" + strconv.Itoa(maxPerSource)
	body, err := getTextRetry(ctx, c, u)
	if err != nil {
		return nil, err
	}
	return splitLines(body), nil
}

// PerHostSummary aggregates the per-host results into numbers that one sentence can state.
type PerHostSummary struct {
	Queried  int // how many hosts were queried
	Complete int // how many of them were fetched back completely
	TooBig   int // those left to the domain-level sampling for being too big
	Failed   int // those whose query failed
	URLs     int // how many URLs were obtained in all
}

// Summarize aggregates, and returns all the URLs merged after sorting by hostname.
//
// The sorting is for reproducible results: the completion order of concurrent queries
// differs every time, and without sorting, two scans of the same target would get seeds
// in a different order.
func Summarize(res []HostArchive) ([]string, PerHostSummary) {
	sorted := make([]HostArchive, len(res))
	copy(sorted, res)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Host < sorted[j].Host })

	var st PerHostSummary
	var urls []string
	for _, r := range sorted {
		st.Queried++
		switch {
		case r.Err != nil:
			st.Failed++
		case r.Pages > perHostFullPages:
			st.TooBig++
		case r.Complete:
			st.Complete++
		}
		urls = append(urls, r.URLs...)
	}
	st.URLs = len(urls)
	return urls, st
}
