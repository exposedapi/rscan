package passive

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The maximum number of raw URLs adopted from a single source.
//
// A large site can have a few hundred thousand records in Wayback, but the vast majority of them
// are different instances of the same template. They are merged later by endpoint signature, so
// taking enough of a sample here is all that is needed; pulling the whole set only wastes time
// and memory.
const maxPerSource = 60000

// DefaultURLSources returns the URL sources enabled by default. All of them are free and need no API key.
func DefaultURLSources() []Source {
	return []Source{
		wayback{},
		commonCrawl{},
		otx{},
		urlscan{},
	}
}

// ---------- Wayback Machine ----------

type wayback struct{}

func (wayback) Name() string { return "Wayback" }

// cdxBase is the URL of the CDX search API.
//
// It must go over https. This is not fastidiousness, it was measured: plain http simply cannot
// connect on some networks -- on the same machine at the same moment, http gave connection reset
// by peer three times in a row (failing in 2.7 seconds, not a single byte received), and
// switching to https shook hands immediately. Middleboxes interfering with plaintext traffic is a
// very common thing, and the archive URL sources are the most valuable link in the whole
// reconnaissance stage: when one dies the endpoint count falls off a cliff, and it happens to fail
// without a sound.
//
// archive.org itself also 301s http to https, so writing https directly saves even that one
// redirect hop; there is no side on which this is worse.
const cdxBase = "https://web.archive.org/cdx/search/cdx"

// cdxBaseOverride lets tests point the requests at a local server.
//
// The failure handling of page fetching is the easiest part of this to get wrong and also the part
// that matters most (a total failure must report an error, a partial failure must keep the data),
// and these branches cannot be tested against the real archive service -- there is no way to make
// it fail on demand, and hammering somebody's free API in order to trigger rate limiting is even
// less appropriate.
var cdxBaseOverride string

func cdxEndpoint() string {
	if cdxBaseOverride != "" {
		return cdxBaseOverride
	}
	return cdxBase
}

// Parameters for wayback paged sampling.
const (
	// waybackPageSamples is how many pages are sampled across the keyspace.
	//
	// CDX returns results sorted by urlkey (hostname reversed + path), and one request can only
	// take a contiguous stretch. The keyspace of a large site runs to tens of thousands of pages,
	// so taking only the beginning amounts to scanning no more than the small handful of paths at
	// the very front of the alphabet. Only spreading the sample out evenly gives every subdomain
	// and every directory a chance of coming into view.
	//
	// Twenty-four is a number that held up when measured: for *.example.com/* it fetches back
	// about fifty-five thousand records and thirty-four thousand distinct endpoints, taking two
	// minutes. Raising the page count beyond that either times out or gets rate limited.
	waybackPageSamples = 24
	// waybackRowsPerPage is how many rows at most are taken per page.
	//
	// The key trade-off is here: the time one page takes is decided by the server-side scan, and
	// taking a thousand rows is just as slow as taking five thousand, so the row budget should be
	// spread over more pages rather than being filled up inside a few of them. The URLs within one
	// page are adjacent in alphabetical order and are often different instances of the same
	// endpoint -- measured on blog.example.com, the single endpoint /mapview/MapView.do filled
	// three whole consecutive pages, and fifteen thousand rows bought exactly one endpoint. Only
	// taking across pages buys distinct endpoints.
	//
	// It is at the same time a fairness gate: without it, if the first few pages happened to be
	// especially large the row cap would be eaten up in the first half, the pages after that would
	// be sampled for nothing, and the sampling would fall back to looking only at the first half of
	// the keyspace.
	waybackRowsPerPage = maxPerSource / waybackPageSamples
	// waybackPageWorkers is the number of pages fetched concurrently.
	//
	// Four is a cap that was measured, not one pulled out of the air. Raised to eight, the archive
	// service answers 503 rate limited outright and the whole source yields not a single record --
	// far worse than being a little slow. Better slow than cut off.
	waybackPageWorkers = 4
)

// Fetch queries Wayback's CDX API.
//
// It goes through pages instead of a single limit=N, for two reasons that were both measured.
//
// First, that one big query simply cannot be fetched back on a large site. Measured on
// *.example.com/* with limit=60000, it returns 504 consistently -- the range the server has to
// scan is too large and the gateway times out first. Yet asking the same target for its total page
// count takes only 0.7 seconds (the answer was 40472 pages), and fetching a single page on its own
// returns normally too. In other words, our most important historical URL source yields not a
// single record on exactly the large targets that need it most, and the failure is quiet: the
// source reports an error, the scan carries on as usual, and in the end it says "nothing found".
//
// Second, limit truncates in alphabetical order, which amounts to betting the whole sample on the
// beginning of the keyspace. Measured on blog.example.com, the first twenty thousand records were
// all stuck on Korean titles beginning with %22, and even real functional directories such as
// /mapview/ never got their turn. Sampling pages evenly covers the whole alphabetical range.
//
// collapse=urlkey makes the archive side deduplicate by full URL first. Note that it does not
// deduplicate by endpoint -- the same endpoint carrying a thousand different query strings still
// takes one row each, and measured, the single endpoint /mapview/MapView.do filled three whole
// consecutive pages. So the sampling has to spread out; it cannot count on seeing enough distinct
// endpoints within one contiguous stretch.
func (wayback) Fetch(ctx context.Context, c *http.Client, domain string) ([]string, error) {
	scope := "*." + domain + "/*"

	pages, err := waybackNumPages(ctx, c, scope)
	if err != nil || pages <= 1 {
		// The page count could not be asked for (an old API, a network error), or there is only
		// one page to begin with: fall back to the original single query. On small sites it has
		// always worked well.
		return waybackSinglePass(ctx, c, scope)
	}
	return waybackSampled(ctx, c, scope, pages)
}

// waybackNumPages asks CDX how many pages this range has in total. This is a cheap metadata query,
// under a second even on a large target, so even when a fall back to the single query follows,
// asking costs nothing.
func waybackNumPages(ctx context.Context, c *http.Client, scope string) (int, error) {
	u := cdxEndpoint() + "?url=" + url.QueryEscape(scope) + "&showNumPages=true"
	body, err := getTextRetry(ctx, c, u)
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(body))
	if err != nil {
		return 0, fmt.Errorf("page count is not a number: %q", firstLine(body))
	}
	if n < 0 {
		return 0, fmt.Errorf("page count is negative: %d", n)
	}
	return n, nil
}

// waybackPageURL builds the URL for fetching one page.
func waybackPageURL(scope string, page int) string {
	return cdxEndpoint() + "?url=" + url.QueryEscape(scope) +
		"&output=text&fl=original&collapse=urlkey&page=" + strconv.Itoa(page) +
		"&limit=" + strconv.Itoa(waybackRowsPerPage)
}

// waybackSinglePass is the original single query, kept as a fallback.
func waybackSinglePass(ctx context.Context, c *http.Client, scope string) ([]string, error) {
	u := cdxBase + "?url=" + url.QueryEscape(scope) +
		"&output=text&fl=original&collapse=urlkey&limit=" + strconv.Itoa(maxPerSource)
	body, err := getTextRetry(ctx, c, u)
	if err != nil {
		return nil, err
	}
	return splitLines(body), nil
}

// samplePages picks the page numbers to sample, spread as evenly as possible over [0, pages).
//
// It is split out on its own so that it can be tested directly: whether the sampling really covers
// the whole range, and whether it fetches the same page twice, are both answered by this
// function's return value, without sending a request.
func samplePages(pages, want int) []int {
	if pages <= 0 || want <= 0 {
		return nil
	}
	if pages <= want {
		out := make([]int, pages)
		for i := range out {
			out[i] = i
		}
		return out
	}
	out := make([]int, 0, want)
	for i := 0; i < want; i++ {
		// Multiplication first, division second, so that the last few pages can still be reached
		// and so that the step does not degenerate to 0 because of integer division.
		out = append(out, i*pages/want)
	}
	return out
}

// waybackSampled fetches a number of pages concurrently and merges them.
//
// A single page failing only skips that one page, it does not let the whole source fail --
// occasional timeouts from the archive service are very common, and giving up the results of the
// other twenty-odd pages for the sake of one page is not worth it.
//
// But "every page failed" must report an error; it cannot get away with returning an empty slice.
// An empty slice looks exactly like "the archive really has no record", and the two mean utterly
// different things: the former is us not having managed to look, the latter is that there really
// is nothing. The consequence of not telling them apart has been measured -- after being rate
// limited, the whole historical URL source went to zero, the scan ran to completion as usual, and
// in the end it said "no vulnerabilities found". That sentence was false, and there was not a
// single sign suggesting it was false.
func waybackSampled(ctx context.Context, c *http.Client, scope string, pages int) ([]string, error) {
	targets := samplePages(pages, waybackPageSamples)

	var (
		mu       sync.Mutex
		out      []string
		wg       sync.WaitGroup
		sem      = make(chan struct{}, waybackPageWorkers)
		full     bool
		failed   int
		firstErr error
	)

	for _, p := range targets {
		select {
		case <-ctx.Done():
			// The layer above called a halt: finish what is already running and hand over what is
			// in hand. This does not count as a failure, so no error is reported.
			wg.Wait()
			return out, nil
		default:
		}
		mu.Lock()
		stop := full
		mu.Unlock()
		if stop {
			break
		}

		wg.Add(1)
		go func(page int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			body, err := getTextRetry(ctx, c, waybackPageURL(scope, page))
			if err != nil {
				mu.Lock()
				failed++
				if firstErr == nil {
					firstErr = err
				}
				mu.Unlock()
				return
			}
			lines := splitLines(body)

			mu.Lock()
			defer mu.Unlock()
			if len(out) >= maxPerSource {
				full = true
				return
			}
			if room := maxPerSource - len(out); len(lines) > room {
				lines = lines[:room]
				full = true
			}
			out = append(out, lines...)
		}(p)
	}
	wg.Wait()

	// Not a single page was fetched: this is a failure, not "no record".
	if len(out) == 0 && failed > 0 {
		return nil, fmt.Errorf("the %d sampled pages all failed, first error: %w", failed, firstErr)
	}
	return out, nil
}

// splitLines splits the response body into non-empty lines.
func splitLines(body string) []string {
	var out []string
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		out = append(out, line)
	}
	return out
}

// firstLine takes the first line, used so that stuffing an HTML error page into an error message
// does not flood the screen.
func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}

// ---------- Common Crawl ----------

type commonCrawl struct{}

func (commonCrawl) Name() string { return "CommonCrawl" }

// Query the most recent few index editions. Earlier indexes have diminishing returns, and every
// edition queried takes tens of seconds.
const commonCrawlIndexes = 3

// Fetch takes the URLs for this domain out of Common Crawl.
//
// It goes two ways, and tries the one that reads the index files directly first.
//
// The order has a reason, it was not thrown together: index.commoncrawl.org, the query API, has
// been unavailable for a long time (measured three times across two consecutive days, and trying
// again through another proxy was the same, a connect or response timeout every time), while the
// index data itself is perfectly fine on the data.commoncrawl.org CDN, which connects in seven
// hundred milliseconds. Treating the query API as the main route amounts to handing away a source
// that works -- measured, it holds exactly the endpoint this project reported earlier and could
// never scan up anywhere else afterwards.
//
// The query API is still kept as a fallback: its implementation is far simpler, it will work again
// the day it recovers, and should the layout of the index files ever change, there is still a way
// out.
func (cc commonCrawl) Fetch(ctx context.Context, c *http.Client, domain string) ([]string, error) {
	out, err := cc.fetchFromIndexFiles(ctx, c, domain)
	if err == nil && len(out) > 0 {
		return out, nil
	}
	fallback, ferr := cc.fetchFromQueryAPI(ctx, c, domain)
	if ferr == nil {
		return fallback, nil
	}
	// When neither route works, report the error from the direct-read route -- that is the main one.
	if err != nil {
		return nil, err
	}
	return nil, ferr
}

// fetchFromIndexFiles reads the index files directly. See ccindex.go for details.
func (commonCrawl) fetchFromIndexFiles(ctx context.Context, c *http.Client, domain string) ([]string, error) {
	all, err := ccCollections(ctx, c)
	if err != nil {
		return nil, err
	}
	colls := spreadCollections(all, ccMaxCollections, ccYearGap)
	prefix := ccSURTPrefix(domain)

	seen := map[string]bool{}
	var out []string
	var lastErr error
	fetched := 0
	// One share of the quota for each edition.
	//
	// Without splitting it, the edition queried first eats up the whole total and the editions
	// after it do not get a single block -- measured, that is exactly what happens: the most
	// recent edition stopped once it had taken its full sixty thousand records, while the target
	// endpoint only existed in the edition from two years earlier. This is the same class of
	// defect as the archive endpoint quota being eaten up by the high-scoring tier.
	perColl := maxPerSource / ccMaxCollections
	for _, coll := range colls {
		if ctx.Err() != nil || fetched >= ccMaxBlocksTotal {
			break
		}
		collStart := len(out)
		blocks, err := ccBlocksFor(ctx, c, coll, prefix)
		if err != nil {
			lastErr = err
			continue // one edition being unavailable does not affect the rest
		}
		// Take everything if everything can be taken. Only when it goes beyond the cap does it
		// fall back to even sampling -- sampling is a lottery for any one specific endpoint, see
		// sampleBlocks.
		room := ccMaxBlocks
		if left := ccMaxBlocksTotal - fetched; left < room {
			room = left
		}
		for _, b := range sampleBlocks(blocks, room) {
			if ctx.Err() != nil || len(out)-collStart >= perColl || len(out) >= maxPerSource {
				break
			}
			fetched++
			urls, err := ccFetchBlock(ctx, c, coll, b, domain)
			if err != nil {
				lastErr = err
				continue // a single block failing only skips that one block
			}
			for _, u := range urls {
				if !seen[u] {
					seen[u] = true
					out = append(out, u)
				}
			}
		}
	}
	if len(out) == 0 && lastErr != nil {
		return nil, lastErr
	}
	return out, nil
}

// fetchFromQueryAPI is the original route, kept as a fallback.
func (commonCrawl) fetchFromQueryAPI(ctx context.Context, c *http.Client, domain string) ([]string, error) {
	info, err := getText(ctx, c, "https://index.commoncrawl.org/collinfo.json")
	if err != nil {
		return nil, fmt.Errorf("fetching the index list failed: %w", err)
	}
	var colls []struct {
		ID     string `json:"id"`
		CDXAPI string `json:"cdx-api"`
	}
	if err := json.Unmarshal([]byte(info), &colls); err != nil {
		return nil, fmt.Errorf("index list parsing failed: %w", err)
	}

	var out []string
	n := commonCrawlIndexes
	if len(colls) < n {
		n = len(colls)
	}
	for i := 0; i < n; i++ {
		if ctx.Err() != nil {
			break
		}
		api := colls[i].CDXAPI
		if api == "" {
			continue
		}
		q := fmt.Sprintf("%s?url=*.%s/*&output=json&fl=url&limit=%d",
			api, url.QueryEscape(domain), maxPerSource/commonCrawlIndexes)
		body, err := getText(ctx, c, q)
		if err != nil {
			continue // one edition being unavailable does not affect the rest
		}
		for _, line := range strings.Split(body, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var rec struct {
				URL string `json:"url"`
			}
			if json.Unmarshal([]byte(line), &rec) == nil && rec.URL != "" {
				out = append(out, rec.URL)
			}
		}
	}
	if len(out) == 0 && len(colls) > 0 {
		return nil, fmt.Errorf("the index is reachable but has no record for this domain")
	}
	return out, nil
}

// ---------- AlienVault OTX ----------

type otx struct{}

func (otx) Name() string { return "AlienVaultOTX" }

const otxPages = 20 // 500 records per page, ten thousand records at most

func (otx) Fetch(ctx context.Context, c *http.Client, domain string) ([]string, error) {
	var out []string
	for page := 1; page <= otxPages; page++ {
		if ctx.Err() != nil {
			break
		}
		u := fmt.Sprintf(
			"https://otx.alienvault.com/api/v1/indicators/domain/%s/url_list?limit=500&page=%d",
			url.PathEscape(domain), page)
		body, err := getText(ctx, c, u)
		if err != nil {
			if page == 1 {
				return nil, err
			}
			break
		}
		var res struct {
			URLList []struct {
				URL string `json:"url"`
			} `json:"url_list"`
			HasNext bool `json:"has_next"`
		}
		if err := json.Unmarshal([]byte(body), &res); err != nil {
			break
		}
		for _, r := range res.URLList {
			if r.URL != "" {
				out = append(out, r.URL)
			}
		}
		if !res.HasNext || len(res.URLList) == 0 {
			break
		}
	}
	return out, nil
}

// ---------- URLScan.io ----------

type urlscan struct{}

func (urlscan) Name() string { return "URLScan" }

// urlscan paging parameters.
const (
	// urlscanPageSize is the largest number of records one request can fetch back.
	//
	// One hundred. This is the server's hard cap, not one we picked -- the code used to say
	// size=10000 and the API still answered with only a hundred records, while the response said
	// in plain terms total 10000 and has_more true. That amounts to ninety-nine percent of the
	// data sitting right there, and us never having gone to get it.
	urlscanPageSize = 100

	// urlscanMaxPages is how many pages to turn at most.
	//
	// Thirty pages, that is, three thousand records. The API says total is at most ten thousand,
	// but this is somebody else's free service, and hitting it a hundred times in a row for one
	// domain in a single scan is not appropriate. Thirty pages measured about forty seconds, the
	// same order as the other sources, and the URLs obtained are thirty times what they were.
	urlscanMaxPages = 30

	// urlscanPageDelay is the interval between page turns, to avoid hammering the free API into
	// rate limiting us.
	urlscanPageDelay = 400 * time.Millisecond
)

// urlscanResult is the return structure of the search API.
//
// Sort is the paging cursor: pass the sort of the last record of the previous page to
// search_after verbatim and the server carries on from after that record. It is an array of mixed
// types (a timestamp + a uuid), so it is received as json.RawMessage and formatted afterwards,
// rather than guessing the type of each item.
type urlscanResult struct {
	Results []struct {
		Page struct {
			URL    string `json:"url"`
			Domain string `json:"domain"`
		} `json:"page"`
		Sort []json.RawMessage `json:"sort"`
	} `json:"results"`
	HasMore bool `json:"has_more"`
}

// searchAfter builds the sort cursor of one result into the value of a query parameter.
func searchAfter(sort []json.RawMessage) string {
	parts := make([]string, 0, len(sort))
	for _, v := range sort {
		t := strings.TrimSpace(string(v))
		// String items carry quotes, which have to come off when they are passed as a parameter
		t = strings.Trim(t, `"`)
		if t == "" {
			return ""
		}
		parts = append(parts, t)
	}
	return strings.Join(parts, ",")
}

func (urlscan) Fetch(ctx context.Context, c *http.Client, domain string) ([]string, error) {
	// Use page.domain rather than domain. The latter also counts in records where "the page
	// mentioned this domain at some point", and measured, it returns a pile of URLs for
	// impersonation sites, which neither belong to the target nor fall within the authorised scope.
	base := fmt.Sprintf("https://urlscan.io/api/v1/search/?q=page.domain%%3A%s&size=%d",
		url.QueryEscape(domain), urlscanPageSize)
	return fetchURLScanFrom(ctx, c, domain, base)
}

// fetchURLScanFrom splits the paging process out on its own, so that tests can point it at a local
// server.
//
// Several of the paging branches (failing on the very first page, failing halfway through, not
// getting a cursor) cannot be triggered on demand against the real API, and they are precisely the
// ones that matter most: a first-page failure must report an error, a failure midway must hold on
// to what it already has, and no cursor must stop it.
func fetchURLScanFrom(ctx context.Context, c *http.Client, domain, base string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	cursor := ""

	for page := 0; page < urlscanMaxPages; page++ {
		if ctx.Err() != nil {
			break
		}
		u := base
		if cursor != "" {
			u += "&search_after=" + url.QueryEscape(cursor)
		}
		body, err := getTextRetry(ctx, c, u)
		if err != nil {
			if page == 0 {
				return nil, err // the first page failed, so this source amounts to nothing queried
			}
			break // failed halfway through paging, hold on to what has already been obtained
		}
		var res urlscanResult
		if err := json.Unmarshal([]byte(body), &res); err != nil {
			if page == 0 {
				return nil, err
			}
			break
		}
		if len(res.Results) == 0 {
			break
		}
		for _, r := range res.Results {
			if r.Page.URL == "" || seen[r.Page.URL] {
				continue
			}
			// Check the hostname once more. When an unrelated domain gets mixed into the search
			// results it must be dropped, otherwise the scanner takes somebody else's asset as its
			// target.
			h := hostOf(r.Page.URL)
			if h == "" || !sameSite(h, domain) {
				continue
			}
			seen[r.Page.URL] = true
			out = append(out, r.Page.URL)
		}
		if !res.HasMore {
			break
		}
		cursor = searchAfter(res.Results[len(res.Results)-1].Sort)
		if cursor == "" {
			break // without a cursor there is no way to carry on; forcing the page turn would keep fetching the same page
		}
		select {
		case <-ctx.Done():
			return out, nil
		case <-time.After(urlscanPageDelay):
		}
	}
	return out, nil
}

// sameSite judges whether a hostname belongs to this domain.
func sameSite(host, domain string) bool {
	host = strings.ToLower(host)
	domain = strings.ToLower(domain)
	return host == domain || strings.HasSuffix(host, "."+domain)
}
