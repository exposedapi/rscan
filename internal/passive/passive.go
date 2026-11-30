// Package passive collects a target's known URLs and subdomains from historical
// archives and passive intelligence sources.
//
// These URLs were really visited and really archived, they are not guessed. The value
// lies in two places: first, the archives often hold old endpoints that are already
// retired but that the server can in fact still reach; second, every historical URL
// carries real parameter names, and parameter names are exactly the thing an active
// crawler finds hardest to collect in full.
//
// Not a single request is sent to the target throughout, so the target side notices
// nothing at all.
package passive

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// Source is one passive intelligence source.
type Source interface {
	Name() string
	// Fetch returns the URLs this source holds. The domain is a bare domain, without
	// a scheme.
	Fetch(ctx context.Context, client *http.Client, domain string) ([]string, error)
}

// Result is the result of one collection run.
type Result struct {
	URLs       []string          // the URLs collected
	Subdomains []string          // the subdomains collected
	PerSource  map[string]int    // how many entries each source contributed
	Errors     map[string]string // the sources that failed, and why
	// URL and Sub record the query successes and failures of the two kinds of source
	// separately.
	//
	// The only reason these two counts exist is to let the caller tell apart two
	// completely different things:
	// "the archives really do not have this site" and "we could not connect to a single source".
	// Errors used to be written and never read, so when all four sources timed out,
	// the message the user saw was "this domain left no footprint in the major archives" --
	// a sentence that is completely wrong, and that makes people stop right there.
	//
	// This is exactly the old Wayback problem of "every page failed, return an empty slice",
	// only moved up to the level between one source and another.
	URL SourceTally
	Sub SourceTally
}

// SourceTally is the query success and failure tally for one class of intelligence source.
type SourceTally struct {
	Tried  int               // how many sources were queried
	Failed int               // how many of them failed
	Why    map[string]string // the reason for each source that failed
}

// AllFailed means this class of source was wiped out: it was queried, and not one
// query succeeded.
//
// Not querying a single source (Tried is zero) does not count as being wiped out --
// that is "the feature was not switched on", which is a different thing from
// "we queried but could not connect to any of them", and the message should differ too.
func (t SourceTally) AllFailed() bool { return t.Tried > 0 && t.Failed == t.Tried }

// Degraded means part of it succeeded, but some sources fell behind, so the coverage
// is discounted.
func (t SourceTally) Degraded() bool { return t.Failed > 0 && t.Failed < t.Tried }

// Reasons returns the failure reasons sorted by source name, for stable output.
func (t SourceTally) Reasons() []string {
	names := make([]string, 0, len(t.Why))
	for n := range t.Why {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, n+": "+t.Why[n])
	}
	return out
}

// Collector queries each source concurrently and aggregates the results.
type Collector struct {
	client     *http.Client
	Log        func(format string, args ...any)
	URLSources []Source
	SubSources []Source
}

// browserUA is the identifier used when querying third-party intelligence sources.
//
// Using an ordinary browser identifier is not politeness -- some archive services
// reject an empty UA or an obviously scripted UA.
const browserUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
	"(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"

// maxBodyBytes caps the response size of a single source.
// Wayback can return several hundred MB for a large site, and without a cap that eats
// the memory outright.
const maxBodyBytes = 64 << 20

// New builds the collector.
//
// It deliberately does not use the scanner's scope-constrained client: archive services
// are third-party hosts, they were never inside the authorised scan scope in the first
// place, and going that way gets them stopped by the scope gate.
// The two responsibilities must stay apart -- one is "send requests at the target", the
// other is "look things up with a third party".
func New() *Collector {
	return &Collector{
		client: &http.Client{
			Timeout: 120 * time.Second,
			Transport: &http.Transport{
				Proxy:               http.ProxyFromEnvironment,
				DialContext:         (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
				TLSHandshakeTimeout: 15 * time.Second,
				TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
				MaxIdleConnsPerHost: 4,
			},
		},
		Log:        func(string, ...any) {},
		URLSources: DefaultURLSources(),
		SubSources: DefaultSubdomainSources(),
	}
}

// Client exposes the internal HTTP client, so the per-host queries can reuse it.
//
// Reuse matters: this client is configured specifically for querying third-party
// intelligence sources (longer timeouts, not constrained by the scan scope). Using the
// scanner's client to query the archives gets it stopped outright by the scope gate.
func (c *Collector) Client() *http.Client { return c.client }

// Collect queries every source concurrently. includeSubdomains decides whether
// subdomains are collected at the same time.
// Query describes the scope of one passive intelligence query.
//
// URL sources and subdomain sources must use different scopes. Every archive API has a
// cap on how many entries it returns, and it truncates them in URL sort order: query
// with the registrable domain and the quota is eaten up by whichever sibling subdomain
// has the most traffic, while all of the rest is then blocked by the scope. Measured
// while scanning dg.example.net, querying by example.net: of the 60000 entries returned,
// 0 belonged to the target host -- bbs.example.net had filled every one of them.
// Subdomain sources are the opposite: they must query the registrable domain, or not a
// single sibling subdomain is discovered.
type Query struct {
	// URLScope is the scope used when querying historical URLs: the widest host suffix
	// the scan scope reaches.
	URLScope string
	// Domain is the registrable domain used when querying subdomains.
	Domain string
	// Subdomains queries the subdomain sources only when it is true.
	Subdomains bool
}

func (c *Collector) Collect(ctx context.Context, q Query) Result {
	res := Result{
		PerSource: map[string]int{},
		Errors:    map[string]string{},
	}
	var mu sync.Mutex
	var wg sync.WaitGroup

	run := func(s Source, scope string, into *[]string, tally *SourceTally) {
		defer wg.Done()
		start := time.Now()
		got, err := s.Fetch(ctx, c.client, scope)

		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			res.Errors[s.Name()] = err.Error()
			tally.Failed++
			if tally.Why == nil {
				tally.Why = map[string]string{}
			}
			tally.Why[s.Name()] = err.Error()
			c.Log("  %-14s failed: %v", s.Name(), err)
			return
		}
		res.PerSource[s.Name()] = len(got)
		*into = append(*into, got...)
		c.Log("  %-14s %d items, took %s", s.Name(), len(got), time.Since(start).Round(time.Millisecond))
	}

	res.URL.Tried = len(c.URLSources)
	for _, s := range c.URLSources {
		wg.Add(1)
		go run(s, q.URLScope, &res.URLs, &res.URL)
	}
	if q.Subdomains {
		res.Sub.Tried = len(c.SubSources)
		for _, s := range c.SubSources {
			wg.Add(1)
			go run(s, q.Domain, &res.Subdomains, &res.Sub)
		}
	}
	wg.Wait()

	res.URLs = dedupe(res.URLs)
	res.Subdomains = dedupe(res.Subdomains)
	return res
}

// statusError carries the status code, so the caller can tell apart "this one did not
// work" and "do not try again".
type statusError struct{ Code int }

func (e statusError) Error() string { return fmt.Sprintf("status code %d", e.Code) }

// Transient judges whether this status code is worth one more attempt.
//
// 429 and 503 are what the archive services give when they are rate limiting; what
// they say is "too busy right now", not "you should not have come".
// Measured by raising concurrency from four to eight: the whole Wayback source was cut
// off by 503 and not one entry came back -- this kind of failure heals if you wait a
// little, and the price of giving up is the entire historical URL source dropping to zero.
// The remaining statuses in the 4xx range are a problem with the request itself, so a
// retry is only wasted effort.
func (e statusError) Transient() bool {
	return e.Code == 429 || e.Code == 503 || e.Code == 502 || e.Code == 504
}

// retryDelays are the waits before a retry. Increasing rather than evenly spaced:
// rate limiting usually takes a few seconds to let go, waiting a long time after the
// very first failure is unnecessary, and waiting the same short interval over and over
// is no use either.
var retryDelays = []time.Duration{2 * time.Second, 6 * time.Second, 15 * time.Second}

// getTextRetry backs off and retries when it meets a rate-limit class error.
//
// It retries only for rate limiting, and a limited number of times. The archive
// services are someone else's free resource, and hammering them after being refused is
// both impolite and earns a longer ban.
func getTextRetry(ctx context.Context, client *http.Client, rawURL string) (string, error) {
	var lastErr error
	for attempt := 0; ; attempt++ {
		body, err := getText(ctx, client, rawURL)
		if err == nil {
			return body, nil
		}
		lastErr = err

		var se statusError
		if !errors.As(err, &se) || !se.Transient() || attempt >= len(retryDelays) {
			return "", lastErr
		}
		select {
		case <-ctx.Done():
			return "", lastErr
		case <-time.After(retryDelays[attempt]):
		}
	}
}

// getText sends one GET and reads the text back, with a size cap.
func getText(ctx context.Context, client *http.Client, rawURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	// Use an ordinary browser identifier. Some archive services reject an empty UA or
	// an obviously scripted UA.
	req.Header.Set("User-Agent", browserUA)
	req.Header.Set("Accept", "*/*")

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return "", statusError{Code: resp.StatusCode}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil && !strings.Contains(err.Error(), "EOF") {
		return "", err
	}
	return string(b), nil
}

func dedupe(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// IsPublicDomain judges whether a target is a public-internet domain.
//
// Internal assets must not be sent off to the archives: those services can find nothing
// at all about them, while the very fact that "we are scanning this domain" is instead
// leaked to a third party. Corporate intranet domains are especially sensitive.
func IsPublicDomain(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return false // querying the archives for a bare IP is pointless
	}
	if !strings.Contains(host, ".") {
		return false // a single-label hostname is certainly internal
	}
	for _, suffix := range []string{
		".local", ".internal", ".intranet", ".lan", ".corp", ".home",
		".test", ".example", ".invalid", ".localhost",
	} {
		if strings.HasSuffix(host, suffix) {
			return false
		}
	}
	return true
}

// RegistrableDomain takes the registrable domain out of a hostname, for example
// a.b.example.com gives example.com.
//
// Archive services organise their data by domain, so querying with the full hostname
// misses the other subdomains of the same site.
func RegistrableDomain(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if i := strings.IndexByte(host, ':'); i > 0 {
		host = host[:i]
	}
	parts := strings.Split(host, ".")
	if len(parts) <= 2 {
		return host
	}
	// handle two-label suffixes such as co.uk, com.au
	twoLevel := map[string]bool{
		"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true,
		"com.au": true, "net.au": true, "org.au": true,
		"com.br": true, "com.cn": true, "net.cn": true, "org.cn": true,
		"co.jp": true, "co.kr": true, "co.in": true, "com.tw": true,
	}
	last2 := strings.Join(parts[len(parts)-2:], ".")
	if twoLevel[last2] && len(parts) >= 3 {
		return strings.Join(parts[len(parts)-3:], ".")
	}
	return last2
}

// hostOf takes the hostname out of a URL.
func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}
