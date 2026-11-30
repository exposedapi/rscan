package engine

import (
	"sort"
	"strings"

	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/report"
	"github.com/r1s1226/rscan/internal/scanner"
)

// "Seeing" and "saying" that the target is rate limiting (HTTP 429, or a 503 carrying Retry-After)
// (RL1L).
//
// This layer only reads the counters the various places were keeping anyway; it sends no request
// and takes no part in any decision about what to crawl or not crawl, what to send or not send:
// the sequence of requests sent is exactly the same as it is without this layer. What it answers is
// "how trustworthy this run's 'no vulnerabilities found' really is".

// maxRateHostsKept is how many rate limited hosts the ledger records at most (the same order of
// magnitude as "the hosts that were under-crawled the most").
const maxRateHostsKept = 8

// rateLimitInputs holds the counters from the various places needed to sum up the rate limiting.
type rateLimitInputs struct {
	HTTP           httpx.RateSnapshot         // the client's per-host response / rate limit counters
	Probes, Aux    int64                      // injection points / auxiliary probes that are inconclusive in the scanner because of rate limiting
	ScanHosts      []scanner.HostInconclusive // its per-host breakdown
	PagesLimited   int                        // the number of page fetches in the crawler that were rate limited
	PageHosts      []report.HostCount         // its per-host breakdown
	PassiveLimited int64                      // the number of rate limited responses to archive / passive-intelligence-source queries
	Pages          int                        // the number of pages fetched
}

// withRateLimit merges the rate limiting into the coverage ledger.
//
// A few sporadic 429s (with nothing lost) are not worth saying: cov is then returned unchanged, and
// the CLI JSON is word for word what it would be without this feature.
// It is only carried when the rate limiting is sustained (see report.RateLimitHost.Sustained), or a
// probe is inconclusive because of it, or almost no page was fetched (at most 1 page) while the
// entry page itself was rate limited, and each of those items by itself already makes
// Coverage.Any() true (a new one is created when cov is nil).
func withRateLimit(cov *report.Coverage, in rateLimitInputs) *report.Coverage {
	hosts := mergeRateHosts(in)
	sustained := in.PagesLimited > 0 && in.Pages <= 1
	for _, h := range sustainedCandidates(in.HTTP) {
		if h.Sustained() {
			sustained = true
		}
	}
	if !sustained && in.Probes == 0 && in.Aux == 0 {
		return cov
	}
	if cov == nil {
		cov = &report.Coverage{}
	}
	cov.RateLimitedRequests = int(in.HTTP.RateLimited)
	cov.RateLimitedHosts = hosts
	cov.ProbesInconclusive = int(in.Probes)
	cov.AuxInconclusive = int(in.Aux)
	cov.RateLimitedPages = in.PagesLimited
	cov.PassiveRateLimited = int(in.PassiveLimited)
	cov.RateLimitSustained = sustained
	return cov
}

// sustainedCandidates turns the client's per-host counters into the report's host entries, for
// judging "sustained rate limiting" (no truncation).
func sustainedCandidates(s httpx.RateSnapshot) []report.RateLimitHost {
	out := make([]report.RateLimitHost, 0, len(s.Hosts))
	for _, h := range s.Hosts {
		out = append(out, report.RateLimitHost{Host: h.Host, Count: int(h.RateLimited), Requests: int(h.Requests)})
	}
	return out
}

// mergeRateHosts merges the per-host breakdowns from three places (the response counters, the
// scanner's inconclusive results, the crawler's rate limited pages), the most refused first, at
// most maxRateHostsKept of them.
func mergeRateHosts(in rateLimitInputs) []report.RateLimitHost {
	by := map[string]*report.RateLimitHost{}
	get := func(host string) *report.RateLimitHost {
		h := by[host]
		if h == nil {
			h = &report.RateLimitHost{Host: host}
			by[host] = h
		}
		return h
	}
	for _, h := range in.HTTP.Hosts {
		e := get(h.Host)
		e.Count, e.Requests = int(h.RateLimited), int(h.Requests)
		// Round up to whole seconds: if the target asks for 0.5 seconds that still counts as 1
		// second, not written as 0 (a 0 is omitted, which reads like "it asked for nothing").
		e.RetryAfterSecs = int((h.RetryAfterMax + 999_999_999) / 1_000_000_000)
	}
	for _, h := range in.ScanHosts {
		e := get(h.Host)
		e.Inconclusive, e.Aux = h.Probes, h.Aux
	}
	for _, h := range in.PageHosts {
		get(h.Host).Pages = h.Count
	}
	out := make([]report.RateLimitHost, 0, len(by))
	for _, h := range by {
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		if x, y := a.Inconclusive+a.Aux, b.Inconclusive+b.Aux; x != y {
			return x > y
		}
		if a.Pages != b.Pages {
			return a.Pages > b.Pages
		}
		return a.Host < b.Host
	})
	if len(out) > maxRateHostsKept {
		out = out[:maxRateHostsKept]
	}
	return out
}

// reportRateLimit says a word at the end of the scan about the target's rate limiting. With no
// trace of rate limiting it says nothing at all.
//
// When it is worth saying (see withRateLimit) it uses the same passage as the coverage ledger
// (Chinese, identical to the text report and the web coverage panel);
// with only a few sporadic 429s it mentions one line and does not shout.
func reportRateLimit(cov *report.Coverage, in rateLimitInputs, sink Sink) {
	if cov.RateLimitNotable() {
		lines := strings.Split(cov.RateLimitText(), "\n")
		sink.Log("")
		for i, ln := range lines {
			if i > 0 {
				ln = "      " + strings.TrimSpace(ln) // continuation-line indent (the UI uses it to group them under one notice)
			}
			sink.Log("%s", ln)
		}
		return
	}
	if in.HTTP.RateLimited > 0 {
		sink.Log("")
		sink.Log("Hint: the target returned a rate limited response (HTTP 429) to %d requests (%d responses in all), not many times, and no probe is inconclusive because of it.",
			in.HTTP.RateLimited, in.HTTP.Requests)
	}
	if in.PassiveLimited > 0 {
		sink.Log("")
		sink.Log("Hint: queries to the historical archives / passive intelligence sources were rate limited %d times, so the archive URLs may not all have been fetched (behaviour is unchanged, this is only recorded).", in.PassiveLimited)
	}
}
