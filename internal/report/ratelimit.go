package report

import (
	"fmt"
	"strings"
)

// How the target's rate limiting (HTTP 429, or a 503 carrying Retry-After) is presented in the
// report (RL1L).
//
// The scanner does not react to rate limiting in any way (it does not wait, does not retry, does
// not slow down -- the requests it sends are exactly the same as they would be without this
// presentation), so a rate-limited request never gets the application's own output back: the
// matching page led to no link and no parameter, the matching probe point reached no conclusion.
// That is neither "no vulnerability" nor "protection holds", and the closing sentence
// "No XSS vulnerabilities found" must carry this precondition.

// The two lines that decide "the rate limiting is not sporadic" (either one holds): some host was
// refused no fewer than 20 times, or it was refused no fewer than 5 times and that is 5% or more of
// the responses from that host.
// A handful of sporadic 429s lost nothing and are not worth shouting about in the report; beyond
// these two lines the rate limiting is sustained, and the user should know and adjust the rate.
const (
	RateLimitSustainedPct    = 5
	RateLimitSustainedEvents = 20
	// RateLimitSustainedMinEvents: when judging by proportion there must be at least this many refusals, so that one stray 429 plus nineteen normal responses does not count as "sustained rate limiting".
	RateLimitSustainedMinEvents = 5
	// rateLimitLargeSharePct: once the inconclusive injection points reach this share of all injection points, or the rate-limited pages reach this share of all pages,
	// the text / HTML report may no longer print a bare "No XSS vulnerabilities found" (Trustworthy is false, and Warning spells out the reason).
	rateLimitLargeSharePct = 20
)

// RateLimitHost is the summary for one rate-limited host (host may be "*": the other hosts beyond the tracking cap, merged).
type RateLimitHost struct {
	Host string `json:"host"`
	// Count is the number of refused responses; Requests is the total number of requests sent to it that got a response (the refused ones included), which is the denominator for the "share".
	Count    int `json:"count"`
	Requests int `json:"requests,omitempty"`
	// Pages is how many of those were refused page fetches; Inconclusive / Aux are the injection points / auxiliary probes on that host left inconclusive by the rate limiting.
	Pages        int `json:"pages,omitempty"`
	Inconclusive int `json:"inconclusive,omitempty"`
	Aux          int `json:"aux,omitempty"`
	// RetryAfterSecs is the longest wait in seconds the target asked for in its rate-limited responses (information only, the scanner did not wait because of it).
	RetryAfterSecs int `json:"retry_after_s,omitempty"`
}

// Sustained judges whether the rate limiting on this host is sustained (see above).
func (h RateLimitHost) Sustained() bool {
	if h.Count >= RateLimitSustainedEvents {
		return true
	}
	return h.Count >= RateLimitSustainedMinEvents && h.Requests > 0 && h.Count*100 >= h.Requests*RateLimitSustainedPct
}

// RateLimitNotable judges whether the rate limiting is worth saying in the report: it is sustained, or some probe reached no conclusion because of it.
// A handful of sporadic 429s (nothing lost) do not count; the coverage ledger then carries no rate-limit field either.
func (c *Coverage) RateLimitNotable() bool {
	return c != nil && (c.RateLimitSustained || c.ProbesInconclusive > 0 || c.AuxInconclusive > 0)
}

// rateLimitLarge: the share not seen because of rate limiting is large (see rateLimitLargeSharePct).
func (s Summary) rateLimitLarge() bool {
	c := s.Coverage
	if c == nil {
		return false
	}
	if c.ProbesInconclusive > 0 && s.InjectionPoints > 0 &&
		c.ProbesInconclusive*100 >= s.InjectionPoints*rateLimitLargeSharePct {
		return true
	}
	if c.RateLimitedPages > 0 && s.Pages > 0 &&
		c.RateLimitedPages*100 >= s.Pages*rateLimitLargeSharePct {
		return true
	}
	return false
}

// RateLimitText returns the passage about rate limiting for the coverage ledger (in English); with nothing to say it returns an empty string.
func (c *Coverage) RateLimitText() string {
	if !c.RateLimitNotable() {
		return ""
	}
	var b strings.Builder
	b.WriteString("Caution: the target is rate limiting (HTTP 429)")
	if c.RateLimitedRequests > 0 {
		fmt.Fprintf(&b, ": %d requests were refused", c.RateLimitedRequests)
		if len(c.RateLimitedHosts) > 0 {
			if h := c.RateLimitedHosts[0]; h.Requests > 0 && h.Count > 0 {
				fmt.Fprintf(&b, " (%s, %s of its requests)", cleanHost(h.Host), pctText(h.Count, h.Requests))
			}
		}
	}
	var lost []string
	if c.ProbesInconclusive > 0 {
		lost = append(lost, fmt.Sprintf("%d probe points are inconclusive because of it (this is not \"no reflection\")", c.ProbesInconclusive))
	}
	if c.AuxInconclusive > 0 {
		lost = append(lost, fmt.Sprintf("%d auxiliary probes (param discovery / combo / stored / blind) were inconclusive too", c.AuxInconclusive))
	}
	if c.RateLimitedPages > 0 {
		lost = append(lost, fmt.Sprintf("%d page fetches were refused, so they yielded no links or parameters but still used up page quota", c.RateLimitedPages))
	}
	if c.PassiveRateLimited > 0 {
		lost = append(lost, fmt.Sprintf("archive queries were rate limited %d times", c.PassiveRateLimited))
	}
	if len(lost) > 0 {
		b.WriteString("; " + strings.Join(lost, "; "))
	}
	b.WriteString(".\n  A rate-limited response carries none of the application's own output, so whatever was not fetched and not judged is as good as not scanned, and must not be read as having no problem.")
	if w := c.maxRetryAfter(); w > 0 {
		fmt.Fprintf(&b, "\n  the target asked for waits of up to %d s in its responses (the scanner did not wait because of it).", w)
	}
	b.WriteString("\n  for fuller coverage: lower requests per second to <= 3 (e.g. --rate 3), lower concurrency to 2-4, or ask the owner to allow-list the scan source IP, then rescan.")
	return b.String()
}

// maxRetryAfter is the longest wait in seconds the target asked for across the hosts; with none of them asking it returns 0.
func (c *Coverage) maxRetryAfter() int {
	m := 0
	for _, h := range c.RateLimitedHosts {
		if h.RetryAfterSecs > m {
			m = h.RetryAfterSecs
		}
	}
	return m
}

// pctText writes n/total as a percentage (rounded down, below 1% it writes "<1%").
func pctText(n, total int) string {
	if total <= 0 {
		return "?"
	}
	if p := n * 100 / total; p >= 1 {
		return fmt.Sprintf("%d%%", p)
	}
	return "<1%"
}

// cleanHost: the hostname comes from the target, so control characters are replaced with spaces before it is written to the terminal.
func cleanHost(h string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, h)
}

// RateLimitNote returns the explanation of the target's rate limiting (in English); with nothing to say it returns an empty string.
//
// The explanation must always reach the user: when Warning has already said the same passage it is not repeated
// (that is when the gap is large and no earlier warning has pushed it aside);
// otherwise (the gap is not large; or Warning has been taken by an earlier warning of the
// "not a single page was fetched / blocked by the WAF" kind) it becomes a paragraph of its own.
// When the gap is not large the conclusion is still trustworthy, but it must still be stated honestly, so that the user is not left unaware that this scan ran into rate limiting --
// a paragraph of its own does not change the convention "trustworthy => no warning".
func (r *Report) RateLimitNote() string {
	txt := r.Summary.Coverage.RateLimitText()
	if txt == "" || strings.Contains(r.Warning(), txt) {
		return ""
	}
	return txt
}

// rateLimitDominates: when not a single page was fetched, whether rate limiting is the main cause (the rate-limited responses are no fewer than half the total blocked count).
// A 429 that is short and has no title is at the same time judged "blocked by the WAF" (Blocked), so the blocked count contains them.
func (s Summary) rateLimitDominates() bool {
	c := s.Coverage
	return c != nil && c.RateLimitedRequests > 0 && int64(c.RateLimitedRequests)*2 >= s.Blocked
}
