package crawler

import (
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// Merge parameters.
const (
	// How many instances of one endpoint to keep at most as crawl seeds.
	maxPassivePerEndpoint = 2
)

// PassiveStats describes the result of one round of passive data absorption.
type PassiveStats struct {
	Raw        int // raw item count
	OutOfScope int // dropped for being outside the authorised scope
	Static     int // static resources
	Dangerous  int // points at a destructive action
	Distinct   int // total distinct endpoints merged out
	Endpoints  int // endpoints actually adopted
	Seeds      int // URLs actually added to the crawl queue
	Points     int // new injection points
}

// AbsorbPassive merges the URLs obtained from the passive intelligence sources down to a small
// number of representative endpoints.
//
// The merging is the crux of this step. A large site can have tens of thousands of records in the
// archives, but the overwhelming majority of them are different instances of the same piece of
// template code: /article/1 all the way to /article/50000 goes through the same handler, and
// scanning the first gives exactly the same conclusion as scanning the fifty-thousandth. Without
// merging, the request budget would be spent entirely on repeated labour over tens of minutes,
// while not one of the genuinely distinct entries on the site would get its turn.
//
// The merge is based on the endpoint signature: method + path (digits, UUIDs and random segments all
// normalised) + sorted parameter names. The parameter names take part in the signature and the
// values do not -- a different value does not mean a different code path, a different parameter
// does.
func (c *Crawler) AbsorbPassive(raw []string) ([]string, PassiveStats) {
	st := PassiveStats{Raw: len(raw)}

	// First round: clean up and group by endpoint signature. This round has no cap, so the whole
	// picture is established first.
	groups := map[string][]string{}
	withParams := map[string]bool{}
	// score records how XSS-relevant each endpoint's parameter names are, paramCount records the
	// parameter count.
	// The two of them only affect what is chosen over what when truncating; they affect no
	// keep-or-drop decision on any individual URL.
	score := map[string]int{}
	paramCount := map[string]int{}

	for _, item := range raw {
		u := normalizePassive(item)
		if u == "" {
			continue
		}
		if hasStaticSuffix(u) {
			st.Static++
			continue
		}
		if !c.cfg.InScope(u) {
			st.OutOfScope++
			continue
		}
		if c.cfg.IsDangerous(u) {
			st.Dangerous++
			continue
		}

		names := queryNamesOf(u)
		sig := endpointSignature(http.MethodGet, u, names)
		if len(names) > 0 {
			withParams[sig] = true
			if sc := endpointScore(names); sc > score[sig] {
				score[sig] = sc
			}
			if len(names) > paramCount[sig] {
				paramCount[sig] = len(names)
			}
		}
		if len(groups[sig]) < maxPassivePerEndpoint {
			groups[sig] = append(groups[sig], u)
		} else if _, ok := groups[sig]; !ok {
			groups[sig] = nil
		}
	}
	st.Distinct = len(groups)

	// Second round: sort first, truncate after.
	//
	// The order matters a great deal here. When the archive item count far exceeds the budget a large
	// part of it inevitably has to be dropped, and dropping in the order encountered amounts to
	// random sampling. Measured: one research site merged out 2159 distinct endpoints, and a quota of
	// 800 can only keep a third of them.
	//
	// Three sort layers, strongest to weakest:
	//  1. the ones with parameters first -- no parameters means no injection point;
	//  2. how relevant the parameter names are to XSS -- an endpoint carrying q/search/url/redirect
	//     is far more likely to reflect than one carrying sessionId/timestamp, so the same quota is
	//     better spent on them;
	//  3. the parameter count, and only last of all lexicographic order. Lexicographic order is there
	//     only to keep the result reproducible, it should not carry the job of "which one to pick" --
	//     that would amount to drawing lots by first letter.
	sigs := make([]string, 0, len(groups))
	for sig := range groups {
		sigs = append(sigs, sig)
	}
	sort.Slice(sigs, func(i, j int) bool {
		a, b := sigs[i], sigs[j]
		if withParams[a] != withParams[b] {
			return withParams[a]
		}
		if score[a] != score[b] {
			return score[a] > score[b]
		}
		if paramCount[a] != paramCount[b] {
			return paramCount[a] > paramCount[b]
		}
		return a < b // equal scores go lexicographically, to keep the result reproducible
	})
	// The quota: an explicitly given one comes first, otherwise it is derived from the request budget.
	//
	// This used to fall back to a hard-coded 800, and the reason given for that number was "keeps a
	// huge site from eating the whole budget" -- a gate protecting the budget that never looked at the
	// budget itself, with the result that turning the budget up did not raise coverage, and turning it
	// down still got it eaten through.
	limit := c.MaxPassiveEndpoints
	if limit <= 0 {
		limit = passiveEndpointBudget(c.cfg.MaxRequests)
	}
	if len(sigs) > limit {
		// Note down how many were dropped. This cap is the single biggest source of coverage loss in
		// the measurements -- one research site merged out 2159 distinct endpoints, and a quota of 800
		// kept only a third. It is not enough for the number to flash past mid-run, it has to be in
		// the truncation summary at the end too, otherwise "no vulnerabilities found" gets taken to
		// mean "this site is clean".
		c.mu.Lock()
		c.passiveDropped = len(sigs) - limit
		c.passiveLimit = limit
		c.mu.Unlock()
		// Take by tier, rather than simply cutting at the first N.
		//
		// The consequence of cutting straight is that as soon as the high-scoring endpoints exceed the
		// quota, not one from the low-scoring tier gets in. And measured, 10 of 12 real findings came
		// out of exactly that low-scoring tier -- see passivequota.go for the details.
		sigs = takeByTier(sigs, limit, func(sig string) bool {
			return withParams[sig] && score[sig] <= scoreWeak
		})
	}
	st.Endpoints = len(sigs)

	var seeds []string
	before := len(c.Points())
	for _, sig := range sigs {
		for _, u := range groups[sig] {
			seeds = append(seeds, u)
			// The query parameters on an archive URL are parameter names that were genuinely used, so
			// they are registered as injection points directly.
			// This is the most valuable thing passive intelligence produces -- an active crawler has a
			// hard time getting the parameter names in full.
			c.pointsFromURL(u)
		}
	}
	st.Seeds = len(seeds)
	st.Points = len(c.Points()) - before
	return seeds, st
}

// normalizePassive cleans up one archive URL.
func normalizePassive(raw string) string {
	// Session tokens come off first: the archives hold dozens of copies of the same page under all
	// sorts of session IDs, and without stripping them every copy counts as a new endpoint. A token
	// in the archives expired long ago and would not connect to any session even if kept, so here it
	// is stripped off entirely; a URL crawled live is different -- its token is alive, and it only
	// takes part in the dedup key (see sessionKey).
	raw = stripSessionTokens(strings.TrimSpace(raw))
	if raw == "" {
		return ""
	}
	// What the archives store is the scheme as it was at crawl time, and the port is often written
	// out explicitly too
	if strings.HasPrefix(raw, "//") {
		raw = "https:" + raw
	}
	if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	// A great many records in the archives are http and carry the default port; unifying them to
	// https makes merging easier, and if the target only supports http a redirect will take us back
	// there.
	//
	// Only do this for the default port (or no port at all). http://a.com:8080/ is a cleartext
	// service explicitly running on a non-standard port, and turning it into https means speaking TLS
	// at a cleartext port -- the handshake is bound to fail, that URL and its parameters are thrown
	// away for nothing, and a request is wasted on top.
	port := u.Port()
	if port == "80" || port == "443" {
		u.Host = u.Hostname()
	}
	if u.Scheme == "http" && (port == "" || port == "80" || port == "443") {
		u.Scheme = "https"
	}
	u.Fragment = ""
	if u.Path == "" {
		u.Path = "/"
	}
	// The archives hold a great many URLs broken by bad escaping; drop the plainly malformed ones
	// outright
	if strings.ContainsAny(u.Path, " \"<>{}|^") {
		return ""
	}
	return u.String()
}

// PassiveSubdomains turns the subdomains discovered by the passive intelligence sources into
// crawlable start URLs.
//
// Anything outside the authorised scope is dropped and counted separately. There is no fudging this
// point: a domain name turned up in certificate transparency does not mean you are entitled to scan
// it, and the scope must be given explicitly by the user.
func (c *Crawler) PassiveSubdomains(hosts []string) ([]string, int) {
	var out []string
	dropped := 0
	seen := map[string]bool{}

	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		u := "https://" + h + "/"
		if !c.cfg.InScope(u) {
			dropped++
			continue
		}
		out = append(out, u)
	}
	return out, dropped
}

// PassiveParamNames collects the parameter names that appeared in the archive URLs.
func PassiveParamNames(raw []string, limit int) []string {
	seen := map[string]bool{}
	var out []string
	for _, item := range raw {
		u, err := url.Parse(item)
		if err != nil {
			continue
		}
		for k := range u.Query() {
			k = strings.TrimSpace(k)
			if k == "" || seen[k] || len(out) >= limit {
				continue
			}
			seen[k] = true
			out = append(out, k)
		}
		if len(out) >= limit {
			break
		}
	}
	sort.Strings(out)
	return out
}
