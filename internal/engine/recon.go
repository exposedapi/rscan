package engine

import (
	"context"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/hosts"
	"github.com/r1s1226/rscan/internal/passive"
	"github.com/r1s1226/rscan/internal/verify"
)

// collectPassive collects URLs from the historical archives and the passive intelligence sources,
// and feeds them to the crawler as crawl starting points.
//
// This step sends no request at all to the target, so the target side notices nothing whatsoever.
// The URLs collected were really visited and really archived, and among them there are often old
// endpoints that have been taken offline but are still reachable on the server; every URL also
// carries real parameter names -- and parameter names are exactly the thing an active crawler
// finds hardest to collect in full.
func collectPassive(ctx context.Context, cfg *config.Config, cw *crawler.Crawler, opts Options, logf func(string, ...any)) {
	host := ""
	if u, err := url.Parse(cfg.Targets[0]); err == nil {
		host = u.Hostname()
	}
	if !passive.IsPublicDomain(host) {
		logf("the target is not a public domain, skipping the passive intelligence sources")
		logf("")
		return
	}
	domain := passive.RegistrableDomain(host)
	urlScope := PassiveURLScope(cfg, host)

	if urlScope == domain {
		logf("querying the passive intelligence sources (the target side notices nothing): %s", urlScope)
	} else {
		logf("querying the passive intelligence sources (the target side notices nothing): URLs under %s, subdomains under %s", urlScope, domain)
	}
	pc := newPassive(opts.passiveRL)
	pc.Log = logf

	// Ten minutes. It used to be four minutes, which stopped being enough once the per-host query
	// was added: measured, nine hosts already take seventy-six seconds, and sixty hosts about six
	// minutes.
	//
	// Making it longer does not slow the scan down -- this whole block runs in parallel with the
	// crawl, and the URLs that come back from the archives are then inserted into the crawl queue.
	// Only if the crawl queue runs empty first does anything wait on it, and in that case waiting
	// idly is worse than letting the archives query every URL in full.
	pctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	res := pc.Collect(pctx, passive.Query{
		URLScope:   urlScope,
		Domain:     domain,
		Subdomains: opts.PassiveSubs,
	})

	if len(res.Subdomains) > 0 {
		seeds, dropped := cw.PassiveSubdomains(res.Subdomains)
		logf("subdomains: %d found, %d in scope, %d dropped for being out of scope",
			len(res.Subdomains), len(seeds), dropped)
		if dropped > 0 {
			logf("      to cover the dropped subdomains, change the target to the apex domain, or add --scope \"*.%s\"", domain)
		}
		cw.AddSeeds(seeds)
	}

	// Query the archives once more, host by host.
	//
	// That domain-level query is sampled after sorting by "hostname reversed + path", and the
	// intervals the individual hosts occupy differ in size by a factor of thousands: measured,
	// *.example.com has 40472 pages in total, blog alone accounts for 5563 pages, and the top
	// three hosts take up 97%. Twenty-four sampling points almost inevitably all land inside the
	// huge sites, and the small hosts have no chance at all of being sampled -- that is not bad
	// luck, it is structural.
	//
	// And the small hosts are the valuable batch: admin.pay, api-guestbook, apis.fleamarket have
	// only one or two pages each, their protection is weaker than the main site's, and few people
	// scan them. Every reflected vulnerability this project has ever landed came out of a host of
	// that one-page scale.
	//
	// Querying them separately brings every single one of them back.
	// Give it a time limit of its own. It comes after the domain-level query and should not eat
	// up the whole remaining window -- on timeout the part already obtained is used, the small
	// hosts are completed one at a time independently, and stopping half way loses only the few
	// that never got their turn.
	hctx, hcancel := context.WithTimeout(pctx, 6*time.Minute)
	perHostURLs := collectPerHost(hctx, cfg, res.Subdomains, host, logf, opts.passiveRL)
	hcancel()
	if len(perHostURLs) > 0 {
		res.URLs = append(res.URLs, perHostURLs...)
	}

	// Say it plainly when a source falls behind. A coverage that has been cut down while the user
	// does not know it is worse than small coverage itself: they will take the result of this scan
	// as the full picture of the asset.
	if res.URL.Degraded() {
		logf("      Caution: %d of %d URL sources failed, the archive coverage this time is reduced",
			res.URL.Tried, res.URL.Failed)
		for _, r := range res.URL.Reasons() {
			logf("            %s", r)
		}
	}
	if res.Sub.Degraded() {
		logf("      Caution: %d of %d subdomain sources failed, subdomains may not all have been found",
			res.Sub.Tried, res.Sub.Failed)
		for _, r := range res.Sub.Reasons() {
			logf("            %s", r)
		}
	}

	if len(res.URLs) == 0 {
		// First tell "it cannot be found" apart from "we did not find it".
		//
		// The two sentences mean the exact opposite to the user: one says "there is nothing worth
		// mining on this site, pick another target", the other says "reconnaissance never ran at
		// all, retry or change network". The original code reported the former indiscriminately --
		// and measured, at one and the same moment two of the four URL sources could not be
		// connected to (plaintext http reset, one index service timed out), which means this wrong
		// sentence really does get said out loud.
		//
		// This is the same flaw as "every page failed yet an empty slice was returned" inside
		// Wayback; that time the fix was inside a source, this time it is between the sources.
		if res.URL.AllFailed() {
			logf("every query to the passive intelligence sources failed, this scan has no archive URL to use")
			logf("      %d URL sources could not be reached at all, which does not mean %s has no archive footprint --", res.URL.Tried, urlScope)
			logf("      we did not find it, it is not that it cannot be found. Reasons for the failures:")
			for _, r := range res.URL.Reasons() {
				logf("            %s", r)
			}
			logf("      Suggestion: check whether the network from this machine to the archive services is clear (plaintext http is often reset by middleboxes),")
			logf("      or use --url-file to feed known URLs in directly.")
			logf("")
			return
		}
		logf("the passive intelligence sources returned no usable URL")
		// Archives settle out by traffic volume. An API-only host, an internal system or a site
		// that has only just gone live naturally leaves no footprint in the archives, which is a
		// completely different matter from "the query failed", and that has to be said clearly.
		logf("      %s left no footprint in the major archives.", urlScope)
		if urlScope != domain {
			logf("      --scope \"*.%s\" can be added to take the sibling subdomains in as well; their front-end scripts", domain)
			logf("      often carry the endpoint URLs of this host; or use --url-file to feed known URLs in directly.")
		} else {
			logf("      --url-file can be used to feed known URLs in directly.")
		}
		logf("")
		return
	}

	seeds, st := cw.AbsorbPassive(res.URLs)
	logf("archive URLs: %d raw -> merged into %d distinct endpoints, adopted %d (those with parameters first), %d seeds, %d new injection points",
		st.Raw, st.Distinct, st.Endpoints, st.Seeds, st.Points)
	if st.OutOfScope > 0 || st.Static > 0 {
		logf("          dropped: out of scope %d, static resource %d, destructive %d",
			st.OutOfScope, st.Static, st.Dangerous)
	}
	// Give a hint when the scope blocks the vast majority of the archive URLs.
	// The archives are organised by apex domain, while the scan target is often only one of its
	// subdomains; without an explanation the user will think "there is nothing in the archives",
	// when in fact they narrowed the door themselves.
	if st.OutOfScope > st.Seeds*4 && st.OutOfScope > 100 {
		logf("          %d URLs in the archives belong to other subdomains of %s and were dropped by the scope.",
			st.OutOfScope, domain)
		logf("          if these assets are confirmed to be inside the authorised range too, --scope \"*.%s\" can be added to cover them as well.", domain)
	}
	// Push them straight into the crawl queue instead of writing cfg.SeedURLs --
	// the latter is read only once when the crawl starts, which is already too late when running
	// in parallel.
	cw.AddSeeds(seeds)
	logf("")
}

// hostOfSeed takes the hostname out of a seed URL.
func hostOfSeed(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// newPassive builds the passive intelligence collector; when rl is not nil it also counts how many
// times its queries were rate limited (counting only, behaviour unchanged).
func newPassive(rl *passive.RateTally) *passive.Collector {
	pc := passive.New()
	if rl != nil {
		pc.CountRateLimits(rl)
	}
	return pc
}

// collectPerHost queries the archives separately for every host inside the scope.
//
// Only hosts inside the scope are queried -- a domain turned up by certificate transparency does
// not mean there is any right to scan it, and that boundary must not be loosened on any
// reconnaissance path.
func collectPerHost(ctx context.Context, cfg *config.Config, subdomains []string,
	target string, logf func(string, ...any), rl *passive.RateTally) []string {

	hosts := inScopeHosts(cfg, subdomains, target)
	if len(hosts) == 0 {
		return nil
	}
	logf("querying the archives host by host (%d in total, the small hosts can be covered without missing a single one)...", len(hosts))

	pc := newPassive(rl)
	urls, st := passive.Summarize(passive.FetchPerHost(ctx, pc.Client(), hosts))

	logf("per-host archives: %d queried, %d fetched in full, %d too big to do more than sample, %d failed, %d new URLs",
		st.Queried, st.Complete, st.TooBig, st.Failed, st.URLs)
	if st.TooBig > 0 {
		logf("      the few hosts that are too big are left to the domain-level sampling to cover -- their archives are mostly content pages,")
		logf("      while their endpoint surface is not large, so not getting all of it does not affect endpoint coverage.")
	}
	return urls
}

// inScopeHosts picks out the hosts worth querying separately, deduplicating and sorting them.
//
// The sort is there so that the result is reproducible: the order the intelligence sources return
// is different every time, and without the sort two scans of the same target would query a
// different subset of hosts separately.
func inScopeHosts(cfg *config.Config, subdomains []string, target string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || seen[h] || !passive.IsPublicDomain(h) {
			return
		}
		if !cfg.InScope("https://" + h + "/") {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	// The target host itself comes first -- it is certainly going to be queried
	add(target)

	// The hosts a wildcard scan discovers are in cfg.SeedURLs, not in subdomains.
	//
	// This stretch was added back in. The first version only looked at subdomains, and that list
	// has a value only when --passive-subdomains is on; a wildcard scan takes another path --
	// discoverHosts first gathers the subdomains, probes them for liveness and merges them by
	// content, and writes the result into cfg.SeedURLs. The result was that the per-host query
	// never ran once on a wildcard scan, and that is exactly its one genuinely useful case: the
	// domain-level query of a single-host scan only queries that one host anyway, so splitting it
	// or not makes no difference; it is dozens of hosts crammed into one domain-level sample that
	// get their quota eaten up by the huge sites.
	for _, u := range cfg.SeedURLs {
		add(hostOfSeed(u))
	}

	for _, h := range subdomains {
		add(h)
	}
	if len(out) > 1 {
		rest := out[1:]
		sort.Strings(rest)
	}
	return out
}

// PassiveURLScope picks the range to use when querying historical URLs.
//
// The rule is "take the widest host suffix the scope really covers". The archive APIs sort by URL
// and return a truncated result, so querying wider than the scope lets sibling subdomains that
// cannot be scanned eat the quota, which amounts to querying for nothing.
func PassiveURLScope(cfg *config.Config, host string) string {
	widest := host
	for _, a := range cfg.AllowHosts {
		suffix, ok := strings.CutPrefix(strings.TrimSpace(a), "*.")
		if !ok || suffix == "" {
			continue
		}
		if host != suffix && !strings.HasSuffix(host, "."+suffix) {
			continue // this wildcard does not cover the target host
		}
		if len(suffix) < len(widest) {
			widest = suffix
		}
	}
	return widest
}

// discoverHosts expands a wildcard domain into a set of concrete hosts that are worth scanning.
//
// Three steps: first gather the subdomain names in full from certificate transparency and passive
// DNS, then probe them one by one for liveness, and finally merge them by content. None of the
// three can be left out -- subdomain discovery can hand over hundreds of names at once, but
// usually only a small part of them is usable: some do not resolve, some point at an internal
// network and cannot be reached from outside, and more of them are dozens of domains sharing one
// parking page or all redirecting to www. Start scanning without filtering and the budget is spent
// entirely on duplicate and invalid targets.
//
// It returns the names of the hosts that went entirely unscanned because of the MaxHosts cap, and
// nil when nothing was truncated. Which hosts are kept (the first MaxHosts of the liveness results
// in their original order) has not changed by a single byte; this only names them.
func discoverHosts(ctx context.Context, cfg *config.Config, opts Options, logf func(string, ...any)) (dropped []string) {
	domain := opts.Wildcards[0]
	logf("wildcard mode: discovering hosts under %s", domain)

	pc := newPassive(opts.passiveRL)
	pc.Log = func(format string, a ...any) { logf("  "+format, a...) }
	pctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()

	var names []string
	seen := map[string]bool{}
	for _, d := range opts.Wildcards {
		res := pc.Collect(pctx, passive.Query{URLScope: d, Domain: d, Subdomains: true})
		for _, h := range res.Subdomains {
			if !seen[h] {
				seen[h] = true
				names = append(names, h)
			}
		}
		// Take the archive URLs in as well; collectPassive will use them once more later
		if !seen[d] {
			seen[d] = true
			names = append(names, d)
		}
	}
	if len(names) == 0 {
		logf("  no subdomain was found, scanning the apex only")
		logf("")
		return
	}
	logf("  %d subdomains found, starting the liveness probe", len(names))

	p := hosts.New()
	p.Concurrency = cfg.Concurrency * 2
	p.Timeout = cfg.Timeout
	p.UserAgent = cfg.UserAgent
	p.Headers = cfg.Headers
	p.AllowPrivate = opts.AllowPrivate
	p.Log = func(format string, a ...any) { logf("  "+format, a...) }

	all := p.Probe(ctx, names)
	alive, dup, dead, private, blocked := hosts.Summary(all)
	logf("  probe result: scannable %d, duplicate content %d, blocked by the WAF %d, internal address %d, unreachable %d",
		alive, dup, blocked, private, dead)

	live := hosts.Scannable(all)
	if opts.MaxHosts > 0 && len(live) > opts.MaxHosts {
		logf("  over --max-hosts %d, taking only the first %d", opts.MaxHosts, opts.MaxHosts)
		live, dropped = splitHostsByMax(live, opts.MaxHosts)
		logDroppedHosts(logf, dropped)
	}
	if len(live) == 0 {
		logf("  no host to scan")
		logf("")
		return
	}

	for _, h := range live {
		cfg.SeedURLs = append(cfg.SeedURLs, h.BaseURL)
		logf("    %-3d %-46s %s", h.Status, h.Name, truncate(h.Title, 34))
	}
	if opts.PagesPerHost > 0 {
		logf("  at most %d pages are fetched per host", opts.PagesPerHost)
	}
	logf("")
	return dropped
}

// maxHostsDroppedLogged is how many of the dropped hosts the log names at most.
// It fits on one screen and is still enough for the user to see which kind was dropped; beyond
// that only the count is reported, and the complete list is in the report.
const maxHostsDroppedLogged = 30

// splitHostsByMax splits the hosts that came back alive by --max-hosts: it keeps the first max of
// them (in their original order, without sorting and without scoring) and takes only the names of
// the rest. Nothing is dropped when max <= 0 or the cap was not exceeded.
//
// Naming without selecting is deliberate. Measured, in one portal scan 37% of the crawl events
// came from the small hosts outside the 40 that were selected, and scoring hosts by title or by
// status code pushes the batch of untitled small hosts that deliver the most to the back.
func splitHostsByMax(live []hosts.Host, max int) (keep []hosts.Host, dropped []string) {
	if max <= 0 || len(live) <= max {
		return live, nil
	}
	dropped = make([]string, 0, len(live)-max)
	for _, h := range live[max:] {
		dropped = append(dropped, h.Name)
	}
	return live[:max], dropped
}

// logDroppedHosts says out loud the names of the hosts that went unscanned because of the host
// count cap, naming at most maxHostsDroppedLogged of them, and states clearly how many more were
// not listed.
func logDroppedHosts(logf func(string, ...any), dropped []string) {
	if len(dropped) == 0 {
		return
	}
	shown := dropped
	if len(shown) > maxHostsDroppedLogged {
		shown = shown[:maxHostsDroppedLogged]
	}
	logf("  hosts not taken into the scan (%d in total): %s", len(dropped), strings.Join(shown, ", "))
	if more := len(dropped) - len(shown); more > 0 {
		logf("  ...%d more are not listed here, the report coverage.hosts_dropped_names holds the list (at most %d)",
			more, maxHostsDroppedKept)
	}
}

// truncate shortens a string for display on a single line.
func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "..."
}

// browserRenderer adapts the headless browser into the renderer the crawler needs.
//
// The conversion is done at this layer so that crawler does not have to depend on the verify
// package: the crawler only cares about "give me the links and the runtime requests", and it does
// not need to know where those come from.
type browserRenderer struct{ br *verify.Browser }

func (r browserRenderer) Render(ctx context.Context, rawURL string) (crawler.RenderResult, error) {
	cap, err := r.br.CaptureNetwork(ctx, rawURL)
	if err != nil {
		return crawler.RenderResult{}, err
	}
	out := crawler.RenderResult{Links: cap.Links}
	for _, q := range cap.Requests {
		out.Requests = append(out.Requests, crawler.RenderRequest{
			Method: q.Method, URL: q.URL, Type: q.Type,
		})
	}
	return out, nil
}
