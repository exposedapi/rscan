package crawler

// Converting between the archive endpoint quota and the request budget.
//
// The old 800 was a hard-coded number, and the reason given for it was "keeps a huge site from
// eating the whole budget" -- a gate that was supposed to protect the budget, yet never looked at
// how large the budget was. That is a design flaw: turn --max-requests up to a hundred thousand and
// the number of adopted endpoints does not move at all, so the extra budget sits there unused; turn
// the budget down to two thousand the other way and 800 endpoints will eat right through it.
//
// For the conversion base see the comment on requestsPerEndpoint below -- it was recalibrated once,
// the previous version overestimated it by more than twentyfold, and that directly collapsed
// archive coverage to 3.5%, so nothing was found.
const (
	// requestsPerEndpoint is how many requests one archive endpoint actually works out to.
	//
	// Four. This number was recalibrated once; the previous version was 14, an overestimate of more
	// than twentyfold, and the price was genuine missed findings -- the details are worth writing
	// down so it does not happen again.
	//
	// Where it went wrong: 14 was computed as "the total request count of one scan / the archive
	// quota at the time". That numerator holds crawling pages, fetching scripts and probing the
	// endpoints the crawler found itself -- every one of those costs was booked against the archive
	// endpoints. That is not a measurement, it is booking costs to the wrong account.
	//
	// The real marginal cost was measured like this (a research site, --max-pages 1 to hold the crawl
	// cost constant, varying only the archive quota):
	//
	//     quota  50 -> total requests  853
	//     quota 400 -> total requests 1056
	//     350 more endpoints adopted, 203 more requests spent -- 0.58 each.
	//
	// Why it is so much cheaper: when the parameters on an archive URL are registered as injection
	// points they are deduplicated by signature, and a large share of the extra adopted endpoints are
	// variants of a shape already seen, which produce no new probe.
	//
	// 4 rather than 0.58 was chosen: the first few dozen endpoints are brand new and their unit cost
	// is close to 5; and the archive density of different sites varies widely. Leave sevenfold
	// headroom, be conservative by preference.
	// At 4, the default budget of twenty thousand corresponds to three thousand two hundred endpoints
	// -- right around the 3000 the web UI used to carry as an empirical value, and that value found 8
	// Reflected findings on example.com. The previous version's 914 left only 2 on the same target.
	requestsPerEndpoint = 4

	// endpointShare is the proportion of the request budget the archive endpoints may take up,
	// written as a percentage.
	//
	// 64%. The rest is left for the crawl itself, DOM detection and browser verification.
	// This number was originally derived backwards: at the pre-improvement 16 requests per endpoint,
	// the default budget of 20000 comes out at exactly 800, which is the old hard-coded value -- so it
	// was calibrated well against the default budget, and the only problem was that it did not follow
	// the budget. Once path deduplication brought the per-endpoint cost down to 14, the same
	// proportion naturally gave 914, and the time saved turned directly into more endpoints scanned.
	endpointSharePercent = 64

	// Lower and upper bounds.
	//
	// The lower bound keeps the quota from dropping to a meaningless single digit on a small budget;
	// the upper bound keeps a huge budget from adopting tens of thousands of endpoints in one go,
	// which is already beyond the scale "one scan" ought to have.
	minPassiveEndpoints = 200
	// The upper bound was raised from 5000 to 20000.
	//
	// Five thousand was set against a budget of twenty thousand; once the budget goes up to sixty
	// thousand it becomes the first thing to bind -- the derived value 9600 gets cut back to 5000, so
	// the added budget is wasted.
	//
	// Twenty thousand has measured evidence behind it: example.com merges down to 20807 distinct
	// endpoints, which is to say this upper bound is enough to take in every archive endpoint of a
	// giant site. At the measured marginal cost of 0.58 requests per endpoint, twenty thousand
	// endpoints work out to about twelve thousand requests, which a budget of sixty thousand can
	// carry.
	maxPassiveEndpointsCap = 20000
)

// passiveEndpointBudget works out how many archive endpoints should be adopted, from the request
// budget.
//
// budget <= 0 means there is no budget limit, in which case the upper bound is used.
func passiveEndpointBudget(budget int) int {
	if budget <= 0 {
		return maxPassiveEndpointsCap
	}
	n := budget * endpointSharePercent / 100 / requestsPerEndpoint
	if n < minPassiveEndpoints {
		return minPassiveEndpoints
	}
	if n > maxPassiveEndpointsCap {
		return maxPassiveEndpointsCap
	}
	return n
}
