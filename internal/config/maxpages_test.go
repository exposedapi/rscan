package config

import "testing"

// The page cap should not bind before the request budget does.
//
// Measured on a research site at depth 3: 89 pages used up 5491 requests, about 62 per page, and
// the vast majority of the requests go on injection point reconnaissance. At that ratio a budget of
// twenty thousand runs out at around three hundred and twenty pages.
// A site with sparse pages needs only 25 requests per page and stretches to seven hundred-odd pages.
//
// So the page cap must sit above the upper edge of "the largest number of pages the budget can
// support", otherwise on a sparse site it truncates first, and the user who raises --max-requests
// sees no change at all.
func TestMaxPagesDoesNotBindBeforeRequestBudget(t *testing.T) {
	const sparseRequestsPerPage = 25 // the measured lower edge: the sparser the pages, the more pages the budget stretches to
	cfg := Default()
	reachable := cfg.MaxRequests / sparseRequestsPerPage
	if cfg.MaxPages < reachable {
		t.Errorf("the page cap %d is below the %d pages the budget stretches to (budget %d / %d requests per page): "+
			"this makes raising --max-requests useless",
			cfg.MaxPages, reachable, cfg.MaxRequests, sparseRequestsPerPage)
	}
}

// But it must not be so high that there is no floor either. The reason the page cap exists is to
// block the bottomless pit of paging through a calendar, and taking it away is the same as tearing
// out that safeguard.
func TestMaxPagesStillHasACeiling(t *testing.T) {
	cfg := Default()
	if cfg.MaxPages <= 0 {
		t.Fatalf("the page cap became %d, the same as having no cap at all", cfg.MaxPages)
	}
	if cfg.MaxPages > 100000 {
		t.Errorf("the page cap %d is so large that it loses its point as a runaway guard", cfg.MaxPages)
	}
}

// It should only be relaxed, never tightened. This one is the line against a negative optimisation:
// the day someone tunes it back below 500, the problem it set out to solve is back again.
func TestMaxPagesNeverTighterThanBefore(t *testing.T) {
	const previousDefault = 500
	if Default().MaxPages < previousDefault {
		t.Errorf("the page cap %d is below the %d from before the change -- this is a negative optimisation",
			Default().MaxPages, previousDefault)
	}
}

// The constant and the actual default value must be identical, so that changing one place does not leave the other forgotten.
func TestDefaultUsesTheNamedConstant(t *testing.T) {
	if Default().MaxPages != DefaultMaxPages {
		t.Errorf("Default().MaxPages = %d, the constant is %d, the two places disagree",
			Default().MaxPages, DefaultMaxPages)
	}
}

// The request budget should only be relaxed, never tightened. The line against a negative optimisation.
func TestRequestBudgetNeverTighterThanBefore(t *testing.T) {
	const previousDefault = 20000
	if Default().MaxRequests < previousDefault {
		t.Errorf("the request budget %d is below the %d from before the change -- this is a negative optimisation",
			Default().MaxRequests, previousDefault)
	}
	if Default().MaxRequests != DefaultMaxRequests {
		t.Errorf("Default().MaxRequests = %d, the constant is %d, the two places disagree",
			Default().MaxRequests, DefaultMaxRequests)
	}
}

// The budget must be enough to run the largest measured scan to the end.
//
// Measured on example.com: 1502 pages + per-parameter reconnaissance of 20584 injection points +
// DOM detection of 8522 pages. A budget of twenty thousand ran out as soon as the reconnaissance
// had finished, and the DOM round did not send a single request -- the DOM conclusion in the report
// was empty, not "no problem".
func TestBudgetCoversMeasuredLargestScan(t *testing.T) {
	const (
		measuredPages  = 1502  // crawl
		measuredPoints = 20584 // per-parameter reconnaissance
		measuredDOM    = 8522  // DOM detection
	)
	need := measuredPages + measuredPoints + measuredDOM
	if Default().MaxRequests < need {
		t.Errorf("the budget %d is not enough to run the largest measured scan to the end (about %d needed: "+
			"crawl %d + reconnaissance %d + DOM %d)",
			Default().MaxRequests, need, measuredPages, measuredPoints, measuredDOM)
	}
}
