package crawler

import "testing"

// The quota has to follow the request budget.
//
// It used to be a hard-coded 800, and the reason written beside it said
// "keeps a huge site from eating the whole budget" -- a gate guarding the budget
// that never looks at the budget itself. The consequence is wrong at both ends:
// raise the budget to one hundred thousand and the number of adopted endpoints
// does not grow at all, so the extra budget sits there unused;
// squeeze the budget down to two thousand and 800 endpoints eat right through it
// all the same.
func TestEndpointBudgetScalesWithRequests(t *testing.T) {
	small := passiveEndpointBudget(2000)
	normal := passiveEndpointBudget(20000)
	large := passiveEndpointBudget(100000)

	if !(small < normal && normal < large) {
		t.Errorf("the quota should grow monotonically with the budget, got %d / %d / %d", small, normal, large)
	}
	// Under the default budget it has to reach around three thousand.
	//
	// This lower bound was bought with one missed finding, so the whole story is
	// worth writing down here.
	//
	// This assertion used to read "normal must not exceed 1200", on the grounds
	// that "any higher and the budget gets eaten through". That reasoning rested
	// on requestsPerEndpoint=14, a wrong cost baseline, so this test not only
	// failed to guard against the problem, it welded the problem in place --
	// anyone wanting to put the quota back to a normal value would be stopped by
	// it. A guard test that guards the wrong thing is worse than no test at all.
	//
	// The measured marginal cost is 0.58 requests per endpoint (one research site,
	// quota 50->400, total requests 853->1056), not 14. At the real cost, a budget
	// of twenty thousand supports a few thousand endpoints.
	//
	// The basis for the three-thousand lower bound is a result, not a derivation:
	// the web version used to hard-code 3000 and found 8 Reflected findings on
	// example.com; after switching to the 914 derived from 14, the same target was
	// left with only 2 -- and every one of the lost findings came from an endpoint
	// that exists only in the archives.
	if normal < 3000 {
		t.Errorf("under the default budget the quota is only %d, below the 3000 verified as effective -- "+
			"endpoints that exist only in the archives' historical record get squeezed out, and that is exactly where the yield is", normal)
	}
}

// The number of requests the quota converts into must not exceed a quarter of
// the budget.
//
// This is the safety boundary of the whole business: if the reconnaissance stage
// eats the budget up, not one of the later DOM checks and browser verifications
// can run -- that is what a real negative optimisation looks like.
func TestEndpointBudgetLeavesRoomForTheRest(t *testing.T) {
	for _, budget := range []int{2000, 5000, 20000, 50000} {
		n := passiveEndpointBudget(budget)
		cost := n * requestsPerEndpoint
		allowed := budget * endpointSharePercent / 100
		// except where the lower bound takes over: with too small a budget the quota is already down to the minimum, and going lower would be meaningless
		if n > minPassiveEndpoints && cost > allowed {
			t.Errorf("budget %d: quota %d converts to %d requests, over the allowed %d",
				budget, n, cost, allowed)
		}
	}
}

// The lower and upper bounds must take effect.
func TestEndpointBudgetBounds(t *testing.T) {
	if got := passiveEndpointBudget(1); got != minPassiveEndpoints {
		t.Errorf("a tiny budget should land on the lower bound %d, got %d", minPassiveEndpoints, got)
	}
	if got := passiveEndpointBudget(10000000); got != maxPassiveEndpointsCap {
		t.Errorf("a huge budget should land on the upper bound %d, got %d", maxPassiveEndpointsCap, got)
	}
	// with no budget limit, use the upper bound
	if got := passiveEndpointBudget(0); got != maxPassiveEndpointsCap {
		t.Errorf("a budget of 0 (unlimited) should use the upper bound, got %d", got)
	}
	if got := passiveEndpointBudget(-5); got != maxPassiveEndpointsCap {
		t.Errorf("a negative budget should be treated as unlimited, got %d", got)
	}
}

// An explicitly specified quota takes priority over the derived one.
//
// If the user set the number by hand, that is what should be obeyed --
// automatic derivation is the default behaviour, not a mandate.
func TestExplicitLimitWins(t *testing.T) {
	c := gateCrawler(t)
	c.MaxPassiveEndpoints = 7

	var raw []string
	for i := 0; i < 30; i++ {
		raw = append(raw, fmtURL("p", i, "q"))
	}
	_, st := c.AbsorbPassive(raw)
	if st.Endpoints != 7 {
		t.Errorf("the explicit quota 7 should be respected, got %d adopted", st.Endpoints)
	}
}
