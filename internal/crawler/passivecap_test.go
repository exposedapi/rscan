package crawler

import "testing"

// How much the archive quota throws away has to be recorded.
//
// This cap is the single biggest coverage loss seen in real measurements: one
// research site merged out 2159 distinct endpoints, and a quota of 800 kept only
// a third of them. And it is unlike the page-count and depth caps -- a dropped
// endpoint does not even get an injection point registered, so that part of the
// asset never entered the field of view at all.
// Without recording it there is no way to give an honest account at the end, and
// "no vulnerabilities found" gets taken to mean "this site is clean".
func TestPassiveCapIsRecorded(t *testing.T) {
	c := gateCrawler(t)
	c.MaxPassiveEndpoints = 10

	var raw []string
	for i := 0; i < 40; i++ {
		raw = append(raw, fmtURL("p", i, "q"))
	}
	_, st := c.AbsorbPassive(raw)

	dropped, limit := c.PassiveCapped()
	if limit != 10 {
		t.Errorf("the recorded quota should be 10, got %d", limit)
	}
	if dropped <= 0 {
		t.Fatalf("%d endpoints merged out, quota 10, the number dropped should be recorded, got %d", st.Distinct, dropped)
	}
	if got := st.Endpoints + dropped; got != st.Distinct {
		t.Errorf("adopted %d + dropped %d should equal the %d merged out, got %d",
			st.Endpoints, dropped, st.Distinct, got)
	}
}

// When nothing was truncated, no drop should be recorded.
//
// Falsely reporting truncation means every scan ends with a "you only scanned
// part of it" line hanging off it; before long the user stops reading it, and
// the one time it really was truncated gets skipped over too.
func TestNoPassiveCapWhenUnderLimit(t *testing.T) {
	c := gateCrawler(t)
	c.MaxPassiveEndpoints = 100

	var raw []string
	for i := 0; i < 5; i++ {
		raw = append(raw, fmtURL("p", i, "q"))
	}
	c.AbsorbPassive(raw)

	if dropped, _ := c.PassiveCapped(); dropped != 0 {
		t.Errorf("nothing should be recorded as dropped when the quota was not exceeded, got %d", dropped)
	}
}
