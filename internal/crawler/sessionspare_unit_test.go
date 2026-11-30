package crawler

import (
	"fmt"
	"testing"
)

// Internal-state tests for the spare mechanism: the lifetime of the claim record (variants), its
// cap, and each of the gates.
// The behaviour-level tests (a real site, the requests the server saw) are in sessionspare_test.go.

// The lifetime of a claim record: deleted as soon as the fetch is done, so memory does not pile up
// along with the amount crawled.
// After one complete crawl (covering all three outcomes: a success, a failure, and a spare taking
// over) variants must be empty.
func TestVariantRecordsAreFreedOnceFetched(t *testing.T) {
	srv, _ := spareSite(t, []string{
		"/app/list;jsessionid=DEAD", "/app/list;jsessionid=VALID", // fails -> the spare takes over and succeeds
		"/p;jsessionid=AAAA", "/p;jsessionid=BBBB", // succeeds, the spare is discarded
		"/q;jsessionid=X1", // only one variant
	}, "404")
	c := rcCrawl(t, []string{srv.URL + "/"}, nil)
	c.mu.Lock()
	left := len(c.variants)
	c.mu.Unlock()
	if left != 0 {
		t.Errorf("%d claim records were still left after the crawl finished", left)
	}
}

// The state machine, walked through one step at a time: a claim -> a spare -> the claimant fails
// (the spare is handed the slot) -> the one it was handed to fails too (the slot is released).
func TestVariantSlotStateMachine(t *testing.T) {
	c := rcBare(t)
	const a = "http://a.example.com/list;jsessionid=AAAA"
	const b = "http://a.example.com/list;jsessionid=BBBB"
	const d = "http://a.example.com/list;jsessionid=CCCC"
	key := sessionKey(a)

	next := c.collect([]string{a, a, b, d}) // the same variant turning up twice should not use up the spare position; the third variant does not get in
	if len(next) != 1 || next[0] != a {
		t.Fatalf("URLs to fetch %v, want only %s", next, a)
	}
	if got := c.variants[key]; got.claimant != a || got.spare != b {
		t.Fatalf("claim record %+v, want claimant %s spare %s (the spare that arrived first is kept, a later one does not replace it)", got, a, b)
	}

	// the claimant fails: the slot is handed over to the spare, not released
	if sp := c.releaseSessionKey(a); sp != b {
		t.Fatalf("the spare %s should be returned once the claimant has failed, got %q", b, sp)
	}
	if !c.seenURL[key] {
		t.Error("the slot should not be released when it is handed over to the spare")
	}
	if !c.deadVariant[a] {
		t.Error("the failing variant should be recorded in deadVariant")
	}
	if got := c.variants[key]; got.claimant != b || got.spare != "" {
		t.Fatalf("the claim record after the hand-over is %+v, want claimant %s and no spare", got, b)
	}

	// the one it was handed to fails too: there is no spare left, the slot is released, the record is deleted
	if sp := c.releaseSessionKey(b); sp != "" {
		t.Fatalf("no URL should be returned any more when there is no spare, got %q", sp)
	}
	if c.seenURL[key] {
		t.Error("the slot should be released once the spare has failed too")
	}
	if _, ok := c.variants[key]; ok {
		t.Error("the claim record should be deleted once the slot has been released")
	}
	if !c.deadVariant[b] {
		t.Error("the spare's variant should be recorded in deadVariant too")
	}
	// a new variant arriving afterwards can get in
	if next := c.collect([]string{d}); len(next) != 1 || next[0] != d {
		t.Errorf("a new variant should be let through once the slot has been released, got %v", next)
	}
	// while a variant that has failed is no longer let through
	if next := c.collect([]string{a, b}); len(next) != 0 {
		t.Errorf("a variant that has failed should not be let through again, got %v", next)
	}
}

// Once the claimant's fetch has succeeded the record is taken away and the spare is discarded; the
// slot stays taken as before (of the other variants that arrive afterwards only the earlier
// arrival is let through).
func TestSettleDropsTheSpare(t *testing.T) {
	c := rcBare(t)
	const a = "http://a.example.com/list;jsessionid=AAAA"
	const b = "http://a.example.com/list;jsessionid=BBBB"
	key := sessionKey(a)
	c.collect([]string{a, b})
	c.settleSessionKey(a)
	if _, ok := c.variants[key]; ok {
		t.Error("the record should be deleted once the claimant has succeeded")
	}
	if !c.seenURL[key] {
		t.Error("the slot should still be taken once the claimant has succeeded")
	}
	// a variant that arrives late, with no record left: nothing happens
	if next := c.collect([]string{"http://a.example.com/list;jsessionid=CCCC"}); len(next) != 0 {
		t.Errorf("the slot is held by a claimant that succeeded, a new variant should not be let through: %v", next)
	}
	if len(c.variants) != 0 {
		t.Errorf("no record should turn up again after a success: %v", c.variants)
	}
	// a URL that is not the claimant settling does not touch anyone else's record
	c.collect([]string{"http://a.example.com/x;jsessionid=AAAA"})
	c.settleSessionKey("http://a.example.com/x;jsessionid=OTHER")
	if _, ok := c.variants[sessionKey("http://a.example.com/x;jsessionid=AAAA")]; !ok {
		t.Error("settling by a non-claimant should not delete the claimant's record")
	}
}

// The claim records have a hard cap: however many URLs with a token there are on one level,
// variants never goes beyond maxVariantSlots.
// A key beyond that has no spare slot, and the behaviour falls back to first come first served
// (let through as before, just with no spare).
func TestVariantSlotsAreBounded(t *testing.T) {
	c := rcBare(t)
	c.cfg.MaxPages = 1 << 20
	n := maxVariantSlots + 50
	var found []string
	for i := 0; i < n; i++ {
		found = append(found, fmt.Sprintf("http://a.example.com/page-%s%s;jsessionid=T%d", rcAlpha(i%676), rcAlpha(i/676), i))
	}
	next := c.collect(found)
	if len(next) != n {
		t.Fatalf("%d let through, want %d: the cap may limit the spares only, never what is let through", len(next), n)
	}
	if len(c.variants) != maxVariantSlots {
		t.Errorf("%d claim records, cap %d", len(c.variants), maxVariantSlots)
	}
	// a key that was not recorded: the second variant is blocked as before, and no record springs up out of nowhere
	last := found[n-1]
	c.collect([]string{last + "x"})
	if len(c.variants) != maxVariantSlots {
		t.Errorf("no record should grow once it is full: %d", len(c.variants))
	}
	// a claimant that was not recorded fails: the slot is released as it was before, and no spare is returned
	if sp := c.releaseSessionKey(last); sp != "" {
		t.Errorf("a claimant with no record should have no spare: %q", sp)
	}
	if c.seenURL[sessionKey(last)] {
		t.Error("the slot should still be released once a claimant with no record has failed (the behaviour before the change)")
	}
}

// A spare has to pass the scope and destructive gates just the same: a variant whose token carries
// a dangerous keyword is skipped in collect first and never gets as far as being a spare.
// The ban on destructive endpoints has not been loosened because of the spare.
func TestSpareDoesNotBypassTheDangerGate(t *testing.T) {
	c := rcBare(t)
	const a = "http://a.example.com/list;jsessionid=AAAA"
	const danger = "http://a.example.com/list;jsessionid=logout"
	const outside = "http://elsewhere.example.org/list;jsessionid=BBBB"
	if !c.cfg.IsDangerous(danger) {
		t.Fatal("precondition not met: the logout in the token should be taken for a destructive keyword")
	}
	c.collect([]string{a, danger, outside})
	if got := c.variants[sessionKey(a)]; got.spare != "" {
		t.Errorf("a destructive variant should not become the spare: %+v", got)
	}
	if len(c.variants) != 1 {
		t.Errorf("a URL outside the scope should have no claim record: %v", c.variants)
	}
}

// admitSeeds (the late seeds) parks a spare as well; and a variant that has failed is no longer
// let through as a seed either (before the change the same URL was fetched only once).
func TestAdmitSeedsParksASpareAndRefusesDeadVariants(t *testing.T) {
	c := rcBare(t)
	const a = "http://a.example.com/list;jsessionid=AAAA"
	const b = "http://a.example.com/list;jsessionid=BBBB"
	got := c.admitSeeds([]string{a, b})
	if len(got) != 1 || got[0] != a {
		t.Fatalf("admitSeeds %v, want only %s", got, a)
	}
	if sp := c.releaseSessionKey(a); sp != b {
		t.Fatalf("the slot should be handed over to the spare %s once the seed claimant has failed, got %q", b, sp)
	}
	if sp := c.releaseSessionKey(b); sp != "" {
		t.Fatalf("there should be no spare left once the spare has failed too: %q", sp)
	}
	if again := c.admitSeeds([]string{a, b}); len(again) != 0 {
		t.Errorf("a variant that has failed should not be let through as a seed again: %v", again)
	}
	if again := c.admitSeeds([]string{"http://a.example.com/list;jsessionid=CCCC"}); len(again) != 1 {
		t.Errorf("a new variant should be let through: %v", again)
	}
}

// When the slot belongs to another variant, the failure of a URL that is not the claimant touches
// neither its slot nor its record (a backstop: in the normal flow only one claimant per key is
// being fetched at any one moment, so this is never reached).
func TestReleaseByANonClaimantLeavesTheSlotAlone(t *testing.T) {
	c := rcBare(t)
	const a = "http://a.example.com/list;jsessionid=AAAA"
	const b = "http://a.example.com/list;jsessionid=BBBB"
	const x = "http://a.example.com/list;jsessionid=XXXX"
	key := sessionKey(a)
	c.collect([]string{a, b})
	if sp := c.releaseSessionKey(x); sp != "" {
		t.Errorf("a non-claimant failure should not hand the slot over to the spare: %q", sp)
	}
	if !c.seenURL[key] {
		t.Error("a non-claimant failure should not release the slot someone else is holding")
	}
	if got := c.variants[key]; got.claimant != a || got.spare != b {
		t.Errorf("a non-claimant failure should not touch the claim record: %+v", got)
	}
}

// When the claimant's fetch succeeds the spare is discarded and not fetched: a success is not a
// failure, and the spare must not be fetched along with it in passing (that would be the
// amplification of fetching every variant once).
// This looks straight at the state: once the success has been settled, there is no spare left to
// hand the slot to even if somebody comes along to "release" it again.
func TestSuccessfulClaimantHasNoSpareToPromote(t *testing.T) {
	c := rcBare(t)
	const a = "http://a.example.com/list;jsessionid=AAAA"
	const b = "http://a.example.com/list;jsessionid=BBBB"
	c.collect([]string{a, b})
	c.settleSessionKey(a)
	if sp := c.releaseSessionKey(a); sp != "" {
		t.Errorf("the claimant has already settled successfully, there should be no spare left to hand the slot to: %q", sp)
	}
}
