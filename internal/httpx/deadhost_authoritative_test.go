package httpx

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
)

// "The scan target's own host" (the starting target + the seeds) never enters the memory for "the
// domain does not exist". This group of tests guards its boundaries: only hosts that are in scope
// are registered, the count has a hard cap, and more can still be appended after New (hosts the
// wildcard scan found alive).

// MarkAuthoritative registers only addresses that are in scope: a request that is out of scope is
// refused before the transport layer, so registering it is pointless and wastes a slot.
func TestMarkAuthoritativeKeepsOnlyInScopeHosts(t *testing.T) {
	c, _ := newScriptedClient(t, nil, nil) // authorises *.example.test and the target itself
	c.MarkAuthoritative(
		"http://a.example.test/x?y=1",
		"https://B.Example.Test:8443/z", // case and port do not affect the hostname
		"http://evil.other.com/y",       // out of scope
		"ftp://c.example.test/",         // not http/https
		"::not a url::",                 // cannot be parsed
		"",
	)
	for _, h := range []string{"a.example.test", "b.example.test"} {
		if !c.authoritative.has(h) {
			t.Errorf("the seed host %s is in scope and should be registered", h)
		}
	}
	for _, h := range []string{"evil.other.com", "c.example.test", ""} {
		if c.authoritative.has(h) {
			t.Errorf("%q should not be registered", h)
		}
	}
	// The starting target itself, registered at New, is there too
	if !c.authoritative.has("target.example.test") {
		t.Error("the starting target's host should be registered at New")
	}
	if n := c.authoritative.size(); n != 3 {
		t.Errorf("should register exactly target + 2 seed hosts = 3, got %d", n)
	}
}

// The seeds at New are likewise registered only when they are in scope, and with a hard cap: a
// million seed URLs used to waste 53 MiB.
func TestNewBoundsAuthoritativeSetAndSkipsOutOfScopeSeeds(t *testing.T) {
	seeds := make([]string, 0, 3*maxAuthoritativeHosts+100)
	for i := 0; i < 3*maxAuthoritativeHosts; i++ {
		seeds = append(seeds, fmt.Sprintf("http://h%d.example.test/p", i))
	}
	for i := 0; i < 100; i++ {
		seeds = append(seeds, fmt.Sprintf("http://out%d.other.com/p", i)) // out of scope, placed at the end
	}
	c := newTestClient(t, "http://target.example.test/", func(cfg *config.Config) {
		cfg.AllowHosts = []string{"*.example.test"}
		cfg.SeedURLs = seeds
	})

	if n := c.authoritative.size(); n != maxAuthoritativeHosts {
		t.Fatalf("the registered count should be capped at %d, got %d", maxAuthoritativeHosts, n)
	}
	if !c.authoritative.full.Load() {
		t.Error("once it is full it should be marked full")
	}
	if c.authoritative.has("out0.other.com") {
		t.Error("a host that is out of scope should not be registered")
	}
	// The starting target is registered first and is not squeezed out by a glut of seeds
	if !c.authoritative.has("target.example.test") {
		t.Error("the starting target should always be protected")
	}
	// Appending more after it is full: no error, no growth
	c.MarkAuthoritative("http://late.example.test/")
	if c.authoritative.has("late.example.test") || c.authoritative.size() != maxAuthoritativeHosts {
		t.Error("a host appended after it is full is simply unprotected, the set does not grow any more")
	}
	// Once it is full there is no need to parse the remaining seeds (the seed table may hold hundreds
	// of thousands): there should not be a single allocation
	late := []string{"http://late1.example.test/", "http://late2.example.test/", "http://late3.example.test/"}
	if allocs := testing.AllocsPerRun(20, func() { c.MarkAuthoritative(late...) }); allocs != 0 {
		t.Errorf("once the set is full MarkAuthoritative should return outright and parse no more URLs, got %v allocations per run", allocs)
	}
}

// A seed host beyond the cap does not get the "never registered" protection, but it is no worse
// than BEFORE either: the probe still picks a host back up once it recovers from a false NXDOMAIN.
func TestSeedHostBeyondTheCapStillRecoversByProbe(t *testing.T) {
	const host = "extra.example.test"
	c, rt := newScriptedClient(t, func(h string, n int) error {
		if h == host && n <= 3 {
			return nxdomain(h)
		}
		return nil
	}, nil)
	for i := 0; i < maxAuthoritativeHosts; i++ {
		c.authoritative.add(fmt.Sprintf("fill%d.example.test", i))
	}
	c.MarkAuthoritative("http://" + host + "/") // full: it does not get registered, and there is no error
	if c.authoritative.has(host) {
		t.Fatal("test precondition not met: the set should already be full and this host unprotected")
	}

	ok, fail := doLoop(c, host, 200)
	if ok < 199 || fail > 1 || rt.totalCalls() > 202 {
		t.Errorf("an unprotected seed host should match BEFORE too (ok=199 fail=1, 202 attempts in all), got ok=%d fail=%d rtCalls=%d", ok, fail, rt.totalCalls())
	}
}

// Concurrent appends and concurrent requests do not interfere with each other (the appends happen
// during scan startup, but the method itself must be concurrency-safe).
func TestMarkAuthoritativeIsConcurrencySafe(t *testing.T) {
	c, _ := newScriptedClient(t, nil, nil)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 2*maxAuthoritativeHosts/8; i++ {
				c.MarkAuthoritative(fmt.Sprintf("http://g%d-%d.example.test/", g, i))
				_ = c.authoritative.has("target.example.test")
			}
		}()
	}
	wg.Wait()
	if n := c.authoritative.size(); n != maxAuthoritativeHosts {
		t.Errorf("after concurrently appending %d different hosts it should be capped at exactly %d, got %d", 2*maxAuthoritativeHosts, maxAuthoritativeHosts, n)
	}
}

// hostSet capacity: the zero value defaults to maxAnsweredHosts; with limit set it is capped at
// limit, and once it is full it registers nothing more and does not error.
func TestHostSetCapacity(t *testing.T) {
	var def hostSet
	if def.capacity() != maxAnsweredHosts {
		t.Errorf("the zero value capacity should be %d, got %d", maxAnsweredHosts, def.capacity())
	}
	small := hostSet{limit: 3}
	for i := 0; i < 5; i++ {
		small.add(fmt.Sprintf("h%d.example.test", i))
	}
	if small.size() != 3 || !small.full.Load() {
		t.Errorf("limit=3 should be capped at 3 and marked full: size=%d full=%v", small.size(), small.full.Load())
	}
	if !small.has("h0.example.test") || small.has("h4.example.test") {
		t.Error("what was registered before it filled up is kept, what came after is not registered")
	}
	if !small.add("h1.example.test") {
		t.Error("registering an entry that is already there should return true")
	}
}

// Once the authoritative set is full (more than maxAuthoritativeHosts hosts) it can no longer tell
// "who is a scan target": from then on no dead domain is registered at all and it falls back to the
// behaviour from before the change (every request pays the full three attempts as usual and nothing
// is recorded), consistent with how a full answered set is handled.
// In --url-file mode every host is a target, so if the hosts beyond 4096, the 4097th onwards, still
// got the "register the dead domain" treatment, the guarantee that "a target is never marked
// non-existent" would be lost -- and both BEFORE and V4 have that guarantee, so it must not be
// dropped just because the set was given a bound.
func TestFullAuthoritativeSetDisablesDeadMarking(t *testing.T) {
	const host = "gone.example.test"
	c, rt := newScriptedClient(t, func(h string, n int) error { return nxdomain(h) }, nil)
	clk := simulate(c)
	for i := 0; i < maxAuthoritativeHosts+5; i++ {
		c.authoritative.add(fmt.Sprintf("fill%d.example.test", i))
	}
	if !c.authoritative.full.Load() {
		t.Fatal("test precondition not met: the authoritative set should already be full")
	}

	for i := 0; i < 4; i++ {
		if _, err := c.Do(t.Context(), getReq("http://"+host+"/x")); err == nil || errors.Is(err, ErrHostUnresolvable) {
			t.Fatalf("request %d: once the set is full there should be no fast failure, got %v", i, err)
		}
		clk.Advance(deadHostGrace) // every confirmation spans more than the grace period: without the full-set protection the second one would mark it
	}
	if c.dead.size() != 0 {
		t.Error("once the authoritative set is full no dead domain should be registered")
	}
	if got := rt.count(host); got != 12 {
		t.Errorf("the 4 requests should each pay the full three attempts, 12 in all (the same as BEFORE), got %d", got)
	}
}

// The review's fixture: 4096 filler targets + a 4097th target, late-target (which has never
// answered), a 5-second clean-NXDOMAIN outage counted from first contact, and one worker goroutine
// draining 300 URLs in a closed loop. Neither BEFORE nor V4 marks a target non-existent, so only the
// few that fall inside the outage are lost (BEFORE: 292/300); once the set was given a bound the
// 4097th target was no longer protected, it was marked non-existent as soon as the grace period
// passed, and the whole queue was lost (ok close to 0).
// Once a full set disables the dead-domain memory entirely, it is item-for-item equal to BEFORE.
// (The review used a 2-second outage: BEFORE 297/300, 0/300 after the bound; 5 seconds is used here
// because the grace period alone already covers outages of up to 3 seconds, so to test "the set is
// full" on its own the outage has to outlast the grace period.)
func TestTargetBeyondTheAuthoritativeCapStaysLikeBeforeInAClosedLoop(t *testing.T) {
	const (
		host   = "late-target.example.test"
		n      = 300
		outage = 5 * time.Second
	)
	var clk *fakeClock
	var start time.Time
	c, _ := newScriptedClient(t, func(h string, k int) error {
		if h == host && clk.Now().Sub(start) < outage {
			return nxdomain(h)
		}
		return nil
	}, func(cfg *config.Config) {
		for i := 0; i < maxAuthoritativeHosts; i++ {
			cfg.Targets = append(cfg.Targets, fmt.Sprintf("http://fill%d.example.test/", i))
		}
		cfg.Targets = append(cfg.Targets, "http://"+host+"/") // the 4097th host (New also adds the default target.example.test)
	})
	clk = simulate(c)
	start = clk.Now()
	if !c.authoritative.full.Load() || c.authoritative.has(host) {
		t.Fatal("test precondition not met: the authoritative set should already be full and late-target not registered")
	}

	ok, markedAt := drainQueue(t, c, clk, start, host, n)
	wantOK, _ := beforeClosedLoop(outage, n)
	if ok != wantOK {
		t.Errorf("should be item-for-item equal to BEFORE (%d/%d), got %d/%d", wantOK, n, ok, n)
	}
	if markedAt >= 0 || c.dead.size() != 0 {
		t.Errorf("once the set is full a target should not be marked non-existent (it was marked at %v)", markedAt)
	}
}
