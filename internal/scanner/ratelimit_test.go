package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/testapp"
)

// Counting: every injection point that is inconclusive because of rate limiting is
// recorded exactly once, per host; with no rate limiting everything is zero.
func TestInconclusiveCountersPerPoint(t *testing.T) {
	h := newRLHarness(t, func(_ int, w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/lim") {
			rlResp429Long(w, r)
			return
		}
		rlResp200NoEcho(w, r)
	})
	h.recon(t, h.point("/lim1", "q"), h.point("/lim2", "q"), h.point("/fine", "q"))
	if got := h.sc.Stats.ProbesInconclusive.Load(); got != 2 {
		t.Errorf("ProbesInconclusive = %d, should be 2", got)
	}
	if got := h.sc.Stats.AuxInconclusive.Load(); got != 0 {
		t.Errorf("AuxInconclusive = %d, should be 0", got)
	}
	probes, aux, hosts := h.sc.RateLimitStats()
	if probes != 2 || aux != 0 || len(hosts) != 1 || hosts[0].Host != "127.0.0.1" || hosts[0].Probes != 2 {
		t.Errorf("the per-host breakdown is wrong: %d %d %+v", probes, aux, hosts)
	}

	// control: no rate limiting at all.
	h2 := newRLHarness(t, func(_ int, w http.ResponseWriter, r *http.Request) { rlResp200NoEcho(w, r) })
	h2.recon(t, h2.point("/a", "q"), h2.point("/b", "q"))
	probes, aux, hosts = h2.sc.RateLimitStats()
	if probes != 0 || aux != 0 || len(hosts) != 0 {
		t.Errorf("with no rate limiting every counter should be empty: %d %d %+v", probes, aux, hosts)
	}
}

// The per-host counting is bounded: beyond 1024 hosts they are merged into the
// "the other hosts" bucket, and the total stays accurate.
func TestInconclusiveTallyBounded(t *testing.T) {
	s := &Scanner{}
	const n = 4000
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := g; i < n; i += 8 {
				s.noteInconclusive(fmt.Sprintf("http://H%d.Example.com/x", i)) // an upper-case hostname has to be folded to lower case
				s.noteAuxInconclusive(fmt.Sprintf("http://h%d.example.com/y", i))
			}
		}(g)
	}
	s.noteInconclusive("not a url \x7f") // ones with no extractable hostname are merged into the other-hosts bucket
	wg.Wait()
	probes, aux, hosts := s.RateLimitStats()
	if probes != n+1 || aux != n {
		t.Fatalf("the total must be accurate: %d %d", probes, aux)
	}
	if len(hosts) > maxRLHosts {
		t.Errorf("host entries %d exceed the cap %d", len(hosts), maxRLHosts)
	}
	var sp, sa int
	var overflow bool
	for _, h := range hosts {
		sp += h.Probes
		sa += h.Aux
		if h.Host == rlOverflowKey {
			overflow = true
		}
		if h.Host != strings.ToLower(h.Host) {
			t.Errorf("the hostname should be folded to lower case: %q", h.Host)
		}
	}
	if sp != n+1 || sa != n || !overflow {
		t.Errorf("the sum of the per-host entries should equal the total, and the other-hosts bucket should be there: %d %d %v", sp, sa, overflow)
	}
}

// The short-probe follow-up is rate limited: this point was never asked clearly, so it is
// "inconclusive", not "not fully reflected" (PointsPartial) or "protection holds".
// (In the baseline a point like this counts into PointsPartial; control: when the follow-up
// is not rate limited it is still "not fully reflected".)
func TestShortProbeFillRateLimited(t *testing.T) {
	run := func(limitFollowUps bool) (*rlHarness, reconResult) {
		// The full probe is truncated to 12 characters (only enough to ask out <), and the
		// short-probe follow-up after it is either rate limited or reflected as usual
		// (truncated the same way).
		h := newRLHarness(t, func(n int, w http.ResponseWriter, r *http.Request) {
			if n > 1 && limitFollowUps {
				rlResp429Long(w, r)
				return
			}
			q := r.URL.Query().Get("q")
			if len(q) > 12 {
				q = q[:12]
			}
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, "<html><head><title>t</title></head><body><div>%s</div></body></html>", q)
		})
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return h, h.sc.probePoint(ctx, h.point("/trunc", "q"))
	}

	h, res := run(true)
	if res.feasible || !res.rateLimited || describeRecon(res) != resultRateLimited {
		t.Errorf("a point whose follow-up was rate limited should be inconclusive: feasible=%v rateLimited=%v %q", res.feasible, res.rateLimited, describeRecon(res))
	}
	if h.sc.Stats.PointsPartial.Load() != 0 || h.sc.Stats.PointsProtect.Load() != 0 {
		t.Errorf("should count neither as \"not fully reflected\" (%d) nor as \"protection holds\" (%d)", h.sc.Stats.PointsPartial.Load(), h.sc.Stats.PointsProtect.Load())
	}
	if h.sc.Stats.ProbesInconclusive.Load() != 1 || h.hits.Load() < 2 {
		t.Errorf("ProbesInconclusive=%d hits=%d: should be recorded once, and the follow-up requests should still be sent", h.sc.Stats.ProbesInconclusive.Load(), h.hits.Load())
	}

	// control: with the follow-up not rate limited, the same point is still "not fully
	// reflected" and nothing is inconclusive.
	h2, res2 := run(false)
	if res2.rateLimited || !res2.partial || h2.sc.Stats.ProbesInconclusive.Load() != 0 || h2.sc.Stats.PointsPartial.Load() != 1 {
		t.Errorf("without rate limiting it should stay \"not fully reflected\": rateLimited=%v partial=%v inconclusive=%d partialStat=%d",
			res2.rateLimited, res2.partial, h2.sc.Stats.ProbesInconclusive.Load(), h2.sc.Stats.PointsPartial.Load())
	}
	// Both situations send the same number of requests (rate limiting does not change the request sequence).
	if h.hits.Load() != h2.hits.Load() {
		t.Errorf("the request counts should be identical: rate limited %d, control %d", h.hits.Load(), h2.hits.Load())
	}
}

// The sequence confirmation is rate limited: the point has already established injectable,
// so it is still a finding (baseline behaviour) and is not recorded as inconclusive; the
// request sequence is identical to the baseline.
func TestSeqConfirmRateLimitedKeepsFinding(t *testing.T) {
	app := testapp.New()
	var seqProbes int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "zzq") { // the lazy probe of the sequence confirmation
			mu.Lock()
			seqProbes++
			mu.Unlock()
			rlResp429Long(w, r)
			return
		}
		app.ServeHTTP(w, r)
	}))
	defer srv.Close()
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	sc := New(cfg, httpx.New(cfg), nil)
	var results, verbose []string
	sc.Progress = func(ev Event) { results = append(results, ev.Result) }
	sc.Verbose = func(f string, a ...any) { verbose = append(verbose, fmt.Sprintf(f, a...)) }
	p := &model.InjectionPoint{
		Base:     &model.Request{Method: "GET", URL: srv.URL + "/reflect/js", Params: map[string][]string{"q": {"x"}}},
		Location: model.LocQuery, Name: "q",
	}
	sc.ScanRecon(context.Background(), []*model.InjectionPoint{p})
	mu.Lock()
	n := seqProbes
	mu.Unlock()
	if n == 0 {
		t.Skip("this practice-target endpoint did not trigger the sequence confirmation this time, the fixture is dead")
	}
	if len(results) != 1 || !strings.HasPrefix(results[0], "injectable") {
		t.Errorf("when the sequence confirmation is rate limited the point is still injectable (identical to the baseline): %q", results)
	}
	if len(sc.Findings()) != 1 || sc.Stats.ProbesInconclusive.Load() != 0 {
		t.Errorf("the finding should be kept, and nothing recorded as inconclusive: findings=%d inconclusive=%d", len(sc.Findings()), sc.Stats.ProbesInconclusive.Load())
	}
	if len(verbose) != 1 || !strings.Contains(verbose[0], "[rate limited]") || !strings.Contains(verbose[0], "the verdict stands") {
		t.Errorf("when the sequence confirmation is rate limited the verbose log should mention it: %q", verbose)
	}
}

// Confirm mode (scanPoint): a rate limited probe is neither "protection holds" nor a
// finding, and is recorded as inconclusive; in the control, an encoding page is still
// "protection holds".
func TestScanPointRateLimited(t *testing.T) {
	h := newRLHarness(t, func(_ int, w http.ResponseWriter, r *http.Request) { rlResp429Escaped(w, r) })
	h.sc.Mode = ModeConfirm
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	h.sc.ScanReflected(ctx, []*model.InjectionPoint{h.point("/s", "q")})
	if h.sc.Stats.ProbesInconclusive.Load() != 1 || h.sc.Stats.PointsProtect.Load() != 0 {
		t.Errorf("a rate limited page: inconclusive=%d protect=%d, should be 1 and 0", h.sc.Stats.ProbesInconclusive.Load(), h.sc.Stats.PointsProtect.Load())
	}
	if h.hits.Load() != 1 {
		t.Errorf("request count = %d, should be 1", h.hits.Load())
	}

	// control: the same encoded reflection but with no rate limiting (200) -> protection holds, not inconclusive.
	h2 := newRLHarness(t, func(_ int, w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		q := strings.NewReplacer("<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;", "`", "&#96;").Replace(r.URL.Query().Get("q"))
		fmt.Fprint(w, "<html><head><title>t</title></head><body><div>"+q+"</div></body></html>")
	})
	h2.sc.Mode = ModeConfirm
	h2.sc.ScanReflected(ctx, []*model.InjectionPoint{h2.point("/s", "q")})
	if h2.sc.Stats.ProbesInconclusive.Load() != 0 {
		t.Errorf("nothing was rate limited, yet inconclusive was recorded")
	}

	// The probe got through but the payload was rate limited: no finding is found, and
	// inconclusive is recorded (the payload was never really tested).
	h3 := newRLHarness(t, func(n int, w http.ResponseWriter, r *http.Request) {
		if n > 1 {
			rlResp429Long(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><head><title>t</title></head><body><div>"+r.URL.Query().Get("q")+"</div></body></html>")
	})
	h3.sc.Mode = ModeConfirm
	h3.sc.ScanReflected(ctx, []*model.InjectionPoint{h3.point("/s", "q")})
	if len(h3.sc.Findings()) != 0 || h3.sc.Stats.ProbesInconclusive.Load() != 1 {
		t.Errorf("the payload was rate limited: findings=%d inconclusive=%d, should be 0 and 1", len(h3.sc.Findings()), h3.sc.Stats.ProbesInconclusive.Load())
	}
}

// Auxiliary probes (combo / param discovery / stored / blind) are rate limited: counted
// separately (the unit differs), with behaviour identical to the baseline.
func TestAuxProbesRateLimited(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	always := func(_ int, w http.ResponseWriter, r *http.Request) { rlResp429Long(w, r) }

	t.Run("combo location", func(t *testing.T) {
		h := newRLHarness(t, always)
		g := []*model.InjectionPoint{h.point("/c", "a"), h.point("/c", "b")}
		if h.sc.probeCombo(ctx, g) {
			t.Error("a rate limited page should not report a combinable injection point")
		}
		if h.sc.Stats.AuxInconclusive.Load() != 1 || h.sc.Stats.ProbesInconclusive.Load() != 0 || h.hits.Load() != 1 {
			t.Errorf("aux=%d probes=%d hits=%d", h.sc.Stats.AuxInconclusive.Load(), h.sc.Stats.ProbesInconclusive.Load(), h.hits.Load())
		}
	})

	t.Run("param discovery", func(t *testing.T) {
		h := newRLHarness(t, always)
		var cands []string
		for i := 0; i < paramBatchSize*2+1; i++ {
			cands = append(cands, fmt.Sprintf("name%c%c", 'a'+i%26, 'a'+i/26))
		}
		ep := &model.Request{Method: "GET", URL: h.srv.URL + "/e", Params: map[string][]string{}}
		if got := h.sc.discoverOne(ctx, ep, cands); len(got) != 0 {
			t.Errorf("a rate limited page should discover no parameter: %v", got)
		}
		if h.hits.Load() != 3 || h.sc.Stats.AuxInconclusive.Load() != 3 {
			t.Errorf("three batches of candidates = three requests, three inconclusive: hits=%d aux=%d", h.hits.Load(), h.sc.Stats.AuxInconclusive.Load())
		}
	})

	t.Run("stored planting and hunting", func(t *testing.T) {
		h := newRLHarness(t, always)
		post := &model.InjectionPoint{
			Base:     &model.Request{Method: "POST", URL: h.srv.URL + "/w", BodyKind: model.BodyForm, Params: map[string][]string{"text": {"x"}}},
			Location: model.LocForm, Name: "text",
		}
		seeds := h.sc.plantSeeds(ctx, []*model.InjectionPoint{post})
		if len(seeds) != 1 { // identical to the baseline: once the request is sent the seed counts as planted
			t.Errorf("the planting record should be identical to the baseline: %d", len(seeds))
		}
		if h.sc.Stats.AuxInconclusive.Load() != 1 {
			t.Errorf("a rate limited planting should be recorded once: %d", h.sc.Stats.AuxInconclusive.Load())
		}
		hits := h.sc.huntSeeds(ctx, seeds, []string{h.srv.URL + "/p1", h.srv.URL + "/p2"})
		if len(hits) != 0 || h.sc.Stats.AuxInconclusive.Load() != 3 {
			t.Errorf("hunting two rate limited pages should be recorded twice more: hits=%d aux=%d", len(hits), h.sc.Stats.AuxInconclusive.Load())
		}
	})

	t.Run("blind", func(t *testing.T) {
		h := newRLHarness(t, always)
		plants := h.sc.ScanBlind(ctx, []*model.InjectionPoint{h.point("/b", "q")}, "http://cb.example/")
		if len(plants) != 1 { // the planting table is identical to the baseline (once the request is sent it is recorded)
			t.Errorf("the planting table should be identical to the baseline: %d", len(plants))
		}
		if h.sc.Stats.AuxInconclusive.Load() != 1 {
			t.Errorf("a rate limited blind probe should be recorded once: %d", h.sc.Stats.AuxInconclusive.Load())
		}
		var res []string
		h.mu.Lock()
		res = append(res, h.results...)
		h.mu.Unlock()
		if len(res) != 1 || !strings.Contains(res[0], "target rate limited") {
			t.Errorf("the progress log should say so honestly: %q", res)
		}
	})
}

// Two hosts, one rate limiting and one normal: the per-host breakdown lists only the one
// that is rate limiting.
func TestInconclusiveIsPerHost(t *testing.T) {
	lim := newRLHarness(t, func(_ int, w http.ResponseWriter, r *http.Request) { rlResp429Long(w, r) })
	fine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { rlResp200NoEcho(w, r) }))
	defer fine.Close()
	cfg := config.Default()
	cfg.Targets = []string{lim.srv.URL + "/", fine.URL + "/"}
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	sc := New(cfg, httpx.New(cfg), nil)
	mk := func(base, path string) *model.InjectionPoint {
		return &model.InjectionPoint{Base: &model.Request{Method: "GET", URL: base + path, Params: map[string][]string{"q": {"x"}}}, Location: model.LocQuery, Name: "q"}
	}
	sc.ScanRecon(context.Background(), []*model.InjectionPoint{mk(lim.srv.URL, "/a"), mk(fine.URL, "/a"), mk(lim.srv.URL, "/b")})
	_, _, hosts := sc.RateLimitStats()
	if sc.Stats.ProbesInconclusive.Load() != 2 || len(hosts) != 1 || hosts[0].Probes != 2 {
		t.Errorf("only the rate limiting host should have an entry: %d %+v", sc.Stats.ProbesInconclusive.Load(), hosts)
	}
}
