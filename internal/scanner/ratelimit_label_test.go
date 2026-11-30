package scanner

// A rate limited probe (HTTP 429, or a 503 carrying Retry-After) must not be recorded as
// "no reflection" / "protection holds" (RL1L).
//
// This file uses only interfaces that already exist in the baseline tree (Progress events,
// the old counters in Stats, Findings), so the very same file can also be dropped into
// base_v10a and run -- there, "fails before the change" is a run-time assertion failure
// (the verdict text is still "no reflection"), not a compile error.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
)

// rlLabelOf is the verdict text a rate limited probe should carry in the progress log.
const rlLabelOf = "inconclusive (rate limited)"

type rlHarness struct {
	sc      *Scanner
	srv     *httptest.Server
	hits    atomic.Int64
	mu      sync.Mutex
	results []string
}

func (h *rlHarness) Results() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.results...)
}

// newRLHarness starts a server (the n the handler receives is which request this is,
// counted from 1) and a scanner with the progress callback wired up.
func newRLHarness(t *testing.T, handler func(n int, w http.ResponseWriter, r *http.Request)) *rlHarness {
	t.Helper()
	h := &rlHarness{}
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler(int(h.hits.Add(1)), w, r)
	}))
	t.Cleanup(h.srv.Close)
	cfg := config.Default()
	cfg.Targets = []string{h.srv.URL + "/"}
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	cfg.Retries = 0
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	h.sc = New(cfg, httpx.New(cfg), nil)
	h.sc.Progress = func(ev Event) {
		h.mu.Lock()
		h.results = append(h.results, ev.Result)
		h.mu.Unlock()
	}
	return h
}

func (h *rlHarness) point(path, name string) *model.InjectionPoint {
	return &model.InjectionPoint{
		Base:     &model.Request{Method: "GET", URL: h.srv.URL + path, Params: map[string][]string{name: {"x"}}},
		Location: model.LocQuery, Name: name,
	}
}

func (h *rlHarness) recon(t *testing.T, pts ...*model.InjectionPoint) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	h.sc.ScanRecon(ctx, pts)
}

const rlPad = "padding padding padding padding padding padding padding padding padding padding "

// The various forms a rate limited response can take.
func rlResp429Long(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(429)
	fmt.Fprint(w, "<html><head><title>429 Too Many Requests</title></head><body>"+strings.Repeat(rlPad, 25)+"</body></html>")
}

func rlResp429Short(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(429)
	fmt.Fprint(w, "<html><body>Too Many Requests</body></html>")
}

func rlResp429JSON(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(429)
	fmt.Fprint(w, `{"error":"too many requests"}`)
}

func rlResp503RA(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	w.Header().Set("Retry-After", "30")
	w.WriteHeader(503)
	fmt.Fprint(w, "<html><head><title>503</title></head><body>"+strings.Repeat(rlPad, 25)+"</body></html>")
}

// A 429 error page that HTML-encodes the parameter and reflects it (for example
// "requests to /search?q=... are too frequent"): this used to be recorded as
// "reflected but encoded".
func rlResp429Escaped(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(429)
	q := strings.NewReplacer("<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;").Replace(r.URL.Query().Get("q"))
	fmt.Fprint(w, "<html><head><title>429</title></head><body>too many requests for "+q+strings.Repeat(rlPad, 25)+"</body></html>")
}

// A normal 200 page that does not reflect the parameter.
func rlResp200NoEcho(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	fmt.Fprint(w, "<html><head><title>ok</title></head><body>nothing here</body></html>")
}

// Probing against a rate limited response: the verdict is "inconclusive (rate limited)",
// not "no reflection" / "reflected but encoded"; exactly one request; no finding.
func TestRateLimitedProbeIsLabelledInconclusiveNotNoEcho(t *testing.T) {
	cases := []struct {
		name    string
		resp    func(http.ResponseWriter, *http.Request)
		blocked int64 // a short, title-less 429 is judged "blocked" at the same time, and the stop-loss counter still has to be fed
	}{
		{"429 large page with a title", rlResp429Long, 0},
		{"429 short and title-less (also blocked)", rlResp429Short, 1},
		{"429 JSON", rlResp429JSON, 1},
		{"503 + Retry-After", rlResp503RA, 0},
		{"429 error page encodes the parameter and reflects it", rlResp429Escaped, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newRLHarness(t, func(_ int, w http.ResponseWriter, r *http.Request) { c.resp(w, r) })
			h.recon(t, h.point("/search", "q"))
			got := h.Results()
			if len(got) != 1 || got[0] != rlLabelOf {
				t.Errorf("verdict = %q, should be %q", got, rlLabelOf)
			}
			if h.hits.Load() != 1 {
				t.Errorf("should be exactly one request (no retry, no resend), got %d", h.hits.Load())
			}
			if n := len(h.sc.Findings()); n != 0 {
				t.Errorf("a rate limited probe should produce no finding, got %d", n)
			}
			if h.sc.Stats.PointsProtect.Load() != 0 || h.sc.Stats.PointsPartial.Load() != 0 {
				t.Errorf("a rate limited probe should count neither as \"protection holds\" (%d) nor as \"not fully reflected\" (%d)", h.sc.Stats.PointsProtect.Load(), h.sc.Stats.PointsPartial.Load())
			}
			if got := h.sc.Stats.Blocked.Load(); got != c.blocked {
				t.Errorf("blocked count = %d, should be %d (identical to the baseline)", got, c.blocked)
			}
		})
	}
}

// control: pages of the same kind without rate limiting are still recorded as
// "no reflection" / "reflected but encoded", and are not mislabelled inconclusive.
func TestNonLimitedProbesKeepTheirOldLabels(t *testing.T) {
	long := strings.Repeat(rlPad, 25)
	cases := []struct {
		name string
		resp func(http.ResponseWriter, *http.Request)
		want string
	}{
		{"200 no reflection", rlResp200NoEcho, "no reflection"},
		{"200 with a Retry-After header still does not count as rate limiting", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", "30")
			rlResp200NoEcho(w, r)
		}, "no reflection"},
		{"503 without Retry-After is an ordinary failure", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(503)
			fmt.Fprint(w, "<html><head><title>503</title></head><body>"+long+"</body></html>")
		}, "no reflection"},
		{"404 no reflection", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(404)
			fmt.Fprint(w, "<html><head><title>nf</title></head><body>"+long+"</body></html>")
		}, "no reflection"},
		{"200 encodes then reflects", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			q := strings.NewReplacer("<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;", "`", "&#96;", "(", "&#40;", ")", "&#41;",
				"{", "&#123;", "}", "&#125;", "/", "&#47;", "\\", "&#92;", "=", "&#61;", ";", "&#59;", ":", "&#58;", "&", "&amp;",
				"$", "&#36;", "*", "&#42;", "+", "&#43;", "-", "&#45;", ",", "&#44;", " ", "&#32;").Replace(r.URL.Query().Get("q"))
			fmt.Fprint(w, "<html><head><title>ok</title></head><body><div>"+q+"</div></body></html>")
		}, "reflected but encoded"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newRLHarness(t, func(_ int, w http.ResponseWriter, r *http.Request) { c.resp(w, r) })
			h.recon(t, h.point("/search", "q"))
			got := h.Results()
			if len(got) != 1 || !strings.HasPrefix(got[0], c.want) {
				t.Errorf("verdict = %q, should start with %q", got, c.want)
			}
		})
	}
}

// A probe that would have become a finding still becomes one: the rate limit error page
// carries no reflection, and a rate limited response wedged in between does not change the
// result of the other requests.
func TestRateLimitDoesNotChangeFindings(t *testing.T) {
	vuln := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><head><title>v</title></head><body><div>"+r.URL.Query().Get("q")+"</div></body></html>")
	}
	// Pages whose index in the path is odd are rate limited, the even ones are normal (a
	// vulnerable point sends confirmation requests on top of the probe, so rate limiting by
	// request index would get muddled): the rate limited points have no verdict, the rest
	// are reported as before.
	h := newRLHarness(t, func(_ int, w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "1") || strings.HasSuffix(r.URL.Path, "3") || strings.HasSuffix(r.URL.Path, "5") {
			rlResp429Long(w, r)
			return
		}
		vuln(w, r)
	})
	var pts []*model.InjectionPoint
	for i := 0; i < 6; i++ {
		pts = append(pts, h.point(fmt.Sprintf("/v%d", i), "q"))
	}
	h.recon(t, pts...)
	res := h.Results()
	var inj, lim int
	for _, r := range res {
		switch {
		case strings.HasPrefix(r, "injectable"):
			inj++
		case r == rlLabelOf:
			lim++
		}
	}
	if inj != 3 || lim != 3 {
		t.Errorf("of the six points three are rate limited and three normal: should be 3 injectable + 3 inconclusive, got %d + %d (%q)", inj, lim, res)
	}
	if n := len(h.sc.Findings()); n != 3 {
		t.Errorf("finding count = %d, should be 3 (only the three that were not rate limited)", n)
	}

	// The 429 error page itself reflects the parameter verbatim (it would have produced a
	// finding before, too): it is still a finding and is not rewritten to inconclusive.
	h2 := newRLHarness(t, func(n int, w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(429)
		fmt.Fprint(w, "<html><head><title>429</title></head><body><div>"+r.URL.Query().Get("q")+"</div>"+strings.Repeat(rlPad, 25)+"</body></html>")
	})
	h2.recon(t, h2.point("/echo429", "q"))
	if got := h2.Results(); len(got) != 1 || !strings.HasPrefix(got[0], "injectable") {
		t.Errorf("a point that already established injectable on a rate limited page is still reported: %q", got)
	}
	if n := len(h2.sc.Findings()); n != 1 {
		t.Errorf("finding count = %d, should be 1", n)
	}
}

// Stop-loss unchanged: a short, title-less 429 is judged "blocked" at the same time, and
// after 25 of them in a row this host is given up on, with the same request count as the
// baseline; points after the give-up are "blocked by the WAF" (identical to the baseline),
// and points that received a rate limited response before the give-up are inconclusive.
func TestBlockGuardStillTripsOnShort429(t *testing.T) {
	h := newRLHarness(t, func(_ int, w http.ResponseWriter, r *http.Request) { rlResp429Short(w, r) })
	var pts []*model.InjectionPoint
	for i := 0; i < 60; i++ {
		pts = append(pts, h.point(fmt.Sprintf("/p%d", i), "q"))
	}
	h.recon(t, pts...)
	if got := h.hits.Load(); got != blockTripThreshold {
		t.Errorf("stop-loss should trip after %d blocks in a row, but %d requests were sent", blockTripThreshold, got)
	}
	var lim, blocked int
	for _, r := range h.Results() {
		switch r {
		case rlLabelOf:
			lim++
		case "blocked by the WAF":
			blocked++
		}
	}
	if lim != blockTripThreshold || blocked != 60-blockTripThreshold {
		t.Errorf("the first %d points received rate limited responses (inconclusive), the other %d were stopped by the stop-loss (blocked by the WAF); got %d / %d", blockTripThreshold, 60-blockTripThreshold, lim, blocked)
	}
	if len(h.sc.BlockedHosts()) != 1 {
		t.Errorf("a host that was given up on should be recorded: %v", h.sc.BlockedHosts())
	}
}
