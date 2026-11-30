package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
)

// When the target blocks wholesale the losses must be cut, it cannot keep spinning against the
// firewall.
//
// This one guards a real failure: scanning franceinfo it was blocked more than six thousand
// seven hundred times, the scanner was hitting the wall the whole way, and in the end reported
// "no vulnerabilities found". It burned tens of minutes for nothing, and it may get the other
// side to tighten its policy.
func TestBlockGuardStopsProbingBlockedHost(t *testing.T) {
	var served atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served.Add(1)
		// simulate a WAF: always return a block page carrying a vendor signature
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `<html><head><title>Attention Required! | Cloudflare</title></head>`+
			`<body>Sorry, you have been blocked. Cloudflare Ray ID: 8a1b2c3d</body></html>`)
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.RateLimit = 0
	cfg.Retries = 0
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	sc := New(cfg, httpx.New(cfg), nil)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// feed in far more injection points than the threshold
	const total = 300
	for i := 0; i < total; i++ {
		p := &model.InjectionPoint{
			Base: &model.Request{Method: "GET", URL: fmt.Sprintf("%s/p%d", srv.URL, i),
				Params: map[string][]string{"q": {"x"}}},
			Location: model.LocQuery, Name: "q",
		}
		sc.probePoint(ctx, p)
	}

	got := served.Load()
	if got >= total {
		t.Fatalf("blocked %d times and still sending requests (%d sent in all, %d injection points), the stop-loss did not take effect",
			got, got, total)
	}
	// after the stop-loss it should come to a halt quickly, with a little slack for the race under concurrency
	if got > blockTripThreshold*3 {
		t.Errorf("the stop-loss came too late: %d requests were sent before it stopped, the threshold is %d", got, blockTripThreshold)
	}
	t.Logf("%d injection points, only %d requests were actually sent before the stop-loss", total, got)

	if len(sc.guard.downHosts()) == 0 {
		t.Error("the host given up on should be recorded, the report has to account for it")
	}
}

// An occasional block should not trip the stop-loss -- one normal response clears the
// consecutive count to zero.
func TestBlockGuardResetsOnSuccess(t *testing.T) {
	g := newBlockGuard()
	const u = "https://a.example.com/x"
	for i := 0; i < blockTripThreshold*3; i++ {
		if g.blocked(u) {
			t.Fatalf("attempt %d: there was a normal response in between all along, the stop-loss should not have tripped", i)
		}
		g.ok(u)
	}
	if g.isDown(u) {
		t.Error("an occasional block should not get the host given up on")
	}
}

// One host being blocked should not drag the other hosts down with it -- under a wildcard scan
// dozens of hosts share one scanner.
func TestBlockGuardIsPerHost(t *testing.T) {
	g := newBlockGuard()
	for i := 0; i < blockTripThreshold; i++ {
		g.blocked("https://blocked.example.com/x")
	}
	if !g.isDown("https://blocked.example.com/y") {
		t.Error("the blocked host should already be given up on")
	}
	if g.isDown("https://other.example.com/x") {
		t.Error("the other hosts should not be dragged down with it")
	}
}
