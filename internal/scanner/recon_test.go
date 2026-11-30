package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/testapp"
)

// countingApp wraps the practice target in a layer that counts how many requests carry an attack signature.
type countingApp struct {
	*testapp.App
	attacks atomic.Int64
}

// attackMarkers are the signatures that only a real attack payload shows.
// Not one of them should ever appear in a harmless probe.
var attackMarkers = []string{
	"alert(", "onerror=", "onload=", "onfocus=", "onmouseover=",
	"<script", "javascript:", "import(", "eval(",
}

func reconSetup(t *testing.T) (*Scanner, []*model.InjectionPoint, *countingApp) {
	t.Helper()
	app := &countingApp{App: testapp.New()}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.URL.RawQuery + " " + r.URL.Path
		if r.Method == "POST" {
			_ = r.ParseForm()
			raw += " " + r.PostForm.Encode()
		}
		low := strings.ToLower(decodeAll(raw))
		for _, m := range attackMarkers {
			if strings.Contains(low, m) {
				app.attacks.Add(1)
				break
			}
		}
		app.App.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.RateLimit = 0
	cfg.Concurrency = 6
	cfg.MaxDepth = 3
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)

	cli := httpx.New(cfg)
	cw := crawler.New(cfg, cli)
	if err := cw.Run(ctx); err != nil {
		t.Fatalf("crawl failed: %v", err)
	}
	sc := New(cfg, cli, nil)
	sc.ScanRecon(ctx, cw.Points())
	return sc, cw.Points(), app
}

func decodeAll(s string) string {
	r := strings.NewReplacer("%3C", "<", "%3E", ">", "%22", "\"", "%27", "'",
		"%28", "(", "%29", ")", "%3D", "=", "%3A", ":", "+", " ")
	return r.Replace(s)
}

// TestReconSendsNoAttackPayload is the fundamental constraint of this mode.
//
// The entire point of recon mode is not to expose an attack signature to the WAF.
// The moment any one request carries alert or onerror, the WAF can recognise it at once:
// at best this request is blocked, at worst the whole source IP gets a tightened policy,
// and afterwards not even reconnaissance is possible.
func TestReconSendsNoAttackPayload(t *testing.T) {
	_, _, app := reconSetup(t)
	if n := app.attacks.Load(); n != 0 {
		t.Fatalf("in recon mode %d requests carried an attack signature, it must be 0", n)
	}
}

// TestReconStillFindsInjectionPoints checks that every injection point is still found without sending a payload.
func TestReconStillFindsInjectionPoints(t *testing.T) {
	sc, _, _ := reconSetup(t)
	fs := sc.Findings()
	if len(fs) == 0 {
		t.Fatal("injection points should be reported")
	}

	for _, want := range testapp.Expected() {
		if want.Kind != "reflected" {
			continue
		}
		hit := false
		for _, f := range fs {
			if strings.Contains(f.URL, want.Path) && f.Param == want.Param {
				hit = true
			}
		}
		if !hit {
			t.Errorf("missed: %s parameter %s (%s)", want.Path, want.Param, want.Comment)
		}
	}
}

// TestReconNoFalsePositives checks that a page which encodes correctly is still not reported.
func TestReconNoFalsePositives(t *testing.T) {
	sc, _, _ := reconSetup(t)
	for _, safe := range testapp.SafePaths() {
		for _, f := range sc.Findings() {
			if strings.Contains(f.URL, safe) {
				t.Errorf("false positive: %s encodes correctly yet was reported, chars kept=%q", safe, f.Kept)
			}
		}
	}
}

// TestReconFindingsCarryHandoffInfo checks that every result carries the information a human needs to take over.
func TestReconFindingsCarryHandoffInfo(t *testing.T) {
	sc, _, _ := reconSetup(t)
	for _, f := range sc.Findings() {
		if f.Confidence != model.ConfInjectable {
			t.Errorf("in recon mode the confidence should be injectable, got %s", f.Confidence)
		}
		if f.Payload != "" {
			t.Errorf("recon mode should record no payload as sent, got %q", f.Payload)
		}
		if f.Kept == "" {
			t.Errorf("%s parameter %s is missing the chars kept information", f.URL, f.Param)
		}
		if len(f.Suggested) == 0 {
			t.Errorf("%s parameter %s is missing the suggested payloads", f.URL, f.Param)
		}
		if f.ProbeURL == "" {
			t.Errorf("%s parameter %s is missing the probe URL", f.URL, f.Param)
		}
		if f.Context == model.CtxUnknown {
			t.Errorf("%s parameter %s failed to identify the context", f.URL, f.Param)
		}
		// the suggested payloads are only text and should carry no random token, so a human can rewrite them directly
		for _, sg := range f.Suggested {
			if strings.Contains(sg, "alert(1)") || strings.Contains(sg, "base64,") {
				continue
			}
			t.Errorf("suggested payload has an abnormal format: %q", sg)
		}
	}
}

// TestReconProgressReportsEveryPoint checks that the progress callback covers every injection point.
func TestReconProgressReportsEveryPoint(t *testing.T) {
	sc, points, _ := reconSetup(t)
	_ = sc

	var got atomic.Int64
	sc2 := New(sc.cfg, sc.cli, nil)
	sc2.Progress = func(ev Event) {
		if ev.Total != len(points) {
			t.Errorf("the progress total should be %d, got %d", len(points), ev.Total)
		}
		if ev.URL == "" || ev.Result == "" {
			t.Errorf("the progress event is missing content: %+v", ev)
		}
		got.Add(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	sc2.ScanRecon(ctx, points)

	if int(got.Load()) != len(points) {
		t.Errorf("there should be one callback per injection point, want %d, got %d", len(points), got.Load())
	}
}

// TestContextRankPrefersExecutable checks that the context ranking puts the easiest to exploit first.
func TestContextRankPrefersExecutable(t *testing.T) {
	order := []model.Context{
		model.CtxScriptBlock, model.CtxScriptString, model.CtxHTMLText,
		model.CtxAttrDouble, model.CtxRCDATA, model.CtxURLAttr,
	}
	for i := 1; i < len(order); i++ {
		if contextRank(order[i-1]) >= contextRank(order[i]) {
			t.Errorf("%s should be easier to exploit than %s", order[i-1], order[i])
		}
	}
}

// TestOnFindingFiresOncePerResult checks that the live callback fires only once per result.
//
// Behind the callback is the live-write to a file. Firing several times makes the same
// result appear repeatedly in the file, and when checking afterwards there is no telling
// whether those are two different points or one point recorded twice.
func TestOnFindingFiresOncePerResult(t *testing.T) {
	sc, _, _ := reconSetup(t)
	total := len(sc.Findings())
	if total == 0 {
		t.Fatal("there should be results")
	}

	var fired atomic.Int64
	seen := map[string]bool{}
	var mu sync.Mutex

	sc2 := New(sc.cfg, sc.cli, nil)
	sc2.OnFinding = func(f *model.Finding, index int) {
		fired.Add(1)
		mu.Lock()
		defer mu.Unlock()
		if seen[f.FindingKey()] {
			t.Errorf("the same result was called back twice: %s", f.FindingKey())
		}
		seen[f.FindingKey()] = true
		if f.ID == "" {
			t.Error("by callback time the result should already have been assigned an ID")
		}
		if f.DetectedAt.IsZero() {
			t.Error("by callback time the result should already have been timestamped")
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, points, _ := reconSetup(t)
	sc2.ScanRecon(ctx, points)

	if int(fired.Load()) != len(sc2.Findings()) {
		t.Errorf("the callback count %d should equal the result count %d", fired.Load(), len(sc2.Findings()))
	}
}

// TestOnFindingCalledOutsideLock checks that the callback does not hold the scanner's lock.
//
// The live-write has to write a file and fsync it. If the callback ran inside the lock,
// every concurrent detection goroutine would queue up waiting for that disk write, and the
// scan would be dragged down by the live-write.
func TestOnFindingCalledOutsideLock(t *testing.T) {
	_, points, _ := reconSetup(t)

	cfg := config.Default()
	cfg.Targets = []string{"https://unused.example.com/"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	sc := New(cfg, nil, nil)

	done := make(chan bool, 1)
	sc.OnFinding = func(f *model.Finding, index int) {
		// access the scanner state again from inside the callback. If the lock were held, this would deadlock.
		_ = sc.Findings()
		done <- true
	}
	_ = points

	sc.record(&model.Finding{
		Kind: model.KindReflected, Method: "GET",
		URL: "https://unused.example.com/a", Param: "q",
		Location: model.LocQuery, Context: model.CtxHTMLText,
	})

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("accessing the scanner state from the callback deadlocked, which means the callback runs inside the lock")
	}
}
