package web

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/engine"
	"github.com/r1s1226/rscan/internal/report"
)

// Pages per host used to be hard-coded in buildScanConfig (200); the UI can pass it now.
// The default must not have changed one bit: not passing it, passing 0 and passing a negative number
// all have to be the original 200 -- old clients and API callers should not be affected.
func TestPagesPerHostDefaultUnchanged(t *testing.T) {
	for name, req := range map[string]ScanRequest{
		"default":  {Target: "example.com"},
		"zero":     {Target: "example.com", PagesPerHost: 0},
		"negative": {Target: "example.com", PagesPerHost: -5},
	} {
		_, opts, err := buildScanConfig(req)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if opts.PagesPerHost != 200 {
			t.Errorf("%s: Pages per host should stay at the default 200, got %d", name, opts.PagesPerHost)
		}
		if opts.MaxHosts != 40 {
			t.Errorf("%s: max hosts should stay at the default 40, got %d", name, opts.MaxHosts)
		}
	}
}

func TestPagesPerHostOverride(t *testing.T) {
	_, opts, err := buildScanConfig(ScanRequest{Target: "*.example.com", PagesPerHost: 800})
	if err != nil {
		t.Fatal(err)
	}
	if opts.PagesPerHost != 800 {
		t.Errorf("passing 800 should take effect, got %d", opts.PagesPerHost)
	}
	if opts.MaxHosts != 40 {
		t.Errorf("max hosts is not exposed yet and should stay 40, got %d", opts.MaxHosts)
	}
}

// The record notes the values the engine actually adopted, not the request verbatim.
//
// When the UI sends 0 or a negative number the engine quietly puts the default back; if the record
// copied the request verbatim, the history would say "concurrency -3" while what actually ran was
// 10, and afterwards there would be no way to reconstruct how this scan was configured.
func TestEffectiveRequestRecordsWhatEngineUsed(t *testing.T) {
	req := ScanRequest{
		Target: "example.com", Depth: -1, MaxPages: 0, MaxRequests: -9,
		Rate: -2, Concurrency: 0, PagesPerHost: 0, Cookie: "a=b", Wildcard: true,
	}
	cfg, opts, err := buildScanConfig(req)
	if err != nil {
		t.Fatal(err)
	}
	got := effectiveRequest(req, cfg, opts)

	def := config.Default()
	if got.Depth != def.MaxDepth || got.MaxPages != def.MaxPages ||
		got.MaxRequests != def.MaxRequests || got.Concurrency != def.Concurrency ||
		got.Rate != def.RateLimit || got.PagesPerHost != 200 {
		t.Errorf("an invalid input should be recorded as the default the engine actually used, got %+v", got)
	}
	// Fields that are not "numeric parameters" are kept as they are.
	if got.Target != "example.com" || got.Cookie != "a=b" || !got.Wildcard {
		t.Errorf("target, cookie and the switches should not be changed: %+v", got)
	}

	// A valid input is recorded as it is.
	ok := ScanRequest{Target: "example.com", Depth: 7, MaxPages: 20000, MaxRequests: 180000,
		Rate: 12.5, Concurrency: 6, PagesPerHost: 800}
	cfg2, opts2, _ := buildScanConfig(ok)
	if g := effectiveRequest(ok, cfg2, opts2); g != ok {
		t.Errorf("a valid input should be recorded as it is:\nwant %+v\ngot  %+v", ok, g)
	}
}

// An old history file has no pagesPerHost / capHits; loading it must not error, and they must be
// zero values.
func TestOldHistoryStillLoads(t *testing.T) {
	old := `{"id":"x","target":"a.com","state":"done","started":"2026-09-22T19:04:00Z",
	  "findings":[],"opts":{"target":"a.com","depth":3,"maxPages":5000,"maxRequests":60000,
	  "rate":20,"concurrency":10,"cookie":"","noBrowser":false,"noPassive":false,
	  "noPath":false,"noCombo":false,"sequential":false,"wildcard":true},
	  "summary":{"requests":10,"pages":2,"endpoints":1,"injection_points":1,
	  "reflected_points":0,"protected_points":0,"payloads_sent":0,"browser_checks":0,
	  "blocked_requests":0,"by_severity":{},"by_kind":{},"by_confidence":{}}}`
	var s Scan
	if err := json.Unmarshal([]byte(old), &s); err != nil {
		t.Fatalf("old record would not load: %v", err)
	}
	if s.Opts.PagesPerHost != 0 || len(s.CapHits) != 0 || s.Summary == nil || s.Summary.Coverage != nil {
		t.Errorf("a field an old record does not have should be the zero value: opts=%+v capHits=%v summary=%+v", s.Opts, s.CapHits, s.Summary)
	}
}

// scanSink has to satisfy engine.CapNotifier, or the cap-hit notification never arrives; the same
// kind is recorded only once.
func TestScanSinkCapHit(t *testing.T) {
	var sink any = &scanSink{s: &Scan{subs: map[chan Event]struct{}{}, maxKeep: 100}}
	n, ok := sink.(engine.CapNotifier)
	if !ok {
		t.Fatal("scanSink does not implement engine.CapNotifier, the UI will never receive a cap-hit notification")
	}
	k := sink.(*scanSink)

	n.CapHit(engine.CapPages)
	n.CapHit(engine.CapPages) // duplicate
	n.CapHit(engine.CapBudget)

	snap := k.s.Snapshot()
	if len(snap.CapHits) != 2 || snap.CapHits[0] != "pages" || snap.CapHits[1] != "budget" {
		t.Errorf("the cap-hit record should be deduplicated and keep its order, got %v", snap.CapHits)
	}
	// The snapshot is a copy: changing it should not affect the original record.
	snap.CapHits[0] = "x"
	if k.s.CapHits[0] != "pages" {
		t.Error("Snapshot's CapHits should be a copy")
	}
	// Every new cap hit pushes one cap event; a duplicate pushes none.
	caps := 0
	for _, ev := range k.s.Events() {
		if ev.Kind == "cap" {
			caps++
		}
	}
	if caps != 2 {
		t.Errorf("should push 2 cap events, got %d", caps)
	}
}

// The kind constants in the engine and the strings the UI (app.js) recognises have to be identical;
// change one and forget the other and the UI silently stops working.
func TestCapKindsMatchUI(t *testing.T) {
	b, err := os.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, kind := range []string{engine.CapPages, engine.CapHost, engine.CapBudget} {
		if !strings.Contains(src, "caps.has('"+kind+"')") {
			t.Errorf("app.js does not handle cap kind %q", kind)
		}
	}
}

// Every piece of copy used in the UI has to be in the dictionary: one missing and it is displayed as
// the raw key name.
func TestI18nKeysUsedByUIExist(t *testing.T) {
	appB, err := os.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	dictB, err := os.ReadFile("ui/i18n.js")
	if err != nil {
		t.Fatal(err)
	}
	dict := string(dictB)
	enAt := strings.Index(dict, "  en: {")
	if enAt < 0 {
		t.Fatal("cannot find the en dictionary in i18n.js")
	}
	en := dict[enAt:]

	keys := map[string]bool{}
	// t('key') / t('key', ...) called directly; ones built up like t('nav_' + x) are not in this list
	for _, m := range regexp.MustCompile(`\bt\('([a-z][a-z0-9_]*)'\s*[,)]`).FindAllStringSubmatch(string(appB), -1) {
		keys[m[1]] = true
	}
	// the keys registered in ADV_LABEL / FLAG_LABEL, called indirectly as t(ADV_LABEL[k])
	for _, m := range regexp.MustCompile(`:\s*'((?:f|opt)_[a-z0-9_]+)'`).FindAllStringSubmatch(string(appB), -1) {
		keys[m[1]] = true
	}
	if len(keys) < 30 {
		t.Fatalf("only %d keys were parsed out, the parsing rule has most likely stopped working", len(keys))
	}
	for k := range keys {
		re := regexp.MustCompile(`\b` + regexp.QuoteMeta(k) + `\s*:`)
		if !re.MatchString(en) {
			t.Errorf("the dictionary is missing %q", k)
		}
	}
}

// A target written as *.example.com is wildcard mode even without the "wildcard" box ticked; the
// record has to note the mode that took effect.
func TestEffectiveRequestRecordsWildcardMode(t *testing.T) {
	req := ScanRequest{Target: "*.example.com"} // no box ticked
	cfg, opts, err := buildScanConfig(req)
	if err != nil {
		t.Fatal(err)
	}
	if got := effectiveRequest(req, cfg, opts); !got.Wildcard {
		t.Error("a target starting with *. is a wildcard scan, but the record noted it as false")
	}
	plain := ScanRequest{Target: "example.com"}
	cfg2, opts2, _ := buildScanConfig(plain)
	if got := effectiveRequest(plain, cfg2, opts2); got.Wildcard {
		t.Error("a plain target should not be recorded as wildcard")
	}
}

// A record in the web version tells "genuinely not truncated" from an "old record" by whether there
// is a coverage item.
// The engine does not write it when nothing was truncated (the command-line JSON is unchanged), so
// an all-zero one is filled in when finishing up.
func TestFinishMarksCoverageTracked(t *testing.T) {
	newScan := func() *Scan {
		return &Scan{subs: map[chan Event]struct{}{}, maxKeep: 100}
	}

	s := newScan()
	res := &engine.Result{Report: report.Build(nil, time.Now(), nil, report.Summary{Pages: 3})}
	s.finish(res, nil, false)
	if s.Summary == nil || s.Summary.Coverage == nil {
		t.Fatal("a scan that was not truncated should carry an all-zero coverage after finishing up")
	}
	if s.Summary.Coverage.Any() {
		t.Errorf("the one filled in should be all zero: %+v", s.Summary.Coverage)
	}

	s2 := newScan()
	res2 := &engine.Result{Report: report.Build(nil, time.Now(), nil,
		report.Summary{Coverage: &report.Coverage{PagesCapped: 9}})}
	s2.finish(res2, nil, false)
	if s2.Summary.Coverage.PagesCapped != 9 {
		t.Errorf("the coverage the engine gave should not be overwritten: %+v", s2.Summary.Coverage)
	}
}

// Event broadcasting and a subscriber cancelling / a scan finishing up happen at the same time.
//
// emit used to unlock first and then send to the subscription channel, while cancelling and
// finishing up close that channel inside the lock -- once they collide it is a
// "send on closed channel", which is unrecoverable inside a goroutine and takes the whole service
// process (along with the other long scans) down with it. Under the old code this test panics
// within seconds.
func TestEmitAndUnsubscribeDoNotRace(t *testing.T) {
	s := &Scan{subs: map[chan Event]struct{}{}, maxKeep: 50}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					s.emit("log", "x", nil)
					s.emitRaw("crawl", json.RawMessage(`{}`))
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_, ch, cancel := s.Subscribe()
				go func() {
					for range ch {
					}
				}()
				cancel()
			}
		}
	}()
	time.Sleep(600 * time.Millisecond)
	close(stop)
	wg.Wait()
}
