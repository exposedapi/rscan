package web

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

// The parallel DOM switch: off by default; once ticked it is handed to the engine as it stands (not
// folded together with Sequential / NoBrowser); the record keeps it as it stands, so "scan again" can
// carry it along; old history files do not have this item, and it reads back as false.
func TestParallelDOMRequestWiring(t *testing.T) {
	_, opts, err := buildScanConfig(ScanRequest{Target: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if opts.ParallelDOM {
		t.Fatal("without the tick it must be the default flow")
	}

	for name, req := range map[string]ScanRequest{
		"ticked on its own":                    {Target: "example.com", ParallelDOM: true},
		"together with crawl first, then scan": {Target: "example.com", ParallelDOM: true, Sequential: true},
		"together with no headless browser":    {Target: "example.com", ParallelDOM: true, NoBrowser: true},
	} {
		cfg, o, err := buildScanConfig(req)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !o.ParallelDOM {
			t.Errorf("%s: should be handed to the engine as it stands", name)
		}
		if got := effectiveRequest(req, cfg, o); !got.ParallelDOM {
			t.Errorf("%s: the record should note this switch", name)
		}
	}

	// JSON round trip: the field name is parallelDom
	b, _ := json.Marshal(ScanRequest{Target: "a.com", ParallelDOM: true})
	if !strings.Contains(string(b), `"parallelDom":true`) {
		t.Fatalf("the field name is wrong: %s", b)
	}
	var back ScanRequest
	if err := json.Unmarshal(b, &back); err != nil || !back.ParallelDOM {
		t.Fatalf("the round trip failed: %v %+v", err, back)
	}

	// An old record: without this field
	old := `{"id":"x","target":"a.com","state":"done","started":"2026-09-22T19:04:00Z","findings":[],
	  "opts":{"target":"a.com","depth":3,"maxPages":5000,"maxRequests":60000,"rate":20,"concurrency":10,
	  "noBrowser":false,"sequential":false,"wildcard":false},"summary":{"requests":1,"pages":1}}`
	var s Scan
	if err := json.Unmarshal([]byte(old), &s); err != nil {
		t.Fatalf("the old record could not be read in: %v", err)
	}
	if s.Opts.ParallelDOM {
		t.Fatal("read back from an old record it should be false")
	}
}

// The UI: the switch is registered in FLAG_KEYS, both its label and its tip are there, it is unticked
// by default, and DEFAULTS was not touched.
func TestParallelDOMUIWiring(t *testing.T) {
	appB, err := os.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appB)
	m := regexp.MustCompile(`const FLAG_KEYS = \[([^\]]*)\]`).FindStringSubmatch(app)
	if m == nil || !strings.Contains(m[1], "'parallelDom'") {
		t.Fatalf("FLAG_KEYS does not have parallelDom: %v", m)
	}
	if !regexp.MustCompile(`parallelDom:\s*'opt_pdom'`).MatchString(app) {
		t.Error("FLAG_LABEL does not have parallelDom")
	}
	if !regexp.MustCompile(`FLAG_TIP\s*=\s*\{[^}]*parallelDom:\s*'opt_pdom_tip'`).MatchString(app) {
		t.Error("FLAG_TIP does not have parallelDom")
	}
	if !strings.Contains(app, "FLAG_TIP[id]") {
		t.Error("chk() does not use FLAG_TIP to attach the tip")
	}
	// Unticked by default: without it in the draft it will not be checked, and nowhere in the code is it preset to true
	if regexp.MustCompile(`parallelDom\s*:\s*true`).MatchString(app) {
		t.Error("it should not be preset to ticked")
	}
	// Parallel DOM must not change any numeric default: the six items that decide the scale of the scan have to stay exactly as they are.
	//
	// The whole DEFAULTS literal is taken here deliberately and then checked key by key, rather than
	// matching the beginning of it with a single regex - a form that anchors only the prefix cannot
	// stop "appending a duplicate key at the end of the literal": in JS the one written later takes
	// effect, so `..., pagesPerHost: 200, maxPages: 300 }` can fool the prefix match and at the same
	// time cut the default page count down to 300. Every key is therefore required to appear
	// **exactly once** in the literal, with precisely its original value.
	{
		at := strings.Index(app, "const DEFAULTS =")
		if at < 0 {
			t.Fatal("DEFAULTS cannot be found")
		}
		end := strings.Index(app[at:], "};")
		if end < 0 {
			t.Fatal("the DEFAULTS literal has no end")
		}
		lit := app[at : at+end]
		for k, want := range map[string]string{
			"depth": "3", "maxPages": "5000", "maxRequests": "60000",
			"rate": "20", "concurrency": "10", "pagesPerHost": "200",
		} {
			hits := regexp.MustCompile(`\b`+k+`\s*:\s*(\d+)`).FindAllStringSubmatch(lit, -1)
			if len(hits) != 1 {
				t.Errorf("%s appears %d times in DEFAULTS, it must be exactly once (a duplicate key silently lets the one written later take effect)", k, len(hits))
				continue
			}
			if hits[0][1] != want {
				t.Errorf("DEFAULTS.%s = %s, it should not have been touched (original value %s)", k, hits[0][1], want)
			}
		}
	}

	dictB, err := os.ReadFile("ui/i18n.js")
	if err != nil {
		t.Fatal(err)
	}
	dict := string(dictB)
	enAt := strings.Index(dict, "  en: {")
	if enAt < 0 {
		t.Fatal("the en dictionary cannot be found")
	}
	en := dict[enAt:]
	for _, k := range []string{"opt_pdom", "opt_pdom_tip"} {
		re := regexp.MustCompile(`\b` + k + `\s*:`)
		if !re.MatchString(en) {
			t.Errorf("the dictionary has to have %s", k)
		}
	}
	// The tip has to spell out the cost, and the combination that makes it ignored
	if !strings.Contains(en, "Ignored together") {
		t.Error("the tip should explain that it is ignored when used together with sequential mode / no headless browser")
	}
	// No unconditional promise of "coverage unchanged / identical to the default" is allowed: the tests only proved "it aims to be identical", and pages that depend on browser state may differ
	// The separator is looked for by \n, so CRLF is flattened first: when the repository is checked out with core.autocrlf=true (the Windows default)
	// the original form gave j == -1 and d[i:i-1] panicked outright, taking the whole web package red with it - the hardest kind of false negative to track down.
	en = strings.ReplaceAll(en, "\r\n", "\n")
	tip := func(d, key string) string {
		i := strings.Index(d, key+":")
		if i < 0 {
			t.Fatalf("%s cannot be found in the dictionary", key)
		}
		j := strings.Index(d[i:], "',\n")
		if j < 0 {
			t.Fatalf("no terminating separator was found for the value of %s", key)
		}
		return d[i : i+j]
	}
	enTip := tip(en, "opt_pdom_tip")
	for _, bad := range []string{"unchanged", "identical coverage", "guaranteed coverage"} {
		if strings.Contains(enTip, bad) {
			t.Errorf("the tip should not contain the unconditional promise %q", bad)
		}
	}
	for _, must := range []string{"not guaranteed", "extra or missing", "a little slower", "completed after the crawl", "head start is small"} {
		if !strings.Contains(enTip, must) {
			t.Errorf("the tip should state honestly: %s", must)
		}
	}
}
