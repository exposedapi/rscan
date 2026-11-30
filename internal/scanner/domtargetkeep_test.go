package scanner

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/crawler"
)

// The cap on how many parameter names each DOM target stores (a memory guardrail) and the first 12 names on a real script.

// Each target stores no more than 64 names, and that number is written out as a literal: comparing
// domTargetParamKeep against itself stays all green even after the constant is changed to 1<<30
// (a reviewer ran that mutation), and then the guardrail amounts to nothing.
//
// At 8.5k pages x 3k names, with every target holding its own copy of the site-wide names, the heap
// grows by 442MB -- that is exactly what the cap is set for.
func TestBuildDOMTargetsPerTargetNamesNeverExceed64(t *testing.T) {
	const pages, names = 300, 3000
	jsParams := map[string][]string{}
	var pageList []string
	for i := 0; i < pages; i++ {
		p := dnPage(i)
		pageList = append(pageList, p)
		jsParams[p] = []string{fmt.Sprintf("own_mined%03d", i)}
	}
	for j := 0; j < names; j++ { // the site-wide name pool holds 3000 entries
		jsParams[dnPage(0)] = append(jsParams[dnPage(0)], fmt.Sprintf("gname%04d", j))
	}

	targets := BuildDOMTargets(pageList, nil, jsParams, nil)
	if len(targets) != pages {
		t.Fatalf("should have %d targets, got %d", pages, len(targets))
	}
	widest := 0
	for _, tg := range targets {
		if len(tg.Params) > 64 {
			t.Fatalf("%s stored %d names, more than 64", tg.URL, len(tg.Params))
		}
		widest = max(widest, len(tg.Params))
	}
	// the cap must not be quietly lowered either: it has to hold at least the 12 names taken for each page plus room for the page's own names
	if widest < 2*maxDOMParamsPerPage {
		t.Errorf("each target stored at most %d names, below %d, the page's own names will squeeze out the 12 that must be taken", widest, 2*maxDOMParamsPerPage)
	}
}

func domFirstTwelve(t *testing.T, page string, mined []string) []string {
	t.Helper()
	targets := BuildDOMTargets([]string{page}, nil, map[string][]string{page: mined}, nil)
	tg := dnTarget(t, targets, page)
	if len(tg.Params) > 64 {
		t.Fatalf("%s stored %d names, more than 64", tg.URL, len(tg.Params))
	}
	return dnQueryNames(tg)
}

// URL literals in the shared script of a real site (isale.land.example.com): 59 of them are ?name=, above the cap of 32 per script.
//
// DOM detection takes only 12 names per page, and which 12 is decided by the ranking settled during
// mining. It must hold that:
//   - returnUrl and url (redirect-style parameters) are among the first 12;
//   - they are exactly the first 12 of the mining result (when the page has no parameters of its own),
//     with no other name jumping the queue;
//   - the result is the same every time (reproducible).
//
// That not a single name left by the baseline goes missing is guarded by the crawler package's
// TestMineParamNamesRealCommonJSExcerptKeepsLegacyNamesAndUrlParams.
func TestRealCommonJSExcerptDOMFirstTwelveIsDeterministicAndKeepsUrlParams(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "crawler", "testdata", "urlparams_common_excerpt.js"))
	if err != nil {
		t.Fatalf("could not read the sample: %v", err)
	}
	checkCommonJSFirstTwelve(t, string(b))
}

// The same holds on the full real source (common.js in the directory RSCAN_REAL_DATA points at; skipped when it is not given).
func TestRealCommonJSFullDOMFirstTwelveIsDeterministicAndKeepsUrlParams(t *testing.T) {
	dir := os.Getenv("RSCAN_REAL_DATA")
	if dir == "" {
		t.Skip("RSCAN_REAL_DATA (the real sample directory) was not given, skipping")
	}
	b, err := os.ReadFile(filepath.Join(dir, "common.js"))
	if err != nil {
		t.Skip(err)
	}
	checkCommonJSFirstTwelve(t, string(b))
}

func checkCommonJSFirstTwelve(t *testing.T, js string) {
	t.Helper()
	mined := crawler.MineParamNames(js)
	if len(mined) < maxDOMParamsPerPage {
		t.Fatalf("fewer than %d names were mined from the sample: %v", maxDOMParamsPerPage, mined)
	}
	page := "https://isale.land.example.com/iSale/Map"
	got := domFirstTwelve(t, page, mined)

	if len(got) != maxDOMParamsPerPage {
		t.Fatalf("should take a full %d, got %d: %v", maxDOMParamsPerPage, len(got), got)
	}
	for _, want := range []string{"returnUrl", "url"} {
		if dnIndex(got, want) < 0 {
			t.Errorf("%s is not among the first %d names of DOM detection: %v", want, maxDOMParamsPerPage, got)
		}
	}
	if strings.Join(got, ",") != strings.Join(mined[:maxDOMParamsPerPage], ",") {
		t.Errorf("the first %d should be exactly the first %d of the mining result:\n  DOM   %v\n  mined %v", maxDOMParamsPerPage, maxDOMParamsPerPage, got, mined[:maxDOMParamsPerPage])
	}
	// reproducible: for the same input the first 12 are the same every time (nowhere in the whole chain depends on map iteration order)
	for i := 0; i < 5; i++ {
		again := domFirstTwelve(t, page, crawler.MineParamNames(js))
		if strings.Join(again, ",") != strings.Join(got, ",") {
			t.Fatalf("round %d produced a different first 12:\n  %v\n  %v", i, got, again)
		}
	}
}
