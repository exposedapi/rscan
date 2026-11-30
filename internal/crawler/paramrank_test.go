package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strings"
	"testing"
	"unsafe"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// Cases for parameter-name ordering.
//
// A single script used to leave behind "the first 32 by rule, then by file position", and then hand
// them over sorted by ASCII.
// Downstream DOM detection only takes the first 12 per page, so what actually got tested was the 12
// earliest in the alphabet; while names further down the file like url and returnUrl, the kind that
// ought to be tested the moment they appear, were lost entirely once they landed past position 33.

// realDataDirOrSkip takes the real-sample directory (the RSCAN_REAL_DATA environment variable), and
// skips if it is not given: the full original is bulky, it does not go into the repository, and it
// only runs where it can be reached.
func realDataDirOrSkip(t *testing.T) string {
	t.Helper()
	d := os.Getenv("RSCAN_REAL_DATA")
	if d == "" {
		t.Skip("RSCAN_REAL_DATA (the real-sample directory) was not given, skipping")
	}
	return d
}

func readFileString(path string) (string, error) {
	b, err := os.ReadFile(path)
	return string(b), err
}

func paramIndexOf(names []string, want string) int {
	for i, n := range names {
		if n == want {
			return i
		}
	}
	return -1
}

// paramURLLiterals builds a script that "reads the URL + a run of ?name= literals".
func paramURLLiterals(names ...string) string {
	var b strings.Builder
	b.WriteString("var s=location.search;")
	for _, n := range names {
		fmt.Fprintf(&b, "u='/api/x?%s='+v;", n)
	}
	return b.String()
}

func siteParamNames(prefix string, n int) []string {
	var out []string
	for i := 0; i < n; i++ {
		out = append(out, fmt.Sprintf("%s%02d", prefix, i))
	}
	return out
}

// A high-value name further down the file has to be brought to the front, rather than dropped for
// landing past position 33; and at the same time the first 32 (the batch left behind from before the
// change) are all there -- a high-value name is topped up as an extra, nobody else gets squeezed out
// (see paramset_test.go).
func TestMineParamNamesKeepsHighValueNamesBeyondPositionCap(t *testing.T) {
	names := siteParamNames("site_p", 40)
	names = append(names[:36], append([]string{"returnUrl"}, names[36:]...)...) // the 37th
	names = append(names, "url")                                                // the last one
	got := MineParamNames(paramURLLiterals(names...))

	if len(got) != maxMinedPerScript+2 {
		t.Fatalf("the first %d are unchanged, with returnUrl and url topped up as extras: want %d, got %d", maxMinedPerScript, maxMinedPerScript+2, len(got))
	}
	if got[0] != "returnUrl" || got[1] != "url" {
		t.Errorf("the high-value names should sort right at the front (in order of appearance), got the first three as %v", got[:3])
	}
	// the site's own names keep the order they have in the file, and not one of the first 32 was squeezed out
	for i := 0; i < maxMinedPerScript; i++ {
		if want := fmt.Sprintf("site_p%02d", i); got[2+i] != want {
			t.Fatalf("position %d should be %s, got %s (%v)", 2+i, want, got[2+i], got)
		}
	}
	if paramIndexOf(got, "site_p32") >= 0 {
		t.Error("an own name positioned past 32 is not a high-value name, it should not get onto the list")
	}
}

// Control case: with no high-value name present, which 32 are kept is exactly as it was before (the
// first 32 in the file).
// The set is unchanged, the only thing that changes is the order (see the next one).
func TestMineParamNamesWithoutHighValueNamesKeepsSameSet(t *testing.T) {
	names := reversedSiteParamNames()
	got := MineParamNames(paramURLLiterals(names...))
	if len(got) != maxMinedPerScript {
		t.Fatalf("want %d, got %d", maxMinedPerScript, len(got))
	}
	want := map[string]bool{}
	for _, n := range names[:maxMinedPerScript] {
		want[n] = true
	}
	for _, n := range got {
		if !want[n] {
			t.Errorf("%s is not among the first %d names in the file", n, maxMinedPerScript)
		}
	}
}

// The order is the order of appearance in the file, no longer ASCII.
func TestMineParamNamesOrderIsFilePositionNotAlphabet(t *testing.T) {
	names := reversedSiteParamNames()
	got := MineParamNames(paramURLLiterals(names...))
	for i := range got {
		if got[i] != names[i] {
			t.Fatalf("position %d should be name number %d in the file, %s, got %s", i, i+1, names[i], got[i])
		}
	}
}

// 40 own names, deliberately written backwards: the order of appearance is the reverse of
// alphabetical order, which is the only way to tell which one is doing the sorting.
func reversedSiteParamNames() []string {
	names := siteParamNames("zz_", 40)
	for i, j := 0, len(names)-1; i < j; i, j = i+1, j-1 {
		names[i], names[j] = names[j], names[i]
	}
	return names
}

// Rule strength sorts ahead of the score: an own name in a URL literal sorts ahead of the q from a
// bracket key lookup.
// A name under a strong rule is one the application itself wrote while building a URL, far more
// trustworthy than "an object key that happens to be called q".
func TestMineParamNamesRuleStrengthComesBeforeScore(t *testing.T) {
	js := `var s=location.search; u='/x?site_specific='+a; var v=parsed['q'];`
	got := MineParamNames(js)
	if i, j := paramIndexOf(got, "site_specific"), paramIndexOf(got, "q"); i < 0 || j < 0 || i > j {
		t.Errorf("a name from a URL literal should sort ahead of the q from a bracket key lookup, got %v", got)
	}
}

// Sorting must not lose a name: when the candidates do not exceed the cap, the set is exactly as it
// was before, only the order changed.
func TestMineParamNamesSetUnchangedBelowCap(t *testing.T) {
	js := `var s=location.search; u='/x?b_name='+a; u2='/y?url='+a; var v=p.get('a_name'); w=parsed['q'];`
	got := append([]string(nil), MineParamNames(js)...)
	sort.Strings(got)
	want := []string{"a_name", "b_name", "q", "url"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("want the set %v, got %v", want, got)
	}
}

// Order: the stronger rule first, and within one rule the high-value names first -- url appears
// later than b_name and still sorts ahead of it.
func TestMineParamNamesOrderAcrossRules(t *testing.T) {
	js := `var s=location.search; u='/x?b_name='+a; u2='/y?url='+a; var v=p.get('a_name'); w=parsed['q'];`
	got := MineParamNames(js)
	want := []string{"url", "b_name", "a_name", "q"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("want %v, got %v", want, got)
	}
}

// A mined name must not pin the whole script in memory.
//
// A name pulled out by the regex is a substring of the script's full text, and keeping it as is
// means that for one 4MB bundle output, as soon as a single name is cached those 4MB can never be
// released -- and these names have to live on with the script cache and the page records until the
// scan ends.
func TestMineParamNamesDoNotAliasScriptBody(t *testing.T) {
	js := paramURLLiterals(append(siteParamNames("site_p", 10), "returnUrl")...) + strings.Repeat("/*x*/", 1000)
	got := MineParamNames(js)
	if len(got) == 0 {
		t.Fatal("no name was mined, the case is void")
	}
	lo := uintptr(unsafe.Pointer(unsafe.StringData(js)))
	hi := lo + uintptr(len(js))
	for _, n := range got {
		p := uintptr(unsafe.Pointer(unsafe.StringData(n)))
		if p >= lo && p < hi {
			t.Errorf("the name %q still points into the memory of the script's full text", n)
		}
	}
}

// The URL literals in the shared script of a real site (isale.land.example.com).
// testdata/urlparams_common_excerpt.js holds every literal taken out of the 292KB original by that
// same rule, and the result of running against it is exactly the same as against the original (see
// the full-original case below).
//
// This script has 59 ?name= literals, while the cap is 32. Both returnUrl and url land past position
// 33, used to be dropped outright, and DOM detection would never go and try them -- and they are
// precisely the redirect-type parameters.
func TestMineParamNamesRealCommonJSKeepsUrlParams(t *testing.T) {
	got := MineParamNames(readCrawlerTestdata(t, "urlparams_common_excerpt.js"))
	if len(got) > maxMinedPerScript+maxMinedExtraPerScript {
		t.Errorf("the cap should not change (the first %d plus at most %d extra slots): %d", maxMinedPerScript, maxMinedExtraPerScript, len(got))
	}
	if i := paramIndexOf(got, "returnUrl"); i < 0 || i > 2 {
		t.Errorf("returnUrl should be right at the front, got position %d: %v", i, got)
	}
	if i := paramIndexOf(got, "url"); i < 0 || i > 2 {
		t.Errorf("url should be right at the front, got position %d: %v", i, got)
	}
	// the site's own names (SYMap, sy_xpos and that kind) still occupy the later slots, they were not cleared out by the high-value names
	for _, n := range []string{"SYMap", "sy_xpos", "supp_cd", "disp_level"} {
		if paramIndexOf(got, n) < 0 {
			t.Errorf("the site's own %s should not be squeezed out: %v", n, got)
		}
	}
}

// The result on the full real original (292KB, skipped if the file cannot be reached) must be
// identical to the excerpt.
func TestMineParamNamesRealCommonJSExcerptMatchesFull(t *testing.T) {
	dir := realDataDirOrSkip(t)
	full, err := readFileString(dir + "/common.js")
	if err != nil {
		t.Skip(err)
	}
	a := MineParamNames(full)
	b := MineParamNames(readCrawlerTestdata(t, "urlparams_common_excerpt.js"))
	if strings.Join(a, ",") != strings.Join(b, ",") {
		t.Errorf("the excerpt's result and the original's are not identical:\n  original %v\n  excerpt %v", a, b)
	}
}

func TestMergeRankedTakesTurnsByRank(t *testing.T) {
	got := mergeRanked(
		[]string{"a", "b", "c"},
		nil,
		[]string{"x", "a", "y", "z"},
	)
	want := []string{"a", "x", "b", "c", "y", "z"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("want %v, got %v", want, got)
	}
	if got := mergeRanked(); len(got) != 0 {
		t.Errorf("with no list it should be empty, got %v", got)
	}
	// a duplicate name keeps only the earliest one, without changing the relative order of the remaining names in each list
	got = mergeRanked([]string{"p", "q"}, []string{"q", "p", "r"})
	if strings.Join(got, ",") != "p,q,r" {
		t.Errorf("the dedup result is wrong: %v", got)
	}
}

// The page-level merge has to take turns by rank: one big script must not squeeze the top name of a
// small script out past the dozens mark.
//
// It used to put every name together and sort by ASCII, so what the top name ranked on came down
// entirely to its first letter.
func TestMineScriptsInterleavesScriptsByRank(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/big.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, paramURLLiterals(siteParamNames("a_big", 32)...))
	})
	mux.HandleFunc("/small.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, paramURLLiterals("z_only_here"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.RateLimit = 0
	if err := cfg.Compile(); err != nil {
		t.Fatalf("config compile failed: %v", err)
	}
	c := New(cfg, httpx.New(cfg))
	base, _ := url.Parse(srv.URL + "/")
	got := c.mineScripts(context.Background(), base, ScriptRefs{
		External: []string{srv.URL + "/big.js", srv.URL + "/small.js"},
	}).Params

	if len(got) != 33 {
		t.Fatalf("should merge out 33 names, got %d: %v", len(got), got)
	}
	if got[0] != "a_big00" || got[1] != "z_only_here" {
		t.Errorf("the small script's top name should come right after the big script's top name, got the first three as %v", got[:3])
	}
	if got[2] != "a_big01" {
		t.Errorf("after that it takes turns by rank, got the first three as %v", got[:3])
	}
}

// An endpoint's path and parameter names are likewise substrings of the script's full text, and they
// get registered as injection points and live on until the scan ends.
// With the deep-mining slots loosened, more chunks come back, and without copying every chunk is
// pinned in memory by one parameter name.
func TestDedupeEndpointsDoNotAliasScriptBody(t *testing.T) {
	js := `fetch("/api/orders/list?status=1&sort_by=2");` + strings.Repeat("/*x*/", 1000)
	eps := dedupeEndpoints(MineEndpoints(js))
	if len(eps) == 0 || len(eps[0].Params) == 0 {
		t.Fatalf("no endpoint was mined, the case is void: %+v", eps)
	}
	lo := uintptr(unsafe.Pointer(unsafe.StringData(js)))
	hi := lo + uintptr(len(js))
	inBody := func(s string) bool {
		p := uintptr(unsafe.Pointer(unsafe.StringData(s)))
		return p >= lo && p < hi
	}
	for _, e := range eps {
		if inBody(e.Path) {
			t.Errorf("the endpoint path %q still points into the memory of the script's full text", e.Path)
		}
		for _, p := range e.Params {
			if inBody(p) {
				t.Errorf("the endpoint parameter %q still points into the memory of the script's full text", p)
			}
		}
	}
	// copying changes neither the content nor the merge result
	merged := dedupeEndpoints([]MinedEndpoint{
		{Path: "/a", Params: []string{"x", "y"}},
		{Path: "/a", Params: []string{"y", "z"}},
		{Path: "/b", Params: []string{"q"}},
	})
	if len(merged) != 2 || strings.Join(merged[0].Params, ",") != "x,y,z" || merged[1].Path != "/b" {
		t.Errorf("the merge result changed: %+v", merged)
	}
}
