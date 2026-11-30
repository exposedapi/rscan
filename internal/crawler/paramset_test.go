package crawler

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Cases for "which parameter names are kept".
//
// The parameter-name ordering rework (sorting by rule, score and position) once turned it into
// "sort first, then cut to the first 32": with more than 32 candidates, the high-value names (url,
// returnUrl, mode) squeezed the site's own names (build_dtl_cd, gugunCode, sy_user_code) off the
// list -- and the latter are parameters written out plainly in the script, which has nothing to do
// with whether they are recognised or not. Sorting should only change the order, it should not change
// who is on the list (paramScore's own note says exactly that: "used only to move something forward,
// never to kick something out"). So the batch "left behind from before the change" is pinned here as
// the baseline: the returned set must be a superset of it.

// legacyMineParamNames is an as-is replica of MineParamNames from before the ordering rework: take
// the first maxMinedPerScript by rule strength, then by file position, and then sort by ASCII. Used
// as the baseline in tests only, it must never be referenced by production code.
func legacyMineParamNames(js string) []string {
	if !readsURL(js) && !urlParamRe.MatchString(js) {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(n string) {
		if n == "" || jsNoise[n] || jsNoise[strings.ToLower(n)] || seen[n] {
			return
		}
		if looksLikeStyleKey(n) {
			return
		}
		seen[n] = true
		out = append(out, n)
	}
	for _, n := range mineURLParams(js) {
		add(n)
		if len(out) >= maxMinedPerScript {
			break
		}
	}
	for _, re := range []*regexp.Regexp{getterCallRe, bracketKeyRe} {
		if len(out) >= maxMinedPerScript {
			break
		}
		for _, m := range re.FindAllStringSubmatch(js, 800) {
			add(m[1])
			if len(out) >= maxMinedPerScript {
				break
			}
		}
	}
	sort.Strings(out)
	if len(out) > maxMinedPerScript {
		out = out[:maxMinedPerScript]
	}
	return out
}

// assertSupersetOfLegacy checks that got is a superset of the baseline, that the only extras are
// recognised high-value names, and that they do not exceed the extra slots.
func assertSupersetOfLegacy(t *testing.T, label, js string) (got []string) {
	t.Helper()
	got = MineParamNames(js)
	legacy := legacyMineParamNames(js)
	in := map[string]bool{}
	for _, n := range got {
		in[n] = true
	}
	for _, n := range legacy {
		if !in[n] {
			t.Errorf("%s: %q, which was left behind from before the change, is gone now (returned %v)", label, n, got)
		}
	}
	if len(got) > len(legacy)+maxMinedExtraPerScript {
		t.Errorf("%s: %d more than the baseline, beyond the %d extra slots", label, len(got)-len(legacy), maxMinedExtraPerScript)
	}
	old := map[string]bool{}
	for _, n := range legacy {
		old[n] = true
	}
	for _, n := range got {
		if !old[n] && paramScore(n) < HighValueParamScore {
			t.Errorf("%s: the extra %q is not a recognised high-value name (score %d)", label, n, paramScore(n))
		}
	}
	return got
}

// With more than 32 candidates, the first 32 (the batch left behind from before the change) are all
// there, and the high-value names are topped up as extras.
func TestMineParamNamesKeepsLegacySetAndAddsHighValueNames(t *testing.T) {
	names := siteParamNames("site_p", 40)
	names = append(names[:36], append([]string{"returnUrl"}, names[36:]...)...) // the 37th
	names = append(names, "url")                                                // the last one
	js := paramURLLiterals(names...)
	got := assertSupersetOfLegacy(t, "40 own names plus returnUrl and url", js)

	// the first 32 (in order of appearance in the file) are all present, and the order is still the file order
	for i := 0; i < maxMinedPerScript; i++ {
		if paramIndexOf(got, names[i]) < 0 {
			t.Fatalf("name number %d in the file, %s, was squeezed out: %v", i+1, names[i], got)
		}
	}
	// the high-value names are topped up and sort right at the front (in order of appearance)
	if len(got) != maxMinedPerScript+2 {
		t.Errorf("should be %d baseline names plus returnUrl and url, got %d: %v", maxMinedPerScript, len(got), got)
	}
	if len(got) >= 2 && (got[0] != "returnUrl" || got[1] != "url") {
		t.Errorf("returnUrl, url should sort right at the front, got the first three as %v", got[:3])
	}
	// the site's own names keep the order they have in the file
	site := got[2:]
	for i, n := range site {
		if want := fmt.Sprintf("site_p%02d", i); n != want {
			t.Fatalf("the own names' order should keep the file order, position %d should be %s, got %s", i, want, n)
		}
	}
}

// The extra slots have an upper bound, and the higher score is topped up first; the baseline 32 are
// all still there just the same.
func TestMineParamNamesExtraAllowanceIsBoundedAndBestFirst(t *testing.T) {
	var names []string
	names = append(names, siteParamNames("site_p", 32)...)
	urlLike := []string{"aaa_url", "bbb_url", "ccc_url", "ddd_url", "eee_url"}                    // score 5
	echoLike := []string{"q", "query", "search", "keyword", "term", "wd", "msg", "title", "name", // score 6, 10 of them (text is in jsNoise, cannot be used)
		"comment"}
	names = append(names, urlLike...)
	names = append(names, echoLike...)
	names = append(names, siteParamNames("late_site", 5)...) // lowest score, should not get into the extra slots
	got := assertSupersetOfLegacy(t, "extra slots", paramURLLiterals(names...))

	if want := maxMinedPerScript + maxMinedExtraPerScript; len(got) != want {
		t.Fatalf("should be exactly %d (32 baseline plus %d extras), got %d: %v", want, maxMinedExtraPerScript, len(got), got)
	}
	// the higher score is topped up first: the score-6 ones first (in order of appearance), and the score-5
	// ones only while slots are left; the ones topped up sort right at the front, and neither a high-value
	// name beyond the slots nor an own name whose score is too low gets a share.
	best := append(append([]string{}, echoLike...), urlLike...)
	if len(best) <= maxMinedExtraPerScript {
		t.Fatalf("test precondition not met: there are only %d high-value names, no more than the %d extra slots", len(best), maxMinedExtraPerScript)
	}
	for i := 0; i < maxMinedExtraPerScript; i++ {
		if got[i] != best[i] {
			t.Fatalf("position %d should be %s, got %s (%v)", i, best[i], got[i], got)
		}
	}
	for _, n := range best[maxMinedExtraPerScript:] {
		if paramIndexOf(got, n) >= 0 {
			t.Errorf("%s should not get into the extra slots (already beyond %d)", n, maxMinedExtraPerScript)
		}
	}
	if paramIndexOf(got, "late_site00") >= 0 {
		t.Error("an own name whose score is not high enough should not get into the extra slots")
	}
	for i := 0; i < maxMinedPerScript; i++ {
		if paramIndexOf(got, names[i]) < 0 {
			t.Fatalf("%s from the baseline was squeezed out", names[i])
		}
	}
}

// A name positioned past 33 whose score is not high enough is not topped up: the extra slots go only
// to recognised high-value names.
func TestMineParamNamesLateSiteNamesGetNoExtraSlot(t *testing.T) {
	names := siteParamNames("site_p", 45)
	got := assertSupersetOfLegacy(t, "own names only", paramURLLiterals(names...))
	if len(got) != maxMinedPerScript {
		t.Errorf("with no high-value name the count is the same as the baseline, want %d, got %d", maxMinedPerScript, len(got))
	}
}

// Names from the weak rules (a parameter-getter call, a bracket key lookup) are likewise kept only
// within the baseline 32, and beyond that only high-value names are topped up.
func TestMineParamNamesWeakRuleOverflowKeepsLegacySet(t *testing.T) {
	var b strings.Builder
	b.WriteString("var s=location.search;")
	for i := 0; i < 10; i++ {
		fmt.Fprintf(&b, "u='/x?lit_%02d='+v;", i)
	}
	for i := 0; i < 40; i++ {
		fmt.Fprintf(&b, "p.get('get_%02d');", i)
	}
	b.WriteString("p.get('redirect');")
	got := assertSupersetOfLegacy(t, "weak-rule overflow", b.String())
	if paramIndexOf(got, "redirect") < 0 {
		t.Errorf("the redirect at the very end is a high-value name, it should be topped up: %v", got)
	}
}

// With no more than 32 candidates the set is exactly the same as the baseline, no more and no fewer
// (the only thing that changes is the order).
func TestMineParamNamesSetIdenticalToLegacyWhenCapDoesNotBind(t *testing.T) {
	for _, js := range []string{
		paramURLLiterals(siteParamNames("a", 10)...),
		paramURLLiterals(append(siteParamNames("b", 31), "url")...),
		`var s=location.search; u='/x?b_name='+a; u2='/y?url='+a; var v=p.get('a_name'); w=parsed['q'];`,
	} {
		got := append([]string(nil), MineParamNames(js)...)
		legacy := legacyMineParamNames(js)
		sort.Strings(got)
		if strings.Join(got, ",") != strings.Join(legacy, ",") {
			t.Errorf("the set should be the same as the baseline:\n  baseline %v\n  now %v", legacy, got)
		}
	}
}

// An excerpt of the URL literals in the shared script of a real site (isale.land.example.com): 59
// ?name=, beyond the cap.
//
// Not one of build_dtl_cd, gugunCode, sy_user_code left behind by the baseline may be missing (they
// were once squeezed out by mode, returnUrl, url), returnUrl and url still have to be there, and
// they have to sort within the first 12 that DOM detection takes per page.
func TestMineParamNamesRealCommonJSExcerptKeepsLegacyNamesAndUrlParams(t *testing.T) {
	js := readCrawlerTestdata(t, "urlparams_common_excerpt.js")
	got := assertSupersetOfLegacy(t, "common.js excerpt", js)

	for _, n := range []string{"build_dtl_cd", "gugunCode", "sy_user_code"} {
		if paramIndexOf(got, n) < 0 {
			t.Errorf("the site's own %s should not be squeezed out: %v", n, got)
		}
	}
	for _, n := range []string{"returnUrl", "url"} {
		if i := paramIndexOf(got, n); i < 0 || i >= 12 {
			t.Errorf("%s should be in the first 12 (DOM detection only takes 12 per page), got position %d: %v", n, i, got)
		}
	}
	if len(got) > maxMinedPerScript+maxMinedExtraPerScript {
		t.Errorf("the count exceeds %d: %d", maxMinedPerScript+maxMinedExtraPerScript, len(got))
	}
	// reproducible: the same input gives the same order every time (it decides DOM detection's first 12)
	for i := 0; i < 5; i++ {
		if again := MineParamNames(js); strings.Join(again, ",") != strings.Join(got, ",") {
			t.Fatalf("run %d gave a different result:\n  %v\n  %v", i, got, again)
		}
	}
}

// The full real samples (the directory RSCAN_REAL_DATA points at, skipped if not given): on every
// file the returned set is a superset of the baseline.
func TestMineParamNamesRealFilesKeepLegacySet(t *testing.T) {
	dir := realDataDirOrSkip(t)
	var files []string
	for _, pat := range []string{"*.js", filepath.Join("pages", "js", "*.js")} {
		m, _ := filepath.Glob(filepath.Join(dir, pat))
		files = append(files, m...)
	}
	if len(files) == 0 {
		t.Skip("there is no .js sample in the directory")
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		assertSupersetOfLegacy(t, filepath.Base(f), string(b))
	}
}
