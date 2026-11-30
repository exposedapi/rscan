package crawler

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"testing"
)

// c2OldDigitsToPlaceholder is a verbatim copy of digitsToPlaceholder from before the "numbered page"
// fold rule was added, used to prove that the new rule only rewrites the path segments that were
// previously passed through as they were, and that the existing normalisation results have not
// changed by a single byte.
func c2OldDigitsToPlaceholder(path string) string {
	segs := strings.Split(path, "/")
	for i, s := range segs {
		if s == "" {
			continue
		}
		allDigit := true
		for k := 0; k < len(s); k++ {
			if s[k] < '0' || s[k] > '9' {
				allDigit = false
				break
			}
		}
		if allDigit {
			segs[i] = "{n}"
			continue
		}
		if len(s) >= 8 && isHex(s) {
			segs[i] = "{hash}"
			continue
		}
		if isUUID(s) {
			segs[i] = "{uuid}"
			continue
		}
		if looksRandom(s) {
			segs[i] = "{tok}"
		}
	}
	return strings.Join(segs, "/")
}

// what each of the three numbered page forms folds into.
func TestFoldIDShapes(t *testing.T) {
	for in, want := range map[string]string{
		// <digits>.<extension>
		"/news/12345.html":  "/news/{n}.html",
		"/news/1.htm":       "/news/{n}.htm",
		"/news/12345.shtml": "/news/{n}.shtml",
		"/a/12345.shtm":     "/a/{n}.shtm",
		"/a/7.php":          "/a/{n}.php",
		"/a/7.jsp":          "/a/{n}.jsp",
		"/a/7.asp":          "/a/{n}.asp",
		"/a/7.aspx":         "/a/{n}.aspx",
		"/a/7.HTML":         "/a/{n}.HTML", // the extension is case-insensitive, but is kept as it is
		"/100020.html":      "/{n}.html",
		"/1/2/3.html":       "/{n}/{n}/{n}.html",
		// ISO date
		"/cal/2026-09-05":                     "/cal/{date}",
		"/cal/2026-09":                        "/cal/{date}",
		"/cal/1999-12-31/":                    "/cal/{date}/",
		"/cal/2000-01-01":                     "/cal/{date}",
		"/calendar/2024-10/datedata/date.xml": "/calendar/{date}/datedata/date.xml",
		// name + separator + a number of at least three digits
		"/conf/fusionConference_1082": "/conf/fusionConference_{n}",
		"/n/some-title-20687":         "/n/some-title-{n}",
		"/n/some-title-20687.html":    "/n/some-title-{n}.html",
		"/n/some_title_123.HTM":       "/n/some_title_{n}.HTM",
		"/n/a-100":                    "/n/a-{n}",
		"/n/2026-0905":                "/n/2026-{n}",
		"/n/x-2026-09-05-123":         "/n/x-2026-09-05-{n}",
		"/cal/sept-2026":              "/cal/sept-{n}", // name-four-digit-year is also a "name-number"
	} {
		if got := digitsToPlaceholder(in); got != want {
			t.Errorf("digitsToPlaceholder(%q) = %q, want %q", in, got, want)
		}
	}
}

// forms that must not fold: not a single byte may change.
func TestFoldIDShapesLeavesOthersAlone(t *testing.T) {
	for _, in := range []string{
		"/news/12345.pdf", "/news/12345.json", "/news/12345.js", "/news/12345.txt", "/x/12345.min.html",
		"/x/12345.html.bak", "/x/.html", "/x/a.html", "/x/index.html", "/x/12a.html",
		// date-shaped but the numbers are invalid, or it is not the whole segment
		"/cal/2026-13-05", "/cal/2026-09-32", "/cal/2026-00", "/cal/2026-09-00", "/cal/1899-09-05",
		"/cal/2100-01", "/cal/4000-12", "/cal/2026-9-5", "/cal/2026_09", "/cal/2026-09-05-title",
		"/cal/2026-09-05T10", "/cal/20260905x",
		// the number has fewer than three digits, no separator, the wrong separator, an empty name
		"/n/page-12", "/n/v2-10", "/n/abc123", "/n/abc.123", "/n/abc-12x", "/n/abc-1234x", "/n/-123", "/n/_123",
		"/n/jquery-1.12.4", "/n/a-1.html", "/n/a-12.html", "/n/a+123", "/n/a 123", "/n/sha-abc",
		// the digits in the name are not at the end
		"/n/a-123-b", "/n/123-abc",
		// forms the existing rules take care of, result unchanged (the control test below verifies them one by one, only a few are listed here)
		"/order/detail", "/products", "/my_account", "/credit-pret", "/AB", "/blog/post-1", "/a;b=c",
	} {
		if got := digitsToPlaceholder(in); got != c2OldDigitsToPlaceholder(in) {
			t.Errorf("digitsToPlaceholder(%q) = %q, should be identical to before the change %q", in, got, c2OldDigitsToPlaceholder(in))
		}
	}
}

// control: on a corpus with very wide coverage, the new rule only rewrites the segments that were
// "previously passed through as they were". The segments the existing rules already normalised to
// {n}/{hash}/{uuid}/{tok} come out word for word the same as before.
func TestFoldIDShapesOnlyRewritesPassThroughSegments(t *testing.T) {
	var segs []string
	for _, s := range []string{
		"", "a", "index", "index.html", "products", "my_account", "credit-pret", "AB", "post-1", "post-12", "post-123",
		"12", "12345", "007", "12345.html", "2026-09-05", "2026-09", "fusionConference_1082", "some-title-20687",
		"deadbeef", "DEADBEEF1234", "7f629960-1917-4c4c-9d56-a6d84ea6d1a1", "zpbVRn2YlB", "AbCd1234", "aB3", "1a2b3c4d5e6f",
		"a1b2c3d4e5f6g7h8", "ABCDEF0123456789ABCDEF012", "20260905123045", "x_20260905123045", "ID-0000123", "v1", "v1.2.3",
		"p1.html", "p1", "user-42", "user_42_x", "%E4%B8%AD%E6%96%87", "中文", "a.b.c", "a;b=c", "jsessionid=1",
	} {
		segs = append(segs, s)
	}
	folded := 0
	for _, s := range segs {
		path := "/" + s
		oldOut, newOut := c2OldDigitsToPlaceholder(path), digitsToPlaceholder(path)
		if oldOut == newOut {
			continue
		}
		folded++
		// any difference must be on a segment that was "previously passed through as it was"
		if oldOut != path {
			t.Errorf("%q: was already normalised to %q, now becomes %q -- the result of an existing rule was changed", s, oldOut, newOut)
		}
	}
	if folded == 0 {
		t.Fatal("not one segment in the corpus triggers the new rule, the control is meaningless")
	}
}

// merging: the numbered pages of one template count as a single endpoint; different things still stay apart.
func TestEndpointSignatureFoldsIDShapes(t *testing.T) {
	sigOf := func(u string) string {
		pu, _ := url.Parse(u)
		return endpointSignature(http.MethodGet, u, queryNamesOf(u)) + "|" + pu.Host
	}
	oneSig := func(name string, urls []string) {
		t.Helper()
		sigs := map[string]bool{}
		for _, u := range urls {
			sigs[sigOf(u)] = true
		}
		if len(sigs) != 1 {
			t.Errorf("%s: should merge into 1 endpoint, got %d", name, len(sigs))
		}
	}
	var num, date, conf, slug []string
	for i := 1000; i < 1100; i++ {
		num = append(num, fmt.Sprintf("https://a.com/news/%d.html", i))
		conf = append(conf, fmt.Sprintf("https://a.com/events/fusionConference_%d", i))
		slug = append(slug, fmt.Sprintf("https://a.com/n/some-title-%d.html?ref=x", i))
	}
	for m := 1; m <= 12; m++ {
		for d := 1; d <= 28; d++ {
			date = append(date, fmt.Sprintf("https://a.com/cal/2026-%02d-%02d", m, d))
		}
		date = append(date, fmt.Sprintf("https://a.com/cal/2026-%02d", m))
	}
	oneSig("digits.html", num)
	oneSig("date", date)
	oneSig("name_number", conf)
	oneSig("name-number.html with parameters", slug)

	// a different name, a different extension, a different parameter name, a different depth: still different endpoints.
	distinct := []string{
		"https://a.com/news/1001.html",
		"https://a.com/news/1001.php",
		"https://a.com/news/1001.html?id=1",
		"https://a.com/news/1001.html?q=1",
		"https://a.com/news/1001.html?id=1&q=1",
		"https://a.com/blog/1001.html",
		"https://a.com/news/x/1001.html",
		"https://b.com/news/1001.html",
		"https://a.com/events/alpha_1082",
		"https://a.com/events/beta_1082",
		"https://a.com/events/alpha_1082?id=1",
		"https://a.com/events/alpha-1082",
	}
	sigs := map[string]bool{}
	for _, u := range distinct {
		sigs[sigOf(u)] = true
	}
	if len(sigs) != len(distinct) {
		t.Errorf("these %d URLs are different endpoints, yet only %d signatures came out", len(distinct), len(sigs))
	}
}

// crawl policy: of a numbered page only the first few instances are fetched, exactly the same policy
// as for numeric ID pages (maxPagesPerEndpoint);
// the rest still go into the seen set, and injection points are still registered too.
func TestFoldedIDShapesFollowNumericIDPolicy(t *testing.T) {
	run := func(mk func(i int) string) (next, seen, idPoints int) {
		c := c2NewCrawler(t, "https://a.com/")
		var links []string
		for i := 1; i <= 50; i++ {
			links = append(links, mk(1000+i))
		}
		next = len(c.collect(links))
		for _, l := range links {
			if c.seenURL[l] {
				seen++
			}
		}
		for _, p := range c.Points() {
			if p.Name == "id" && p.Base.Method == http.MethodGet {
				idPoints++
			}
		}
		return
	}
	// baseline: the existing numeric ID policy
	wantNext, wantSeen, wantPts := run(func(i int) string { return fmt.Sprintf("https://a.com/news/%d?id=1", i) })
	if wantNext != maxPagesPerEndpoint || wantSeen != 50 || wantPts != 1 {
		t.Fatalf("the baseline (numeric ID) is not the expected %d/50/1: %d/%d/%d", maxPagesPerEndpoint, wantNext, wantSeen, wantPts)
	}
	for name, mk := range map[string]func(i int) string{
		"digits.html": func(i int) string { return fmt.Sprintf("https://a.com/news/%d.html?id=1", i) },
		"name_number": func(i int) string { return fmt.Sprintf("https://a.com/news/fusionConference_%d?id=1", i) },
		"date":        func(i int) string { return fmt.Sprintf("https://a.com/news/2026-%02d-%02d?id=1", 1+i%12, 1+i%28) },
	} {
		next, seen, pts := run(mk)
		if next != wantNext || seen != wantSeen || pts != wantPts {
			t.Errorf("%s: %d crawled / %d recorded as seen / %d id injection points, want identical to numeric ID (%d/%d/%d)",
				name, next, seen, pts, wantNext, wantSeen, wantPts)
		}
	}
}

// path injection points: numbered pages fold into one, identical to the behaviour of numeric ID paths; pages with a different name still each produce their own.
func TestFoldedIDShapesPathPoints(t *testing.T) {
	c := c2NewCrawler(t, "https://a.com/")
	total := 0
	for i := 1000; i < 1010; i++ {
		total += len(c.pathPointsFor(newRequest("GET", fmt.Sprintf("https://a.com/news/%d.html", i))))
	}
	if total > 3 {
		t.Errorf("ten numbered pages produced %d path injection points, want them folded into one (3)", total)
	}

	c = c2NewCrawler(t, "https://a.com/")
	for _, u := range []string{
		"https://a.com/events/alpha_1082", "https://a.com/events/beta_1082",
		"https://a.com/events/alpha_1083", "https://a.com/events/beta_1083",
	} {
		if got := c.pathPointsFor(newRequest("GET", u)); len(got) == 0 && strings.HasSuffix(u, "1082") {
			t.Errorf("%s is a page with a different name, it should produce an injection point the first time it appears", u)
		}
	}
}

// archive: three thousand numbered pages merge into one endpoint, only two seeds are kept.
func TestAbsorbPassiveCollapsesNumberedPages(t *testing.T) {
	for name, gen := range map[string]func(i int) string{
		"digits.html":     func(i int) string { return fmt.Sprintf("https://example.com/news/%d.html", 100000+i) },
		"name_number":     func(i int) string { return fmt.Sprintf("https://example.com/conf/fusionConference_%d", 1000+i) },
		"date":            func(i int) string { return fmt.Sprintf("https://example.com/cal/2026-%02d-%02d", 1+i%12, 1+i%28) },
		"name-number.htm": func(i int) string { return fmt.Sprintf("https://example.com/n/some-title-%d.htm", 1000+i) },
	} {
		var raw []string
		for i := 0; i < 3000; i++ {
			raw = append(raw, gen(i))
		}
		seeds, st := c2NewCrawler(t, "https://example.com/").AbsorbPassive(raw)
		if st.Distinct != 1 {
			t.Errorf("%s: three thousand pages of one template should merge into 1 endpoint, got %d", name, st.Distinct)
		}
		if len(seeds) > maxPassivePerEndpoint {
			t.Errorf("%s: at most %d seeds are kept for one endpoint, got %d", name, maxPassivePerEndpoint, len(seeds))
		}
	}

	// control: numbered pages with different names each count on their own.
	var raw []string
	for i := 0; i < 30; i++ {
		raw = append(raw, fmt.Sprintf("https://example.com/conf/name%c%c_%d", 'a'+byte(i/26), 'a'+byte(i%26), 1000+i))
	}
	if _, st := c2NewCrawler(t, "https://example.com/").AbsorbPassive(raw); st.Distinct != 30 {
		t.Errorf("30 pages with 30 different names should be 30 endpoints, got %d", st.Distinct)
	}
}

// the gain and the cost on real archives, with the fold function from before the change as the control.
// the corpus is not shipped with the repository: RSCAN_REAL_URLS points at the directory holding the archive *.txt files, and the test is skipped when it is not given.
func TestFoldRulesOnRealArchives(t *testing.T) {
	c2EachRealArchive(t, func(name string, urls []string) {
		oldAll, newAll := map[string]bool{}, map[string]bool{}
		oldParam, newParam := map[string]bool{}, map[string]bool{}
		for _, raw := range urls {
			u := normalizePassive(raw)
			if u == "" || hasStaticSuffix(u) {
				continue
			}
			pu, err := url.Parse(u)
			if err != nil {
				continue
			}
			names := queryNamesOf(u)
			sort.Strings(names)
			tail := " [" + strings.Join(names, ",") + "]"
			o := "GET " + pu.Host + c2OldDigitsToPlaceholder(pu.Path) + tail
			n := endpointSignature(http.MethodGet, u, names)
			oldAll[o], newAll[n] = true, true
			if len(names) > 0 {
				oldParam[o], newParam[n] = true, true
			}
		}
		if len(newAll) > len(oldAll) || len(newParam) > len(oldParam) {
			t.Errorf("%s: the signature count must not grow after folding: all %d -> %d, with parameters %d -> %d",
				name, len(oldAll), len(newAll), len(oldParam), len(newParam))
		}
		t.Logf("%s: distinct endpoint signatures %d -> %d (with parameters %d -> %d, without parameters %d -> %d)", name,
			len(oldAll), len(newAll), len(oldParam), len(newParam),
			len(oldAll)-len(oldParam), len(newAll)-len(newParam))
	})
}
