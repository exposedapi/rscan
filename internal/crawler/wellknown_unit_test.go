package crawler

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"math/rand"
	"net/http"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// Unit tests for the newly added helper functions. The behaviour tests that go through
// seedWellKnown live in wellknown_test.go.

func TestGunzipSitemapByMagicBytes(t *testing.T) {
	plain := []byte(wktURLSet("http://a.example.com/x"))

	// Anything that is not gzip comes back as it is, without a single byte changed
	if got, ok := gunzipSitemap(plain); !ok || !bytes.Equal(got, plain) {
		t.Errorf("plain text should come back as it is, ok=%v", ok)
	}
	if got, ok := gunzipSitemap([]byte{0x1f}); !ok || len(got) != 1 {
		t.Errorf("a single byte is not gzip, it should come back as it is")
	}

	got, ok := gunzipSitemap(wktGz(string(plain)))
	if !ok || !bytes.Equal(got, plain) {
		t.Errorf("gzip should decompress to the original, ok=%v got=%q", ok, got)
	}

	// The magic bytes match but the content is rubbish: it must not panic, and it must not pass
	// the rubbish off as plain text
	if _, ok := gunzipSitemap([]byte{0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef}); ok {
		t.Error("a corrupt gzip should return false")
	}
	// A valid gzip whose content is empty
	if _, ok := gunzipSitemap(wktGz("")); ok {
		t.Error("decompressing to nothing should return false")
	}
}

// A compression bomb: an archive of a few dozen KB can expand into dozens or hundreds of MB (a
// real bomb is several GB). Decompression has to be capped by byte count rather than decompressing
// the whole thing first and asking questions afterwards.
func TestGunzipSitemapBombIsCapped(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	chunk := make([]byte, 1<<20)
	for i := 0; i < 96; i++ { // 96MB of zeros
		zw.Write(chunk)
	}
	zw.Close()
	if buf.Len() > 1<<20 {
		t.Fatalf("test precondition: the archive should be very small, got %d bytes", buf.Len())
	}

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got, ok := gunzipSitemap(buf.Bytes())
	runtime.ReadMemStats(&after)

	if !ok || len(got) != maxSitemapBytes {
		t.Errorf("the decompression result should be capped at exactly %d bytes, got ok=%v len=%d", maxSitemapBytes, ok, len(got))
	}
	// The allocation is capped too: reading 8MB only costs the few growth steps of ReadAll, far
	// less than 96MB
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 64<<20 {
		t.Errorf("decompression allocated %d MB, which means it was not truncated at the cap", alloc>>20)
	}
}

// When the compressed stream is truncated (the download was cut off at the 8MB cap), keep the part
// that was already decompressed.
func TestGunzipSitemapTruncatedKeepsPartial(t *testing.T) {
	var locs []string
	for i := 0; i < 2000; i++ {
		locs = append(locs, fmt.Sprintf("http://a.example.com/p/%d", i))
	}
	full := wktGz(wktURLSet(locs...))
	cut := full[:len(full)*6/10]

	data, ok := gunzipSitemap(cut)
	if !ok || len(data) == 0 {
		t.Fatalf("a truncated compressed stream should decompress to the first part, ok=%v len=%d", ok, len(data))
	}
	doc := parseSitemap(data)
	if len(doc.locs) == 0 || len(doc.locs) >= 2000 {
		t.Fatalf("it should read out some of the URLs (not 0, and not all of them), got %d", len(doc.locs))
	}
	for i, l := range doc.locs {
		if want := fmt.Sprintf("http://a.example.com/p/%d", i); l != want {
			t.Fatalf("entry %d is contaminated by the partial tail at the cut: %q", i, l)
		}
	}
}

func TestSitemapRootName(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"urlset", `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">`, "urlset"},
		{"sitemapindex", `<?xml version="1.0"?><sitemapindex xmlns="x">`, "sitemapindex"},
		{"BOM plus declaration plus stylesheet plus comment", "\xef\xbb\xbf<?xml version=\"1.0\"?>\n<?xml-stylesheet type=\"text/xsl\" href=\"s.xsl\"?>\n<!-- generated <urlset> by x -->\n<sitemapindex>", "sitemapindex"},
		{"namespace prefix", `<sm:sitemapindex xmlns:sm="x">`, "sitemapindex"},
		{"upper case", `<URLSET>`, "urlset"},
		{"a newline right after the root element", "<urlset\nxmlns=\"x\">", "urlset"},
		{"self-closing", `<urlset/>`, "urlset"},
		{"feed", `<?xml version="1.0"?><rss version="2.0">`, "rss"},
		{"HTML error page", `<!DOCTYPE html><html><head>`, "html"},
		{"a DOCTYPE with an internal subset gives up", `<!DOCTYPE urlset [<!ENTITY x "y">]><urlset>`, ""},
		{"the comment is never closed", `<!-- <urlset>`, ""},
		{"the declaration is never closed", `<?xml version="1.0"`, ""},
		{"plain text", "http://a.example.com/x\nhttp://a.example.com/y\n", ""},
		{"empty", "", ""},
	} {
		if got := sitemapRootName([]byte(tc.in)); got != tc.want {
			t.Errorf("%s: sitemapRootName = %q, want %q", tc.name, got, tc.want)
		}
	}
	// Only the first short stretch is examined: an element that appears only far in must not be
	// taken for the root
	far := strings.Repeat("x", 20<<10) + "<urlset>"
	if got := sitemapRootName([]byte(far)); got != "" {
		t.Errorf("the root element is not in the first stretch, it should not be recognised, got %q", got)
	}
}

func TestParseSitemap(t *testing.T) {
	idx := parseSitemap([]byte(wktIndex("http://a/x.xml", "http://a/y.php?t=1")))
	if !idx.index || len(idx.locs) != 2 {
		t.Errorf("an index should be marked as index and read out 2 entries, got %+v", idx)
	}

	set := parseSitemap([]byte("<urlset><url><loc>\n  http://a/p1  \n</loc></url><url><loc>http://a/p2</loc></url></urlset>"))
	if set.index || !reflect.DeepEqual(set.locs, []string{"http://a/p1", "http://a/p2"}) {
		t.Errorf("a urlset should read out 2 entries with the whitespace stripped, got %+v", set)
	}

	text := parseSitemap([]byte("\xef\xbb\xbfhttp://a/t1\r\nhttp://a/t2\nnot a url\n   https://a/t3?q=1   \n"))
	if text.index || !reflect.DeepEqual(text.locs, []string{"http://a/t1", "http://a/t2", "https://a/t3?q=1"}) {
		t.Errorf("the URLs read out of a text sitemap are wrong: %+v", text)
	}

	// A feed and HTML are neither a sitemap nor text: it keeps using the <loc> regex, and if there
	// is none there is none
	for _, in := range []string{`<rss><channel><item><link>http://a/x</link></item></channel></rss>`, `<html><a href="http://a/x">x</a></html>`} {
		if d := parseSitemap([]byte(in)); len(d.locs) != 0 || d.index {
			t.Errorf("%q should not read out any URL: %+v", in, d)
		}
	}

	// At most 3000 entries are read out of a single file (the old cap)
	var b strings.Builder
	b.WriteString("<urlset>")
	for i := 0; i < 3500; i++ {
		fmt.Fprintf(&b, "<url><loc>http://a/%d</loc></url>", i)
	}
	b.WriteString("</urlset>")
	if d := parseSitemap([]byte(b.String())); len(d.locs) != 3000 {
		t.Errorf("a single file should read out at most 3000 entries, got %d", len(d.locs))
	}
}

func TestPickRoundRobin(t *testing.T) {
	key := func(s string) string { return s[:1] } // group by first letter
	urls := []string{"a1", "a2", "a3", "b1", "c1", "c2"}

	// Within the cap: returned as they are, order unchanged
	if got := pickRoundRobin(urls, 6, key); !reflect.DeepEqual(got, urls) {
		t.Errorf("within the cap it should return the input as is, got %v", got)
	}
	if got := pickRoundRobin(urls, 100, key); !reflect.DeepEqual(got, urls) {
		t.Errorf("within the cap it should return the input as is, got %v", got)
	}
	// Over the cap: one taken from each group in turn, groups ordered by first appearance, members
	// within a group in document order
	if got, want := pickRoundRobin(urls, 5, key), []string{"a1", "b1", "c1", "a2", "c2"}; !reflect.DeepEqual(got, want) {
		t.Errorf("round-robin result %v, want %v", got, want)
	}
	if got, want := pickRoundRobin(urls, 3, key), []string{"a1", "b1", "c1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("round-robin result %v, want %v", got, want)
	}
	if got := pickRoundRobin(urls, 0, key); got != nil {
		t.Errorf("a cap of 0 should return nil, got %v", got)
	}
}

// As long as the number of groups is within the cap, no group is dropped entirely. This is the
// core guarantee of "no starvation".
func TestPickRoundRobinNeverDropsAGroup(t *testing.T) {
	var urls []string
	for i := 0; i < 400; i++ {
		urls = append(urls, fmt.Sprintf("big-%d", i))
	}
	for g := 0; g < 99; g++ {
		urls = append(urls, fmt.Sprintf("small%02d-0", g), fmt.Sprintf("small%02d-1", g))
	}
	key := func(s string) string { return strings.SplitN(s, "-", 2)[0] }
	// One big group with 400 members + 99 small groups of 2 members each. A cap of 200 is exactly
	// enough for two rounds of one per group
	got := pickRoundRobin(urls, 200, key)
	if len(got) != 200 {
		t.Fatalf("it should pick exactly 200, got %d", len(got))
	}
	groups := map[string]int{}
	seen := map[string]bool{}
	for _, u := range got {
		groups[key(u)]++
		if seen[u] {
			t.Fatalf("picked %s twice", u)
		}
		seen[u] = true
	}
	if len(groups) != 100 {
		t.Errorf("not one of the 100 groups should be missing, got %d", len(groups))
	}
	for g := 0; g < 99; g++ {
		if groups[fmt.Sprintf("small%02d", g)] != 2 {
			t.Errorf("both members of small group %02d should be kept (there are only 2 in all), got %d", g, groups[fmt.Sprintf("small%02d", g)])
		}
	}
}

func TestShapeKey(t *testing.T) {
	same := [][2]string{
		{"http://h/blog/post-1000", "http://h/blog/post-1007"},
		{"http://h/p/123?a=1&b=2", "http://h/p/456?b=9&a=8"},
		{"http://h/a/b/c/d", "http://h/a/b/x/y"}, // only the first two segments are looked at
		{"http://h/item/12345", "http://h/item/9999999"},
		{"http://h/x/a3f9c1e07b", "http://h/x/00ff00ff00"}, // hex strings
		{"http://H/Blog/Post-1", "http://h/blog/post-1"},
		{"http://h/news/2023-05-12-title", "http://h/news/2024-01-02-title"},
	}
	for _, p := range same {
		if a, b := shapeKey(p[0]), shapeKey(p[1]); a != b {
			t.Errorf("should be the same shape:\n %s -> %s\n %s -> %s", p[0], a, p[1], b)
		}
	}
	diff := [][2]string{
		{"http://h/search", "http://h/account"},
		{"http://h/x.php", "http://h/x.html"},
		{"http://h/s?q=1", "http://h/s?q=1&page=2"},
		{"http://h/s", "http://h/s?q=1"},
		{"http://a/x", "http://b/x"},
		{"http://h/api/v1/a", "http://h/api/v2/a"}, // a single digit does not fold: different versions
		{"http://h/blog/post-1", "http://h/blog/tag-1"},
		{"http://h/about-us", "http://h/pricing"}, // single pages at the root each get their own shape
		{"http://h/", "http://h/about-us"},
	}
	for _, p := range diff {
		if a, b := shapeKey(p[0]), shapeKey(p[1]); a == b {
			t.Errorf("should be different shapes: %s and %s are both %s", p[0], p[1], a)
		}
	}
}

func TestFoldShapeSegment(t *testing.T) {
	for in, want := range map[string]string{
		"12345":                                "{id}",
		"deadbeefcafe":                         "{id}",
		"123e4567-e89b-12d3-a456-426614174000": "{id}",
		"Ab3dEf9GhIjK":                         "{id}",
		"post-1000":                            "post-#",
		"2023-05-12-title":                     "#-#-#-title",
		"v2":                                   "v2",
		"page-7":                               "page-7",
		"About-Us":                             "about-us",
		"":                                     "",
	} {
		if got := foldShapeSegment(in); got != want {
			t.Errorf("foldShapeSegment(%q) = %q, want %q", in, got, want)
		}
	}
}

// Grouping by the first path segment: a discovered host adopts only a dozen or so entries, and
// they have to be spread across different top-level directories.
func TestFirstSegmentKey(t *testing.T) {
	if firstSegmentKey("http://h/blog/a") != firstSegmentKey("http://h/blog/b/c?q=1") {
		t.Error("the same top-level directory should be the same group")
	}
	if firstSegmentKey("http://h/blog/a") == firstSegmentKey("http://h/shop/a") {
		t.Error("different top-level directories should be different groups")
	}
	if firstSegmentKey("http://a/blog") == firstSegmentKey("http://b/blog") {
		t.Error("different hosts should be different groups")
	}
	if firstSegmentKey("http://h/") != firstSegmentKey("http://h/?p=1") {
		t.Error("the root path should be the same group")
	}
	if firstSegmentKey("http://h/123/x") != firstSegmentKey("http://h/456/y") {
		t.Error("a purely numeric top-level segment should fold into the same group")
	}
}

// The read ledger: going over the adoption cap, filling up the candidate pool, and not finishing
// the child files of an index all have to be recorded honestly.
func TestWellKnownStatsCountOverflowHonestly(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprintf(w, "Sitemap: %s/big-a.xml\nSitemap: %s/big-b.xml\nSitemap: %s/idx.xml\n", o, o, o)
		case "/big-a.xml":
			var locs []string
			for i := 0; i < 3000; i++ {
				locs = append(locs, fmt.Sprintf("%s/blog/post-%d", o, 1000+i))
			}
			fmt.Fprint(w, wktURLSet(locs...))
		case "/big-b.xml":
			locs := []string{o + "/search", o + "/account/orders", o + "/tools/convert", o + "/support/tickets", o + "/api/v1/status"}
			for i := 0; i < 2995; i++ {
				locs = append(locs, fmt.Sprintf("%s/news/item-%d", o, 1000+i))
			}
			fmt.Fprint(w, wktURLSet(locs...))
		case "/idx.xml":
			var locs []string
			for i := 0; i < 30; i++ {
				locs = append(locs, fmt.Sprintf("%s/child%02d.xml", o, i))
			}
			fmt.Fprint(w, wktIndex(locs...))
		default:
			http.NotFound(w, r)
		}
	})
	c := wktCrawler(t, []string{site.origin() + "/"}, nil, nil)
	var logs []string
	c.Log = func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }
	seeds := wktSeeds(t, c)

	st := c.WellKnownStats()
	if st.Candidates != maxWellKnownPool || st.PoolDropped != 6000-maxWellKnownPool {
		// 6000 valid candidates, a pool of 4000, 2000 dropped
		t.Errorf("candidates %d should be %d, and %d dropped after the pool filled up should be %d", st.Candidates, maxWellKnownPool, st.PoolDropped, 6000-maxWellKnownPool)
	}
	if st.Adopted != maxWellKnownURLs || len(seeds) != maxWellKnownURLs {
		t.Errorf("the adopted count should be %d, got %d (entries %d)", maxWellKnownURLs, st.Adopted, len(seeds))
	}
	// 12 slots: the 3 declared ones + 9 child files; idx.xml has 30 child files, only 9 are read,
	// 21 are not read
	if st.UnreadSitemaps != 21 {
		t.Errorf("9 of the 30 child files in the index were read, 21 should be recorded as not read, got %d", st.UnreadSitemaps)
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "over the cap 500") || !strings.Contains(joined, "beyond the read cap") {
		t.Errorf("the truncated part should be explained in the log:\n%s", joined)
	}
}

// The "group" coverage of the round-robin pick is never lower than that of the first max entries
// in document order: every "group" the latter touches, the former touches too.
//
// Only the coverage of "groups" (the groups shapeKey assigns) is guaranteed, no other measure: the
// number of distinct signatures after the engine deduplicates by endpoint signature was measured
// during the review to be lower than document order in a few windows (a group is coarser grained
// than a signature, and the members of one group may be different signatures). So neither this
// comment nor any other says "the signature count is never lower".
//
// The proof of group coverage is short -- the groups that appear in the first max entries in
// document order must rank in the first max positions of "the group order by first appearance",
// and the first round of the round-robin takes exactly one per group until max are taken.
// Here it is tested as a property over a batch of randomly generated shape distributions.
func TestPickRoundRobinCoversEveryGroupThatDocumentOrderCovers(t *testing.T) {
	rng := rand.New(rand.NewSource(20260930))
	for round := 0; round < 200; round++ {
		nGroups := 1 + rng.Intn(900)
		n := 500 + rng.Intn(3500)
		var urls []string
		seen := map[string]bool{}
		for len(urls) < n {
			// A power law: a few big groups + a great many small ones
			g := int(float64(nGroups) * rng.Float64() * rng.Float64() * rng.Float64())
			u := fmt.Sprintf("http://h/g%d/item-%d", g, len(urls))
			if !seen[u] {
				seen[u] = true
				urls = append(urls, u)
			}
		}
		docOrder := map[string]bool{}
		for _, u := range urls[:500] {
			docOrder[shapeKey(u)] = true
		}
		picked := pickRoundRobin(urls, 500, shapeKey)
		if len(picked) != 500 {
			t.Fatalf("data set %d: it should pick 500, got %d", round, len(picked))
		}
		got := map[string]bool{}
		for _, u := range picked {
			got[shapeKey(u)] = true
		}
		for k := range docOrder {
			if !got[k] {
				t.Fatalf("data set %d: shape %q, covered by the first 500 entries in document order, was dropped by the round-robin pick", round, k)
			}
		}
		if len(got) < len(docOrder) {
			t.Fatalf("data set %d: the number of shapes covered, %d, is lower than document order's %d", round, len(got), len(docOrder))
		}
	}
}
