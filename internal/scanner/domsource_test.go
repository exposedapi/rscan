package scanner

import (
	"net/http"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/model"
)

func slotsFor(t *testing.T, target DOMTarget) []slot {
	t.Helper()
	return buildSlots(target, "xqtest01", maxDOMParamsPerPage)
}

// TestFragmentProbeNeverTouchesQuery is the single most important one at this layer.
//
// The reason a fragment probe can pass through a WAF is precisely that the fragment is never
// sent out with the HTTP request at all. The moment one parameter leaks into the query string
// that property is void: measurement shows that packing a dozen-odd unfamiliar parameters into
// the URL makes Akamai return a block page outright, while the very same page is completely
// normal when only the fragment is used.
func TestFragmentProbeNeverTouchesQuery(t *testing.T) {
	target := DOMTarget{
		URL:    "https://a.example.com/recherche",
		Params: []string{"search_api_fulltext", "sort", "page"},
	}
	u := FragmentProbeURL(target.URL, FragmentSlots(slotsFor(t, target)))

	hash := strings.Index(u, "#")
	if hash < 0 {
		t.Fatalf("the probe URL should carry a fragment: %s", u)
	}
	if strings.Contains(u[:hash], "?") {
		t.Errorf("a fragment probe must never write anything into the query string, got %s", u[:hash])
	}
	if !strings.HasPrefix(u[hash:], "#?") {
		t.Errorf("the fragment should be built in the query string form, got %s", u[hash:])
	}
	for _, p := range target.Params {
		if !strings.Contains(u[hash:], p+"=") {
			t.Errorf("parameter %s missing from the fragment: %s", p, u[hash:])
		}
	}
}

// TestFragmentProbeCoversBothReadingStyles verifies that one fragment covers both styles of reading at once.
func TestFragmentProbeCoversBothReadingStyles(t *testing.T) {
	target := DOMTarget{URL: "https://a.example.com/p", Params: []string{"q"}}
	slots := slotsFor(t, target)
	u := FragmentProbeURL(target.URL, FragmentSlots(slots))
	frag := u[strings.Index(u, "#")+1:]

	var whole, perParam string
	for _, s := range slots {
		switch s.kind {
		case slotFragmentWhole:
			whole = s.taint
		case slotFragmentQuery:
			if s.param == "q" {
				perParam = s.taint
			}
		}
	}
	// A script that parses the fragment gets the taint of a single parameter
	if !strings.Contains(frag, "q="+perParam) {
		t.Errorf("the fragment should carry a taint distinguished per parameter: %s", frag)
	}
	// A script that reads the whole fragment gets the entire string, which contains the taint too
	if !strings.Contains(frag, whole) {
		t.Errorf("the fragment should carry the taint standing for the whole-fragment reading: %s", frag)
	}
}

// TestQueryProbeIsBatched verifies that the query string probe is cut into small batches.
// Packing too many unfamiliar parameters in at once is exactly what triggers the WAF.
func TestQueryProbeIsBatched(t *testing.T) {
	target := DOMTarget{
		URL:    "https://a.example.com/s",
		Params: []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"},
	}
	urls := QueryProbeURL(target.URL, QuerySlots(slotsFor(t, target)))
	if len(urls) < 2 {
		t.Fatalf("it should be split into batches when there are more parameters, got only %d URLs", len(urls))
	}
	for _, u := range urls {
		n := strings.Count(u, "=")
		if n > maxQueryProbeParams {
			t.Errorf("the number of parameters in one batch exceeds the cap %d: %s", maxQueryProbeParams, u)
		}
		if strings.Contains(u, "#") {
			t.Errorf("a query string probe should not carry a fragment: %s", u)
		}
	}
}

// TestQueryProbeSkipsBracketParams verifies that parameters with square brackets never enter the query string.
// Drupal facet parameters such as f[0] are very easily read as an attack signature once put in
// the query string, and they are almost never an XSS entry point.
func TestQueryProbeSkipsBracketParams(t *testing.T) {
	target := DOMTarget{URL: "https://a.example.com/s", Params: []string{"f[0]", "q"}}
	urls := QueryProbeURL(target.URL, QuerySlots(slotsFor(t, target)))
	for _, u := range urls {
		if strings.Contains(u, "f%5B0%5D") || strings.Contains(u, "f[0]") {
			t.Errorf("a parameter with square brackets should not enter the query string probe: %s", u)
		}
	}
	if !safeParamName("search_api_fulltext") {
		t.Error("an ordinary parameter name should be accepted")
	}
	for _, bad := range []string{"f[0]", "a b", "x<y", "", strings.Repeat("a", 65)} {
		if safeParamName(bad) {
			t.Errorf("%q should not be accepted", bad)
		}
	}
}

func TestPayloadURLPerSlotKind(t *testing.T) {
	base := "https://a.example.com/p?keep=1"
	payload := "<svg onload=alert(1)>"

	cases := []struct {
		name  string
		s     slot
		check func(string) bool
		want  string
	}{
		{"whole fragment", slot{kind: slotFragmentWhole},
			func(u string) bool { return strings.Contains(u, "#%3Csvg") }, "the fragment is the encoded payload directly"},
		{"fragment query string", slot{kind: slotFragmentQuery, param: "q"},
			func(u string) bool { return strings.Contains(u, "#?q=%3Csvg") }, "the fragment holds ?q=payload"},
		{"fragment bare key-value", slot{kind: slotFragmentBare, param: "q"},
			func(u string) bool { return strings.Contains(u, "#q=%3Csvg") }, "the fragment holds q=payload"},
		{"query string", slot{kind: slotQuery, param: "q"},
			func(u string) bool { return strings.Contains(u, "q=%3Csvg") && !strings.Contains(u, "#") }, "written into the query string with no fragment"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			u := PayloadURL(base, c.s, payload)
			if !c.check(u) {
				t.Errorf("%s, got %s", c.want, u)
			}
			if !strings.Contains(u, "keep=1") {
				t.Errorf("the existing query parameter should be preserved: %s", u)
			}
		})
	}
}

// TestAttributeSingleTaint verifies that a single taint is attributed accurately to the parameter it came from.
func TestAttributeSingleTaint(t *testing.T) {
	target := DOMTarget{URL: "https://a.example.com/p", Params: []string{"q", "name"}}
	slots := slotsFor(t, target)

	var want slot
	for _, s := range slots {
		if s.kind == slotFragmentQuery && s.param == "name" {
			want = s
		}
	}
	got, ok := attribute(slots, "<div>"+want.taint+"</div>")
	if !ok {
		t.Fatal("attribution should succeed")
	}
	if got.param != "name" || got.kind != slotFragmentQuery {
		t.Errorf("attribution wrong: got %s", got.Label())
	}
}

// TestAttributeMultipleTaintsMeansWholeFragment verifies the case of reading the whole fragment.
//
// One probe puts several taints into the fragment. If several of them appear in the sink's
// value at the same time, it means the script reads the whole fragment rather than one
// parameter, so it is attributed to "the whole fragment" and reported once only; otherwise the
// same single problem would be reported over and over as a dozen-odd items.
func TestAttributeMultipleTaintsMeansWholeFragment(t *testing.T) {
	target := DOMTarget{URL: "https://a.example.com/p", Params: []string{"q", "name", "id"}}
	slots := slotsFor(t, target)

	var all []string
	for _, s := range slots {
		if s.IsFragment() {
			all = append(all, s.taint)
		}
	}
	got, ok := attribute(slots, "<div>"+strings.Join(all, "&")+"</div>")
	if !ok {
		t.Fatal("attribution should succeed")
	}
	if got.kind != slotFragmentWhole {
		t.Errorf("several taints appearing at once should be attributed to the whole fragment, got %s", got.Label())
	}
}

func TestAttributeNoMatch(t *testing.T) {
	slots := slotsFor(t, DOMTarget{URL: "https://a.example.com/p", Params: []string{"q"}})
	if _, ok := attribute(slots, "<div>the page's own content</div>"); ok {
		t.Error("nothing should be attributed when no taint is present")
	}
}

// TestBuildDOMTargetsIncludesFormActions verifies that a page which is only pointed at by a
// form, with no link pointing to it at all, still becomes a detection target. That is exactly
// how the search page in the real case was found.
func TestBuildDOMTargetsIncludesFormActions(t *testing.T) {
	pages := []string{"https://a.example.com/"}
	points := []*model.InjectionPoint{
		{
			Base: &model.Request{
				Method: http.MethodGet, URL: "https://a.example.com/recherche",
				BodyKind: model.BodyNone,
			},
			Location: model.LocQuery, Name: "search_api_fulltext",
		},
	}
	targets := BuildDOMTargets(pages, points, nil, nil)

	var found *DOMTarget
	for i := range targets {
		if strings.HasSuffix(targets[i].URL, "/recherche") {
			found = &targets[i]
		}
	}
	if found == nil {
		t.Fatalf("a form's submit URL should become a detection target, got %+v", targets)
	}
	hit := false
	for _, p := range found.Params {
		if p == "search_api_fulltext" {
			hit = true
		}
	}
	if !hit {
		t.Errorf("a form field name should become a candidate parameter of that page, got %v", found.Params)
	}
}

// TestDedupeNamesPrefersPageOwnParams verifies that the page's own parameters are ordered before the generic ones.
func TestDedupeNamesPrefersPageOwnParams(t *testing.T) {
	names := dedupeNames("https://a.example.com/p?zzz_own=1", []string{"from_form"}, 5)
	if len(names) != 5 {
		t.Fatalf("it should be filled up to 5, got %d", len(names))
	}
	if names[0] != "zzz_own" {
		t.Errorf("the page's own parameter should be ordered first, got %v", names)
	}
	if names[1] != "from_form" {
		t.Errorf("the parameter coming from the form should be ordered second, got %v", names)
	}
}

// TestTaintSuffixNoPrefixCollision covers an attribution error that was really hit once.
//
// Attribution works by substring matching. When the suffix is not of a fixed length,
// prefix+"a" becomes prefix+"aa"'s prefix, and the moment the 27th slot appears the slots
// before it start getting mixed up with one another -- measurement showed it as a localStorage
// match being attributed to some parameter of location.hash.
func TestTaintSuffixNoPrefixCollision(t *testing.T) {
	seen := map[string]bool{}
	var all []string
	for i := 0; i < 200; i++ {
		s := taintSuffix(i)
		if seen[s] {
			t.Fatalf("suffix number %d is a duplicate: %q", i, s)
		}
		seen[s] = true
		all = append(all, s)
	}
	for i, a := range all {
		for j, b := range all {
			if i != j && strings.HasPrefix(b, a) {
				t.Fatalf("suffix %q is %q's prefix, substring matching will mix up the numbering", a, b)
			}
		}
	}
}

// TestAttributeWithManySlots verifies that attribution stays accurate when there are many slots.
func TestAttributeWithManySlots(t *testing.T) {
	target := DOMTarget{URL: "https://a.example.com/p", Params: []string{
		"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l",
	}}
	slots := buildSlots(target, "xqtest01", maxDOMParamsPerPage)
	if len(slots) < 27 {
		t.Fatalf("this case only means something with more than 26 slots, got %d", len(slots))
	}

	for i := range slots {
		want := slots[i]
		got, ok := attribute(slots, "<div>"+want.taint+"</div>")
		if !ok {
			t.Fatalf("attribution failed for slot %d", i)
		}
		if got.taint != want.taint {
			t.Errorf("attribution wrong for slot %d: want %s, got %s", i, want.Label(), got.Label())
		}
	}
}

// TestNonURLSourcesPresent verifies that every non-URL input source is among the slots.
func TestNonURLSourcesPresent(t *testing.T) {
	slots := buildSlots(DOMTarget{URL: "https://a.example.com/p"}, "xqtest01", 4)
	want := map[string]bool{
		"window.name": false, "document.referrer": false,
		"postMessage": false, "localStorage": false, "document.cookie": false,
	}
	for _, s := range NonURLSlots(slots) {
		if _, ok := want[s.Label()]; ok {
			want[s.Label()] = true
		}
		if s.IsURL() {
			t.Errorf("%s should not be treated as a URL position", s.Label())
		}
	}
	for k, hit := range want {
		if !hit {
			t.Errorf("input source %s missing", k)
		}
	}

	st := SourceTaintsFor(NonURLSlots(slots))
	if st.Name == "" || st.Referrer == "" || st.Message == "" || st.Storage == "" || st.Cookie == "" {
		t.Errorf("the setup instructions are incomplete: %+v", st)
	}
	if st.Name == st.Referrer {
		t.Error("different input sources must use different taints, otherwise attribution is impossible")
	}
}

// TestURLSinkRequiresTaintAtStart covers one systematic false positive.
//
// Many sites splice the current page's URL back into some link (language switcher, share
// button, canonical), so adding any parameter at all to the URL makes it appear in some
// a.href. Measurement on one site produced over two hundred "any parameter flows into a.href"
// items across dozens of pages because of this, all of it noise.
//
// The criterion is identical to the one on the reflected side: the javascript: pseudo-protocol
// only takes effect when it fills the whole URL, and landing in the middle of
// /page?x=<taint> makes it just a piece of ordinary text.
func TestURLSinkRequiresTaintAtStart(t *testing.T) {
	const taint = "xqabc12aa"

	exploitable := []string{
		taint,
		taint + "/path",
		"  " + taint,
		string([]byte{0x09, 0x0a}) + taint,
	}
	for _, v := range exploitable {
		if !controlsURLStart(v, taint) {
			t.Errorf("the taint occupies the start, it should be judged controllable: %q", v)
		}
	}

	notExploitable := []string{
		"/page?x=" + taint,
		"/page?x=" + taint + "&y=1",
		"https://a.example.com/?q=" + taint,
		"/a/" + taint + "/b",
		"javascript:alert(1)" + taint,
	}
	for _, v := range notExploitable {
		if controlsURLStart(v, taint) {
			t.Errorf("the taint lands in the middle of the URL, it should not be judged controllable: %q", v)
		}
	}
}

// TestURLSinksListed verifies that every sink which receives a URL is on the register.
// Miss one, and whole swathes of false positives reappear on that sink.
func TestURLSinksListed(t *testing.T) {
	for _, s := range []string{
		"a.href", "script.src", "iframe.src", "img.src", "form.action",
		"object.data", "location.href", "location.assign", "location.replace",
		"window.open", "setAttribute:href", "setAttribute:src",
	} {
		if !urlSinks[s] {
			t.Errorf("%s receives a URL, it must be registered in urlSinks", s)
		}
	}
	// HTML and code sinks are not bound by this rule: a taint landing in the middle can inject all the same
	for _, s := range []string{"innerHTML", "document.write", "eval", "Function", "setAttribute:onerror"} {
		if urlSinks[s] {
			t.Errorf("%s is not a URL sink, it should not be bound by the start-of-string rule", s)
		}
	}
}

// TestDOMPatternCapping verifies that one single data-flow pattern cannot flood the screen.
func TestDOMPatternCapping(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []string{"https://a.example.com/"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	sc := New(cfg, nil, nil)

	kept := 0
	for i := 0; i < 30; i++ {
		// Different parameter names, but the same piece of code behind them, so they should be counted together
		src := "location.search:param" + string(rune('a'+i%26))
		if ok, _ := sc.takeDOMPattern(src, "innerHTML"); ok {
			kept++
		}
	}
	if kept != maxPerDOMPattern {
		t.Errorf("at most %d items are kept per pattern, got %d", maxPerDOMPattern, kept)
	}

	// Different sinks are counted separately
	if ok, _ := sc.takeDOMPattern("location.search:x", "eval"); !ok {
		t.Error("a different sink should be counted independently")
	}

	folded := sc.DOMPatternSummary()
	if folded["location.search -> innerHTML"] != 30 {
		t.Errorf("the fold statistics should record the full count, got %v", folded)
	}
}
