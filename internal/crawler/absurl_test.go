package crawler

import (
	"strings"
	"testing"
)

func pathsOf(es []MinedEndpoint) []string {
	var out []string
	for _, e := range es {
		out = append(out, e.Path)
	}
	return out
}

func findEndpoint(es []MinedEndpoint, path string) *MinedEndpoint {
	for i := range es {
		if es[i].Path == path {
			return &es[i]
		}
	}
	return nil
}

func hasStr(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

// The one from the portal, carried over verbatim.
//
// This is the very problem absolute-URL mining exists to solve: jsPathRe requires a leading /, so
// not one cross-host API written in the full form is visible. Under a wildcard scan
// m.stock.example.com is within the authorised range, and returnUrl is exactly the kind of
// parameter most worth probing.
const portalAbsSnippet = `
	var LCS = "https://isale.land.example.com/LCS/?SYAppType=pc&SYPageType=" + t
		+ "&lat=" + lat + "&lan=" + lan + "&zoom=" + z;
	location.href = "https://m.stock.example.com/financeMember/agreement?returnUrl=" + encodeURIComponent(u);`

func TestFindsCrossHostEndpoints(t *testing.T) {
	es := MineAbsEndpoints(portalAbsSnippet)
	lcs := findEndpoint(es, "https://isale.land.example.com/LCS/")
	if lcs == nil {
		t.Fatalf("the LCS endpoint was not mined, got %v", pathsOf(es))
	}
	for _, want := range []string{"SYAppType", "SYPageType", "lat", "lan", "zoom"} {
		if !hasStr(lcs.Params, want) {
			t.Errorf("the LCS endpoint is missing parameter %s, got %v", want, lcs.Params)
		}
	}
	ag := findEndpoint(es, "https://m.stock.example.com/financeMember/agreement")
	if ag == nil || !hasStr(ag.Params, "returnUrl") {
		t.Errorf("the returnUrl one was not mined, got %v", pathsOf(es))
	}
}

// The protocol-relative form must be recognised too. On older sites this is even more common than
// the full form -- measured, foot.js had 13 protocol-relative against 6 full, title.js 8 against 1.
func TestProtocolRelativeIsMined(t *testing.T) {
	js := `var u = "//ac.o2.example.com/php/show.php?loc_id=119&func_type=1&v=1&ran=" + Math.random();`
	e := findEndpoint(MineAbsEndpoints(js), "//ac.o2.example.com/php/show.php")
	if e == nil {
		t.Fatalf("the protocol-relative URL was not recognised")
	}
	for _, want := range []string{"loc_id", "func_type", "v", "ran"} {
		if !hasStr(e.Params, want) {
			t.Errorf("missing parameter %s, got %v", want, e.Params)
		}
	}
}

// XML namespaces and licence URLs are not endpoints.
//
// These are everywhere in minified artifacts -- every script that uses SVG carries a w3.org entry.
// Without excluding them they take up the slots first and the real endpoints cannot get in.
func TestSpecHostsAreSkipped(t *testing.T) {
	js := `
		el.setAttribute("xmlns", "http://www.w3.org/2000/svg");
		var s = "http://schema.org/Product";
		var l = "https://opensource.org/licenses/MIT";`
	if got := MineAbsURLs(js); len(got) != 0 {
		t.Errorf("specification URLs should not be kept, got %v", got)
	}
}

// Static assets are not entry points.
func TestStaticAssetsAreSkipped(t *testing.T) {
	js := `
		var a = "https://cdn.example.net/app/main.js";
		var b = "//img.example.net/logo.png";
		var c = "https://cdn.example.net/style/app.css";`
	if got := MineAbsURLs(js); len(got) != 0 {
		t.Errorf("static assets should not be kept, got %v", got)
	}
}

// An image transformation API is not an application entry point.
//
// Measured on bing.html: 25 of the 40 endpoint slots were taken by resizing URLs from
// cdn-dynmedia-1.microsoft.com, and the parameters on every one of them were
// resMode,op_usm,wid,hei,qlt,fmt,fit. URLs of this kind have no extension, they can only be
// recognised from the shape of their parameters.
func TestImageTransformEndpointsAreSkipped(t *testing.T) {
	js := `var i = "https://cdn.example.net/is/image/corp/hero?resMode=sharp2&op_usm=1.5&wid=1920&hei=1080&qlt=100&fit=constrain";`
	if got := MineAbsEndpoints(js); len(got) != 0 {
		t.Errorf("an image transformation URL should not be reported as an endpoint, got %v", pathsOf(got))
	}
}

// As soon as one parameter is not a resizing knob, it has to be kept.
//
// Better to keep too much: the cost of missing one real endpoint is far higher than that of probing
// one extra image URL.
func TestMixedParamsSurviveAssetFilter(t *testing.T) {
	js := `var i = "https://cdn.example.net/render?wid=100&hei=100&callback=draw";`
	if got := MineAbsEndpoints(js); len(got) != 1 {
		t.Errorf("the one with callback should be kept, got %v", pathsOf(got))
	}
}

// The same endpoint appearing dozens of times on one page is the norm, so the merge must happen
// before the truncation.
//
// Measured on bing.html: go.microsoft.com/fwlink alone took 4 slots; truncate first and not one
// endpoint from the second half of the page gets in.
func TestDedupeHappensBeforeCap(t *testing.T) {
	var b strings.Builder
	// first 60 duplicates, then one unique entry. only with the merge first does that last one get in.
	for i := 0; i < 60; i++ {
		b.WriteString(`x("https://a.example.net/fwlink?linkid=1");` + "\n")
	}
	b.WriteString(`y("https://b.example.net/uniq?zzqOnly=1");` + "\n")
	es := MineAbsEndpoints(b.String())
	if findEndpoint(es, "https://b.example.net/uniq") == nil {
		t.Errorf("the duplicates ate every slot, the unique one did not get in: %v", pathsOf(es))
	}
	if n := len(es); n > maxAbsEndpointsPerScript {
		t.Errorf("over the cap: %d", n)
	}
}

// The slots must be counted separately from the relative paths, otherwise it is trading an old
// capability for a new one.
func TestAbsBudgetIsSeparateFromPaths(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 200; i++ {
		b.WriteString(`load("https://cdn` + string(rune('a'+i%26)) + string(rune('a'+i/26)) + `.example.net/p/x");` + "\n")
	}
	b.WriteString(`go("/internal/admin/panel");` + "\n")
	if !hasStr(MinePaths(b.String()), "/internal/admin/panel") {
		t.Error("relative paths were squeezed out by absolute URLs -- that is a negative optimisation")
	}
}

// &amp; in an HTML attribute gives every parameter name one extra amp; prefix to carry.
func TestAmpEntityIsStrippedFromParamNames(t *testing.T) {
	js := `<a href="https://x.example.net/go?a=1&amp;target=2&amp;next=3">`
	e := findEndpoint(MineAbsEndpoints(js), "https://x.example.net/go")
	if e == nil {
		t.Fatalf("the endpoint was not mined")
	}
	for _, p := range e.Params {
		if strings.HasPrefix(p, "amp;") {
			t.Errorf("a parameter name carries the amp; prefix: %v", e.Params)
		}
	}
	if !hasStr(e.Params, "target") || !hasStr(e.Params, "next") {
		t.Errorf("wrong parameter names: %v", e.Params)
	}
}

// A URL with no parameters does not count as an endpoint, but it is still a link worth following.
func TestBareURLIsLinkNotEndpoint(t *testing.T) {
	js := `var u = "https://m.land.example.com/api/userAgreeStatus";`
	if got := MineAbsEndpoints(js); len(got) != 0 {
		t.Errorf("with no parameters it should not count as an endpoint, got %v", pathsOf(got))
	}
	if got := MineAbsURLs(js); !hasStr(got, "https://m.land.example.com/api/userAgreeStatus") {
		t.Errorf("it should be kept as a link, got %v", got)
	}
}

// A concatenated URL is not a real URL.
func TestTemplatedHostsAreSkipped(t *testing.T) {
	js := "var u = \"https://${env}.example.net/api\"; var v = \"//%s.example.net/api\";"
	if got := MineAbsURLs(js); len(got) != 0 {
		t.Errorf("a host carrying a placeholder should not be kept, got %v", got)
	}
}

func TestAbsEmptyInput(t *testing.T) {
	if got := MineAbsURLs(""); len(got) != 0 {
		t.Errorf("empty input should return empty")
	}
	if got := MineAbsEndpoints(""); len(got) != 0 {
		t.Errorf("empty input should return empty")
	}
}

// A search parameter must never be taken for an image knob.
//
// This guard was paid for with a missed finding written in by hand: the first draft's assetParams
// held q, w, h, size, format, so a "?q=" search API -- the most valuable kind of endpoint there is
// -- was taken for an image transformation URL and dropped outright. Write a noise-reduction rule
// one notch too wide and the price is a whole class of missed findings.
func TestSearchParamsAreNeverAssetParams(t *testing.T) {
	for _, p := range []string{"q", "w", "h", "s", "size", "format", "query",
		"keyword", "search", "callback", "url", "redirect", "next", "lang"} {
		if assetParams[p] {
			t.Errorf("%s should not be in the image knob table -- it is a common application parameter", p)
		}
	}
	js := `var u = "https://s.example.net/search?q=hello";`
	if e := findEndpoint(MineAbsEndpoints(js), "https://s.example.net/search"); e == nil {
		t.Error("the single-parameter search endpoint was filtered out")
	}
}

// Too few parameters does not trigger the image rule. The knobs on an image URL have always come in
// a string.
func TestFewParamsNeverTriggerAssetRule(t *testing.T) {
	js := `var u = "https://a.example.net/x?wid=100&hei=100";`
	if e := findEndpoint(MineAbsEndpoints(js), "https://a.example.net/x"); e == nil {
		t.Error("with only two parameters it should not be handled as an image URL")
	}
}

// An IP address hard-coded in a script must be recognised.
//
// This is not for the convenience of the tests. A single http://10.0.3.14:8080/api written into a
// front-end script says an internal service exists that cannot be seen from outside -- one of the
// most valuable reconnaissance leads there is. The first draft's "the top-level domain must be
// letters" cut this whole class away, and broke scanning by IP along with it: both routes, the CSP
// and the Link header, broke entirely on 127.0.0.1.
func TestIPHostsAreMined(t *testing.T) {
	js := `
		var internal = "http://10.0.3.14:8080/api/status?verbose=1";
		var local = "//192.168.1.9/admin/config?section=net";`
	got := MineAbsURLs(js)
	if !hasStr(got, "http://10.0.3.14:8080/api/status?verbose=1") {
		t.Errorf("the internal address was not recognised, got %v", got)
	}
	if e := findEndpoint(MineAbsEndpoints(js), "//192.168.1.9/admin/config"); e == nil {
		t.Error("the endpoint on an IP host was not recognised")
	}
}

// A version number is not a hostname.
func TestVersionStringsAreNotHosts(t *testing.T) {
	if hostLooksReal("jquery.3.6") {
		t.Error("jquery.3.6 should not count as a host")
	}
	if hostLooksReal("noDotAtAll") {
		t.Error("something with no dot should not count as a host")
	}
	if !hostLooksReal("api.example.net") || !hostLooksReal("10.0.0.1") {
		t.Error("both a normal host and an IP should count")
	}
}
