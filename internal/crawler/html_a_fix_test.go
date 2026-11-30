package crawler

import (
	"bytes"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/html"

	"github.com/r1s1226/rscan/internal/config"
)

// This file guards the fixes for the several problems the review of the HTML hardening pack (H2) proved:
//   1. an uppercase hostname in the redirect landing -> the same-origin decision / the injection-point registration must agree with the links normalizeURL lowercased;
//   2. the user's --exclude / --include regexes must take effect on "a human-readable form" (the config package has its own unit test as well);
//   3. a relative literal without a slash in an event handler (the delUser.do?id=3 after a confirm) sends no request at all;
//      the two read surfaces -- the javascript: script body and the full URLs in handlers -- are withdrawn wholesale, so the read surface is exactly identical to BASE (extract_jsliteral_test.go);
//   4. a stray end tag in the fallback parser must not scan the whole stack;
//   5. the fallback flags raised inside a sub-document (noscript / comment / noframes / iframe) must be merged into the page-level result.

// htmlFixServer starts a local server that records every request it receives (path + query string); pages gives HTML pages keyed by path,
// /app.js returns JS, everything else returns an empty page.
func htmlFixServer(t *testing.T, pages map[string]string) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var hits []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.URL.RequestURI())
		mu.Unlock()
		if r.URL.Path == "/app.js" {
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, pages["/app.js"])
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if b, ok := pages[r.URL.Path]; ok {
			fmt.Fprint(w, b)
			return
		}
		fmt.Fprint(w, "<html><body>empty</body></html>")
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := append([]string(nil), hits...)
		sort.Strings(out)
		return out
	}
}

func htmlFixHas(hits []string, sub string) bool {
	for _, h := range hits {
		if strings.Contains(h, sub) {
			return true
		}
	}
	return false
}

// ---------------- 1. uppercase hostname in the redirect landing ----------------

// A 302 to http://LOCALHOST:port/page (a common form in IIS / NetBIOS enterprise environments). The links in the landing page went through normalizeURL, so the hostname is lowercase;
// if base is not lowercased, the same-origin decision in mineScripts (u.Host != base.Host) treats the site's own scripts as off-site ones and fetches none of the batch,
// and the APIs and parameters spelled out in the scripts are lost.
func TestRedirectToUpperCaseHostStillMinesSameOriginScripts(t *testing.T) {
	var srv *httptest.Server
	var mu sync.Mutex
	var hits []string
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.URL.RequestURI())
		mu.Unlock()
		_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, fmt.Sprintf("http://LOCALHOST:%s/page", port), 302)
		case "/page":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><body><a href="/other">o</a><script src="/app.js"></script></body></html>`)
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `fetch("/api/search?q=1&secretparam=2");`)
		default:
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><body>x</body></html>`)
		}
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	c := c2Crawl(t, []string{"http://localhost:" + port + "/"}, nil)
	mu.Lock()
	h := strings.Join(hits, " ")
	mu.Unlock()
	if !strings.Contains(h, "/app.js") {
		t.Fatalf("with an uppercase landing hostname, the same-origin script was not fetched to be mined: %s", h)
	}
	found := false
	for _, p := range c.Points() {
		if p.Name == "secretparam" {
			found = true
			// when an endpoint mined from a script is registered as an injection point, the hostname in the URL is lowercase (the same form as the links in the page),
			// not the uppercase of the redirect landing -- otherwise the same site gets one registration per letter case.
			if !strings.HasPrefix(p.Base.URL, "http://localhost:") {
				t.Errorf("the mined injection point URL should have a lowercase host: %s", p.Base.URL)
			}
		}
	}
	if !found {
		t.Errorf("the parameter secretparam spelled out in the script was not registered as an injection point")
	}
	// the first injection point in registration order (the batch registered before the landing page's own query parameters) must not carry an uppercase host either
	for i, p := range c.Points() {
		if strings.Contains(p.Base.URL, "LOCALHOST") {
			t.Errorf("injection point %d carries an uppercase host: %s", i, p.Base.URL)
		}
	}
}

// The injection points of one landing page must not be registered once per letter case: the landing URL (uppercase host) and the links in the page (lowercase host) are the same site.
func TestRedirectToUpperCaseHostDoesNotDuplicatePoints(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, fmt.Sprintf("http://LOCALHOST:%s/page?x=1", port), 302)
		case "/page":
			fmt.Fprint(w, `<html><body><a href="/page?x=1&y=2">self</a><a href="/other?q=1">o</a></body></html>`)
		default:
			fmt.Fprint(w, `<html><body>x</body></html>`)
		}
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	c := c2Crawl(t, []string{"http://localhost:" + port + "/"}, nil)

	seen := map[string]string{}
	for _, p := range c.Points() {
		if strings.Contains(p.Base.URL, "LOCALHOST") {
			t.Errorf("the injection point URL should not keep an uppercase host: %s %s %s", p.Location, p.Name, p.Base.URL)
		}
		u, err := url.Parse(p.Base.URL)
		if err != nil {
			continue
		}
		// only one injection point per "method + host (case-insensitive) + path + location + parameter name"
		key := strings.ToUpper(p.Base.Method) + " " + strings.ToLower(u.Host) + digitsToPlaceholder(u.Path) + " " + string(p.Location) + ":" + p.Name
		if prev, dup := seen[key]; dup {
			t.Errorf("injection point registered twice: %s (%s and %s)", key, prev, p.Base.URL)
		}
		seen[key] = p.Base.URL
	}
	if len(seen) == 0 {
		t.Fatal("not a single injection point, the case itself has become invalid")
	}
}

// The keys of the script hints mined on the landing page (parameters / message handlers / gadgets) use the same form as the page list (lowercase host).
// If a key keeps the uppercase, the page's own lowercase link back to itself and the landing split into two, and the scanner's DOM stage spends one more browser visit
// (TestUpperCaseRedirectLandingIsOneDOMTarget in the scanner package guards the same thing from the target-count end; the parameter keys are guarded there,
// the message / gadget keys can only be looked at directly here, because they do not enter BuildDOMTargets).
func TestRedirectToUpperCaseHostScriptHintKeysAreLowerCase(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, fmt.Sprintf("http://LOCALHOST:%s/page?x=1", port), 302)
		case "/page":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><body><a href="/page?x=1">self</a><script src="/app.js"></script></body></html>`)
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `var p=new URLSearchParams(location.search); var a=p.get("minedname");
window.addEventListener('message', function(e){ document.getElementById('out').innerHTML = e.data; });
`+underscoreTemplateSnippet)
		default:
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><body>x</body></html>`)
		}
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	c := c2Crawl(t, []string{"http://localhost:" + port + "/"}, nil)
	want := "http://localhost:" + port + "/page?x=1"
	check := func(name string, keys []string) {
		if len(keys) == 0 {
			t.Errorf("%s: the case is invalid, no hint at all was mined on the landing page", name)
		}
		for _, k := range keys {
			if k != want {
				t.Errorf("the %s key should be the landing with the lowercase host %s, got %s", name, want, k)
			}
		}
	}
	var pk, mk, gk []string
	for k := range c.ScriptParams() {
		pk = append(pk, k)
	}
	for k := range c.MessageHandlers() {
		mk = append(mk, k)
	}
	for k := range c.GadgetReads() {
		gk = append(gk, k)
	}
	check("parameter hint", pk)
	check("message handler", mk)
	check("gadget", gk)
}

// The same-origin decision in the headers (headerURL) ignores host letter case: a base with an uppercase host and a same-origin path written in lowercase in the header still counts as same-origin,
// instead of falling into the "the host changed" path and being killed off by hostLooksReal (localhost has no top-level domain).
func TestHeaderURLSameOriginIgnoresHostCase(t *testing.T) {
	base, _ := url.Parse("http://LOCALHOST:8080/page")
	got := headerURL(base, "http://localhost:8080/csp-report")
	if got != "http://localhost:8080/csp-report" {
		t.Errorf("a same-origin URL differing in letter case should pass, got %q", got)
	}
	// control: a genuinely different host still goes through the "does it look like a hostname" gate
	if got := headerURL(base, "http://otherhost:8080/csp-report"); got != "" {
		t.Errorf("another host with no top-level domain should not pass, got %q", got)
	}
}

// The other direction: base is a lowercase host and the header writes an uppercase host (the http://LOCALHOST:8080/x in a CSP), it still counts as same-origin.
// Caution: the normalizeURL at the end of resolve already lowercases the link host, so lowercasing u.Host once more inside headerURL is defence in depth,
// removing it leaves the output unchanged (an equivalent mutation); this test guards the overall behaviour, not that one call.
func TestHeaderURLUpperCaseHostInHeaderLowerBase(t *testing.T) {
	base, _ := url.Parse("http://localhost:8080/page")
	for _, raw := range []string{"http://LOCALHOST:8080/csp-report", "http://LocalHost:8080/csp-report", "//LOCALHOST:8080/csp-report"} {
		if got := headerURL(base, raw); got != "http://localhost:8080/csp-report" {
			t.Errorf("%q: a same-origin URL written with an uppercase host should pass and be lowercased, got %q", raw, got)
		}
	}
	// control: another host with no top-level domain (uppercase is no different) does not pass
	if got := headerURL(base, "http://OTHERHOST:8080/csp-report"); got != "" {
		t.Errorf("another host with no top-level domain should not pass, got %q", got)
	}
}

// control: when the landing is already a lowercase host (the vast majority of sites), the behaviour does not change at all and scripts are mined as before.
func TestRedirectToLowerCaseHostStillMinesScripts(t *testing.T) {
	var srv *httptest.Server
	var mu sync.Mutex
	var hits []string
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.URL.RequestURI())
		mu.Unlock()
		_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, fmt.Sprintf("http://localhost:%s/page", port), 302)
		case "/page":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><body><script src="/app.js"></script></body></html>`)
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `fetch("/api/search?q=1&secretparam=2");`)
		default:
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><body>x</body></html>`)
		}
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	c2Crawl(t, []string{"http://localhost:" + port + "/"}, nil)
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(strings.Join(hits, " "), "/app.js") {
		t.Errorf("the scripts of a lowercase landing should be crawled as usual: %v", hits)
	}
}

// ---------------- 2. --exclude / --include take effect on the readable form (crawl layer) ----------------

// The links in the page carry Chinese / quotes, and normalizeURL encodes them into %XX; an --exclude the user wrote in the readable form must still exclude them.
// (TestInScopeRegexMatchesReadableAndEncodedForm in the config package is the unit test; here the whole crawl chain is verified.)
func TestExcludeRegexStillExcludesEncodedLinks(t *testing.T) {
	srv, hits := htmlFixServer(t, map[string]string{
		"/": `<html><body>
<a href="/admin?op=删除&id=3">del-cn</a>
<a href="/admin?op=ok&id=4">ok</a>
<a href="/q?name='x'">quote</a>
</body></html>`,
	})
	c2Crawl(t, []string{srv.URL + "/"}, func(c *config.Config) {
		c.ExcludeRe = []string{"删除", `name='x'`}
	})
	h := hits()
	if !htmlFixHas(h, "op=ok") {
		t.Errorf("control: a link that was not excluded should still be fetched: %v", h)
	}
	if htmlFixHas(h, "id=3") || htmlFixHas(h, "%E5%88%A0") {
		t.Errorf("the link matching --exclude 删除 should not have been requested: %v", h)
	}
	if htmlFixHas(h, "/q?") {
		t.Errorf("the link matching --exclude name='x' should not have been requested: %v", h)
	}
}

// ---------------- 3. relative literals without a slash in an event handler are not read ----------------

// The location.href='delUser.do?id=3' after a confirm() is the most typical delete form on an old site. The names are wildly varied (delUser / rm_item /
// disableAccount) and IsDangerous has only a dozen or so English keywords, so it cannot block them -- which is why a relative literal without a slash sends no request at all.
func TestConfirmGuardedRelativeLiteralSendsNoRequest(t *testing.T) {
	srv, hits := htmlFixServer(t, map[string]string{
		"/": `<html><body>
<a href="#" onclick="if(confirm('Really delete?')){location.href='delUser.do?id=3'}">x</a>
<a href="#" onclick="if(confirm('sure?')) window.location='disableAccount.php?id=3'">y</a>
<a href="javascript:if(confirm('sure?'))location.href='rm_item.asp?id=3'">z</a>
<div onclick="location.href='clearCache.action'">c</div>
<div onclick="go('detail.php?id=3')">d</div>
<a href="/ok-link?x=1">ok</a>
</body></html>`,
	})
	c2Crawl(t, []string{srv.URL + "/"}, nil)
	h := hits()
	for _, bad := range []string{"delUser.do", "disableAccount.php", "rm_item.asp", "clearCache.action", "detail.php"} {
		if htmlFixHas(h, bad) {
			t.Errorf("a relative literal without a slash should not have been requested: %s, got %v", bad, h)
		}
	}
	if !htmlFixHas(h, "/ok-link") {
		t.Errorf("control: an ordinary link should be crawled as usual: %v", h)
	}
}

// Extraction layer: a relative form without a slash (including ones starting with ./ and ones with the full navigation action) produces not a single result; a rooted in-site path is word for word what it was.
func TestRelativeHandlerLiteralsAreNotRead(t *testing.T) {
	body := `<html><body>
<div onclick="location.href='list.asp?cat=1'">a</div>
<div onclick="window.location='./sub/page.jsp?a=1'">b</div>
<div onclick="window.open('detail.php?id=1')">c</div>
<div onclick="go('x.do')">d</div>
<a href="javascript:location.href='rel.aspx?id=3'">e</a>
</body></html>`
	for _, l := range linksOf(t, "https://ex.com/dir/page.html", body) {
		t.Errorf("a relative literal without a slash should produce nothing: %s", l)
	}
}

// control: a rooted in-site path is read exactly as before -- including the one after a confirm (the original behaviour did not change by a single byte, neither tightened nor loosened).
func TestRootedHandlerLiteralsUnchanged(t *testing.T) {
	body := `<html><body>
<div onclick="location.href='/rooted/a?x=1'">a</div>
<div onclick="window.open('/rooted/b?x=2')">b</div>
<div onclick="if(confirm('sure?')){location.href='/rooted/c?x=3'}">c</div>
</body></html>`
	links := linksOf(t, "https://ex.com/dir/page.html", body)
	for _, want := range []string{"https://ex.com/rooted/a?x=1", "https://ex.com/rooted/b?x=2", "https://ex.com/rooted/c?x=3"} {
		if !hasLink(links, want) {
			t.Errorf("missing %s (a rooted in-site path should be the same as before the change), Links=%v", want, links)
		}
	}
	if len(links) != 3 {
		t.Errorf("exactly 3, got %v", links)
	}
}

// A handler value with no slash takes the early return: not one regex is run and nothing is allocated (the review measured 15000 handlers at 46ms -> 247ms once the early return was removed).
func TestHandlerPathsWithoutSlashIsFree(t *testing.T) {
	vals := []string{
		"this.className='hover on'",
		"return trk('click','nav',5); window.open(this.href)",
		"MM_swapImage('Image1','','images/a_over.gif',1)", // has a slash
		"if(confirm('sure?')){document.forms[0].submit()}",
		"showMenu(event, 'menu3'); return false;",
		"location.href='delUser.do?id=3'",
	}
	for _, v := range vals {
		if strings.Contains(v, "/") {
			continue
		}
		if got := handlerPaths(v); got != nil {
			t.Errorf("a value with no slash should produce nothing: %q -> %v", v, got)
		}
		if n := testing.AllocsPerRun(50, func() { handlerPaths(v) }); n != 0 {
			t.Errorf("a value with no slash should not allocate: %q %v times each run", v, n)
		}
	}
}

// Baseline: compared against the implementation before the change (only the early return + jsPathRe); for values with no slash the new implementation should be as cheap as the old one.
func oldHandlerPaths(val string) []string {
	if len(val) < 3 || !strings.Contains(val, "/") {
		return nil
	}
	var out []string
	for _, m := range jsPathRe.FindAllStringSubmatch(val, 8) {
		out = append(out, m[1])
	}
	return out
}

var handlerBenchVals = []string{
	"this.className='hover on'",
	"return trk('click','nav',5); window.open(this.href)",
	"MM_swapImage('Image1','','images/a_over.gif',1)",
	"if(confirm('sure?')){document.forms[0].submit()}",
	"showMenu(event, 'menu3'); return false;",
	"window.location.href='/a/b?x=1'",
}

func BenchmarkHandlerPathsBase(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		for _, v := range handlerBenchVals {
			oldHandlerPaths(v)
		}
	}
}

func BenchmarkHandlerPathsNow(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		for _, v := range handlerBenchVals {
			handlerPaths(v)
		}
	}
}

// handlerEqVals is the control corpus: in-site paths, scheme-relative, full URLs, ones after a confirm, javascript: script bodies ...
// However the old (BASE) handlerPaths read them, they must now be read exactly the same way, item by item -- neither full URLs nor confirm get any special treatment any more.
var handlerEqVals = append([]string{
	"window.open('https://ex.com/abs/p?z=1')",
	"location.href='http://ex.com/a/b?x=1';location.href='https://ex.com/c/d?y=2'",
	"if(confirm('sure?')) location.href='https://ex.com/abs/del?id=1'",
	"if(confirm('sure?')) location.href='/rooted/del?id=1'",
	"CONFIRM('x');go('/js/del2?id=2')",
	"window.open('//ex.com/pr/p?z=1')",
	"openDetail('/detail.jsp?id=5')",
	"location.href='%s/admin/users/disable3?id=5'",
	"a('/1','/2','/3','/4','/5','/6','/7','/8','/9','/10')", // capped at 8
	"track({u:'http://stats.example.com/c',v:1})",
}, handlerBenchVals...)

// Read-result control: over the whole corpus the current implementation is item for item the same as before the change (BASE).
func TestHandlerPathsEqualsBase(t *testing.T) {
	for _, v := range handlerEqVals {
		a, b := oldHandlerPaths(v), handlerPaths(v)
		if strings.Join(a, "|") != strings.Join(b, "|") {
			t.Errorf("%q: before the change %v now %v", v, a, b)
		}
	}
	if got := handlerPaths("a('/1','/2','/3','/4','/5','/6','/7','/8','/9','/10')"); len(got) != 8 {
		t.Errorf("in-site paths should be capped at 8, got %d", len(got))
	}
	// full URLs used to be read out by MineAbsURLs; now jsPathRe requires a / directly after the quote, so 'https://...' is not read
	if got := handlerPaths("window.open('https://ex.com/abs/p?z=1')"); len(got) != 0 {
		t.Errorf("a full URL should no longer be read: %v", got)
	}
}

// Cost control: a handler carrying a full URL (each one used to cost an extra MineAbsURLs, 4 times the CPU on a page with a hundred thousand handlers) now costs the same as BASE.
// Both sides are the same algorithm, so the ratio should be ~1; the criterion is taken as 2 times plus a fixed margin, and reintroducing a read surface of the MineAbsURLs kind would far exceed it (~4 times measured).
func TestHandlerPathsCostEqualsBaseOnAbsoluteURLHandlers(t *testing.T) {
	vals := []string{
		"window.open('https://same.host/a/b/c?x=1&y=2')",
		"location.href='http://stats.example.com/collect?id=7'; return false",
		"go('/p/1?x=1')",
	}
	run := func(f func(string) []string) time.Duration {
		best := time.Hour
		for r := 0; r < 3; r++ {
			start := time.Now()
			for i := 0; i < 100000; i++ {
				f(vals[i%len(vals)])
			}
			if d := time.Since(start); d < best {
				best = d
			}
		}
		return best
	}
	base, now := run(oldHandlerPaths), run(handlerPaths)
	t.Logf("a hundred thousand handlers: BASE %v now %v", base, now)
	if now > 2*base+50*time.Millisecond {
		t.Errorf("handler literal reading got slower than BASE: BASE %v now %v", base, now)
	}
}

// A structural test for the early return: a value with no slash never enters the regex. jsPathRe requires a / in the value, so the output shows no difference and only the cost can be looked at --
// for a 1 MB value containing no slash the regex has to scan byte by byte (milliseconds), while the early return is a single IndexByte (microseconds). Comparing the minimum of each side,
// they are two orders of magnitude apart, so the margin is ample; removing the early return would drop the ratio to ~1.
func TestHandlerPathsEarlyReturnSkipsTheRegexp(t *testing.T) {
	v := strings.Repeat("this.className='on';", 52000) // ~1 MB, no /
	if strings.Contains(v, "/") {
		t.Fatal("the case is invalid: the value should contain no slash")
	}
	best := func(f func()) time.Duration {
		m := time.Hour
		for i := 0; i < 5; i++ {
			start := time.Now()
			f()
			if d := time.Since(start); d < m {
				m = d
			}
		}
		return m
	}
	withRe := best(func() { jsPathRe.FindAllStringSubmatch(v, 8) })
	early := best(func() { handlerPaths(v) })
	t.Logf("regex scan %v, early return %v", withRe, early)
	if early*10 > withRe {
		t.Errorf("a value with no slash should take the early return: regex %v, handlerPaths %v", withRe, early)
	}
}

// ---------------- 4. fallback parser: stray end tags ----------------

// A malicious page: 520 levels of unclosed div (to force html.Parse into an error and into the fallback) + two million </x> that were never opened at all.
// Previously every stray end tag scanned from the top of the stack to the bottom (at most 432 levels): 1.7 seconds for a 7.6 MB page. Now the number of open elements is counted per tag name, and ignoring one is O(1).
// The criterion is "the time relative to the tokenizer itself" rather than an absolute number of seconds: fallback parsing has to tokenize the whole page at least once, which is its floor,
// being a few times slower than the floor is allowed (tree building, allocation), but a stack-depth factor on top of that is not.
func TestFallbackStrayEndTagsDoNotScanTheStack(t *testing.T) {
	deep := "<html><body>" + strings.Repeat("<div>", 520)
	pages := map[string][]byte{
		// stray end tag: the name was never opened
		"never-opened": []byte(deep + strings.Repeat("</x>", 2000000)),
		// a name that was opened and then all closed: the count must fall back to zero as the stack pops, otherwise the stray </b> that follow still scan the whole stack
		"opened-then-closed": []byte(deep + strings.Repeat("<b></b>", 20000) + strings.Repeat("</b>", 1500000)),
	}
	for name, page := range pages {
		t.Run(name, func(t *testing.T) {
			tokenizeOnly := func() time.Duration {
				start := time.Now()
				z := html.NewTokenizer(bytes.NewReader(page))
				for z.Next() != html.ErrorToken {
				}
				return time.Since(start)
			}
			parse := func() time.Duration {
				start := time.Now()
				doc, res := parseBounded(page)
				d := time.Since(start)
				if doc == nil || res.truncated {
					t.Fatalf("the case is invalid: doc=%v truncated=%v", doc != nil, res.truncated)
				}
				return d
			}
			best := func(f func() time.Duration) time.Duration {
				m := f()
				for i := 0; i < 2; i++ {
					if d := f(); d < m {
						m = d
					}
				}
				return m
			}
			floor, got := best(tokenizeOnly), best(parse)
			t.Logf("tokenizing floor %v, fallback parse %v", floor, got)
			if got > 8*floor+200*time.Millisecond {
				t.Errorf("stray end tags slowed the fallback parse down: %v (tokenizing floor %v)", got, floor)
			}
		})
	}
}

// Counting per tag name must not change the shape of the tree: several forms of end tag (stray ones, cross-level ones, ones differing in letter case, repeatedly opened elements of the same name)
// agree with the semantics of "an end tag looks upwards for the nearest element of the same name, and on finding it pops everything unclosed in between along with it".
func TestFallbackEndTagSemanticsUnchanged(t *testing.T) {
	cases := []struct{ in, want string }{
		{`<div><a href=/1>x</div></span><b>y</b>`, `div(a[href=/1](x)) b(y)`}, // stray </span> ignored
		{`<div><span><b>t</div><i>z</i>`, `div(span(b(t))) i(z)`},             // </div> pops the unclosed span / b along with it
		{`<div><div>a</div>b</div>c`, `div(div(a) b) ` + "c"},                 // same-name nesting matches the nearest
		{`<DIV><P>a</p></DIV></Div>b`, `div(p(a)) b`},                         // letter case
		{`<ul><li>a</ul><li>b`, `ul(li(a)) li(b)`},                            // a surplus start tag
		{`</div></div><a href=/z>q</a>`, `a[href=/z](q)`},                     // an end tag when the stack is empty
		{`<div><b>1</div></b></b><i>2</i>`, `div(b(1)) i(2)`},                 // after the pop the same-name count falls back to zero, so the next </b> is stray
	}
	for _, c := range cases {
		doc, _ := parseBounded([]byte(c.in))
		got := strings.TrimSpace(dumpTree(doc))
		if got != c.want {
			t.Errorf("%q\n  got  %s\n  want %s", c.in, got, c.want)
		}
	}
}

// dumpTree serialises the fallback tree into one line: element name[attr=val](children...), text verbatim, siblings separated by a space.
func dumpTree(n *html.Node) string {
	var parts []string
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		switch c.Type {
		case html.TextNode:
			parts = append(parts, strings.TrimSpace(c.Data))
		case html.ElementNode:
			s := c.Data
			for _, a := range c.Attr {
				s += "[" + a.Key + "=" + a.Val + "]"
			}
			if c.FirstChild != nil {
				s += "(" + dumpTree(c) + ")"
			}
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, " ")
}

// ---------------- 5. fallback flags raised inside a sub-document are merged into the page-level result ----------------

func deepFragment(n int, tail string) string {
	return strings.Repeat("<div>", n) + tail
}

func TestSubDocumentFallbackFlagsReachPageInfo(t *testing.T) {
	deep := deepFragment(600, `<a href="/sub/link">s</a>`)
	cases := []struct{ name, html string }{
		{"noscript", `<noscript>` + deep + `</noscript>`},
		{"comment", `<!-- ` + deep + ` -->`},
		{"noframes", `<noframes>` + deep + `</noframes>`},
		{"iframe-fallback", `<iframe src="/f">` + deep + `</iframe>`},
		{"iframe-srcdoc", `<iframe srcdoc="` + strings.ReplaceAll(deep, `"`, "&quot;") + `"></iframe>`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			info := extractDeep(t, []byte("<html><body>"+c.html+"</body></html>"))
			if !hasLink(info.Links, "https://ex.com/sub/link") {
				t.Fatalf("the link inside the sub-document was not read: %v", info.Links)
			}
			if !info.ParsedFallback {
				t.Error("the sub-document took the depth-limited fallback, PageInfo.ParsedFallback should be true")
			}
			if info.FallbackTruncated {
				t.Error("nowhere near the node cap, truncation should not be flagged")
			}
		})
	}
}

// A fallback tree inside a sub-document that runs into the node cap must be flagged too (previously silent).
func TestSubDocumentFallbackTruncationReachesPageInfo(t *testing.T) {
	tail := strings.Repeat("<i>a</i>", maxFallbackNodes/2+10) // two nodes per <i>a</i>
	info := extractDeep(t, []byte("<html><body><noscript>"+deepFragment(520, tail)+"</noscript></body></html>"))
	if !info.ParsedFallback || !info.FallbackTruncated {
		t.Errorf("ParsedFallback=%v FallbackTruncated=%v, want both true", info.ParsedFallback, info.FallbackTruncated)
	}
}

// control: when a sub-document parses normally the flags stay off (the behaviour did not change by a single byte).
func TestSubDocumentFlagsStayOffForOrdinaryPages(t *testing.T) {
	body := `<html><body><noscript><a href="/ns">n</a></noscript><!-- <a href="/c">c</a> -->
<noframes><a href="/nf">f</a></noframes><iframe srcdoc="&lt;a href=/sd&gt;s&lt;/a&gt;"></iframe></body></html>`
	info := extractDeep(t, []byte(body))
	for _, p := range []string{"/ns", "/c", "/nf", "/sd"} {
		if !hasLink(info.Links, "https://ex.com"+p) {
			t.Errorf("missing %s: %v", p, info.Links)
		}
	}
	if info.ParsedFallback || info.FallbackTruncated {
		t.Errorf("an ordinary page should not raise the flags: %v %v", info.ParsedFallback, info.FallbackTruncated)
	}
}

// The hostname in the injection-point dedup key is case-insensitive: an uppercase form handed in from elsewhere (a redirect landing, an absolute URL in a script) does not start a second registration.
func TestTakeParamHostCaseInsensitive(t *testing.T) {
	c := c2NewCrawler(t, "http://localhost/")
	if !c.takeParam("GET", "http://LOCALHOST:8080/page?x=1", "query", "x") {
		t.Fatal("the first claim should succeed")
	}
	if c.takeParam("GET", "http://localhost:8080/page?x=2", "query", "x") {
		t.Error("same site, same path, same parameter: a hostname differing in letter case should not be registered again")
	}
	if !c.takeParam("GET", "http://localhost:8080/other?x=2", "query", "x") {
		t.Error("control: a different path is another injection point")
	}
}
