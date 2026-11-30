package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
)

// Literal URLs inside inline event handlers and javascript: URLs.
//
// This group is the criterion after both read surfaces were withdrawn entirely (the owner's
// decision): there is only the one read surface BASE always had -- a same-site literal path starting
// with / inside an on* handler, at most 8 of them. The two kinds below were added once, and the
// review proved they GET endpoints that carry delete / disable / close semantics
// (/admin/users/disable?id=5, /account/close?id=1), which IsDangerous, with only a dozen or so
// English keywords, cannot stop:
//
//	(a) literal URLs inside the script body of href / action / formaction="javascript:..."
//	(b) the spelling that writes a full URL (https://host/p) inside an on* handler
//
// The slash-less relative spelling of old ASP / PHP / JSP sites (location.href='list.asp?cat=1') is
// not read either, see TestRelativeHandlerLiteralsAreNotRead.

// Neither of kinds (a) and (b), nor the slash-less spelling, yields a single link.
func TestRemovedSurfacesYieldNoLinks(t *testing.T) {
	cases := []struct{ name, html string }{
		{"javascript-href-rooted", `<a href="javascript:openDetail('/detail.jsp?id=5')">x</a>`},
		{"javascript-location", `<a href="javascript:location.href='/jl?x=1'">x</a>`},
		{"javascript-href-absolute", `<a href="javascript:openDetail('https://ex.com/jh/p?a=1')">x</a>`},
		{"form-action-javascript", `<form action="javascript:post('/f/act.do')"><input name=q></form>`},
		{"formaction-javascript", `<form action="/f-ok"><button formaction="javascript:go('/f/alt.action')">x</button></form>`},
		{"obfuscated-scheme", "<a href=\"java&#10;script:openDetail('/obf/x?a=1')\">x</a>"},
		{"uppercase-scheme", `<a href="JavaScript:openDetail('/up/x?a=1')">x</a>`},
		{"handler-absolute", `<div onclick="window.open('https://ex.com/abs/p?z=1')">x</div>`},
		{"handler-absolute-location", `<div onclick="location.href='https://ex.com/abs/admin/users/disable3?id=5'">x</div>`},
		{"handler-absolute-many", `<div onclick="a('https://ex.com/m/1?x=1','http://ex.com/m/2?x=1','https://ex.com/m/3?x=1')">x</div>`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			links := linksOf(t, "https://ex.com/dir/page.html", "<html><body>"+c.html+"</body></html>")
			for _, l := range links {
				// /f-ok is the ordinary form's own action in the formaction case, it is not produced by
				// a withdrawn read surface
				if strings.HasSuffix(l, "/f-ok") {
					continue
				}
				t.Errorf("a withdrawn read surface should not yield %s", l)
			}
		})
	}
}

// control: the read surface BASE always had (a same-site path starting with / inside an on* handler,
// including the protocol-relative spelling starting with // which the same regex takes in) is
// unaffected.
func TestRootedHandlerLiteralsStillReadAfterRemoval(t *testing.T) {
	cases := []struct{ name, html, want string }{
		{"handler-rooted", `<div onclick="window.open('/rooted/p?z=1')">x</div>`, "https://ex.com/rooted/p?z=1"},
		{"handler-rooted-location", `<div onclick="location='/sub/page.jsp?a=1'">x</div>`, "https://ex.com/sub/page.jsp?a=1"},
		// In BASE the protocol-relative spelling is read by jsPathRe as /ex.com/pr/p (the slash is in the
		// character class), kept word for word
		{"handler-protocol-relative", `<div onclick="window.open('//ex.com/pr/p?z=1')">x</div>`, "https://ex.com/pr/p?z=1"},
		// BASE reads a rooted literal that follows a confirm too -- neither tightened nor loosened
		{"handler-rooted-after-confirm", `<a href="#" onclick="if(confirm('sure')){location.href='/admin/users/disable4?id=5'}">x</a>`, "https://ex.com/admin/users/disable4?id=5"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			links := linksOf(t, "https://ex.com/dir/page.html", "<html><body>"+c.html+"</body></html>")
			if !hasLink(links, c.want) {
				t.Errorf("missing %s, Links=%v", c.want, links)
			}
			for _, l := range links {
				if strings.Contains(l, "javascript") || strings.Contains(l, "%20") && strings.Contains(l, "(") {
					t.Errorf("a pseudo-protocol or a script fragment was taken for a URL: %s", l)
				}
			}
		})
	}
}

func linksOfBase(t *testing.T, base, body string) []string {
	t.Helper()
	return linksOf(t, base, body)
}

// What must not be yielded: a call with no navigation action (showTab('tab1.html')), a static asset
// extension, a bare void/semicolon, a literal with no extension, and a concatenation that is not a
// literal.
func TestJavascriptLiteralNegatives(t *testing.T) {
	body := `<html><body>
<a href="javascript:void(0)" onclick="showTab('tab1.html')">t</a>
<a href="javascript:;">x</a>
<a href="javascript:__doPostBack('ctl00$Link','')">p</a>
<div onclick="showTab('tab2.php')"></div>
<div onclick="location.href='img/pic.png'"></div>
<div onclick="location.href='app.js'"></div>
<div onclick="location.href='plainword'"></div>
<div onclick="document.title='readme.html is here'"></div>
<div onclick="x=a+'.php'"></div>
<div onclick="alert('list.asp?cat=1')"></div>
</body></html>`
	for _, l := range linksOf(t, "https://ex.com/dir/page.html", body) {
		t.Errorf("should not have been accepted but was: %s", l)
	}
}

// Every attribute has a cap on what it yields: 8 same-site paths (BASE verbatim); full-form URLs are
// no longer read, so there are none at all.
func TestJavascriptLiteralCapsPerAttribute(t *testing.T) {
	var abs, root []string
	for i := 0; i < 12; i++ {
		abs = append(abs, fmt.Sprintf("'https://ex.com/abs/p%d?z=1'", i))
		root = append(root, fmt.Sprintf("'/root/p%d?z=1'", i))
	}
	count := func(links []string, prefix string) int {
		n := 0
		for _, l := range links {
			if strings.HasPrefix(l, prefix) {
				n++
			}
		}
		return n
	}
	for name, v := range map[string][]string{"abs": abs, "root": root} {
		body := fmt.Sprintf(`<html><body><div onclick="window.open(%s)">x</div></body></html>`, strings.Join(v, ","))
		links := linksOf(t, "https://ex.com/", body)
		prefix, want := "https://ex.com/root/", 8
		if name == "abs" {
			prefix, want = "https://ex.com/abs/", 0
		}
		if n := count(links, prefix); n != want {
			t.Errorf("%s: a single attribute should yield exactly %d, got %d: %v", name, want, n, links)
		}
	}
}

// Crawl layer (the review's fixture): not a single request is sent to an endpoint yielded by a
// withdrawn read surface; a rooted literal BASE always had is requested just as BASE did.
//
// The page: disable? and close? inside a javascript: href / action, the full URL disable3 inside an
// on*, and two rooted literals (disable2 plain, disable4 after a confirm -- BASE does not look at
// confirm for a rooted literal, and that is kept word for word here).
func TestRemovedSurfacesAreNeverRequested(t *testing.T) {
	var mu sync.Mutex
	var hits []string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.URL.RequestURI())
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			fmt.Fprintf(w, `<html><body>
<a href="javascript:disableUser('/admin/users/disable?id=5')">js-href</a>
<a href="#" onclick="disableUser('/admin/users/disable2?id=5')">onclick-rooted</a>
<div onclick="location.href='%s/admin/users/disable3?id=5'">onclick-abs</div>
<form action="javascript:closeAccount('/account/close?id=1')"><input name=q></form>
<a href="#" onclick="if(confirm('sure')){location.href='/admin/users/disable4?id=5'}">confirm-rooted</a>
<a href="/ok-link?x=1">ok</a>
</body></html>`, srv.URL)
			return
		}
		fmt.Fprint(w, "<html><body>x</body></html>")
	}))
	defer srv.Close()
	c2Crawl(t, []string{srv.URL + "/"}, nil)
	mu.Lock()
	defer mu.Unlock()
	sort.Strings(hits)
	has := func(uri string) bool {
		for _, h := range hits {
			if h == uri {
				return true
			}
		}
		return false
	}
	for _, bad := range []string{"/admin/users/disable?id=5", "/admin/users/disable3?id=5", "/account/close?id=1"} {
		if has(bad) {
			t.Errorf("an endpoint yielded by a withdrawn read surface should not be requested: %s, got %v", bad, hits)
		}
	}
	for _, want := range []string{"/admin/users/disable2?id=5", "/admin/users/disable4?id=5", "/ok-link?x=1"} {
		if !has(want) {
			t.Errorf("control: the read surface BASE always had / an ordinary link should be requested as usual %s, got %v", want, hits)
		}
	}
}

// Crawl layer: not one javascript: URL is requested (so there is no "a dangerous word got through"
// problem either); rooted on* literals go as usual.
func TestJavascriptLiteralsGoThroughTheSameGates(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<html><body>
<a href="javascript:openDetail('/js/detail.jsp?id=5')">x</a>
<a href="javascript:del('/js/delete-all.jsp?id=5')">x</a>
<a href="javascript:out('/js/logout.jsp')">x</a>
<div onclick="location.href='go/list.asp?cat=1'">x</div>
<div onclick="location.href='/rooted/list.asp?cat=1'">x</div>
<div onclick="location.href='/rooted/logout.asp'">x</div>
</body></html>`)
			return
		}
		fmt.Fprint(w, `<html><body>ok</body></html>`)
	}))
	defer srv.Close()
	c2Crawl(t, []string{srv.URL + "/"}, nil)
	mu.Lock()
	defer mu.Unlock()
	sort.Strings(paths)
	got := strings.Join(paths, " ")
	if !strings.Contains(got, "/rooted/list.asp") {
		t.Errorf("control: a rooted handler literal should request /rooted/list.asp, got %s", got)
	}
	for _, bad := range []string{"/js/detail.jsp", "delete", "/js/logout", "/go/list.asp", "/rooted/logout.asp"} {
		if strings.Contains(got, bad) {
			t.Errorf("a URL that should not be requested (%s): %s", bad, got)
		}
	}
}
