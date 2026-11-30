package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/model"
)

// This group of tests guards "a session token takes part in deduplication only, it rewrites no
// URL that is to be fetched or registered".
//
// Background: the crawler has no cookie jar, and Tomcat writes the session ID into every link for
// a cookieless client (/list;jsessionid=8F3A...); moreover, once the session is established,
// every link after that carries the same ID. The server-side session state (for instance "only a
// session that has seen /list is allowed into /private") is carried on by that ID -- the token is
// the crawler's only session continuity. The previous version stripped the token out of the URLs
// to be fetched, every private page after that returned 403, and the whole area together with the
// query parameters inside it was lost.
//
// How it works now: the token is used only to compute the dedup key. When the same page turns up
// again with a different token, only the first to arrive is fetched and registered; the URL used
// for fetching and the URL registered as an injection point are both the tokenised URL the server
// gave, verbatim.

var (
	c2SessRe = regexp.MustCompile(`;jsessionid=([^/?#;]*)`)
	c2AspSes = regexp.MustCompile(`^/\(S\(([^)]*)\)\)`)
)

// c2TomcatSite simulates a Tomcat-style site with "the session state on the server and a stable
// token".
//
//	/                  a new session, links to /list
//	/list              marks the session as "has seen list", links to /private/report
//	/private/report    403 for every session that has not seen list; links to /private/deep?x=1
//	/private/deep      same as above, reflects x
//
// A token on the request that is not recognised (or absent) opens a new session, just like a real
// container.
//
// When mode is "jsessionid" the token is written as /list;jsessionid=<id>, and when it is
// "aspnet" as /(S(<id>))/list.
type c2TomcatSite struct {
	srv  *httptest.Server
	mode string

	mu       sync.Mutex
	sessions map[string]map[string]bool
	next     int
	hits     []string
	denied   int
}

func newC2TomcatSite(t *testing.T, mode string) *c2TomcatSite {
	t.Helper()
	s := &c2TomcatSite{mode: mode, sessions: map[string]map[string]bool{}}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.hits = append(s.hits, r.URL.RequestURI())
		sid, p := "", r.URL.Path
		if mode == "aspnet" {
			if m := c2AspSes.FindStringSubmatch(p); m != nil {
				sid, p = m[1], strings.TrimPrefix(p, m[0])
				if p == "" {
					p = "/"
				}
			}
		} else {
			if m := c2SessRe.FindStringSubmatch(p); m != nil {
				sid = m[1]
			}
			p = c2SessRe.ReplaceAllString(p, "")
		}
		if s.sessions[sid] == nil {
			s.next++
			sid = fmt.Sprintf("SID%04d", s.next)
			s.sessions[sid] = map[string]bool{}
		}
		sess := s.sessions[sid]
		lk := func(path string) string {
			if mode == "aspnet" {
				return "/(S(" + sid + "))" + path
			}
			return path + ";jsessionid=" + sid
		}
		gate := func() bool {
			if !sess["list"] {
				s.denied++
				http.Error(w, "session expired", http.StatusForbidden)
				return false
			}
			return true
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch p {
		case "/":
			fmt.Fprintf(w, `<html><body><a href="%s">list</a></body></html>`, lk("/list"))
		case "/list":
			sess["list"] = true
			fmt.Fprintf(w, `<html><body><a href="%s">report</a></body></html>`, lk("/private/report"))
		case "/private/report":
			if gate() {
				fmt.Fprintf(w, `<html><body>report <a href="%s?x=1">deep</a></body></html>`, lk("/private/deep"))
			}
		case "/private/deep":
			if gate() {
				fmt.Fprintf(w, `<html><body>deep %s</body></html>`, r.URL.Query().Get("x"))
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *c2TomcatSite) sortedPages(c *Crawler) []string {
	var out []string
	for _, p := range c.Pages() {
		p = c2AspRe.ReplaceAllString(c2SessRe.ReplaceAllString(p, ""), "")
		out = append(out, strings.ReplaceAll(p, s.srv.URL, ""))
	}
	sort.Strings(out)
	return out
}

// A site with a stable token and the state on the server: the private area must still be
// crawlable, the query parameters inside it must be registered as injection points, and the base
// URL that is registered has to carry the token -- the scanning stage sends its requests with it,
// and without the token it is a 403, which amounts to not having registered it at all.
//
// The expectation is identical to the original implementation that had no session token handling
// at all (the original implementation fetched 4 pages on this site).
func TestStableSessionTokenKeepsPrivateAreaReachable(t *testing.T) {
	for _, mode := range []string{"jsessionid", "aspnet"} {
		t.Run(mode, func(t *testing.T) {
			site := newC2TomcatSite(t, mode)
			c := c2Crawl(t, []string{site.srv.URL + "/"}, func(cfg *config.Config) { cfg.MaxPages = 300 })

			want := []string{"/", "/list", "/private/deep?x=1", "/private/report"}
			got := site.sortedPages(c)
			if strings.Join(got, " ") != strings.Join(want, " ") {
				t.Errorf("pages %v, want %v (the private area lost = the session token was stripped)", got, want)
			}
			if site.denied != 0 {
				t.Errorf("the server returned 403 to the crawler %d times: the crawler requested a private page carrying no token", site.denied)
			}

			var x *model.InjectionPoint
			for _, p := range c.Points() {
				if p.Location == model.LocQuery && p.Name == "x" && strings.Contains(p.Base.URL, "/private/deep") {
					x = p
				}
			}
			if x == nil {
				t.Fatal("the query parameter x on /private/deep was not registered as an injection point")
			}
			if !strings.Contains(x.Base.URL, ";jsessionid=SID") && !strings.Contains(x.Base.URL, "/(S(SID") {
				t.Errorf("the injection point's base URL must carry the token verbatim, otherwise the scan cannot get into this page: %s", x.Base.URL)
			}
		})
	}
}

// The start URL was pasted by the user out of a browser and carries a session token on it: it
// must be fetched verbatim.
// The server here returns 403 without a token -- an implementation that strips the token cannot
// even get into the start page.
func TestPastedStartURLKeepsItsSessionToken(t *testing.T) {
	var mu sync.Mutex
	var uris []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		uris = append(uris, r.URL.RequestURI())
		mu.Unlock()
		if !strings.Contains(r.URL.Path, ";jsessionid=PASTED1") {
			http.Error(w, "no session", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<html><body><a href="/inner;jsessionid=PASTED1?id=7">inner</a></body></html>`)
	}))
	defer srv.Close()

	c := c2Crawl(t, []string{srv.URL + "/start;jsessionid=PASTED1"}, nil)

	mu.Lock()
	defer mu.Unlock()
	asked := false
	for _, u := range uris {
		if u == "/start;jsessionid=PASTED1" {
			asked = true
		}
	}
	if !asked {
		t.Fatalf("the start URL must be requested verbatim, the server saw: %v", uris)
	}
	if len(c.Pages()) != 2 {
		t.Errorf("should fetch the start page and /inner, 2 pages in all, got %v", c.Pages())
	}
}

// The form's action URL carries a token (the server rewrote it): the injection point's base URL
// must be kept verbatim, and the action URL itself has to be fetched in the form it was given
// too.
func TestFormActionKeepsSessionToken(t *testing.T) {
	var mu sync.Mutex
	var uris []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		uris = append(uris, r.URL.RequestURI())
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<html><body><form method="get" action="/search;jsessionid=FORM1"><input name="q" value="a"></form></body></html>`)
			return
		}
		fmt.Fprintf(w, `<html><body>results %s</body></html>`, r.URL.Query().Get("q"))
	}))
	defer srv.Close()

	c := c2Crawl(t, []string{srv.URL + "/"}, nil)

	var q *model.InjectionPoint
	for _, p := range c.Points() {
		if p.Name == "q" {
			q = p
		}
	}
	if q == nil {
		t.Fatal("the form field q was not registered as an injection point")
	}
	if !strings.Contains(q.Base.URL, "/search;jsessionid=FORM1") {
		t.Errorf("the form injection point's base URL must carry the token verbatim: %s", q.Base.URL)
	}
	mu.Lock()
	defer mu.Unlock()
	seen := false
	for _, u := range uris {
		if strings.HasPrefix(u, "/search;jsessionid=FORM1") {
			seen = true
		}
	}
	if !seen {
		t.Errorf("a GET form's action URL should be fetched verbatim, the server saw: %v", uris)
	}
}

// The form carries a brand-new token on every page (Tomcat with a cookieless client): the field q
// of one and the same /search should be registered only once, not once per page.
func TestFormActionFreshTokenPerPageRegistersOnce(t *testing.T) {
	const n = 10
	var ctr atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if strings.HasPrefix(r.URL.Path, "/search") {
			fmt.Fprint(w, `<html><body>results</body></html>`)
			return
		}
		var b strings.Builder
		b.WriteString("<html><body>")
		for i := 1; i <= n; i++ {
			fmt.Fprintf(&b, `<a href="/page%d">p%d</a>`, i, i)
		}
		fmt.Fprintf(&b, `<form method="post" action="/submit;jsessionid=%X"><input name="q" value="a"></form>`, ctr.Add(1)*7919)
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
	defer srv.Close()

	c := c2Crawl(t, []string{srv.URL + "/"}, nil)

	forms := 0
	for _, p := range c.Points() {
		if p.Location == model.LocForm && p.Name == "q" {
			forms++
			if !strings.Contains(p.Base.URL, ";jsessionid=") {
				t.Errorf("a form injection point has to carry the token verbatim: %s", p.Base.URL)
			}
		}
	}
	if forms != 1 {
		t.Errorf("%d pages each carry the same form with a changed token, the field q should be registered only 1 time, got %d times", n+1, forms)
	}
}

// A site that changes the token on every link (the session ID is reissued every time): the crawl
// must be bounded, and it must not rely on "stripping the token".
//
// The previous version relied on stripping the token to squeeze it down to "page count x 1"; this
// version relies on the dedup key: the same page (identical apart from the token) is fetched at
// most once in its tokenised form. The requests the server sees do not exceed twice the real page
// count, the page count is identical to the control site, and the injection points are "a few per
// real page" rather than the twenty thousand odd before the change.
func TestFreshTokenPerLinkStaysBounded(t *testing.T) {
	const n = 12
	stripTok := func(s string) string {
		s = c2SidRe.ReplaceAllString(s, "")
		return c2AspRe.ReplaceAllString(s, "")
	}
	for _, tc := range []struct{ mode, plain string }{
		{"jsessionid", "plain-js"},
		{"aspnet", "plain-asp"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			// squeeze the page cap down: the amplification before the change was geometric, and
			// once it is squeezed down the failure is fast and clean.
			tune := func(cfg *config.Config) { cfg.MaxPages = 300 }

			srv, hits := c2SessionSite(t, tc.mode, n)
			c := c2Crawl(t, []string{srv.URL + "/"}, tune)
			psrv, phits := c2SessionSite(t, tc.plain, n)
			pc := c2Crawl(t, []string{psrv.URL + "/"}, tune)

			got := hits.list()
			if max := 2 * (n + 1); len(got) > max {
				t.Errorf("%s: the server saw %d requests while there are only %d real pages (cap %d): the session token was taken for a new page", tc.mode, len(got), n+1, max)
			}
			perPage := map[string]int{}
			for _, u := range got {
				perPage[stripTok(u)]++
			}
			for u, k := range perPage {
				if k > 2 {
					t.Errorf("%s: the real page %s was requested %d times, one and the same page may go at most once with a token and once without", tc.mode, u, k)
				}
			}
			if a, b := len(c.Pages()), len(pc.Pages()); a != b {
				t.Errorf("page count %d, control site %d", a, b)
			}
			// injection points: the control site has a handful per page; here the few that the
			// token segment itself brings are allowed (ASP.NET's /(S(..))/ is a real path
			// segment), but they must not grow with the link count. Before the change it was
			// twenty thousand odd.
			if a, b := len(c.Points()), len(pc.Points()); a > b+4 {
				t.Errorf("%d injection points, control site %d: the token amplified the injection points", a, b)
			}
			t.Logf("%s: %d requests, %d pages, %d injection points; control site %d requests, %d pages, %d injection points",
				tc.mode, len(got), len(c.Pages()), len(c.Points()), len(phits.list()), len(pc.Pages()), len(pc.Points()))
		})
	}
}

// Mixed case: a source such as the sitemap gives the URL without a token, while the page links
// give it with a token.
// A request with no token has no session and every private page returns 403 to it -- it must not
// take the place of the tokenised one in the deduplication, or the /private/report that really
// carries the session gets dropped as "already fetched" and the whole private area can never be
// reached again.
// Before the change (the original implementation) each of the two forms was fetched once and the
// private area was reachable.
func TestTokenlessSeedDoesNotShadowTokenisedLink(t *testing.T) {
	for _, mode := range []string{"jsessionid", "aspnet"} {
		t.Run(mode, func(t *testing.T) {
			site := newC2TomcatSite(t, mode)
			c := c2Crawl(t, []string{site.srv.URL + "/"}, func(cfg *config.Config) {
				cfg.MaxPages = 300
				cfg.SeedURLs = []string{site.srv.URL + "/private/report"}
			})

			found := false
			for _, p := range site.sortedPages(c) {
				if p == "/private/deep?x=1" {
					found = true
				}
			}
			if !found {
				t.Errorf("the tokenless seed /private/report shadowed the tokenised link and the private area was not reached: pages %v", site.sortedPages(c))
			}
		})
	}
}

// Worst case: every page is linked to in both forms at once, "without a token" and "with a
// brand-new token".
// The two forms take one dedup slot each, so every real page is fetched at most twice -- that is
// the upper bound of the amplification, and it does not grow with the link count. Before the
// change (the original implementation) every link with a new token was a fresh fetch.
func TestTokenlessAndTokenisedVariantsBoundedToTwoPerPage(t *testing.T) {
	const n = 8
	var ctr atomic.Int64
	hits := &c2Hits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.add(r.URL.RequestURI())
		p := c2SidRe.ReplaceAllString(r.URL.Path, "")
		var i int
		if p != "/" {
			if _, err := fmt.Sscanf(p, "/p%d", &i); err != nil || i < 1 || i > n {
				http.NotFound(w, r)
				return
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		var b strings.Builder
		b.WriteString("<html><body>")
		for k := 1; k <= n; k++ {
			fmt.Fprintf(&b, `<a href="/p%d">plain</a><a href="/p%d;jsessionid=%X">tok</a>`, k, k, ctr.Add(1)*7919)
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
	defer srv.Close()

	c := c2Crawl(t, []string{srv.URL + "/"}, func(cfg *config.Config) { cfg.MaxPages = 300 })

	perPage := map[string]int{}
	for _, u := range hits.list() {
		if strings.HasPrefix(u, "/p") {
			perPage[c2SidRe.ReplaceAllString(u, "")]++
		}
	}
	if len(perPage) != n {
		t.Errorf("should fetch %d real pages, got %d: %v", n, len(perPage), perPage)
	}
	for u, k := range perPage {
		if k > 2 {
			t.Errorf("the page %s was requested %d times, the upper bound is 2 (once without a token, once with a token)", u, k)
		}
	}
	if got := len(c.Pages()); got > 2*n+1 {
		t.Errorf("%d pages, the upper bound is %d", got, 2*n+1)
	}
}

// The start URL and the fed seeds (the user's pasted URL list, archive seeds) go through two other
// dedup paths: of several that differ only in the session token, only the first to arrive is
// fetched, and it is fetched verbatim.
func TestSeedsDifferingOnlyInTokenAreFetchedOnce(t *testing.T) {
	c := c2NewCrawler(t, "https://a.example.com/")
	got := c.admitSeeds([]string{
		"https://a.example.com/list;jsessionid=AAAA",
		"https://a.example.com/list;jsessionid=BBBB",
		"https://a.example.com/list",
		"https://a.example.com/(S(one))/a.aspx",
		"https://a.example.com/(S(two))/a.aspx",
	})
	want := []string{
		"https://a.example.com/list;jsessionid=AAAA",
		"https://a.example.com/list",
		"https://a.example.com/(S(one))/a.aspx",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("admitSeeds\n got %v\nwant %v", got, want)
	}

	var mu sync.Mutex
	var uris []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		uris = append(uris, r.URL.RequestURI())
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, "<html><body>x</body></html>")
	}))
	defer srv.Close()
	c2Crawl(t, []string{srv.URL + "/start;jsessionid=AAAA"}, func(cfg *config.Config) {
		cfg.SeedURLs = []string{srv.URL + "/start;jsessionid=BBBB", srv.URL + "/start;jsessionid=CCCC"}
	})
	mu.Lock()
	defer mu.Unlock()
	starts := 0
	for _, u := range uris {
		if strings.HasPrefix(u, "/start") {
			starts++
			if u != "/start;jsessionid=AAAA" {
				t.Errorf("the first start URL to arrive should be fetched verbatim, the server saw %s", u)
			}
		}
	}
	if starts != 1 {
		t.Errorf("three start URLs differing only in the token should be fetched only 1 time, got %d times: %v", starts, uris)
	}
}

// Deduplication at the collect layer: of the several token variants of one page only the first to
// arrive is let through, and it is let through verbatim (carrying its token); the tokenless form
// is another slot and is not squeezed out.
func TestCollectAdmitsFirstTokenVariantVerbatim(t *testing.T) {
	c := c2NewCrawler(t, "https://a.example.com/")
	next := c.collect([]string{
		"https://a.example.com/list;jsessionid=AAAA",
		"https://a.example.com/list;jsessionid=BBBB",
		"https://a.example.com/(S(zzzz))/detail.aspx",
		"https://a.example.com/(S(yyyy))/detail.aspx",
		"https://a.example.com/detail.aspx",
		"https://a.example.com/list;jsessionid=CCCC?p=1", // a different query string, so a different page
	})
	want := []string{
		"https://a.example.com/list;jsessionid=AAAA",
		"https://a.example.com/(S(zzzz))/detail.aspx",
		"https://a.example.com/detail.aspx",
		"https://a.example.com/list;jsessionid=CCCC?p=1",
	}
	if strings.Join(next, "\n") != strings.Join(want, "\n") {
		t.Errorf("URLs to fetch\n got %v\nwant %v", next, want)
	}
	// a new token for the same page in the second batch: already seen, not let through again
	if again := c.collect([]string{"https://a.example.com/list;jsessionid=DDDD"}); len(again) != 0 {
		t.Errorf("the same page coming back with a different token should not be let through again: %v", again)
	}
}

// pointsFromURL is the entry through which resp.URL registers injection points: the same path
// coming back with a different token should produce no new point; what is registered is the first
// tokenised URL to arrive, verbatim.
func TestPointsFromURLRegistersFirstTokenVariantOnly(t *testing.T) {
	c := c2NewCrawler(t, "https://a.example.com/")
	c.pointsFromURL("https://a.example.com/login;jsessionid=AAAA1111?next=1")
	before := c.Points()
	if len(before) == 0 {
		t.Fatal("the first time should produce injection points")
	}
	for _, tok := range []string{"BBBB2222", "CCCC3333", "DDDD4444"} {
		c.pointsFromURL("https://a.example.com/login;jsessionid=" + tok + "?next=1")
	}
	after := c.Points()
	if len(after) != len(before) {
		t.Errorf("a changed token should produce no new injection point: %d -> %d", len(before), len(after))
	}
	for _, p := range after {
		if !strings.Contains(p.Base.URL, "jsessionid=AAAA1111") {
			t.Errorf("what is registered should be the first tokenised URL to arrive: %s", p.Base.URL)
		}
	}
}

// The server redirects every page to /login;jsessionid=<new token> (what Tomcat does for a
// cookieless client): the path injection points on the landing are registered only once, not once
// per page.
//
// What is counted is "how many injection points were registered, and how many times each
// position", not "how many base URLs there are": /login has two injection positions (appended at
// the end, and segment 0), and pathPointsFor claims them one at a time (takePathShape takes a lock
// of its own for each), so the whole URL is not locked into one atomic action across the two
// positions. The crawl is concurrent, so when two landings (with different tokens) interleave, one
// grabs "appended at the end" and the other grabs "segment 0" -- each position is still registered
// only once, coverage is unchanged, and all that depends on scheduling is which landing's token
// each of the two points carries.
// The old assertion that "there is only one base URL" judged this harmless interleaving a failure
// too, and under load it turned up about once every few hundred runs (the version before the
// change just the same); that is a test written stricter than the product guarantees, see
// TestLandingPointsFromFreshTokensNeverDuplicate.
func TestRedirectLandingWithFreshTokenRegistersOnce(t *testing.T) {
	const n = 12
	var ctr atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			var b strings.Builder
			b.WriteString("<html><body>")
			for i := 1; i <= n; i++ {
				fmt.Fprintf(&b, `<a href="/area%d/home">a%d</a>`, i, i)
			}
			b.WriteString("</body></html>")
			fmt.Fprint(w, b.String())
		case strings.HasPrefix(r.URL.Path, "/area"):
			http.Redirect(w, r, fmt.Sprintf("/login;jsessionid=%X", ctr.Add(1)*7919), http.StatusFound)
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, "<html><body>login</body></html>")
		}
	}))
	defer srv.Close()

	c := c2Crawl(t, []string{srv.URL + "/"}, nil)

	// how many path injection points one landing URL can produce is the total that "registered
	// only once" should come to (no matter which landing they came from).
	perLanding := model.PathPoints(newRequest(http.MethodGet, srv.URL+"/login;jsessionid=1F0"))
	perName := map[string]int{}
	total := 0
	for _, p := range c.Points() {
		if p.Location == model.LocPath && strings.Contains(p.Base.URL, "/login") {
			perName[p.Name]++
			total++
			if !strings.Contains(p.Base.URL, ";jsessionid=") {
				t.Errorf("what is registered should be the tokenised landing the server gave verbatim: %s", p.Base.URL)
			}
		}
	}
	if total != len(perLanding) {
		t.Errorf("the path injection points on the /login landing should come to %d in all (one per position), got %d: %v", len(perLanding), total, perName)
	}
	for name, n := range perName {
		if n != 1 {
			t.Errorf("the path injection point %s on the landing should be registered only 1 time, got %d times", name, n)
		}
	}
}

// When the landing token changes once per page, path injection points are not registered twice:
// it is guarded by the number registered (at most one per position), not by the base URL.
//
// Two halves:
//   - sequential arrival (one landing after another): the result is deterministic, the landing
//     that arrives first takes care of every position, and there is only one base URL.
//   - concurrent arrival: each position claims its own slot, and when the landings interleave
//     there can be two base URLs (see the note on the previous test), but each position is still
//     registered only once -- registering twice is what is bad (before the change the token went
//     into the dedup key, and a dozen or so landings would register a dozen or so copies).
//
// The concurrent half is there to pin down the fact that "there can be more than one base URL" in
// itself: it is not a defect, and nobody should quietly "fix" it into a requirement for a single
// landing (that would mean putting the whole claiming process of pathPointsFor inside one lock,
// buying nothing but the same batch of points carrying the same token, with coverage unchanged).
func TestLandingPointsFromFreshTokensNeverDuplicate(t *testing.T) {
	const landings = 16
	token := func(i int) string { return fmt.Sprintf("https://a.example.com/login;jsessionid=%04X", (i+1)*7919) }
	want := len(model.PathPoints(newRequest(http.MethodGet, token(0))))
	if want < 2 {
		t.Fatalf("test precondition not met: /login should have at least two path injection positions, got %d", want)
	}
	landingPoints := func(c *Crawler) (perName map[string]int, bases map[string]bool, total int) {
		perName, bases = map[string]int{}, map[string]bool{}
		for _, p := range c.Points() {
			if p.Location == model.LocPath && strings.Contains(p.Base.URL, "/login") {
				perName[p.Name]++
				bases[p.Base.URL] = true
				total++
			}
		}
		return
	}

	t.Run("sequential", func(t *testing.T) {
		c := c2NewCrawler(t, "https://a.example.com/")
		for i := 0; i < landings; i++ {
			c.pointsFromURL(token(i))
		}
		perName, bases, total := landingPoints(c)
		if total != want {
			t.Errorf("%d landings arriving sequentially: the path injection points should come to %d in all, got %d: %v", landings, want, total, perName)
		}
		if len(bases) != 1 || !bases[token(0)] {
			t.Errorf("on sequential arrival the landing that arrives first takes care of every position, the base URL should be only %s, got %v", token(0), bases)
		}
	})

	t.Run("concurrent", func(t *testing.T) {
		const rounds = 200
		split := 0
		for r := 0; r < rounds; r++ {
			c := c2NewCrawler(t, "https://a.example.com/")
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i := 0; i < landings; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					<-start
					c.pointsFromURL(token(i))
				}(i)
			}
			close(start)
			wg.Wait()
			perName, bases, total := landingPoints(c)
			if total != want {
				t.Fatalf("round %d: %d landings arriving concurrently, the path injection points should come to %d in all, got %d: %v", r, landings, want, total, perName)
			}
			for name, n := range perName {
				if n != 1 {
					t.Fatalf("round %d: the path injection point %s should be registered only 1 time, got %d times", r, name, n)
				}
			}
			if len(bases) > 1 {
				split++
			}
		}
		t.Logf("concurrent arrival: in %d rounds there were %d in which the two positions hung on different landings (harmless, each position still registered only once)", rounds, split)
	})
}

// normalizeURL does not change one byte of the token: the URLs used for fetching and for
// registering are the ones the server gave verbatim.
// The token is stripped only in normalizePassive (archive URLs, where the token expired long ago).
func TestNormalizeURLKeepsSessionTokensVerbatim(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"https://a.com/list;jsessionid=AAA?q=1", "https://a.com/list;jsessionid=AAA?q=1"},
		{"https://a.com/(S(abc123))/list.aspx#top", "https://a.com/(S(abc123))/list.aspx"},
		{"https://a.com:443/x;jsessionid=A", "https://a.com/x;jsessionid=A"},
		{"https://a.com/a;PHPSESSID=abc/b", "https://a.com/a;PHPSESSID=abc/b"},
	} {
		if got := normalizeURL(tc.in); got != tc.want {
			t.Errorf("normalizeURL(%q) = %q, want the token kept verbatim %q", tc.in, got, tc.want)
		}
	}
	// a token in the archives is expired, and keeping it only splits one page into dozens by
	// session ID: here it is stripped as before
	for _, tc := range []struct{ in, want string }{
		{"http://a.com/list;jsessionid=AAA?q=1", "https://a.com/list?q=1"},
		{"http://a.com:80/(S(abc123))/list.aspx", "https://a.com/list.aspx"},
		{"//a.com/x;PHPSESSID=abc", "https://a.com/x"},
	} {
		if got := normalizePassive(tc.in); got != tc.want {
			t.Errorf("normalizePassive(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
