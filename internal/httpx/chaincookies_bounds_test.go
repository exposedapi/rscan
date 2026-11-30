package httpx

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/r1s1226/rscan/internal/model"
)

// This group of tests guards the "size upper bound" of the redirect-chain cookie jar:
//   - the size of a single cookie must count Path and Domain in as well (the jar copies them again as an index key);
//   - the total number of bytes appended into the Cookie header of a subsequent request has a cap, so a page that could have been fetched is not refused by the server for "request header too large".
//
// Control tests at the same time prove that cookies of normal size are still taken in and still carried out, and that none of the gain from before the change was lost.

// sizedCookie builds a cookie whose Name+Value is exactly total bytes (the Name is a fixed character plus a sequence number).
func sizedCookie(name string, total int) *http.Cookie {
	return &http.Cookie{Name: name, Value: strings.Repeat("v", total-len(name)), Path: "/"}
}

// The size of a single cookie must count Path and Domain together: RFC 6265 section 6.1 measures "at least 4096 bytes per cookie"
// as the sum of the name, the value and the attributes. When only Name+Value is counted, a malicious server can slip through with a Path of several MB,
// and since the jar copies the Path into its index key, one extra copy is held on the chain for nothing.
func TestSaneCookiesCountPathAndDomain(t *testing.T) {
	huge := "/" + strings.Repeat("p", 3<<20)
	cases := []struct {
		name string
		ck   *http.Cookie
		keep bool
	}{
		{"Name+Value exactly within the cap", &http.Cookie{Name: "a", Value: strings.Repeat("v", maxChainCookieBytes-1)}, true},
		{"Name+Value over the cap", &http.Cookie{Name: "a", Value: strings.Repeat("v", maxChainCookieBytes)}, false},
		{"Path several MB, Name+Value tiny", &http.Cookie{Name: "a", Value: "1", Path: huge}, false},
		{"Domain over-large", &http.Cookie{Name: "a", Value: "1", Domain: strings.Repeat("d", maxChainCookieBytes)}, false},
		{"Name+Value+Path together exactly equal to the cap", &http.Cookie{Name: "a", Value: "1", Path: "/" + strings.Repeat("p", maxChainCookieBytes-3)}, true},
		{"Name+Value+Path together 1 over the cap", &http.Cookie{Name: "a", Value: "1", Path: "/" + strings.Repeat("p", maxChainCookieBytes-2)}, false},
		{"Name+Value+Path+Domain together over the cap", &http.Cookie{Name: "a", Value: strings.Repeat("v", 2000), Path: "/" + strings.Repeat("p", 1500), Domain: strings.Repeat("d", 1000)}, false},
		{"ordinary cookie (with Path and Domain)", &http.Cookie{Name: "sid", Value: strings.Repeat("x", 64), Path: "/", Domain: "example.test"}, true},
	}
	for _, tc := range cases {
		got := saneCookies([]*http.Cookie{tc.ck}, maxChainCookies, 0)
		if (len(got) == 1) != tc.keep {
			t.Errorf("%s: want taken in=%v, got %d taken in", tc.name, tc.keep, len(got))
		}
	}
}

// Once a cookie with a very long Path is dropped, no subsequent request carries it either.
//
// The request path itself is made long as well, so that this Path really does match, and therefore "if it was taken in it would certainly be carried out";
// only then can it be proved from behaviour (and not merely by reading the constants) that a cookie with an over-large Path never entered the jar.
// A medium-length Path, and a cookie whose Path is "/", serve as the control and must still be carried out.
func TestOversizedCookiePathIsNotCarried(t *testing.T) {
	seg1 := strings.Repeat("a", 1000)
	seg2 := strings.Repeat("b", 4500) // joined with seg1 the Path is far over the per-cookie cap
	midPath := "/" + seg1
	bigPath := midPath + "/" + seg2

	var atNext strBox
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/next") {
			atNext.set(r.Header.Get("Cookie"))
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "root", Value: "1", Path: "/"})
		http.SetCookie(w, &http.Cookie{Name: "mid", Value: "1", Path: midPath})
		http.SetCookie(w, &http.Cookie{Name: "big", Value: "1", Path: bigPath})
		http.Redirect(w, r, bigPath+"/next", http.StatusFound)
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL+"/", nil)
	if _, err := c.Do(t.Context(), getReq(srv.URL+"/start")); err != nil {
		t.Fatal(err)
	}
	got := atNext.get()
	if strings.Contains(got, "big=") {
		t.Errorf("a cookie whose Path puts it over the per-cookie cap should not be taken in or carried out (Cookie header %d bytes)", len(got))
	}
	for _, want := range []string{"root=1", "mid=1"} {
		if countItem(got, want) != 1 {
			t.Errorf("a normal-sized cookie %q must still be carried out, got Cookie header %q", want, got)
		}
	}
}

// When a malicious server sets several cookies with a huge Path on every hop, the jar must not double the memory because of it.
//
// This is the reproduction from the review: 7 hops x 3 cookies per hop x a 3MB Path each, with a forced GC on the last hop before reading the heap.
// The baseline before the change was 66MB, and 129MB once the jar held one extra copy of the Path. Here the Path is shrunk to 1MB to make the test faster:
// each hop's response headers are held by the redirect chain anyway (about 21MB in all), and the jar should not add more than half as much again.
func TestHostileCookiePathDoesNotDoubleTheHeap(t *testing.T) {
	const (
		hops       = 7
		perHop     = 3
		pathLen    = 1 << 20
		wireVolume = hops * perHop * pathLen // the total volume of the Set-Cookie lines in each hop's response headers
	)
	big := "/" + strings.Repeat("a", pathLen)
	var heapAtEnd atomic.Uint64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var n int
		_, _ = fmt.Sscanf(r.URL.Path, "/h%d", &n)
		if n < hops {
			for i := 0; i < perHop; i++ {
				w.Header().Add("Set-Cookie", fmt.Sprintf("p%d_%d=1; Path=%s", n, i, big))
			}
			http.Redirect(w, r, fmt.Sprintf("/h%d", n+1), http.StatusFound)
			return
		}
		runtime.GC()
		runtime.GC()
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		heapAtEnd.Store(ms.HeapAlloc)
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL+"/", nil)
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, err := c.Do(t.Context(), getReq(srv.URL+"/h0")); err != nil {
		t.Fatal(err)
	}
	grown := int64(heapAtEnd.Load()) - int64(before.HeapAlloc)
	t.Logf("response header volume %d MB, heap growth at the end of the chain %d MB", wireVolume>>20, grown>>20)
	// the baseline (no jar) is about 1.0x, and about 2.0x when the jar copies the Path an extra time; 1.5x leaves enough room on both sides
	if limit := int64(wireVolume) * 3 / 2; grown > limit {
		t.Errorf("heap growth at the end of the chain of %d MB is over 1.5 times the response header volume of %d MB: the jar took in cookies with a huge Path",
			grown>>20, wireVolume>>20)
	}
}

// bigCookieServer first sets the cookies in sets, then 302s to /b, and /b records the Cookie header it received.
func bigCookieServer(t *testing.T, sets []*http.Cookie, atB *strBox) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/b" {
			atB.set(r.Header.Get("Cookie"))
			return
		}
		for _, ck := range sets {
			http.SetCookie(w, ck)
		}
		http.Redirect(w, r, "/b", http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// The total length of the Cookie header appended to subsequent requests has a cap, and the excess is dropped in a fixed order: the ones set earlier are kept first.
//
// The count cap of 50 and the per-cookie cap of 4096 bytes together allow a Cookie header of about 200KB, whereas before the change none of these cookies
// was sent at all. Most servers (nginx and Apache default to about 8KB) refuse such a request outright, and a page that could have been fetched is then lost.
func TestChainCookieHeaderIsCapped(t *testing.T) {
	var sets []*http.Cookie
	for i := 0; i < 50; i++ {
		sets = append(sets, sizedCookie(fmt.Sprintf("c%02d", i), 3000))
	}
	var atB strBox
	srv := bigCookieServer(t, sets, &atB)
	c := newTestClient(t, srv.URL+"/", nil)

	var first string
	for round := 0; round < 3; round++ { // run several rounds, so that "which ones are dropped" is fixed
		if _, err := c.Do(t.Context(), getReq(srv.URL+"/a")); err != nil {
			t.Fatal(err)
		}
		got := atB.get()
		if round == 0 {
			first = got
		} else if got != first {
			t.Fatalf("the cookies dropped in round %d differ from the first round: length %d vs %d", round, len(got), len(first))
		}
	}
	if len(first) > maxChainCookieHeaderBytes {
		t.Errorf("the Cookie header after appending is %d bytes, over the cap %d", len(first), maxChainCookieHeaderBytes)
	}
	items := cookieItems(first)
	if len(items) != 2 || !strings.HasPrefix(items[0], "c00=") || !strings.HasPrefix(items[1], "c01=") {
		var names []string
		for _, it := range items {
			names = append(names, it[:min(len(it), 4)])
		}
		t.Errorf("exactly c00 and c01, the first ones set, should remain, got %v", names)
	}
}

// control: once big cookies have filled the allowance, a small cookie set later is still carried out as long as it fits.
//
// The use of redirect-chain cookies is "set the session cookie first, then let it through", and such a cookie is always small;
// a few big cookies taking up the space in front must not squeeze them out along with the rest and send a cookie-gated site back round the loop.
func TestChainCookieHeaderCapKeepsSmallGateCookie(t *testing.T) {
	sets := []*http.Cookie{
		sizedCookie("big0", 3000), sizedCookie("big1", 3000), sizedCookie("big2", 3000),
		{Name: "gate", Value: "1", Path: "/"},
	}
	var atB strBox
	srv := bigCookieServer(t, sets, &atB)
	c := newTestClient(t, srv.URL+"/", nil)
	if _, err := c.Do(t.Context(), getReq(srv.URL+"/a")); err != nil {
		t.Fatal(err)
	}
	got := atB.get()
	if countItem(got, "gate=1") != 1 {
		t.Errorf("a small cookie that fits must be carried out, got Cookie header %d bytes, contains gate=%v", len(got), strings.Contains(got, "gate="))
	}
	if strings.Contains(got, "big2=") {
		t.Errorf("the third big cookie, which does not fit, should be dropped")
	}
	if len(got) > maxChainCookieHeaderBytes {
		t.Errorf("Cookie header %d bytes, over the cap %d", len(got), maxChainCookieHeaderBytes)
	}
}

// control: a cookie of reasonable size (Name+Value close to the per-cookie cap) is still taken in and carried out, and is not caught by the newly added total cap.
func TestChainCookieHeaderCapKeepsRFCSizedCookie(t *testing.T) {
	sets := []*http.Cookie{sizedCookie("sess", maxChainCookieBytes-100), {Name: "gate", Value: "1", Path: "/"}}
	var atB strBox
	srv := bigCookieServer(t, sets, &atB)
	c := newTestClient(t, srv.URL+"/", nil)
	if _, err := c.Do(t.Context(), getReq(srv.URL+"/a")); err != nil {
		t.Fatal(err)
	}
	got := atB.get()
	if countItem(got, "gate=1") != 1 || !strings.Contains(got, "sess=") {
		t.Errorf("a cookie close to 4KB and the small cookie after it should both be carried out, got Cookie header %d bytes", len(got))
	}
}

// The total cap must count the explicit Cookie header already on the request (cfg.Cookies, cookie injection points) in as well.
//
// Capping only the "appended" bytes is not enough: if the explicit header already holds 7KB, appending another 8KB makes 15KB,
// and a request that got through before the change (7KB) would instead be refused by the server. So the room is left against the length of the whole header;
// not one byte of the explicit header itself is touched, we simply append a little less, and when the explicit header is already over the limit nothing is appended at all.
func TestChainCookieHeaderCapCountsExplicitHeader(t *testing.T) {
	sets := []*http.Cookie{sizedCookie("filler", 2000), {Name: "gate", Value: "1", Path: "/"}}
	cases := []struct {
		name     string
		explicit string
		want     string // the Cookie header that arrives at /b
	}{
		{"explicit header 7000 bytes: the small cookie that fits is appended, the one that does not is dropped", "x=" + strings.Repeat("e", 6998), "x=" + strings.Repeat("e", 6998) + "; gate=1"},
		{"explicit header already over the cap: nothing is appended, the explicit header is kept verbatim", "x=" + strings.Repeat("e", maxChainCookieHeaderBytes+500), "x=" + strings.Repeat("e", maxChainCookieHeaderBytes+500)},
		{"explicit header very short: both cookies are appended", "k=v", "k=v; filler=" + strings.Repeat("v", 2000-len("filler")) + "; gate=1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var atB strBox
			srv := bigCookieServer(t, sets, &atB)
			c := newTestClient(t, srv.URL+"/", nil)
			req := &model.Request{Method: http.MethodGet, URL: srv.URL + "/a", Headers: http.Header{"Cookie": []string{tc.explicit}}}
			if _, err := c.Do(t.Context(), req); err != nil {
				t.Fatal(err)
			}
			got := atB.get()
			if got != tc.want {
				t.Errorf("the Cookie header arriving at /b does not match: length %d, want length %d", len(got), len(tc.want))
			}
			if len(tc.explicit) <= maxChainCookieHeaderBytes && len(got) > maxChainCookieHeaderBytes {
				t.Errorf("when the explicit header is not over the limit, the header after appending should not exceed the cap: %d > %d", len(got), maxChainCookieHeaderBytes)
			}
		})
	}
}

// A cookie with no Path uses the directory the request is in as its default path, and the jar copies one into its own key --
// when the request path is very long that copy can blow up memory just the same, so it is counted by the length of the request path.
func TestPathlessCookieCountsTheRequestPathLength(t *testing.T) {
	ck := &http.Cookie{Name: "k", Value: "1"}
	if got := saneCookies([]*http.Cookie{ck}, maxChainCookies, 100); len(got) != 1 {
		t.Errorf("it should be taken in when the request path is not long, got %d", len(got))
	}
	if got := saneCookies([]*http.Cookie{ck}, maxChainCookies, maxChainCookieBytes); len(got) != 0 {
		t.Errorf("a cookie with no Path whose request path is long enough to pass the cap should not be taken in, got %d", len(got))
	}
	// one that does write a Path is counted by its own Path, regardless of how long the request path is
	withPath := &http.Cookie{Name: "k", Value: "1", Path: "/x"}
	if got := saneCookies([]*http.Cookie{withPath}, maxChainCookies, maxChainCookieBytes); len(got) != 1 {
		t.Errorf("a cookie that writes a Path should not be affected by the request path length, got %d", len(got))
	}
	// when the Path does not begin with / the jar falls back to the default path just the same
	odd := &http.Cookie{Name: "k", Value: "1", Path: "relative"}
	if got := saneCookies([]*http.Cookie{odd}, maxChainCookies, maxChainCookieBytes); len(got) != 0 {
		t.Errorf("a Path not beginning with / falls back to the default path and must be counted by the request path too, got %d", len(got))
	}
}
