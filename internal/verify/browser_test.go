package verify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/testapp"
)

const tok = "748392615"

// pctEncode percent-encodes every byte other than the letters and digits, so that the fragment
// is not rewritten anywhere along the way.
func pctEncode(s string) string {
	const hex = "0123456789ABCDEF"
	out := make([]byte, 0, len(s)*3)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			out = append(out, c)
			continue
		}
		out = append(out, '%', hex[c>>4], hex[c&0x0f])
	}
	return string(out)
}

func newBrowser(t *testing.T) (*Browser, string, *testapp.App) {
	t.Helper()
	if testing.Short() {
		t.Skip("needs to launch Chrome, skipped in short mode")
	}
	app := testapp.New()
	srv := httptest.NewServer(app)
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.BrowserPool = 2
	cfg.Timeout = 20 * time.Second
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)

	b, err := NewBrowser(ctx, cfg)
	if err != nil {
		t.Skipf("the headless browser is unavailable, skipping: %v", err)
	}
	t.Cleanup(b.Close)
	return b, srv.URL, app
}

// TestConfirmsRealExecution checks that the browser can confirm a payload really did execute.
func TestConfirmsRealExecution(t *testing.T) {
	b, base, _ := newBrowser(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	target := base + "/reflect/text?q=" + pctEncode("<svg onload=alert("+tok+")>")
	ok, err := b.ConfirmURL(ctx, target, tok)
	if err != nil {
		t.Fatalf("verify error: %v", err)
	}
	if !ok {
		t.Error("the payload should execute in a real browser, yet it was not confirmed")
	}
}

// TestDoesNotConfirmOnEscapedPage checks that a page that escaped correctly is not confirmed.
// If this layer, the browser, can produce a false positive too, the whole confidence chain
// loses its meaning.
func TestDoesNotConfirmOnEscapedPage(t *testing.T) {
	b, base, _ := newBrowser(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	target := base + "/safe/escaped?q=" + pctEncode("<svg onload=alert("+tok+")>")
	ok, err := b.ConfirmURL(ctx, target, tok)
	if err != nil {
		t.Fatalf("verify error: %v", err)
	}
	if ok {
		t.Error("the page is encoded correctly, it should not be confirmed as executing")
	}
}

// TestTokenMismatchNotConfirmed checks that a dialog the page itself raises is not taken for the
// payload working.
func TestTokenMismatchNotConfirmed(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body><script>alert(111111111)</script></body></html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	if testing.Short() {
		t.Skip("needs to launch Chrome, skipped in short mode")
	}
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	b, err := NewBrowser(ctx, cfg)
	if err != nil {
		t.Skipf("the headless browser is unavailable: %v", err)
	}
	defer b.Close()

	ok, err := b.ConfirmURL(ctx, srv.URL+"/", tok)
	if err != nil {
		t.Fatalf("verify error: %v", err)
	}
	if ok {
		t.Error("the token of the page's own dialog does not match, it should not be confirmed")
	}
}

// TestDOMSinkDetection checks that the runtime taint tracking catches a DOM vulnerability.
// This kind of vulnerability cannot be seen at all in the server-side response, it can only be
// caught in the browser.
func TestDOMSinkDetection(t *testing.T) {
	b, base, _ := newBrowser(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	taint := "rscantaint77"
	res, err := b.Visit(ctx, base+"/dom#"+pctEncode(taint), taint)
	if err != nil {
		t.Fatalf("visit error: %v", err)
	}
	if res.Blocked {
		t.Fatalf("the local practice target should not be judged a block page: title=%q length=%d", res.Title, res.BodyLen)
	}
	sinks := res.Sinks()
	if len(sinks) == 0 {
		t.Fatalf("the taint should flow into innerHTML, events actually captured: %+v", res.Hits)
	}
	found := false
	for _, s := range sinks {
		if s.SinkName() == "innerHTML" {
			found = true
		}
	}
	if !found {
		t.Errorf("no innerHTML sink was captured, got %+v", sinks)
	}
}

// TestDOMExecutionConfirmed checks that a DOM vulnerability can be confirmed as really executing.
func TestDOMExecutionConfirmed(t *testing.T) {
	b, base, _ := newBrowser(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// innerHTML does not execute <script>, but it does execute an img's onerror.
	// The payload templates put svg/img ahead of script for exactly this scenario.
	p := "<img src=x onerror=alert(" + tok + ")>"
	ok, err := b.ConfirmURL(ctx, base+"/dom#"+pctEncode(p), tok)
	if err != nil {
		t.Fatalf("verify error: %v", err)
	}
	if !ok {
		t.Error("the img onerror injected through innerHTML should execute")
	}
}

// TestConfirmPostRequest checks that a request with a body can be replayed in the browser too.
func TestConfirmPostRequest(t *testing.T) {
	b, base, _ := newBrowser(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	req := &model.Request{
		Method:   http.MethodPost,
		URL:      base + "/comment",
		Headers:  http.Header{},
		BodyKind: model.BodyForm,
		Params: map[string][]string{
			"author": {"guest"},
			"text":   {"<svg onload=alert(" + tok + ")>"},
		},
	}
	ok, err := b.ConfirmRequest(ctx, req, tok)
	if err != nil {
		t.Fatalf("verify error: %v", err)
	}
	if !ok {
		t.Error("the payload should execute in the response to the POST form submission")
	}
}

// TestUnsupportedBodyKind checks that a JSON request body honestly reports that it cannot be
// replayed, instead of pretending to confirm.
func TestUnsupportedBodyKind(t *testing.T) {
	_, err := navigationFor(&model.Request{
		Method:   http.MethodPost,
		URL:      "https://example.com/api",
		BodyKind: model.BodyJSON,
		JSONBody: `{"a":1}`,
	})
	if err == nil {
		t.Error("a JSON request body should return the error that navigation is unsupported")
	}
}

// TestBlockDetection checks that a WAF's block page can be recognised.
//
// This one matters a great deal: once blocked, the scanner can find nothing at all, and if it
// quietly prints "no vulnerabilities found" at that point, the user will conclude from it that
// the target is safe -- and that conclusion is false.
func TestBlockDetection(t *testing.T) {
	cases := []struct {
		name    string
		title   string
		body    string
		bodyLen int
		want    bool
	}{
		{"Akamai block page", "Access Denied", "You don't have permission to access ... errors.edgesuite.net", 300, true},
		{"Cloudflare challenge page", "Just a moment...", "<div>cloudflare</div>", 900, true},
		{"generic 403", "403 Forbidden", "nginx", 200, true},
		// "short and without a title" alone is not enough to judge it blocked: a normal 404 page
		// looks just like this. That rule only holds when the HTTP status code can be had, see
		// block.LooksHTTP.
		{"extremely short page with no title", "", "<div>x</div>", 60, false},
		{"Chinese block page", "访问被拒绝", "your request has been intercepted", 400, true},
		{"normal application page", "TV5MONDE - Recherche", "<div>a very long body</div>", 240000, false},
		{"normal short page but with a title", "Order details", "<div>ok</div>", 900, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := LooksBlocked(c.title, c.body, c.bodyLen); got != c.want {
				t.Errorf("LooksBlocked(%q, len=%d) = %v, want %v", c.title, c.bodyLen, got, c.want)
			}
		})
	}
}

// A real browser plus recycling: with the recycling thresholds turned right down, a batch of
// visits is made one after another. Every single visit has to succeed (recycling must not cut
// any of them off), the generation really must have changed in the meantime, and after the close
// no browser process and no temporary directory of any generation may be left behind.
func TestRecycleWithRealBrowserLeavesNothingBehind(t *testing.T) {
	oldTabs := recycleAfterTabs
	recycleAfterTabs = 3
	t.Cleanup(func() { recycleAfterTabs = oldTabs })

	b, base, _ := newBrowser(t)
	var mu sync.Mutex
	var gens []*gen
	gens = append(gens, b.pool.cur)
	inner := b.pool.start
	b.pool.start = func(c context.Context) (*gen, error) {
		g, err := inner(c)
		if g != nil {
			mu.Lock()
			gens = append(gens, g)
			mu.Unlock()
		}
		return g, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	target := base + "/reflect/text?q=" + pctEncode("<svg onload=alert("+tok+")>")
	for i := 0; i < 10; i++ {
		ok, err := b.ConfirmURL(ctx, target, tok)
		if err != nil || !ok {
			t.Fatalf("visit number %d failed (recycling must not cut a visit off): ok=%v err=%v", i, ok, err)
		}
	}

	mu.Lock()
	n := len(gens)
	snapshot := append([]*gen(nil), gens...)
	mu.Unlock()
	if n < 2 {
		t.Fatalf("10 tabs were opened with a threshold of 3, the generation should have changed, there are only %d generations", n)
	}

	b.Close()
	for i, g := range snapshot {
		if g.pid > 0 && pidAlive(g.pid) {
			t.Errorf("generation %d: browser process %d is still alive after the close", i, g.pid)
		}
		if _, err := os.Stat(g.dir); err == nil {
			t.Errorf("generation %d: temporary directory %s is still there after the close", i, g.dir)
		}
	}
}
