package scanner

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/verify"
)

// The fake browser used by the parallel DOM tests.
//
// It starts no process at all: a page's "vulnerabilities" are a table (page path -> which input source flows into which sink),
// and on a visit it produces sink events according to what taint the URL / the sources actually carried. So "has this name been probed"
// directly decides "can it be found", and differences in coverage are visible in the findings.

type verifyRes = verify.VisitResult

// fakeVuln is one data flow on a page. source uses the way the report writes it:
// location.hash (reads the whole fragment) / location.hash:?N / location.search:N / window.name / postMessage ...
type fakeVuln struct {
	source string
	sink   string
}

// fakeCall is one visit, with the taint prefix normalised to "P" (each detection's prefix is random).
type fakeCall struct {
	Kind string // vws / visit / confirm
	URL  string
	Src  string
	BG   bool
}

func (c fakeCall) String() string { return c.Kind + " " + c.URL + " " + c.Src }

var taintPrefixRe = regexp.MustCompile(`xq[0-9A-Za-z]{8}`)

// The token used for payload confirmation is a random nine-digit number; only after normalising it can the visit sequences of two runs be compared.
var tokenDigitsRe = regexp.MustCompile(`%28[0-9]+%29`)

func normURL(raw string) string {
	return tokenDigitsRe.ReplaceAllString(taintPrefixRe.ReplaceAllString(raw, "P"), "%28N%29")
}

type fakeDOM struct {
	mu    sync.Mutex
	calls []fakeCall

	vulns     map[string][]fakeVuln // page path -> data flow
	framework map[string]string     // page path -> front-end framework
	polluted  map[string]bool       // page path -> prototype-chain pollution holds
	latency   time.Duration

	// gate: page path -> cookie name. A page's data flow only appears when the visitor holds this cookie (simulating a script that depends on a session / consent cookie).
	// jar is the cookie names in the default context (what a non-background visit sees, and also fakeGov.DefaultCookieNames' answer);
	// bgJar is the ones in the separate context (what a background visit sees, reported to the observer through verify.NoteBGCookies). bgJar nil means the separate context is not simulated.
	gate  map[string]string
	jar   []string
	bgJar []string
	bgSim bool

	// hook can take over any single visit (idx is the global visit index, starting from 0). When ok is true its return values are used.
	hook func(idx int, c fakeCall) (res verify.VisitResult, err error, ok bool)
	// confirm decides the outcome of payload confirmation.
	confirm func(ctx context.Context, rawURL, token string) (bool, error)

	cur, peak, bgCur, bgPeak atomic.Int32
}

func newFakeDOM() *fakeDOM {
	return &fakeDOM{
		vulns:     map[string][]fakeVuln{},
		framework: map[string]string{},
		polluted:  map[string]bool{},
	}
}

func pagePath(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		// some of the recorded real URLs cannot be parsed (for instance one carrying a $%7B placeholder): strip the fragment and query string by hand
		if i := strings.IndexAny(raw, "#?"); i >= 0 {
			raw = raw[:i]
		}
		return raw
	}
	return u.Scheme + "://" + u.Host + u.Path
}

func srcSummary(src verify.SourceTaints) string {
	var parts []string
	if src.Name != "" {
		parts = append(parts, "name")
	}
	if src.Referrer != "" {
		parts = append(parts, "referrer")
	}
	if src.Message != "" {
		parts = append(parts, "message")
	}
	if src.Storage != "" {
		parts = append(parts, "storage")
	}
	if src.Cookie != "" {
		parts = append(parts, "cookie")
	}
	s := strings.Join(parts, ",")
	if n := len(src.MessageShapes); n > 0 {
		s += fmt.Sprintf("|shapes=%d", n)
	}
	return s
}

func (f *fakeDOM) do(ctx context.Context, kind, raw, taint string, src verify.SourceTaints) (verify.VisitResult, error) {
	bg := verify.IsBackground(ctx)
	c := f.cur.Add(1)
	for {
		p := f.peak.Load()
		if c <= p || f.peak.CompareAndSwap(p, c) {
			break
		}
	}
	if bg {
		b := f.bgCur.Add(1)
		for {
			p := f.bgPeak.Load()
			if b <= p || f.bgPeak.CompareAndSwap(p, b) {
				break
			}
		}
		defer f.bgCur.Add(-1)
	}
	defer f.cur.Add(-1)

	if f.latency > 0 {
		select {
		case <-time.After(f.latency):
		case <-ctx.Done():
			return verify.VisitResult{}, ctx.Err()
		}
	}
	var cookies []string
	f.mu.Lock()
	if bg && f.bgSim {
		cookies = append([]string(nil), f.bgJar...)
	} else {
		cookies = append([]string(nil), f.jar...)
	}
	f.mu.Unlock()
	if bg && f.bgSim {
		verify.NoteBGCookies(ctx, cookies)
	}
	call := fakeCall{Kind: kind, URL: normURL(raw), Src: srcSummary(src), BG: bg}
	f.mu.Lock()
	idx := len(f.calls)
	f.calls = append(f.calls, call)
	hook := f.hook
	f.mu.Unlock()
	if hook != nil {
		if res, err, ok := hook(idx, call); ok {
			return res, err
		}
	}
	return f.modelC(raw, src, cookies), nil
}

// model produces a result from the page's "vulnerability table" and the taint this visit carried (without cookie state).
func (f *fakeDOM) model(raw string, src verify.SourceTaints) verify.VisitResult {
	return f.modelC(raw, src, nil)
}

func (f *fakeDOM) setJars(def, bg []string) {
	f.mu.Lock()
	f.jar, f.bgJar, f.bgSim = def, bg, true
	f.mu.Unlock()
}

func (f *fakeDOM) modelC(raw string, src verify.SourceTaints, cookies []string) verify.VisitResult {
	path := pagePath(raw)
	res := verify.VisitResult{URL: raw, Title: "ok", BodyLen: 1000, Framework: f.framework[path]}
	frag := ""
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		frag = raw[i+1:]
		raw = raw[:i]
	}
	pairs := map[string]string{}
	if strings.HasPrefix(frag, "?") {
		for _, kv := range strings.Split(strings.TrimPrefix(frag, "?"), "&") {
			if k, v, ok := strings.Cut(kv, "="); ok {
				pairs[k] = v
			}
		}
	}
	var q url.Values
	if u, err := url.Parse(raw); err == nil {
		q = u.Query()
	}
	if f.polluted[path] && strings.Contains(frag, "__rscanPP__") {
		res.Polluted = true
	}
	vulns := f.vulns[path]
	if g := f.gate[path]; g != "" && !containsName(cookies, g) {
		vulns = nil
	}
	for _, v := range vulns {
		var val string
		switch {
		case v.source == "location.hash":
			val = frag
		case strings.HasPrefix(v.source, "location.hash:?"):
			val = pairs[strings.TrimPrefix(v.source, "location.hash:?")]
		case strings.HasPrefix(v.source, "location.search:"):
			val = q.Get(strings.TrimPrefix(v.source, "location.search:"))
		case v.source == "window.name":
			val = src.Name
		case v.source == "document.referrer":
			val = src.Referrer
		case v.source == "postMessage":
			val = src.Message
		case v.source == "localStorage":
			val = src.Storage
		case v.source == "document.cookie":
			val = src.Cookie
		}
		if val != "" {
			res.Hits = append(res.Hits, verify.Hit{Kind: "sink:" + v.sink, Value: val})
		}
	}
	return res
}

func (f *fakeDOM) ConfirmRequest(ctx context.Context, r *model.Request, token string) (bool, error) {
	return false, nil
}

func (f *fakeDOM) ConfirmURL(ctx context.Context, rawURL, token string) (bool, error) {
	f.record("confirm", rawURL, ctx)
	if f.confirm != nil {
		return f.confirm(ctx, rawURL, token)
	}
	return false, nil
}

func (f *fakeDOM) record(kind, raw string, ctx context.Context) {
	f.mu.Lock()
	f.calls = append(f.calls, fakeCall{Kind: kind, URL: normURL(raw), BG: verify.IsBackground(ctx)})
	f.mu.Unlock()
}

func (f *fakeDOM) Visit(ctx context.Context, rawURL, taint string) (verify.VisitResult, error) {
	return f.do(ctx, "visit", rawURL, taint, verify.SourceTaints{})
}

func (f *fakeDOM) VisitWithSources(ctx context.Context, rawURL, taint string, src verify.SourceTaints) (verify.VisitResult, error) {
	return f.do(ctx, "vws", rawURL, taint, src)
}

func (f *fakeDOM) callLog() []fakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeCall(nil), f.calls...)
}

func (f *fakeDOM) callStrings() []string {
	var out []string
	for _, c := range f.callLog() {
		out = append(out, c.String())
	}
	return out
}

// probed reduces the visit log to a set of "page | source | name": one (page, position, parameter name) was probed.
// Payload-confirmation visits (kind=confirm, as well as visits carrying no taint) do not count.
func (f *fakeDOM) probed() map[string]bool {
	out := map[string]bool{}
	for _, c := range f.callLog() {
		if c.Kind == "confirm" {
			continue
		}
		page := pagePath(c.URL)
		if i := strings.IndexByte(c.URL, '#'); i >= 0 {
			frag := c.URL[i+1:]
			if strings.HasPrefix(frag, "?") {
				for _, kv := range strings.Split(strings.TrimPrefix(frag, "?"), "&") {
					k, v, _ := strings.Cut(kv, "=")
					if k == v {
						out[page+"|location.hash|"] = true // the whole fragment pair (both key and value are the taint)
						continue
					}
					out[page+"|location.hash|"+k] = true
				}
			}
		}
		if u, err := url.Parse(c.URL); err == nil {
			for k, vs := range u.Query() {
				for _, v := range vs {
					if strings.HasPrefix(v, "P") {
						out[page+"|location.search|"+k] = true
					}
				}
			}
		}
		for _, s := range strings.Split(strings.SplitN(c.Src, "|", 2)[0], ",") {
			if s != "" {
				out[page+"|"+s+"|"] = true
			}
		}
	}
	return out
}

func diffKeys(a, b map[string]bool) []string {
	var out []string
	for k := range a {
		if !b[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// findingTuples turns the findings into a sorted list of (kind | page | source | sink | confidence).
func findingTuples(fs []*model.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, fmt.Sprintf("%s|%s|%s|%s|%s", f.Kind, pagePath(f.TriggerURL), f.DOMSource, f.DOMSink, f.Confidence))
	}
	sort.Strings(out)
	return out
}

// newTestScanner builds a scanner wired to the fake browser; it sends no real requests.
func newTestScanner(ver Verifier) *Scanner {
	cfg := config.Default()
	cfg.Targets = []string{"http://dom.test/"}
	cfg.BrowserPool = 4
	cfg.RateLimit = 0
	_ = cfg.Compile()
	return New(cfg, httpx.New(cfg), ver)
}

// fakeGov records BrowserGovernor's calls. When cookies is non-empty it is also a CookieViewer.
type fakeGov struct {
	mu       sync.Mutex
	lanes    []int
	prio     []bool
	released int
}

// cookieGov adds one more thing on top of fakeGov, a CookieViewer: it answers "which cookie names are in the default context now".
type cookieGov struct {
	*fakeGov
	names func(pageURL string) ([]string, error)
}

func (g *cookieGov) DefaultCookieNames(ctx context.Context, pageURL string) ([]string, error) {
	return g.names(pageURL)
}

func (g *fakeGov) SetBackgroundLanes(n int) {
	g.mu.Lock()
	g.lanes = append(g.lanes, n)
	g.mu.Unlock()
}

func (g *fakeGov) SetOverlapLowPriority(on bool) {
	g.mu.Lock()
	g.prio = append(g.prio, on)
	g.mu.Unlock()
}

func (g *fakeGov) ReleaseBackgroundContext() {
	g.mu.Lock()
	g.released++
	g.mu.Unlock()
}

func (g *fakeGov) snapshot() (lanes []int, prio []bool, released int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]int(nil), g.lanes...), append([]bool(nil), g.prio...), g.released
}
