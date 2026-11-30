package engine

// The "request sequence unchanged" test for rate-limit awareness (RL1L): it uses only the APIs that
// already exist in the baseline tree (engine.Run, config, testapp), so the very same file can be
// dropped into the BASE tree to produce the golden record and then compared against in the changed
// tree.
//
// How: a rate-limit fixture is wrapped in front of the practice target (429 window / token bucket /
// 429 by path / permanent 429 / 503+Retry-After / mixed hosts), and the fixture records every
// request it receives on the server side after normalising it (method, path, random strings in the
// query values wiped out, request headers), then hashes the whole record. Sequential mode compares
// the ordered record, parallel mode compares the sorted multiset. The golden file
// testdata/ratelimit_golden.txt was produced in the base_v10a tree; the changed tree must come out
// with exactly the same hash.
// Whether the target rate limits or not: the methods, URLs, request headers, counts and order must
// not change at all, and neither must the findings.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/scanner"
	"github.com/r1s1226/rscan/internal/testapp"
)

type rlSink struct {
	mu   sync.Mutex
	logs []string
	// results collects the verdict text of every injection point in the progress events
	// ("no reflection", "inconclusive (rate limited)" and the like).
	results []string
}

func (d *rlSink) Log(f string, a ...any) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.logs = append(d.logs, fmt.Sprintf(f, a...))
}
func (d *rlSink) Verbose(string, ...any)                 {}
func (d *rlSink) CrawlProgress(int, int, string, string) {}
func (d *rlSink) ScanProgress(ev scanner.Event) {
	d.mu.Lock()
	d.results = append(d.results, ev.Result)
	d.mu.Unlock()
}
func (d *rlSink) Finding(*model.Finding, int) {}

// rlRecorder records every request the fixture receives.
type rlRecorder struct {
	mu    sync.Mutex
	lines []string
}

func (r *rlRecorder) add(s string) {
	r.mu.Lock()
	r.lines = append(r.lines, s)
	r.mu.Unlock()
}

var (
	rlBaseCand = regexp.MustCompile(`[a-z][a-z0-9]{5}a`)
	rlXPCand   = regexp.MustCompile(`xp[a-z0-9]{6}`)
	rlCanary   = regexp.MustCompile(`(^|[/?&=])[a-z][a-z0-9]{5}a($|[&/ ])`)
	rlNonce    = regexp.MustCompile(`[0-9a-f]{8,}|rscan[0-9a-z]{4,}|zq[0-9a-z]{4,}`)
)

// rlNormText wipes the random strings out of a text: the probes (base string + a/b/c... delimiter),
// the single marks used for locating a combination, the param discovery prefix, and any other long
// hexadecimal string.
// It works by finding the six-character base strings that are "followed by a and whose occurrence
// followed by b also appears in the same text", and replacing all of them with P.
func rlNormText(s string) string {
	for _, c := range rlBaseCand.FindAllString(s, -1) {
		base := c[:6]
		if strings.Contains(s, base+"b") {
			s = strings.ReplaceAll(s, base, "P")
		}
	}
	s = rlXPCand.ReplaceAllString(s, "XP")
	for i := 0; i < 2; i++ { // a single mark (only the a delimiter) sits on a value boundary; two adjacent ones share a boundary, so this has to run twice
		s = rlCanary.ReplaceAllString(s, "${1}P${2}")
	}
	return rlNonce.ReplaceAllString(s, "N")
}

// rlNormalize normalises one request into a single line: the random probe strings are wiped out,
// and the request headers are carried along sorted by name.
func rlNormalize(tag string, r *http.Request) string {
	var b strings.Builder
	b.WriteString(tag + " " + r.Method + " " + r.URL.Path)
	vals, _ := url.ParseQuery(r.URL.RawQuery)
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for i, k := range keys {
		for _, v := range vals[k] {
			sep := "&"
			if i == 0 {
				sep = "?"
			}
			b.WriteString(sep + k + "=" + v)
		}
	}
	if r.Method == http.MethodPost {
		_ = r.ParseForm()
		fk := make([]string, 0, len(r.PostForm))
		for k := range r.PostForm {
			fk = append(fk, k)
		}
		sort.Strings(fk)
		for _, k := range fk {
			for _, v := range r.PostForm[k] {
				b.WriteString(" f:" + k + "=" + v)
			}
		}
	}
	line := rlNormText(b.String())
	hk := make([]string, 0, len(r.Header))
	for k := range r.Header {
		hk = append(hk, k)
	}
	sort.Strings(hk)
	var hb strings.Builder
	for _, k := range hk {
		if k == "Content-Length" { // the random strings in the body differ in length, and the length itself is not what is being compared
			continue
		}
		hb.WriteString(" |" + k + "=" + strings.Join(r.Header[k], ","))
	}
	return line + rlNonce.ReplaceAllString(hb.String(), "N")
}

// The ways the rate-limit fixture writes a 429 response.
const (
	rlHTML  = "html"  // has a title and a size over the block-page cap: it will not be judged "blocked" (Blocked)
	rlShort = "short" // both short and title-less: it is judged "blocked" as well
	rlJSON  = "json"  // a JSON body
	rlRA503 = "ra503" // 503 + Retry-After
	rlEcho  = "echo"  // 429, a large page with a title that also reflects the request's query values and path verbatim (like a vulnerable error page): the baseline keeps sending follow-up requests to it
)

func rlWrite(w http.ResponseWriter, r *http.Request, kind string) {
	switch kind {
	case rlEcho:
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(429)
		var b strings.Builder
		b.WriteString("<html><head><title>429 Too Many Requests</title></head><body><div>" + r.URL.Path + "</div>")
		for _, vs := range r.URL.Query() {
			for _, v := range vs {
				b.WriteString("<div>" + v + "</div>")
			}
		}
		b.WriteString(strings.Repeat("slow down. ", 160) + "</body></html>")
		_, _ = w.Write([]byte(b.String()))
	case rlShort:
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(429)
		_, _ = w.Write([]byte("<html><body>Too Many Requests</body></html>"))
	case rlJSON:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(429)
		_, _ = w.Write([]byte(`{"error":"too many requests"}`))
	case rlRA503:
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(503)
		_, _ = w.Write([]byte("<html><head><title>503 Service Unavailable</title></head><body>" + strings.Repeat("slow down. ", 160) + "</body></html>"))
	default:
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(429)
		_, _ = w.Write([]byte("<html><head><title>429 Too Many Requests</title></head><body>" + strings.Repeat("slow down. ", 160) + "</body></html>"))
	}
}

// rlDecider decides whether the nth request (counting from 1) is to be rate limited.
type rlDecider func(n int, r *http.Request) bool

func rlWindow(from, to int) rlDecider {
	return func(n int, _ *http.Request) bool { return n >= from && n < to }
}

// rlBucket: the first free requests are let through, after that and up to the until-th only one in
// every period is let through (the sparse pass-through of an exhausted token bucket), and beyond
// that it recovers.
// The counting windows all fall inside the crawl stage (whose order is fixed): the order of the
// individual injection points in the reconnaissance stage is already uncertain in the baseline, and
// rate limiting by sequence number would make the baseline itself drift.
// Rate limiting in the reconnaissance stage is covered by the by-path fixture (which does not
// depend on arrival order).
func rlBucket(free, until, period int) rlDecider {
	return func(n int, _ *http.Request) bool { return n > free && n <= until && n%period != 0 }
}

// rlPerPath: the paths whose hash falls into certain classes always get 429 (which does not depend
// on arrival order, so the result is reproducible in parallel mode).
func rlPerPath(mod int) rlDecider {
	return func(_ int, r *http.Request) bool {
		h := fnv.New32a()
		_, _ = h.Write([]byte(r.URL.Path))
		return int(h.Sum32())%mod == 0 && r.URL.Path != "/"
	}
}

// rlSmallSite is the small site on the second host: its content is completely different from the
// practice target's, so that identical paths on the two hosts do not interfere with each other's
// deduplication.
func rlSmallSite(tag string, rec *rlRecorder) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.add(rlNormalize(tag, r))
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(`<html><head><title>b</title></head><body><a href="/b/one?x=1">one</a> <a href="/b/two?y=2">two</a> <form action="/b/find"><input name="term"></form></body></html>`))
		case "/b/find":
			_, _ = w.Write([]byte("<html><head><title>find</title></head><body>" + r.URL.Query().Get("term") + "</body></html>"))
		default:
			_, _ = w.Write([]byte("<html><head><title>page</title></head><body>ok</body></html>"))
		}
	}))
}

func rlAlways() rlDecider { return func(int, *http.Request) bool { return true } }

// rlServer wraps the rate-limit fixture in front of the practice target. A nil decide means no rate
// limiting.
func rlServer(tag string, decide rlDecider, kind string, rec *rlRecorder) *httptest.Server {
	app := testapp.New()
	var n atomic.Int64
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := int(n.Add(1))
		rec.add(rlNormalize(tag, r))
		if decide != nil && decide(i, r) {
			rlWrite(w, r, kind)
			return
		}
		app.ServeHTTP(w, r)
	}))
}

type rlRunResult struct {
	Log      []string
	Pages    []string
	Points   []string
	Findings []string
	Requests int64
	Results  []string
	Res      *Result
	Sink     *rlSink
}

// rlRun runs one complete scan over a set of targets (no browser, no passive intelligence).
func rlRun(t *testing.T, srvs []*httptest.Server, rec *rlRecorder, sequential bool, conc int, tune func(*config.Config)) rlRunResult {
	t.Helper()
	cfg := config.Default()
	for _, s := range srvs {
		cfg.Targets = append(cfg.Targets, s.URL+"/")
	}
	cfg.RateLimit = 0
	cfg.Concurrency = conc
	cfg.VerifyExec = false
	cfg.EnableDOM = false
	if tune != nil {
		tune(cfg)
	}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	sink := &rlSink{}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	res, err := Run(ctx, cfg, Options{NoPassive: true, Sequential: sequential, NoRender: true}, sink)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	norm := func(raw string) string {
		for _, s := range srvs {
			raw = strings.ReplaceAll(raw, s.URL, "BASE")
		}
		return rlNormText(raw)
	}
	out := rlRunResult{Res: res, Sink: sink, Requests: res.Report.Summary.Requests}
	for _, p := range res.Pages {
		out.Pages = append(out.Pages, norm(p))
	}
	for _, p := range res.Points {
		out.Points = append(out.Points, fmt.Sprintf("%s %s %s %s", p.Base.Method, norm(p.Base.URL), p.Location, p.Name))
	}
	for _, f := range res.Report.Findings {
		out.Findings = append(out.Findings, fmt.Sprintf("%s|%s|%s|%s", f.Kind, norm(f.URL), f.Param, f.Context))
	}
	sort.Strings(out.Pages)
	sort.Strings(out.Points)
	sort.Strings(out.Findings)
	rec.mu.Lock()
	out.Log = append([]string(nil), rec.lines...)
	rec.mu.Unlock()
	out.Results = append([]string(nil), sink.results...)
	return out
}

// rlNL is the newline (used for joining when a troubleshooting dump is written to a file).
const rlNL = "\n"

func rlHash(lines []string) string {
	h := sha256.New()
	for _, l := range lines {
		h.Write([]byte(l))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// rlIsProbe: whether this line is a probe request from the reconnaissance stage (one carrying a
// random probe string or the param discovery prefix).
func rlIsProbe(line string) bool { return strings.Contains(line, "Pa") || strings.Contains(line, "XP") }

// rlSummaryLine is one line of the golden file: the scenario name, the request count (as actually
// received by the server), the log hash, and the hashes and counts of the pages / injection points /
// findings.
//
// log is the hash of the sorted multiset (all requests); crawl is the hash of the non-probe
// requests (the crawl stage) in arrival order -- the order of the individual injection points in
// the reconnaissance stage is already uncertain in the baseline (the points come out of a map), so
// the probe requests are compared only as a set.
// When ordered is false (parallel mode) the order of the crawl stage is not compared either.
//
// When partial is true (the mixed scenario with two hosts): in the baseline the reconnaissance
// order of the two hosts influences each other, so the request set itself is uncertain (two
// consecutive runs of the same tree differ by a few probes), and therefore only the request set of
// the second host (the small site with fixed content), the order of the crawl stage and the page set
// are compared.
func rlSummaryLine(name string, r rlRunResult, ordered, partial bool) string {
	logs := r.Log
	if partial {
		logs = nil
		for _, l := range r.Log {
			if strings.HasPrefix(l, "B ") {
				logs = append(logs, l)
			}
		}
	}
	sorted := append([]string(nil), logs...)
	sort.Strings(sorted)
	var crawl []string
	for _, l := range r.Log {
		if !rlIsProbe(l) {
			crawl = append(crawl, l)
		}
	}
	crawlHash := "-"
	if ordered {
		crawlHash = rlHash(crawl)
	}
	if partial {
		return fmt.Sprintf("%s requestsB=%d log=%s crawl=%s pages=%d:%s",
			name, len(logs), rlHash(sorted), crawlHash, len(r.Pages), rlHash(r.Pages))
	}
	return fmt.Sprintf("%s requests=%d log=%s crawl=%s pages=%d:%s points=%d:%s findings=%d:%s",
		name, len(r.Log), rlHash(sorted), crawlHash, len(r.Pages), rlHash(r.Pages), len(r.Points), rlHash(r.Points), len(r.Findings), rlHash(r.Findings))
}

type rlScenario struct {
	Name       string
	Sequential bool
	Conc       int
	Build      func(rec *rlRecorder) []*httptest.Server
}

func rlScenarios() []rlScenario {
	one := func(decide rlDecider, kind string) func(rec *rlRecorder) []*httptest.Server {
		return func(rec *rlRecorder) []*httptest.Server { return []*httptest.Server{rlServer("A", decide, kind, rec)} }
	}
	seq := func(name string, decide rlDecider, kind string) rlScenario {
		return rlScenario{Name: "seq-" + name, Sequential: true, Conc: 1, Build: one(decide, kind)}
	}
	par := func(name string, decide rlDecider, kind string) rlScenario {
		return rlScenario{Name: "par-" + name, Sequential: false, Conc: 8, Build: one(decide, kind)}
	}
	return []rlScenario{
		seq("none", nil, ""),
		seq("window-html", rlWindow(30, 60), rlHTML),
		seq("window-short", rlWindow(30, 60), rlShort),
		seq("window-json", rlWindow(30, 60), rlJSON),
		seq("window-ra503", rlWindow(30, 60), rlRA503),
		seq("bucket-html", rlBucket(20, 70, 4), rlHTML),
		seq("perpath-html", rlPerPath(4), rlHTML),
		seq("perpath-short", rlPerPath(4), rlShort),
		seq("perpath-echo", rlPerPath(4), rlEcho),
		seq("permanent-short", rlAlways(), rlShort),
		seq("permanent-html", rlAlways(), rlHTML),
		{Name: "seq-mixed", Sequential: true, Conc: 1, Build: func(rec *rlRecorder) []*httptest.Server {
			return []*httptest.Server{rlServer("A", rlPerPath(3), rlHTML, rec), rlSmallSite("B", rec)}
		}},
		par("none", nil, ""),
		par("perpath-html", rlPerPath(4), rlHTML),
		par("perpath-short", rlPerPath(4), rlShort),
		par("perpath-echo", rlPerPath(4), rlEcho),
		par("permanent-short", rlAlways(), rlShort),
		{Name: "par-mixed", Sequential: false, Conc: 8, Build: func(rec *rlRecorder) []*httptest.Server {
			return []*httptest.Server{rlServer("A", rlPerPath(3), rlHTML, rec), rlSmallSite("B", rec)}
		}},
	}
}

// rlRunAll runs every scenario once and returns (scenario names, summary lines).
func rlRunAll(t *testing.T) (names, lines []string) {
	t.Helper()
	for _, sc := range rlScenarios() {
		rec := &rlRecorder{}
		srvs := sc.Build(rec)
		r := rlRun(t, srvs, rec, sc.Sequential, sc.Conc, nil)
		for _, s := range srvs {
			s.Close()
		}
		names = append(names, sc.Name)
		lines = append(lines, rlSummaryLine(sc.Name, r, sc.Sequential, strings.HasSuffix(sc.Name, "mixed")))
		if dir := os.Getenv("RL_LOG_DIR"); dir != "" { // for troubleshooting: write out the complete normalised record
			_ = os.WriteFile(dir+"/"+sc.Name+".log", []byte(strings.Join(r.Log, rlNL)+rlNL), 0o644)
			_ = os.WriteFile(dir+"/"+sc.Name+".finds", []byte(strings.Join(r.Findings, rlNL)+rlNL), 0o644)
		}
	}
	return names, lines
}

// TestRateLimitRequestLogIdentity: whether the target rate limits or not, the request sequence sent
// (methods, URLs, request headers, counts) is word for word the same as the baseline's, and so are
// the pages, injection points and findings that are found. The baseline record comes from the
// base_v10a tree (produced there by this very same test file).
//
// The baseline itself carries a little uncertainty (the order of the individual injection points in
// the reconnaissance stage, and whether the odd sequence-confirmation probe appears; consecutive
// runs of the same tree differ too), so what the golden file stores for each scenario is every
// summary line seen over several consecutive baseline runs (deduplicated); this run's result must
// be one of them.
//
// With RL_GOLDEN_WRITE=<file> it writes out the golden record instead (for use in the baseline tree
// only, running each scenario RL_GOLDEN_RUNS times in a row, 12 by default); otherwise it compares
// against testdata/ratelimit_golden.txt (trying at most three times, to rule out a fluke).
func TestRateLimitRequestLogIdentity(t *testing.T) {
	if path := os.Getenv("RL_GOLDEN_WRITE"); path != "" {
		runs := 12
		if v := os.Getenv("RL_GOLDEN_RUNS"); v != "" {
			fmt.Sscan(v, &runs)
		}
		seen := map[string]bool{}
		var out []string
		var order []string
		for i := 0; i < runs; i++ {
			names, lines := rlRunAll(t)
			if i == 0 {
				order = names
			}
			for _, l := range lines {
				if !seen[l] {
					seen[l] = true
					out = append(out, l)
				}
			}
		}
		// Write them out in scenario order and, within one scenario, in lexicographic order, so
		// the file is stable.
		var sorted []string
		for _, n := range order {
			var grp []string
			for _, l := range out {
				if strings.HasPrefix(l, n+" ") {
					grp = append(grp, l)
				}
			}
			sort.Strings(grp)
			sorted = append(sorted, grp...)
		}
		if err := os.WriteFile(path, []byte(strings.Join(sorted, rlNL)+rlNL), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	raw, err := os.ReadFile("testdata/ratelimit_golden.txt")
	if err != nil {
		t.Fatalf("the golden record would not load: %v", err)
	}
	golden := map[string]bool{}
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), rlNL) {
		golden[l] = true
	}
	pending := map[string]bool{}
	for _, sc := range rlScenarios() {
		pending[sc.Name] = true
	}
	var last map[string]string
	for attempt := 0; attempt < 3 && len(pending) > 0; attempt++ {
		names, lines := rlRunAll(t)
		last = map[string]string{}
		for i, n := range names {
			last[n] = lines[i]
			if pending[n] && golden[lines[i]] {
				delete(pending, n)
			}
		}
	}
	for n := range pending {
		t.Errorf("the request record of scenario %s differs from the baseline (three tries in a row and none was among the summaries seen in the baseline):%c this run: %s", n, 10, last[n])
	}
}
