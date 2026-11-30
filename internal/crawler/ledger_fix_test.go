package crawler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/report"
)

// This group of tests pins down the problems the review proved about the ledger (ledger.go):
//   - memory: the strings that "come from the target", such as off-site host names and the entry's redirect host, had no length cap (500 links
//     with a 50 KB host name made the ledger take 27 MB more, the Diagnostics JSON of a single scan reached 600 KB, and it still has to be
//     stored verbatim in the web UI history);
//   - an entry URL longer than 120 bytes could no longer find its own crawl result;
//   - several branches had no test (the wiring for a render failure / timeout, the ledger for late seeds, interruptions on each layer's boundary, the entry table filling up at 16, the ranking being trimmed to 10).

// ledgerStringBytes counts the total bytes of the strings the ledger holds that come from the target (not counting the maps' own overhead).
func ledgerStringBytes(l *Ledger) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, e := range l.entries {
		n += len(e.URL) + len(e.FinalURL) + len(e.Redirect) + len(e.Class) + len(e.Error)
	}
	for _, e := range l.errs {
		n += len(e.Class) + len(e.Example)
	}
	for k, f := range l.folds {
		n += len(k) + len(f.ex)
	}
	for h := range l.hosts {
		n += len(h)
	}
	for _, d := range l.danger {
		n += len(d.URL) + len(d.Keyword)
	}
	for k := range l.leadNames {
		n += len(k)
	}
	return n
}

// ledgerByteBound is the theoretical upper bound for the count above, worked out from the constants (with a little slack left for each category's small overhead).
func ledgerByteBound() int {
	return maxEntryOutcomes*(3*maxLedgerURLLen+maxHostNameLen+maxErrExampleLen+32) +
		16*(maxErrExampleLen+16) +
		maxLedgerSigs*(maxLedgerKeyLen+maxLedgerURLLen) +
		maxLedgerHosts*maxHostNameLen +
		maxDangerSamples*(maxLedgerURLLen+64) +
		maxRuntimeLeadNames*maxLedgerURLLen
}

func ldTarget(t *testing.T) *config.Config {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{"http://t.example/"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// A "host name" longer than 253 bytes is not a host: it does not enter the host table and is counted as an unresolvable link.
// A legal host of exactly 253 bytes is still registered (control), the boundary must not kill one too many.
func TestLedgerRejectsOversizedHostNames(t *testing.T) {
	cfg := ldTarget(t)
	var l Ledger
	label := strings.Repeat("a", 60)
	// 253 bytes: four 60-byte labels plus three dots = 243, then topping up with a 10-byte label = 254? Build it first, then calibrate the length.
	host253 := strings.Join([]string{label, label, label, label[:57]}, ".") // 60*3+57+3 = 240
	host253 += "." + strings.Repeat("b", maxHostNameLen-len(host253)-1)
	if len(host253) != maxHostNameLen {
		t.Fatalf("the constructed host name is %d long, want %d", len(host253), maxHostNameLen)
	}
	host254 := host253 + "c"

	l.noteRejected(cfg, "http://"+host253+"/ok")
	l.noteRejected(cfg, "http://"+host254+"/too-long")
	pad := strings.Repeat("a", 50000)
	for i := 0; i < 500; i++ {
		l.noteRejected(cfg, fmt.Sprintf("http://%s%d.evil.example/p", pad, i))
	}

	l.mu.Lock()
	hosts, nonHTTP, oos := len(l.hosts), l.nonHTTP, l.outOfScope
	_, has253 := l.hosts[host253]
	l.mu.Unlock()
	if !has253 || hosts != 1 {
		t.Errorf("only the legal 253-byte host should enter the table: %d entries in the table, holds the 253-byte host=%v", hosts, has253)
	}
	if nonHTTP != 501 || oos != 1 {
		t.Errorf("the 501 over-long host names should be counted as unresolvable: nonHTTP=%d outOfScope=%d", nonHTTP, oos)
	}
	if n := ledgerStringBytes(&l); n > maxHostNameLen+16 {
		t.Errorf("the ledger holds %d bytes of strings, an over-long host name should leave nothing behind", n)
	}
	// a host name with invalid UTF-8 bytes: lowercasing replaces those bytes with U+FFFD, so what goes into the table is always valid UTF-8.
	l.noteRejected(cfg, "http://bad%ff%fe.example.org/")
	l.mu.Lock()
	for h := range l.hosts {
		if !utf8.ValidString(h) {
			t.Errorf("the host table holds invalid UTF-8: %q", h)
		}
	}
	l.mu.Unlock()
}

// Hostile input feeds every category of target-sourced string to its limit: the ledger's total byte count stays under the bound worked out
// from the constants, and the snapshot has a definite byte bound once serialised to JSON as well (the web UI stores the whole of it in its history).
func TestLedgerHostileInputStaysWithinByteBudget(t *testing.T) {
	cfg := ldTarget(t)
	var l Ledger
	huge := strings.Repeat("x", 60000)
	// entries: more URLs than the cap allows, with an over-long URL / final URL / error text / redirect host.
	for i := 0; i < maxEntryOutcomes+8; i++ {
		u := fmt.Sprintf("http://t.example/%d/%s", i, huge)
		l.markEntry(u)
		if i%2 == 0 {
			l.noteResponse(u, &httpx.Response{Status: 302, URL: u + "/final"}, strings.Repeat("h", 70000)+".example")
		} else {
			l.noteFetchErr(u, report.ErrClassOther, errors.New(huge))
		}
	}
	// crawl error examples, fold shapes (more than the table holds), off-site hosts (more than the table holds, each padded out to the full 253 bytes), danger samples, runtime leads.
	for i := 0; i < 8; i++ {
		l.noteFetchErr("http://t.example/", fmt.Sprintf("class%d", i), errors.New(huge))
	}
	for i := 0; i < maxLedgerSigs*2; i++ {
		l.noteSigFold(fmt.Sprintf("GET t.example/%d/%s", i, huge), fmt.Sprintf("http://t.example/%d/%s", i, huge))
	}
	hostTail := strings.Repeat("h", maxHostNameLen-20)
	for i := 0; i < maxLedgerHosts*2; i++ {
		l.noteRejected(cfg, fmt.Sprintf("http://%07d%s.example/x", i, hostTail))
	}
	for i := 0; i < maxDangerSamples*3; i++ {
		l.noteDangerous(fmt.Sprintf("http://t.example/logout%d/%s", i, huge), "logout")
	}
	for i := 0; i < maxRuntimeLeadNames*2; i++ {
		l.NoteRuntimeLead(fmt.Sprintf("%d/%s", i, huge))
	}

	if got, bound := ledgerStringBytes(&l), ledgerByteBound(); got > bound {
		t.Errorf("the strings in the ledger total %d bytes, over the bound %d worked out from the constants", got, bound)
	}
	// the bound itself has to be held tight too, otherwise the assertion above stops nothing: the theoretical bound for the string part must not exceed 2 MB
	// (the total budget estimated for the whole ledger at design time; with the maps' overhead and the dedup set added, the measured heap use is about 2.4 MB at worst, about 1.9 MB typically).
	// Putting the shape table back to 20,000 entries (5.6 MB), or the host table up to 4096 entries, both fail here.
	if ledgerByteBound() > 2<<20 {
		t.Errorf("the theoretical bound of %d bytes exceeds the 2 MB budget", ledgerByteBound())
	}

	d := l.snapshot(report.CrawlLedger{}, func(string) bool { return true })
	if d == nil || d.Crawl == nil {
		t.Fatalf("no snapshot: %+v", d)
	}
	js, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	// the lists in the snapshot are all top 10 / top 16, and each string is at most 253 / 160 / 120 bytes: a bound of about 20 KB.
	const jsonBound = 40 << 10
	if len(js) > jsonBound {
		t.Errorf("Diagnostics JSON %d bytes, over %d (the review measured 600 KB)", len(js), jsonBound)
	}
	for _, e := range d.Entry {
		if len(e.URL) > maxLedgerURLLen || len(e.FinalURL) > maxLedgerURLLen || len(e.Redirect) > maxHostNameLen || len(e.Error) > maxErrExampleLen {
			t.Errorf("a string in the entry landing is over the cap: url=%d final=%d redirect=%d error=%d", len(e.URL), len(e.FinalURL), len(e.Redirect), len(e.Error))
		}
	}
	for _, h := range append(append([]report.HostCount(nil), d.Crawl.TopHosts...), d.Crawl.SiblingHosts...) {
		if len(h.Host) > maxHostNameLen {
			t.Errorf("a host name in the ranking is %d bytes, over %d", len(h.Host), maxHostNameLen)
		}
	}
	// table capacity: anything beyond it is only counted in the total.
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.hosts) > maxLedgerHosts || len(l.folds) > maxLedgerSigs || len(l.leadNames) > maxRuntimeLeadNames {
		t.Errorf("a table is over capacity: hosts=%d folds=%d leads=%d", len(l.hosts), len(l.folds), len(l.leadNames))
	}
	if l.hostsOverflow == 0 || l.foldOverflow == 0 {
		t.Errorf("the part beyond capacity should be counted as overflow: hostsOverflow=%d foldOverflow=%d", l.hostsOverflow, l.foldOverflow)
	}
}

// A real crawl: one page carries a batch of links with 50 KB host names, the ledger JSON must stay very small and the host table must be empty.
func TestLedgerHostileHostsEndToEnd(t *testing.T) {
	pad := strings.Repeat("a", 50000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		var b strings.Builder
		b.WriteString("<html><body>")
		for i := 0; i < 40; i++ {
			fmt.Fprintf(&b, `<a href="http://%s%d.evil.example/p">x</a>`, pad, i)
		}
		b.WriteString(`<a href="http://127.0.0.2:9/ok">fine</a></body></html>`)
		fmt.Fprint(w, b.String())
	}))
	defer srv.Close()
	c := ldRun(t, srv.URL+"/", nil)
	d := c.Diagnostics(nil)
	if d == nil || d.Crawl == nil {
		t.Fatalf("no ledger: %+v", d)
	}
	js, _ := json.Marshal(d)
	if len(js) > 8<<10 {
		t.Errorf("Diagnostics JSON %d bytes, a ledger of normal size should not exceed 8 KB", len(js))
	}
	if len(d.Crawl.TopHosts) != 1 || d.Crawl.TopHosts[0].Host != "127.0.0.2" {
		t.Errorf("only the normal off-site host should make the ranking: %+v", d.Crawl.TopHosts)
	}
	if d.Crawl.NonHTTP != 40 || d.Crawl.OutOfScope != 1 {
		t.Errorf("the 40 over-long host names count as unresolvable, 1 normal off-site host: nonHTTP=%d outOfScope=%d", d.Crawl.NonHTTP, d.Crawl.OutOfScope)
	}
}

// The entry 302s to an over-long host name: Redirect is truncated (for display), and it is still recorded as an off-site redirect.
func TestLedgerEntryRedirectHostIsClipped(t *testing.T) {
	longHost := strings.Repeat("a", 5000) + ".example"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "http://"+longHost+"/sso")
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	c := ldRun(t, srv.URL+"/", nil)
	d := c.Diagnostics(nil)
	if d == nil || len(d.Entry) != 1 {
		t.Fatalf("entry landing = %+v", d)
	}
	e := d.Entry[0]
	if e.Status != 302 || e.Redirect == "" || len(e.Redirect) > maxHostNameLen {
		t.Errorf("the redirect host should be clipped to within %d bytes and not be empty: status=%d len=%d", maxHostNameLen, e.Status, len(e.Redirect))
	}
	got := map[string]int{}
	for _, s := range d.Fetch.Status {
		got[s.Bucket] = s.Count
	}
	if got[bucket3xxOut] != 1 {
		t.Errorf("a redirect to an over-long host is still an off-site redirect: %v", got)
	}
}

// Control characters (terminal escape sequences) and invalid UTF-8 inside strings that come from the target must not reach the report as they are: a control character becomes a space,
// an invalid byte becomes U+FFFD (otherwise every one of those bytes swells to 6 bytes in the JSON, and an ESC would still be executed as an escape sequence in a terminal).
func TestLedgerStringsAreCleaned(t *testing.T) {
	var l Ledger
	evil := "http://t.example/a\x1b[31mred\x00\x07b\xff\xfec"
	l.markEntry(evil)
	l.noteFetchErr(evil, report.ErrClassOther, errors.New("boom\x1b[2J"+"\xc3"))
	l.noteDangerous(evil+"/logout", "logout")
	l.noteSigFold("GET t.example/\x1b]0;x\x07 []", evil)
	l.NoteRuntimeLead("\x1b[1mlead")
	d := l.snapshot(report.CrawlLedger{}, nil)
	if d == nil || len(d.Entry) != 1 || d.Crawl == nil || len(d.Crawl.DangerSamples) != 1 || len(d.Crawl.TopFolds) != 1 || d.Render == nil || len(d.Render.RuntimeLeadNames) != 1 {
		t.Fatalf("precondition not met, the ledger is incomplete: %+v", d)
	}
	js, _ := json.Marshal(d)
	// in JSON a control character is turned into \u00XX; as long as there is no escape beginning with \u00 here (and no raw control byte), the cleaning did happen.
	if strings.Contains(string(js), `\u00`) || strings.ContainsAny(string(js), "\x1b\x00\x07") {
		t.Errorf("a control character leaked into the ledger: %s", js)
	}
	for _, s := range []string{d.Entry[0].URL, d.Entry[0].Error, d.Crawl.DangerSamples[0].URL, d.Crawl.TopFolds[0].Shape, d.Crawl.TopFolds[0].Example, d.Render.RuntimeLeadNames[0].Name} {
		if !utf8.ValidString(s) || strings.ContainsAny(s, "\x1b\x00\x07") {
			t.Errorf("the string was not cleaned properly: %q", s)
		}
	}
	// control: a clean string does not change by a single byte.
	if got := clipClone("http://t.example/path?q=检测", 120); got != "http://t.example/path?q=检测" {
		t.Errorf("a clean string was altered: %q", got)
	}
	// truncation does not split a multi-byte character.
	if got := clipClone(strings.Repeat("检", 100), 10); got != "检检检" || !utf8.ValidString(got) {
		t.Errorf("truncation split a multi-byte character: %q", got)
	}
}

// An entry URL longer than 120 bytes: the crawl result is still recorded under its name (the truncated URL used to be the key, so it could never be found).
func TestLedgerEntryOutcomeSurvivesLongURL(t *testing.T) {
	// unit: mark it, note the response, with a 300-byte URL.
	var l Ledger
	long := "http://t.example/" + strings.Repeat("p", 283)
	l.markEntry(long)
	l.noteResponse(long, &httpx.Response{Status: 302, URL: long}, "idp.example.net")
	d := l.snapshot(report.CrawlLedger{}, nil)
	if d == nil || len(d.Entry) != 1 || d.Entry[0].Status != 302 || d.Entry[0].Redirect != "idp.example.net" {
		t.Fatalf("the result for the long entry was lost: %+v", d)
	}
	if len(d.Entry[0].URL) > maxLedgerURLLen {
		t.Errorf("the URL for display still has to be truncated: %d bytes", len(d.Entry[0].URL))
	}
	// the same goes for a failure.
	var l2 Ledger
	l2.markEntry(long)
	l2.noteFetchErr(long, report.ErrClassRefused, errors.New("connection refused"))
	if d := l2.snapshot(report.CrawlLedger{}, nil); d == nil || len(d.Entry) != 1 || d.Entry[0].Class != report.ErrClassRefused {
		t.Errorf("the failure reason for the long entry was lost: %+v", d)
	}
	// two entries that differ only after byte 120 must not be merged into one.
	var l3 Ledger
	a, b := "http://t.example/"+strings.Repeat("p", 200)+"A", "http://t.example/"+strings.Repeat("p", 200)+"B"
	l3.markEntry(a)
	l3.markEntry(b)
	l3.noteResponse(b, &httpx.Response{Status: 404, URL: b}, "")
	d3 := l3.snapshot(report.CrawlLedger{}, nil)
	if d3 == nil || len(d3.Entry) != 1 || d3.Entry[0].Status != 404 {
		t.Errorf("two entries with the same first 120 bytes should be recorded separately: %+v", d3)
	}

	// end-to-end: an entry with a 113-byte path 302s off-site, and the ledger has to hold its redirect host.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "http://127.0.0.2:9/sso")
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	c := ldRun(t, srv.URL+"/"+strings.Repeat("a", 150), nil)
	de := c.Diagnostics(nil)
	if de == nil || len(de.Entry) != 1 || de.Entry[0].Redirect != "127.0.0.2" || de.Entry[0].Status != 302 {
		t.Errorf("an entry URL over 120 bytes should still have its redirect recorded: %+v", de)
	}
}

// The entry table holds at most 16: from the 17th on nothing is registered, and their results are not written under someone else's name either.
func TestLedgerEntriesCappedAtSixteen(t *testing.T) {
	var l Ledger
	for i := 0; i < maxEntryOutcomes+5; i++ {
		u := fmt.Sprintf("http://t.example/e%d", i)
		l.markEntry(u)
		l.noteResponse(u, &httpx.Response{Status: 200 + i, URL: u}, "")
	}
	d := l.snapshot(report.CrawlLedger{}, nil)
	if len(d.Entry) != maxEntryOutcomes {
		t.Fatalf("entry landing has %d entries, want a cap of %d", len(d.Entry), maxEntryOutcomes)
	}
	if last := d.Entry[len(d.Entry)-1]; last.URL != "http://t.example/e15" || last.Status != 215 {
		t.Errorf("the 16th entry is wrong: %+v", last)
	}
	// a skipped entry (noteEntrySkipped) is held to the same cap.
	l.noteEntrySkipped("http://other.example/x", report.ErrClassSkippedScope)
	if d := l.snapshot(report.CrawlLedger{}, nil); len(d.Entry) != maxEntryOutcomes {
		t.Errorf("once the table is full noteEntrySkipped should add nothing more: %d", len(d.Entry))
	}
	// registering the same entry again takes no new slot and does not clear the result already there.
	var l2 Ledger
	l2.markEntry("http://t.example/a")
	l2.noteResponse("http://t.example/a", &httpx.Response{Status: 301, URL: "http://t.example/a"}, "")
	l2.markEntry("http://t.example/a")
	if d := l2.snapshot(report.CrawlLedger{}, nil); len(d.Entry) != 1 || d.Entry[0].Status != 301 {
		t.Errorf("registering again should be a no-op: %+v", d)
	}
}

// The fold ranking is trimmed to the top 10 shapes, in descending order of count; the shape count (SigFamilies) is still the full one.
func TestLedgerTopFoldsTrimmedToTen(t *testing.T) {
	var l Ledger
	const families = 15
	for f := 0; f < families; f++ {
		for n := 0; n <= f; n++ { // shape f is folded f+1 times
			l.noteSigFold(fmt.Sprintf("GET t.example/f%02d [id]", f), fmt.Sprintf("http://t.example/f%02d?id=%d", f, n))
		}
	}
	d := l.snapshot(report.CrawlLedger{}, nil)
	if d == nil || d.Crawl == nil {
		t.Fatal("no URL ledger")
	}
	c := d.Crawl
	if c.SigFamilies != families || len(c.TopFolds) != ledgerTopK {
		t.Fatalf("the shape count should be the full %d and the ranking trimmed to %d: families=%d top=%d", families, ledgerTopK, c.SigFamilies, len(c.TopFolds))
	}
	if c.TopFolds[0].Shape != "GET t.example/f14 [id]" || c.TopFolds[0].Count != 15 {
		t.Errorf("the top of the ranking should be the most-folded shape: %+v", c.TopFolds[0])
	}
	if c.TopFolds[ledgerTopK-1].Count != 6 {
		t.Errorf("10th place should be the shape folded 6 times (f05): %+v", c.TopFolds[ledgerTopK-1])
	}
	for i := 1; i < len(c.TopFolds); i++ {
		if c.TopFolds[i].Count > c.TopFolds[i-1].Count {
			t.Errorf("the ranking is not in descending order: %+v", c.TopFolds)
		}
	}
	// on a tie they are sorted by shape name, so the result is deterministic.
	var l2 Ledger
	for _, s := range []string{"b", "a", "c"} {
		l2.noteSigFold("GET "+s, "http://t/"+s)
	}
	top := l2.snapshot(report.CrawlLedger{}, nil).Crawl.TopFolds
	if top[0].Shape != "GET a" || top[2].Shape != "GET c" {
		t.Errorf("on a tie it should be sorted by shape name: %+v", top)
	}
}

// ---- the wiring for a render failure / timeout (the Crawler fills the render ledger from the error the renderer returns) ----

type ldErrRenderer struct {
	err    error
	cancel context.CancelFunc // when non-nil, the scan is cancelled before the error is returned (simulating the user stopping half way)
}

func (r *ldErrRenderer) Render(context.Context, string) (RenderResult, error) {
	if r.cancel != nil {
		r.cancel()
	}
	return RenderResult{}, r.err
}

func TestLedgerRenderFailureWiring(t *testing.T) {
	srv, _ := hitServer(t, func(string) string { return "<html><body>plain</body></html>" })
	cases := []struct {
		name                    string
		err                     error
		wantFailed, wantTimeout int
	}{
		{"timeout", context.DeadlineExceeded, 1, 1},
		{"timeout (wrapped once)", fmt.Errorf("render: %w", context.DeadlineExceeded), 1, 1},
		{"ordinary error", errors.New("chrome crashed"), 1, 0},
		{"success", nil, 0, 0},
	}
	for _, c := range cases {
		cr := ldRun(t, srv.URL+"/", func(_ *config.Config, cw *Crawler) { cw.Renderer = &ldErrRenderer{err: c.err} })
		r := cr.Diagnostics(nil).Render
		if r == nil || r.Rendered != 1 || r.Failed != c.wantFailed || r.Timeouts != c.wantTimeout {
			t.Errorf("%s: render ledger = %+v, want rendered 1 / failed %d / timeouts %d", c.name, r, c.wantFailed, c.wantTimeout)
		}
	}
	// an error the renderer returns because the user stopped the scan half way is no fault of the target: it is recorded as neither a failure nor a timeout.
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 1
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	cw := New(cfg, nil)
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	cw.cli = httpx.New(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cw.Renderer = &ldErrRenderer{err: context.DeadlineExceeded, cancel: cancel}
	_ = cw.Run(ctx)
	if r := cw.Diagnostics(nil).Render; r == nil || r.Rendered != 1 || r.Failed != 0 || r.Timeouts != 0 {
		t.Errorf("a render error on cancellation should not count as a failure: %+v", r)
	}
}

// ---- the ledger for late seeds ----

// Off-site URLs and destructive URLs inside seeds that are only sent in after the start (the archive queries run in parallel) go into the ledger just like the ones discovered during the crawl.
func TestLedgerLateSeedsAreAccounted(t *testing.T) {
	srv, _ := hitServer(t, func(p string) string {
		if p == "/" {
			return "<html><body>no links here</body></html>"
		}
		return "<html><body>seed page</body></html>"
	})
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 2
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	cw := New(cfg, nil)
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	cw.cli = httpx.New(cfg)
	gate := make(chan struct{})
	cw.SetSeedGate(gate)
	// one batch sent in before the start, and one that only arrives after the main loop ends (the entry page has no link, so the main loop ends at once and moves into waiting for seeds).
	cw.AddSeeds([]string{"http://127.0.0.8:9/early-offsite", srv.URL + "/exit-poll"})
	go func() {
		time.Sleep(300 * time.Millisecond)
		cw.AddSeeds([]string{"http://127.0.0.9:9/late-offsite", srv.URL + "/logout", srv.URL + "/late-ok"})
		close(gate)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := cw.Run(ctx); err != nil {
		t.Fatal(err)
	}
	d := cw.Diagnostics(nil)
	if d == nil || d.Crawl == nil {
		t.Fatalf("no URL ledger: %+v", d)
	}
	c := d.Crawl
	hosts := map[string]int{}
	for _, h := range c.TopHosts {
		hosts[h.Host] = h.Count
	}
	if c.OutOfScope != 2 || hosts["127.0.0.8"] != 1 || hosts["127.0.0.9"] != 1 {
		t.Errorf("the off-site URLs in both seed batches should go into the ledger: outOfScope=%d hosts=%v", c.OutOfScope, hosts)
	}
	samples := ""
	for _, s := range c.DangerSamples {
		samples += s.URL + " "
	}
	if c.Dangerous != 2 || !strings.Contains(samples, "/exit-poll") || !strings.Contains(samples, "/logout") {
		t.Errorf("the destructive URLs in both seed batches should go into the ledger: dangerous=%d samples=%v", c.Dangerous, c.DangerSamples)
	}
	// control: a normal late seed is still fetched (the ledger does not change the crawl result).
	found := false
	for _, p := range cw.Pages() {
		if strings.HasSuffix(p, "/late-ok") {
			found = true
		}
	}
	if !found {
		t.Errorf("a normal late seed should still be fetched: %v", cw.Pages())
	}
}

// ---- interruptions on each layer's boundary ----

// ldCancelAtFirstPage runs one crawl and cancels the scan at the very moment the entry page is finished (the response has been read, the links are not queued yet).
// It cancels from the Progress callback rather than inside the server handler: the callback happens after the response has been read, so it does not make this fetch itself fail, and the order is deterministic.
func ldCancelAtFirstPage(t *testing.T, maxDepth int, links int, setup func(*Crawler, context.CancelFunc)) (*Crawler, error) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path != "/" {
			if strings.HasPrefix(r.URL.Path, "/robots") || strings.Contains(r.URL.Path, "sitemap") {
				http.NotFound(w, r)
				return
			}
			fmt.Fprint(w, "<html><body>leaf</body></html>")
			return
		}
		var b strings.Builder
		b.WriteString("<html><body>")
		for i := 0; i < links; i++ {
			// three-letter names: every path is different and so is every endpoint shape, so nothing is folded
			fmt.Fprintf(&b, `<a href="/q%c%c%c">p</a>`, 'a'+i/676, 'a'+i/26%26, 'a'+i%26)
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = maxDepth
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	c := New(cfg, nil)
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c.cli = httpx.New(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	fired := false
	c.Progress = func(done, queued int, target, note string) {
		if !fired && strings.HasPrefix(note, "status ") {
			fired = true
			cancel()
		}
	}
	if setup != nil {
		setup(c, cancel)
	}
	err := c.Run(ctx)
	return c, err
}

// The top of the loop: interrupted when the entry page is finished, and not one of the 20 URLs already queued for the next level was fetched -- they are all recorded under "queued when interrupted".
func TestLedgerLeftoverAtLoopTopBoundary(t *testing.T) {
	c, err := ldCancelAtFirstPage(t, 3, 20, nil)
	if err == nil {
		t.Fatal("the context is already cancelled, Run should return an error")
	}
	d := c.Diagnostics(nil)
	if d == nil || d.Crawl == nil || d.Crawl.LeftoverAtStop != 20 {
		t.Fatalf("when interrupted at the top of the loop, the 20 queued URLs should go into the ledger: %+v", d)
	}
	if d.Fetch == nil || d.Fetch.Attempts != 1 {
		t.Errorf("only the entry page was fetched: %+v", d.Fetch)
	}
	// control: the same site without an interruption has no queued leftover.
	if d2 := ldRun(t, ldPlainSite(t, 20)+"/", nil).Diagnostics(nil); d2.Crawl != nil && d2.Crawl.LeftoverAtStop != 0 {
		t.Errorf("not interrupted, yet there is a queued leftover: %+v", d2.Crawl)
	}
}

// ldPlainSite starts a site whose "home page carries 20 links, all different from one another" and returns its URL.
func ldPlainSite(t *testing.T, links int) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path != "/" {
			fmt.Fprint(w, "<html><body>leaf</body></html>")
			return
		}
		var b strings.Builder
		b.WriteString("<html><body>")
		for i := 0; i < links; i++ {
			fmt.Fprintf(&b, `<a href="/q%c%c%c">p</a>`, 'a'+i/676, 'a'+i/26%26, 'a'+i%26)
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// The level where the depth runs out: with MaxDepth=0 the entry page is the last level, and the 20 URLs it leads to are both the ones the
// depth never expanded and the ones still queued when interrupted (each of the two ledgers records them once, see the comment in Run).
func TestLedgerLeftoverAtDepthEndBoundary(t *testing.T) {
	c, err := ldCancelAtFirstPage(t, 0, 20, nil)
	if err == nil {
		// when the depth loop exits normally Run returns nil (the late-seed stretch returns no error), so no error is required here.
		t.Log("Run returned nil (a normal finish once the depth ran out)")
	}
	d := c.Diagnostics(nil)
	if d == nil || d.Crawl == nil {
		t.Fatalf("no URL ledger: %+v", d)
	}
	if d.Crawl.DepthCapped != 20 {
		t.Fatalf("precondition: the depth cap should truncate 20 URLs, got %d", d.Crawl.DepthCapped)
	}
	if d.Crawl.LeftoverAtStop != 20 {
		t.Errorf("interrupted exactly on the last level: these 20 URLs should also go into \"queued when interrupted\", got %d", d.Crawl.LeftoverAtStop)
	}
	// control: the same depth truncation but without an interruption records only the depth ledger.
	srv := ldPlainSite(t, 20)
	c2 := ldRun(t, srv+"/", func(cfg *config.Config, _ *Crawler) { cfg.MaxDepth = 0 })
	d2 := c2.Diagnostics(nil)
	if d2.Crawl.DepthCapped != 20 || d2.Crawl.LeftoverAtStop != 0 {
		t.Errorf("not interrupted: depthCapped=%d leftover=%d, want 20 / 0", d2.Crawl.DepthCapped, d2.Crawl.LeftoverAtStop)
	}
}

// Interrupted during the late-seed wave: the next level, only just queued and not yet fetched, goes into "queued when interrupted".
func TestLedgerLeftoverAtLateSeedsBoundary(t *testing.T) {
	// the entry page has no link, so the main loop ends at once and waits for seeds; the seed page (/seed) has 20 links, and the scan is interrupted as soon as it has been fetched.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if strings.HasPrefix(r.URL.Path, "/robots") || strings.Contains(r.URL.Path, "sitemap") {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path != "/seed" {
			fmt.Fprint(w, "<html><body>nothing</body></html>")
			return
		}
		var b strings.Builder
		b.WriteString("<html><body>")
		for i := 0; i < 20; i++ {
			fmt.Fprintf(&b, `<a href="/q%c%c%c">p</a>`, 'a'+i/676, 'a'+i/26%26, 'a'+i%26)
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	c := New(cfg, nil)
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c.cli = httpx.New(cfg)
	gate := make(chan struct{})
	c.SetSeedGate(gate)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	c.Progress = func(done, queued int, target, note string) {
		if strings.Contains(target, "/seed") && strings.HasPrefix(note, "status ") {
			cancel()
		}
	}
	go func() {
		time.Sleep(300 * time.Millisecond) // the main loop ended long ago, so this batch is a genuine "late seed" batch
		c.AddSeeds([]string{srv.URL + "/seed"})
		close(gate)
	}()
	_ = c.Run(ctx)
	d := c.Diagnostics(nil)
	if d == nil || d.Crawl == nil || d.Crawl.LeftoverAtStop != 20 {
		t.Errorf("the late-seed wave was interrupted: the 20 URLs the seed page leads to should go into the ledger: %+v", d)
	}
}
