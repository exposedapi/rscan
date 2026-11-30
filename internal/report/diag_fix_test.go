package report

import (
	"bytes"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/r1s1226/rscan/internal/model"
)

// This group of tests pins down the several gaps the review (of the ledger feature) demonstrated:
//   - a silently clean verdict: an entry carrying a query string that 302s off-site (pages 1 /
//     endpoints 1), and a batch of pages that are all stubs redirecting off-site (pages >= 2),
//     where neither the page count nor the endpoint count satisfies "only the entry was fetched",
//     and yet not one in-site page was ever looked at;
//   - the wrong cause stated: off-site seeds covering up a real connection failure, a scan cut
//     short by an interruption / by the budget being called an "API-only host", 401/403 merely
//     advising people to check the URL, and truncate cutting a multi-byte character in the middle.

// stubDiag builds a ledger for "nothing but off-site redirect stubs": all n fetches are 3xx_outscope.
func stubDiag(n int, entry ...EntryOutcome) *Diagnostics {
	return &Diagnostics{
		Entry: entry,
		Fetch: &FetchHealth{Attempts: n, Status: []StatusCount{{Bucket: "3xx_outscope", Count: n}}},
	}
}

func TestNoUsablePageTruthTable(t *testing.T) {
	for name, c := range map[string]struct {
		d    *Diagnostics
		want bool
	}{
		"no ledger":                              {nil, false},
		"no fetch record":                        {&Diagnostics{}, false},
		"attempts only, no result":               {&Diagnostics{Fetch: &FetchHealth{Attempts: 3}}, false}, // all interrupted: not "a stub was obtained"
		"all off-site redirects":                 {stubDiag(6), true},
		"off-site redirects plus blocked":        {&Diagnostics{Fetch: &FetchHealth{Attempts: 5, Status: []StatusCount{{Bucket: "3xx_outscope", Count: 3}, {Bucket: "blocked", Count: 2}}}}, true},
		"all failed":                             {&Diagnostics{Fetch: &FetchHealth{Attempts: 4, Failures: 4}}, true},
		"some failures and no response recorded": {&Diagnostics{Fetch: &FetchHealth{Attempts: 100, Failures: 1}}, false}, // the other fetches left no status (interrupted), so no verdict can be drawn from it
		"off-site redirects plus failures":       {&Diagnostics{Fetch: &FetchHealth{Attempts: 4, Failures: 1, Status: []StatusCount{{Bucket: "3xx_outscope", Count: 3}}}}, true},
		"one 2xx page":                           {&Diagnostics{Fetch: &FetchHealth{Attempts: 6, Status: []StatusCount{{Bucket: "2xx_html", Count: 1}, {Bucket: "3xx_outscope", Count: 5}}}}, false},
		"a 2xx non-HTML (an API)":                {&Diagnostics{Fetch: &FetchHealth{Attempts: 3, Status: []StatusCount{{Bucket: "2xx_nonhtml", Count: 3}}}}, false},
		"all 404 (the site's own responses)":     {&Diagnostics{Fetch: &FetchHealth{Attempts: 3, Status: []StatusCount{{Bucket: "404", Count: 3}}}}, false},
		"all 401/403":                            {&Diagnostics{Fetch: &FetchHealth{Attempts: 3, Status: []StatusCount{{Bucket: "401_403", Count: 3}}}}, false},
		"in-site redirect not followed":          {&Diagnostics{Fetch: &FetchHealth{Attempts: 3, Status: []StatusCount{{Bucket: "3xx_inscope", Count: 3}}}}, false},
		"a zero-count bucket does not count":     {&Diagnostics{Fetch: &FetchHealth{Attempts: 2, Status: []StatusCount{{Bucket: "2xx_html", Count: 0}, {Bucket: "3xx_outscope", Count: 2}}}}, true},
	} {
		if got := c.d.NoUsablePage(); got != c.want {
			t.Errorf("%s: NoUsablePage = %v, want %v", name, got, c.want)
		}
	}
}

// Shape (a): the entry carries a query string and 302s off-site. The stub page registered an
// endpoint with parameters too (pages 1 / endpoints 1), so entryOnly used to be false, Trustworthy
// true, the warning empty, and the text report said "No XSS vulnerabilities found".
func TestOffsiteStubWithEndpointIsNotACleanVerdict(t *testing.T) {
	d := stubDiag(1, EntryOutcome{URL: "https://www.t.example/?lang=en", Status: 302, Redirect: "idp.example.net"})
	r := Build(nil, time.Now(), nil, Summary{Pages: 1, Endpoints: 1, InjectionPoints: 2, Diagnostics: d})
	if r.Trustworthy() {
		t.Error("a scan that got nothing but one off-site redirect stub is not trustworthy (even if it registered one endpoint with parameters)")
	}
	w := r.Warning()
	for _, want := range []string{"idp.example.net", "302", "out of scope", `--scope "idp.example.net"`, "--cookie", "the scan never got inside"} {
		if !strings.Contains(w, want) {
			t.Errorf("the warning is missing %q:\n%s", want, w)
		}
	}
	var buf bytes.Buffer
	r.WriteText(&buf)
	if strings.Contains(buf.String(), "No XSS vulnerabilities found") || !strings.Contains(buf.String(), "no usable result") {
		t.Errorf("the conclusion of the text report is wrong:\n%s", buf.String())
	}
	// control: the same page / endpoint counts, but with one 2xx page fetched (the situation that
	// stands for an in-site page when there is no ledger) it is trustworthy as before, not a word
	// changed.
	ok := Build(nil, time.Now(), nil, Summary{Pages: 1, Endpoints: 1, InjectionPoints: 2, Diagnostics: &Diagnostics{
		Fetch: &FetchHealth{Attempts: 1, Status: []StatusCount{{Bucket: "2xx_html", Count: 1}}},
	}})
	if !ok.Trustworthy() || ok.Warning() != "" {
		t.Errorf("a single-page scan that fetched a 2xx page should be trustworthy as before: trustworthy=%v warning=%q", ok.Trustworthy(), ok.Warning())
	}
	if plain := Build(nil, time.Now(), nil, Summary{Pages: 1, Endpoints: 1, InjectionPoints: 2}); !plain.Trustworthy() {
		t.Error("with no ledger the verdict must be the same as before the change")
	}
}

// Shape (b): pages >= 2, and everything fetched is a stub redirecting to the same off-site host
// (single sign-on).
func TestManyOffsiteStubsIsNotACleanVerdict(t *testing.T) {
	d := stubDiag(6, EntryOutcome{URL: "https://t.example/", Status: 302, Redirect: "sso.example.net"})
	for _, ep := range []int{0, 3} {
		r := Build(nil, time.Now(), nil, Summary{Pages: 6, Endpoints: ep, InjectionPoints: 6, Diagnostics: d})
		if r.Trustworthy() {
			t.Errorf("endpoints=%d: a scan whose 6 pages are all off-site stubs is not trustworthy", ep)
		}
		w := r.Warning()
		for _, want := range []string{"of the 6 pages fetched", "off-site redirect 6 times", "sso.example.net", "the scan never got inside"} {
			if !strings.Contains(w, want) {
				t.Errorf("endpoints=%d: the warning is missing %q:\n%s", ep, want, w)
			}
		}
		// It must not be called "only the entry page was fetched" or an "API-only host" -- there is
		// more than one page.
		if strings.Contains(w, "only the entry page was fetched") || strings.Contains(w, "API-only host") {
			t.Errorf("endpoints=%d: multi-page stubs should not use the entry-page wording:\n%s", ep, w)
		}
	}
	// control: once one page is a normal one, it is no longer handled as "the scan never got
	// inside".
	mixed := stubDiag(6)
	mixed.Fetch.Status = []StatusCount{{Bucket: "2xx_html", Count: 1}, {Bucket: "3xx_outscope", Count: 5}}
	r := Build(nil, time.Now(), nil, Summary{Pages: 6, Endpoints: 3, InjectionPoints: 6, Diagnostics: mixed})
	if !r.Trustworthy() || r.Warning() != "" {
		t.Errorf("a multi-page scan with a normal page should be trustworthy as before: %v %q", r.Trustworthy(), r.Warning())
	}
	// The case of being blocked by the target's WAF is said first by the Blocked branch, and is not
	// covered up by the new branch.
	bl := Build(nil, time.Now(), nil, Summary{Pages: 6, Endpoints: 3, InjectionPoints: 6, Blocked: 4, Diagnostics: d})
	if !strings.Contains(bl.Warning(), "blocked by the WAF") {
		t.Errorf("the blocked warning should not be covered up: %q", bl.Warning())
	}
}

// Trustworthy's new semantics only affect the closing sentence, not the HasBlocking the exit code
// depends on.
func TestNoUsablePageDoesNotChangeExitCodeInputs(t *testing.T) {
	d := stubDiag(6)
	r := Build(nil, time.Now(), nil, Summary{Pages: 6, Endpoints: 3, InjectionPoints: 6, Diagnostics: d})
	for _, sev := range []model.Severity{model.SevCritical, model.SevHigh, model.SevMedium, model.SevLow, model.SevInfo} {
		if r.HasBlocking(sev) {
			t.Errorf("with no finding at all, HasBlocking(%s) must be false", sev)
		}
	}
}

// 0 pages: off-site / dangerous seeds must not cover up a real connection failure (the entry itself
// did send a request and had the connection refused).
func TestZeroPageCauseNotShadowedBySkippedSeeds(t *testing.T) {
	d := &Diagnostics{
		Entry: []EntryOutcome{
			{URL: "http://127.0.0.1:1/", Class: ErrClassRefused, Error: "connectex: refused"},
			{URL: "http://elsewhere.example/a", Class: ErrClassSkippedScope},
			{URL: "http://127.0.0.1:1/logout", Class: ErrClassSkippedDangerous},
		},
		Fetch: &FetchHealth{Attempts: 2, Failures: 2, Errors: []ErrorClass{{Class: ErrClassRefused, Count: 2, Example: "connectex: refused"}}},
	}
	w := Build(nil, time.Now(), nil, Summary{Pages: 0, Diagnostics: d}).Warning()
	if !strings.Contains(w, "connection refused") || strings.Contains(w, "no request was sent") {
		t.Errorf("it should say connection refused, not that the entry was blocked at the door:\n%s", w)
	}
	// control: only when every entry was stopped does it say "no request was sent".
	only := &Diagnostics{Entry: []EntryOutcome{
		{URL: "http://elsewhere.example/a", Class: ErrClassSkippedScope},
		{URL: "http://t.example/exit", Class: ErrClassSkippedDangerous},
	}}
	w2 := Build(nil, time.Now(), nil, Summary{Pages: 0, Diagnostics: only}).Warning()
	if !strings.Contains(w2, "outside the scope") || !strings.Contains(w2, "no request was sent") {
		t.Errorf("when every entry was stopped it should explain as before:\n%s", w2)
	}
}

// Only the entry page was fetched, but the scan was cut short by an interruption / by the request
// budget: it must not say "the classic shape of an API-only host / a larger depth will not help".
func TestEntryOnlyStoppedOrBudgetCutIsNotCalledAPIHost(t *testing.T) {
	interrupted := Summary{Pages: 1, InjectionPoints: 1, Diagnostics: &Diagnostics{
		Entry: []EntryOutcome{{URL: "https://t.example/", Status: 200}},
		Crawl: &CrawlLedger{LeftoverAtStop: 18},
	}}
	w := Build(nil, time.Now(), nil, interrupted).Warning()
	if !strings.Contains(w, "interrupted") || !strings.Contains(w, "18 discovered URLs") || strings.Contains(w, "API-only host") || strings.Contains(w, "a larger depth will not help") {
		t.Errorf("an interrupted scan should say it was interrupted:\n%s", w)
	}
	seedsOnly := interrupted
	seedsOnly.Diagnostics = &Diagnostics{Crawl: &CrawlLedger{LeftoverSeeds: 3}}
	if w := Build(nil, time.Now(), nil, seedsOnly).Warning(); !strings.Contains(w, "interrupted") {
		t.Errorf("only late seeds left unprocessed is an interruption too:\n%s", w)
	}
	budget := Summary{Pages: 1, InjectionPoints: 1, Coverage: &Coverage{BudgetExhausted: true}}
	w = Build(nil, time.Now(), nil, budget).Warning()
	if !strings.Contains(w, "request budget") || !strings.Contains(w, "--max-requests") || strings.Contains(w, "API-only host") {
		t.Errorf("a scan whose budget was exhausted should say budget:\n%s", w)
	}
	both := interrupted
	both.Coverage = &Coverage{BudgetExhausted: true}
	w = Build(nil, time.Now(), nil, both).Warning()
	if !strings.Contains(w, "interrupted") || !strings.Contains(w, "request budget") {
		t.Errorf("when both hold, both sentences must be said:\n%s", w)
	}
	// The entry landing of the entry itself (an off-site redirect) is more fundamental than "it was
	// interrupted", so it is still said first.
	redirected := interrupted
	redirected.Diagnostics = &Diagnostics{
		Entry: []EntryOutcome{{URL: "https://t.example/", Status: 302, Redirect: "idp.example.net"}},
		Crawl: &CrawlLedger{LeftoverAtStop: 18},
	}
	if w := Build(nil, time.Now(), nil, redirected).Warning(); !strings.Contains(w, "idp.example.net") {
		t.Errorf("when the entry was redirected away, the redirect should be said first:\n%s", w)
	}
	// control: with neither an interruption nor an exhausted budget it is still the original
	// passage, not a word changed.
	plain := Build(nil, time.Now(), nil, Summary{Pages: 1, InjectionPoints: 1, Diagnostics: &Diagnostics{
		Entry: []EntryOutcome{{URL: "https://t.example/", Status: 200}},
	}}).Warning()
	if !strings.Contains(plain, "the classic shape of an API-only host") || !strings.Contains(plain, "a larger depth will not help") {
		t.Errorf("with no interruption / budget evidence it should be the original passage:\n%s", plain)
	}
}

// 401 / 403: not merely "check that the URL is right" -- it most likely needs a session, or bot
// protection stopped it.
func TestEntry401And403MentionAuthAndBotProtection(t *testing.T) {
	for _, st := range []int{401, 403} {
		s := Summary{Pages: 1, InjectionPoints: 1, Diagnostics: &Diagnostics{
			Entry: []EntryOutcome{{URL: "https://t.example/", Status: st}},
		}}
		w := Build(nil, time.Now(), nil, s).Warning()
		for _, want := range []string{"the entry returned HTTP", "login", "--cookie", "bot protection", "--rate 2", "access denied"} {
			if !strings.Contains(w, want) {
				t.Errorf("%d: the warning is missing %q:\n%s", st, want, w)
			}
		}
	}
	// control: 404 / 500 keep the original wording.
	s := Summary{Pages: 1, InjectionPoints: 1, Diagnostics: &Diagnostics{Entry: []EntryOutcome{{URL: "https://t.example/", Status: 404}}}}
	w := Build(nil, time.Now(), nil, s).Warning()
	if !strings.Contains(w, "the entry returned HTTP 404") || strings.Contains(w, "bot protection") {
		t.Errorf("404 should not carry the login / WAF wording:\n%s", w)
	}
}

// truncate truncates by bytes, but does not cut a multi-byte character in half; a short string
// comes back unchanged.
func TestTruncateIsRuneSafe(t *testing.T) {
	s := strings.Repeat("检测", 100) // each character is 3 bytes
	for n := 1; n <= 20; n++ {
		got := truncate(s, n)
		body := strings.TrimSuffix(got, "...")
		if !utf8.ValidString(got) {
			t.Fatalf("n=%d: truncation produced invalid UTF-8: %q", n, got)
		}
		if len(body) > n {
			t.Errorf("n=%d: the body after truncation is %d bytes, over the cap", n, len(body))
		}
		if !strings.HasPrefix(s, body) {
			t.Errorf("n=%d: the truncated result is not a prefix of the original: %q", n, got)
		}
	}
	if got := truncate("abcdef", 6); got != "abcdef" {
		t.Errorf("exactly the same length should come back unchanged: %q", got)
	}
	if got := truncate("abcdefg", 6); got != "abcdef..." {
		t.Errorf("ASCII behaviour is unchanged: %q", got)
	}
	if got := truncate("检", 2); got != "..." { // the cap cannot hold one character: better empty than half a character
		t.Errorf("when it cannot hold one character only the ellipsis should be left: %q", got)
	}
}
