package web

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The rate-limit notice in the coverage panel (RL1L): run the whole of app.js inside node (the DOM
// replaced by stubs) and really render renderCover with an untrusted hostname.
// The points: the hostname is escaped where it is rendered; when no probe was left inconclusive the
// title is neutral and does not claim "some content could not be fetched"; an occasional rate limit
// (not written into the record) keeps the panel silent; the suggestion goes the other way (lower the
// rate and the concurrency).

func rlRenderCoverHTML(t *testing.T, cov string) map[string]string {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node, skipping the UI rendering test")
	}
	uiDir, _ := filepath.Abs("ui")
	harness, _ := filepath.Abs(filepath.Join("testdata", "render_cover_harness.js"))
	out, err := exec.Command(node, harness, uiDir, cov).CombinedOutput()
	if err != nil {
		t.Fatalf("running node failed: %v\n%s", err, out)
	}
	var res map[string]string
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("the harness output is not JSON: %v\n%s", err, out)
	}
	return res
}

func TestCoveragePanelRateLimitHostileHostAndTitles(t *testing.T) {
	const evil = `<img src=x onerror=alert(1)>.example.com`
	withLoss := `{"rate_limited_requests":400,"rate_limit_sustained":true,"probes_inconclusive":30,"aux_inconclusive":2,"rate_limited_pages":366,` +
		`"passive_rate_limited":35,"rate_limited_hosts":[{"host":"` + evil + `","count":366,"requests":516,"retry_after_s":60}]}`
	res := rlRenderCoverHTML(t, withLoss)
	html := res["en"]
	if html == "" {
		t.Fatal("nothing was rendered")
	}
	if strings.Contains(html, "<img") || strings.Contains(html, "onerror=alert(1)>") {
		t.Errorf("the hostname was not escaped, an executable tag appeared in the panel:\n%s", html)
	}
	if !strings.Contains(html, "&lt;img") {
		t.Errorf("the escaped hostname should appear in the panel:\n%s", html)
	}
	if strings.Contains(html, "undefined") || strings.Contains(html, "NaN") || strings.Contains(html, "cv_rl") {
		t.Errorf("the panel contains undefined / NaN / an exposed key name:\n%s", html)
	}
	en := res["en"]
	for _, want := range []string{"The target is rate limiting (HTTP 429): 400 requests were refused", "70%", "30 probe points are inconclusive", `not &quot;no reflection&quot;`,
		"2 auxiliary probes", "366 page fetches were refused", "page quota", "archive queries were rate limited 35 times", "up to 60 s", "3 or less", "2-4", "allow-list the scan source IP"} {
		if !strings.Contains(en, want) {
			t.Errorf("the panel should contain %q:\n%s", want, en)
		}
	}
	// Probes were left inconclusive because of it: something really was not seen, so the title uses "some content could not be fetched".
	if !strings.Contains(en, "Some content could not be fetched") {
		t.Errorf("with inconclusive probes the title should say some content could not be fetched:\n%s", en)
	}
	// The suggestion: lower the rate and the concurrency (the other direction), and the button is there; the cost is phrased as "the lower you set it the slower it gets", not "the larger you set it the heavier it gets".
	if !strings.Contains(en, "Lower values make the scan slower") || strings.Contains(en, "Larger values") {
		t.Errorf("the cost wording of the slow-down suggestion is wrong:\n%s", en)
	}
	if !strings.Contains(en, "Requests / sec") && !strings.Contains(en, "rate") {
		t.Errorf("a slow-down suggestion should be given:\n%s", en)
	}
	if !strings.Contains(en, `id="cvGo"`) {
		t.Errorf("the \"fill in the suggested values\" button should be there:\n%s", en)
	}

	// Sustained rate limiting only, with no probe left inconclusive because of it: a neutral title that does not claim anything was lost (a problem a reviewer pointed out).
	neutral := rlRenderCoverHTML(t, `{"rate_limited_requests":50,"rate_limit_sustained":true,"rate_limited_hosts":[{"host":"a.example","count":50,"requests":300}]}`)
	for lang, bad := range map[string][]string{"en": {"Some content could not be fetched", "hit a limit"}} {
		html := neutral[lang]
		for _, b := range bad {
			if strings.Contains(html, b) {
				t.Errorf("%s: with no probe lost the title should not claim anything was lost (%q):\n%s", lang, b, html)
			}
		}
	}
	if !strings.Contains(neutral["en"], "The target is rate limiting (HTTP 429)") {
		t.Errorf("the neutral title should name the rate limiting:\n%s", neutral["en"])
	}
	if !strings.Contains(neutral["en"], "No probe point was left inconclusive") {
		t.Errorf("the neutral subtitle should state that no probe point was left inconclusive:\n%s", neutral["en"])
	}

	// Pages were refused at the same time: the subtitle states that they returned no real content.
	withPages := rlRenderCoverHTML(t, `{"rate_limited_requests":50,"rate_limit_sustained":true,"rate_limited_pages":40,"rate_limited_hosts":[{"host":"a.example","count":50,"requests":300}]}`)
	if !strings.Contains(withPages["en"], "Refused page fetches returned no real content") {
		t.Errorf("the subtitle should state that refused page fetches returned no real content")
	}
}

// control: when there is no trace of rate limiting (only one unrelated cap reached), or only an occasional rate-limit count (which the engine does not write into the record), the panel does not say a word about rate limiting.
func TestCoveragePanelSilentWithoutRateLimit(t *testing.T) {
	for name, cov := range map[string]string{
		"unrelated cap": `{"pages_capped":5}`,
		"has a total but not sustained rate limiting": `{"pages_capped":5,"rate_limited_requests":3,"rate_limited_hosts":[{"host":"a.example","count":3,"requests":900}]}`,
	} {
		res := rlRenderCoverHTML(t, cov)
		h := res["en"]
		if strings.Contains(strings.ToLower(h), "rate limit") {
			t.Errorf("%s: the panel should not mention rate limiting when there was none:\n%s", name, h)
		}
		if strings.Contains(h, `id="cvGo"`) && strings.Contains(h, "→ <b>3</b>") {
			t.Errorf("%s: no slow-down suggestion should be given", name)
		}
	}
	// An occasional rate-limit count on its own does not make the panel appear (coverageOf returns empty -> no cover block).
	res := rlRenderCoverHTML(t, `{"rate_limited_requests":3,"rate_limited_hosts":[{"host":"a.example","count":3,"requests":900}]}`)
	if strings.Contains(res["en"], `class="cover"`) {
		t.Errorf("with only an occasional rate-limit count there should be no coverage notice")
	}
}

// A malformed record (wrong type, missing field, negative number) does not crash the panel, and no NaN appears either.
func TestCoveragePanelRateLimitMalformedInput(t *testing.T) {
	for _, cov := range []string{
		`{"probes_inconclusive":"x","rate_limited_hosts":[null,5,"z",{"host":null,"count":"a"}]}`,
		`{"aux_inconclusive":3,"rate_limited_requests":-4,"rate_limited_hosts":"nope"}`,
		`{"rate_limit_sustained":true}`,
		`{"probes_inconclusive":2,"rate_limited_hosts":[{"host":"h","count":0,"requests":0}]}`,
	} {
		res := rlRenderCoverHTML(t, cov)
		h := res["en"]
		if strings.Contains(h, "NaN") || strings.Contains(h, "undefined") || strings.Contains(h, "Infinity") {
			t.Errorf("malformed input made the panel show NaN/undefined: %s\n%s", cov, h)
		}
	}
}

// Result text in the progress log: the English UI used to translate phrases such as
// "inconclusive (rate limited)", because the backend pushed its progress results over in Chinese
// and the UI mapped them by their original text.
//
// The backend now emits English itself, so there is nothing left to map: tResult must hand every
// progress string back unchanged. That is what this test pins -- a tResult that rewrote or
// swallowed a string would hide a result from the operator.
func TestProgressResultsAreMapped(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node, skipping the UI test")
	}
	uiDir, _ := filepath.Abs("ui")
	script := `
const fs = require('fs'), path = require('path'), vm = require('vm');
const src = fs.readFileSync(path.join(process.argv[2], 'i18n.js'), 'utf8');
const ctx = { localStorage: { getItem() { return null; }, setItem() {} }, navigator: { language: 'en' }, document: { documentElement: {} }, out: {} };
vm.createContext(ctx);
vm.runInContext(src + '\n' + "out.en = [tResult('inconclusive (rate limited)'), tResult('planted b1x (target rate limited, may not have arrived)'), tResult('the target is rate limiting (HTTP 429), refused'), tResult('status 429, 0 links, 0 params (the target is rate limiting, no real content for this page)'), tResult('no reflection')];", ctx);
process.stdout.write(JSON.stringify(ctx.out));`
	out, err := exec.Command(node, "-e", script, "x", uiDir).CombinedOutput()
	if err != nil {
		t.Fatalf("running node failed: %v\n%s", err, out)
	}
	var res struct {
		En []string `json:"en"`
	}
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("the output is not JSON: %v\n%s", err, out)
	}
	want := []string{"inconclusive (rate limited)", "planted b1x (target rate limited, may not have arrived)", "the target is rate limiting (HTTP 429), refused",
		"status 429, 0 links, 0 params (the target is rate limiting, no real content for this page)", "no reflection"}
	for i := range want {
		if i >= len(res.En) || res.En[i] != want[i] {
			t.Errorf("progress result #%d = %q, should be %q", i, res.En, want[i])
		}
	}
}
