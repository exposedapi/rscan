package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/model"
)

func sample() []*model.Finding {
	return []*model.Finding{
		{
			ID: "aaa11111", Kind: model.KindReflected, Severity: model.SevHigh,
			Confidence: model.ConfConfirmed, URL: "https://t.example.com/s?q=1", Method: "GET",
			Location: model.LocQuery, Param: "q", Context: model.CtxHTMLText,
			Payload:     "<svg onload=alert(123456789)>",
			Evidence:    "<div>Search: <svg onload=alert(123456789)></div>",
			CURL:        "curl -i -sk 'https://t.example.com/s?q=x'",
			Remediation: "Apply HTML entity encoding.",
		},
		{
			ID: "bbb22222", Kind: model.KindStored, Severity: model.SevCritical,
			Confidence: model.ConfConfirmed, URL: "https://t.example.com/comment", Method: "POST",
			Location: model.LocForm, Param: "text", Context: model.CtxHTMLText,
			Payload:     "<img src=x onerror=alert(1)>",
			TriggerURL:  "https://t.example.com/comments",
			Remediation: "Encode at the point of display.",
		},
		{
			ID: "ccc33333", Kind: model.KindDOM, Severity: model.SevMedium,
			Confidence: model.ConfProbable, URL: "https://t.example.com/p#x", Method: "GET",
			Location: model.LocFragment, Param: "location.hash", Context: model.CtxUnknown,
			DOMSink: "innerHTML", DOMSource: "location.hash",
			Remediation: "Use textContent instead.",
		},
	}
}

// TestHTMLReportEscapesPayloads is the single most important case at this layer.
// What the report has to display is precisely the XSS payload, so if the template does not escape it,
// this report itself gets popped by the very payload it reports. A security tool with that flaw looks very bad.
func TestHTMLReportEscapesPayloads(t *testing.T) {
	r := Build([]string{"https://t.example.com/"}, time.Now(), sample(), Summary{})
	path := filepath.Join(t.TempDir(), "report.html")
	if err := r.WriteHTML(path); err != nil {
		t.Fatalf("writing the HTML report failed: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)

	for _, raw := range []string{"<svg onload=", "<img src=x onerror="} {
		if strings.Contains(html, raw) {
			t.Errorf("payload was not escaped, the report itself can be injected: %q", raw)
		}
	}
	if !strings.Contains(html, "&lt;svg onload=") {
		t.Error("payload should appear in the report in entity-encoded form")
	}
	// after escaping, the content must still be visible
	for _, want := range []string{"aaa11111", "location.hash", "innerHTML", "Apply HTML entity encoding."} {
		if !strings.Contains(html, want) {
			t.Errorf("content missing from the report: %q", want)
		}
	}
}

func TestJSONReportRoundTrip(t *testing.T) {
	started := time.Now().Add(-90 * time.Second)
	r := Build([]string{"https://t.example.com/"}, started, sample(), Summary{
		Requests: 421, Pages: 18, Endpoints: 12, InjectionPoints: 25,
		ReflectedPoints: 9, ProtectedPoints: 4, PayloadsSent: 11, BrowserChecks: 7,
	})
	path := filepath.Join(t.TempDir(), "report.json")
	if err := r.WriteJSON(path); err != nil {
		t.Fatalf("writing the JSON report failed: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var back Report
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatalf("the JSON report could not be parsed: %v", err)
	}
	if len(back.Findings) != 3 {
		t.Errorf("vulnerability count should be 3, got %d", len(back.Findings))
	}
	if back.Summary.Requests != 421 {
		t.Errorf("summary statistics lost: %+v", back.Summary)
	}
	// the payload must stay verbatim, otherwise the developers cannot reproduce it from the JSON
	if !strings.Contains(string(data), "<svg onload=alert(123456789)>") {
		t.Error("the payload in the JSON should not be escaped, otherwise it cannot be used directly for reproduction")
	}
	if back.Summary.BySeverity["critical"] != 1 || back.Summary.BySeverity["high"] != 1 {
		t.Errorf("severity counts are wrong: %+v", back.Summary.BySeverity)
	}
}

// TestFindingsSortedBySeverity verifies that what most needs to be read first comes first.
func TestFindingsSortedBySeverity(t *testing.T) {
	r := Build([]string{"x"}, time.Now(), sample(), Summary{})
	want := []model.Severity{model.SevCritical, model.SevHigh, model.SevMedium}
	for i, w := range want {
		if r.Findings[i].Severity != w {
			t.Errorf("item %d should be %s, got %s", i, w, r.Findings[i].Severity)
		}
	}
}

// TestHasBlocking verifies the CI gate verdict.
func TestHasBlocking(t *testing.T) {
	r := Build([]string{"x"}, time.Now(), sample(), Summary{})
	if !r.HasBlocking(model.SevHigh) {
		t.Error("Critical and High vulnerabilities exist, the High gate should block")
	}
	if !r.HasBlocking(model.SevCritical) {
		t.Error("a Critical vulnerability exists, the Critical gate should block")
	}

	empty := Build([]string{"x"}, time.Now(), nil, Summary{})
	if empty.HasBlocking(model.SevLow) {
		t.Error("should not block when there is no vulnerability")
	}

	onlyLow := Build([]string{"x"}, time.Now(), []*model.Finding{
		{Severity: model.SevLow, Kind: model.KindDOM},
	}, Summary{})
	if onlyLow.HasBlocking(model.SevHigh) {
		t.Error("with only Low vulnerabilities, the High gate should not block")
	}
	if !onlyLow.HasBlocking(model.SevLow) {
		t.Error("the Low gate should block a Low vulnerability")
	}
}

// TestEmptyReportDistinguishesCleanFromBlocked distinguishes the two kinds of "zero vulnerabilities":
// one is that the scan really did come out clean, the other is that the scan never got anywhere at all.
// Presenting the second as the first amounts to handing out a false conclusion of safety.
func TestEmptyReportDistinguishesCleanFromBlocked(t *testing.T) {
	cases := []struct {
		name        string
		summary     Summary
		trustworthy bool
		wantInHTML  string
	}{
		{
			name:        "scanned clean",
			summary:     Summary{Requests: 300, Pages: 20, Endpoints: 15, InjectionPoints: 40},
			trustworthy: true,
			wantInHTML:  "No XSS vulnerabilities found",
		},
		{
			name:        "blocked dead by the WAF",
			summary:     Summary{Requests: 12, Pages: 0, Blocked: 12},
			trustworthy: false,
			wantInHTML:  "no usable result",
		},
		{
			name:        "pages fetched but no parameter",
			summary:     Summary{Requests: 40, Pages: 18, InjectionPoints: 0},
			trustworthy: false,
			wantInHTML:  "no usable result",
		},
		{
			name:        "partly blocked",
			summary:     Summary{Requests: 200, Pages: 10, InjectionPoints: 12, Blocked: 30},
			trustworthy: false,
			wantInHTML:  "blocked by the WAF",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := Build([]string{"https://t.example.com/"}, time.Now(), nil, c.summary)
			if got := r.Trustworthy(); got != c.trustworthy {
				t.Errorf("Trustworthy() = %v, want %v", got, c.trustworthy)
			}
			if !c.trustworthy && r.Warning() == "" {
				t.Error("an explanation must be given when the result is not trustworthy")
			}
			if c.trustworthy && r.Warning() != "" {
				t.Errorf("there should be no warning when the result is trustworthy, got %q", r.Warning())
			}

			path := filepath.Join(t.TempDir(), "r.html")
			if err := r.WriteHTML(path); err != nil {
				t.Fatal(err)
			}
			data, _ := os.ReadFile(path)
			if !strings.Contains(string(data), c.wantInHTML) {
				t.Errorf("the HTML report should contain %q", c.wantInHTML)
			}

			var buf bytes.Buffer
			r.WriteText(&buf)
			if c.trustworthy && !strings.Contains(buf.String(), "No XSS vulnerabilities found") {
				t.Error("a trustworthy empty result should say plainly that no vulnerabilities found")
			}
			if !c.trustworthy && strings.Contains(buf.String(), "No XSS vulnerabilities found") {
				t.Errorf("an untrustworthy result must not be stated as no vulnerabilities found:\n%s", buf.String())
			}
		})
	}
}

// TestBlockedScanNeverClaimsSafe is the bottom-line case at this layer.
func TestBlockedScanNeverClaimsSafe(t *testing.T) {
	r := Build([]string{"https://t.example.com/"}, time.Now(), nil,
		Summary{Requests: 9, Pages: 0, Blocked: 9})
	var buf bytes.Buffer
	r.WriteText(&buf)
	out := buf.String()
	if !strings.Contains(out, "blocked by the WAF") {
		t.Errorf("it must state that it was blocked:\n%s", out)
	}
	if !strings.Contains(out, "the scanner was never let in") {
		t.Errorf("it must make clear that this does not mean the target is safe:\n%s", out)
	}
}
