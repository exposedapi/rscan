package scanner

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
)

// escText is html.escape(q, quote=False): the three structural characters only, quotes left alone.
func escText(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}

// escAttrDouble escapes the double quote and nothing else, the way a template that only worries
// about breaking out of its own attribute does.
func escAttrDouble(s string) string {
	return strings.ReplaceAll(s, `"`, "&quot;")
}

// escJSSingle backslash-escapes the single quote, the way a backend that only worries about
// breaking out of its own JS string literal does.
func escJSSingle(s string) string {
	return strings.ReplaceAll(s, `'`, `\'`)
}

// multiReflApp serves one parameter reflected at five places in one response, each with its own
// escaping, in the document order of the bug report.
//
//  1. HTML text node, structural characters entity-encoded, quotes left alone
//  2. double-quoted attribute, only the double quote escaped
//  3. script element, single-quoted string, only the single quote escaped
//  4. script element, double-quoted string, nothing escaped at all
//  5. a link href, nothing escaped at all
//
// Spot 4 is directly exploitable by closing the string. Spot 3 is exploitable by closing the
// script element. Spot 1 encodes everything that matters. The question the test asks is whether
// the scanner still reports the parameter.
func multiReflApp() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html>
<html><body>
<p>you searched for %s</p>
<input type="text" name="q" value="%s">
<script>
var a = '%s';
var b = "%s";
</script>
<a href="/next?q=%s">next</a>
</body></html>`,
			escText(q), escAttrDouble(q), escJSSingle(q), q, q)
	})
}

// reconOne runs reconnaissance against one query parameter of one handler and returns the scanner.
func reconOne(t *testing.T, h http.Handler, path, param string) *Scanner {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)

	sc := New(cfg, httpx.New(cfg), nil)
	sc.ScanRecon(ctx, []*model.InjectionPoint{{
		Base:     &model.Request{Method: "GET", URL: srv.URL + path + "?" + param + "=x"},
		Location: model.LocQuery,
		Name:     param,
		Original: "x",
	}})
	return sc
}

// breakScriptClose neutralises the one string that closes a script element, the way a backend that
// escapes JS strings and also rewrites the closing tag does. This is one of the three forms
// measured on real sites, the sneakiest of them: < and / each survive when probed on their own,
// and only joined up does the backslash get inserted.
func breakScriptClose(s string) string {
	return strings.ReplaceAll(s, "</script", `<\/script`)
}

// strictTextThenScriptApp reflects the parameter twice: an HTML text node that encodes every
// structural character, and then a single-quoted JS string whose only way out is closing the
// script element.
//
// Only the second one is exploitable, and only through </script. The first one is the one the
// sequence probe used to measure, because it comes first in the body.
func strictTextThenScriptApp() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html>
<html><body>
<p>you searched for %s</p>
<script>
var a = '%s';
</script>
</body></html>`, escText(q), escJSSingle(q))
	})
}

// twoScriptStringsApp reflects the parameter in two single-quoted JS strings. Both have the quote
// escaped, so for both the only way out is closing the script element -- but the first one has
// that string rewritten as well, and the second one does not.
//
// Whether the second one is also broken is the test's parameter: broken means the parameter really
// is not exploitable anywhere and must not be reported.
func twoScriptStringsApp(breakSecond bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		second := escJSSingle(q)
		if breakSecond {
			second = breakScriptClose(second)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html>
<html><body>
<script>
var a = '%s';
</script>
<p>hello</p>
<script>
var b = '%s';
</script>
</body></html>`, breakScriptClose(escJSSingle(q)), second)
	})
}

// TestSeqProbeMeasuresTheSelectedCopy covers the sequence-probe anchor on its own.
//
// Two copies, and only the second is exploitable. The sequence probe used to anchor on the first
// occurrence of its delimiter in the body, which is the text node, where every structural
// character comes back entity-encoded -- so </script was recorded as blocked, the JS string's only
// way out was declared cut off, and nothing was reported. The verdict has to be measured at the
// copy it is about.
func TestSeqProbeMeasuresTheSelectedCopy(t *testing.T) {
	sc := reconOne(t, strictTextThenScriptApp(), "/search", "q")
	fs := sc.Findings()
	if len(fs) == 0 {
		t.Fatal("the JS string can be broken out of with </script> and must be reported")
	}
	for _, f := range fs {
		if f.Context != model.CtxScriptString {
			t.Errorf("the reported site should be the JS string, got context %s", f.Context)
		}
	}
}

// TestSeqBlockedAtOneCopyStillReportsAnother covers the fall-back on its own.
//
// Both copies rest entirely on </script, and the ranking cannot separate them, so the first is
// tried first and really is refused there. That used to drop the whole parameter. A sequence being
// filtered cuts off the way out of one site; the next site is a different piece of template with
// its own escaping and gets its own turn.
func TestSeqBlockedAtOneCopyStillReportsAnother(t *testing.T) {
	sc := reconOne(t, twoScriptStringsApp(false), "/search", "q")
	if len(sc.Findings()) == 0 {
		t.Fatal("the second JS string lets </script through and must be reported")
	}
}

// TestSeqBlockedEverywhereIsStillNotReported is the control for the test above.
//
// The same page, except the second copy rewrites </script too. Now the parameter really is not
// exploitable at either site, and the fall-back must not turn into "report it anyway" -- that was
// the whole point of confirming sequences in the first place.
func TestSeqBlockedEverywhereIsStillNotReported(t *testing.T) {
	sc := reconOne(t, twoScriptStringsApp(true), "/search", "q")
	if fs := sc.Findings(); len(fs) != 0 {
		for _, f := range fs {
			t.Logf("reported: context=%s kept=%q", f.Context, f.Kept)
		}
		t.Fatalf("</script is rewritten at both copies, so there is no way out; got %d findings", len(fs))
	}
}

// TestMultiReflectionIsNotLostToTheStrictestCopy is the regression test for the reported false
// negative.
//
// With the parameter reflected five times and the FIRST copy the most strictly escaped one, the
// scanner used to report nothing at all: it picked a site whose only way out was closing the
// script element, then measured that sequence against the first copy in the body -- the text node,
// where the structural characters are entity-encoded -- concluded the way out was cut off, and
// dropped the whole injection point. Two directly exploitable sites went unreported.
func TestMultiReflectionIsNotLostToTheStrictestCopy(t *testing.T) {
	sc := reconOne(t, multiReflApp(), "/search", "q")
	fs := sc.Findings()
	if len(fs) == 0 {
		t.Fatal("the parameter is directly exploitable in an unescaped JS string, it must be reported")
	}
	for _, f := range fs {
		t.Logf("reported: context=%s kept=%q param=%s", f.Context, f.Kept, f.Param)
		if f.Context != model.CtxScriptString {
			t.Errorf("the strongest site is a JS string, got context %s", f.Context)
		}
		// Of the two JS strings it has to be the one that escapes nothing. Both quotes surviving
		// is what tells them apart: the other copy has its single quote backslashed, so closing
		// its string needs </script> and a sequence that may yet be refused.
		if !strings.Contains(f.Kept, `'`) || !strings.Contains(f.Kept, `"`) {
			t.Errorf("the site reported should be the JS string that escapes nothing, whose quotes both survive; kept=%q", f.Kept)
		}
	}
}

// lexSkewApp reflects the parameter raw in a text node first, and then in a single-quoted JS
// string whose only way out is closing the script element.
//
// The first copy is the awkward one: it reflects < verbatim, so the sequence probe's <imgzzq opens
// a tag there that carries no closing bracket of its own. Everything after it in the body is at
// the mercy of where the next > turns up, which is how the copies that follow can be read as
// sitting somewhere they are not.
func lexSkewApp() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html>
<html><body>
<p>raw: %s</p>
<script>
var a = '%s';
</script>
</body></html>`, q, escJSSingle(q))
	})
}

// The copy has to be found again across two responses that do not line up byte for byte.
//
// This is why the offset cannot be the thing that identifies it. The two probes carry values of
// different lengths -- the character probe tests twenty-one characters one at a time, the sequence
// probe a handful of whole strings -- so the same reflection site sits at a different offset in
// each response. The test pins that they really do differ, and that the copy is identified anyway.
func TestSeqAnchorSurvivesAShiftedBodyAndASkewedLexer(t *testing.T) {
	srv := httptest.NewServer(lexSkewApp())
	defer srv.Close()
	get := func(v string) string {
		resp, err := srv.Client().Get(srv.URL + "/s?q=" + url.QueryEscape(v))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	pr := detect.NewProbe()
	survs := pr.Inspect(get(pr.Value))
	if len(survs) != 2 {
		t.Fatalf("the page reflects the parameter twice, found %d", len(survs))
	}
	cands := rankSurvivals(survs)
	if len(cands) == 0 {
		t.Fatal("the JS string is exploitable, so there should be a candidate")
	}
	sel := cands[0]
	if sel.Context != model.CtxScriptString {
		t.Fatalf("the JS string outranks the text node; got %s", sel.Context)
	}
	ord := ordinalOf(survs, sel)
	seqs := needsSeqChecks(sel)
	if len(seqs) == 0 {
		t.Fatal("a JS string with its quote escaped rests on </script, which has to be confirmed")
	}

	// Build the sequence probe the way confirmSeqs does, and send it.
	base := detect.RandToken(6)
	marks := make([]string, len(seqs)+1)
	var val strings.Builder
	for i := range marks {
		marks[i] = base + string(rune('a'+i))
		val.WriteString(marks[i])
		if i < len(seqs) {
			val.WriteString(inertForm(seqs[i]))
		}
	}
	body := get(val.String())
	starts := detect.FindAll(body, marks[0])
	if len(starts) != len(survs) {
		t.Fatalf("both probes should come back twice, got %d and %d", len(starts), len(survs))
	}
	if starts[ord] == sel.Offset {
		t.Fatalf("the two responses happen to line up at offset %d, so this test no longer shows "+
			"why the offset cannot identify the copy", sel.Offset)
	}

	off, at, ok := seqAnchor(body, starts, sel, ord, len(survs))
	if !ok {
		t.Fatal("the copy should still be identified when the body has shifted under it")
	}
	if at != ord || off != starts[ord] {
		t.Errorf("the copy is number %d at offset %d, got number %d at offset %d", ord, starts[ord], at, off)
	}
}

// And end to end: the sequence really is confirmed, not merely skipped.
//
// Reporting without confirming is the safe direction and the fall-back for a copy that cannot be
// told apart, but it is not the answer here -- this copy can be identified, so the probe has to
// have been read. Without the check, a silent anchor failure would look exactly like success from
// the outside: the finding is reported either way.
func TestSeqIsActuallyConfirmedOnTheShiftedPage(t *testing.T) {
	sc := reconOne(t, lexSkewApp(), "/s", "q")
	if len(sc.Findings()) == 0 {
		t.Fatal("the JS string can be broken out of with </script> and must be reported")
	}
	if n := sc.Stats.SeqProbes.Load(); n == 0 {
		t.Error("the sequence probe was never read to the end, so the verdict rests on nothing")
	}
}

// brokenScriptStringsApp reflects the parameter in n single-quoted JS strings, every one of them
// with the quote escaped and the script-closing string rewritten.
//
// So every copy is a candidate -- the character probe says a JS string with angle brackets intact
// -- and every copy is a dead end, which only a sequence probe can discover. With more copies than
// the per-point budget allows, the walk has to run out before it has asked them all.
func brokenScriptStringsApp(n int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := breakScriptClose(escJSSingle(r.URL.Query().Get("q")))
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		var b strings.Builder
		b.WriteString("<!doctype html>\n<html><body>\n")
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "<script>\nvar v%d = '%s';\n</script>\n", i, q)
		}
		b.WriteString("</body></html>")
		w.Header().Set("Content-Length", fmt.Sprint(b.Len()))
		_, _ = io.WriteString(w, b.String())
	})
}

// Running out of probe budget is not a clean bill of health.
//
// With more dead-end copies than maxSeqProbesPerPoint, the walk stops with sites it never asked
// about. "No site settled" then has two quite different causes -- every site was asked and
// refused, or the asking stopped -- and only the first is a statement about the protection. They
// used to be counted as the same thing, so a point with reflection sites nobody had looked at was
// filed under "the protection did its job", which is the conflation this file's own comments
// forbid elsewhere.
func TestRunningOutOfSeqBudgetIsNotCountedAsProtected(t *testing.T) {
	sc := reconOne(t, brokenScriptStringsApp(maxSeqProbesPerPoint+1), "/s", "q")
	if fs := sc.Findings(); len(fs) != 0 {
		t.Fatalf("every copy rewrites </script, so there is no way through; got %d findings", len(fs))
	}
	if n := sc.Stats.SeqProbes.Load(); n != int64(maxSeqProbesPerPoint) {
		t.Errorf("the walk should spend its whole budget and no more: want %d sequence probes, got %d",
			maxSeqProbesPerPoint, n)
	}
	if n := sc.Stats.PointsProtect.Load(); n != 0 {
		t.Errorf("a site was never asked about, so the protection cannot be said to have held; got %d protected", n)
	}
	if n := sc.Stats.PointsPartial.Load(); n != 1 {
		t.Errorf("the point should be counted as one we did not see clearly, got %d", n)
	}
}

// The control: exactly as many dead ends as the budget covers.
//
// Now every site really was asked and really was refused, so this one is "the protection did its
// job" and must be counted that way -- otherwise the fix above would just relabel every encoded
// point as unexamined and the distinction would be worthless.
func TestEveryCopyAskedAndRefusedIsCountedAsProtected(t *testing.T) {
	sc := reconOne(t, brokenScriptStringsApp(maxSeqProbesPerPoint), "/s", "q")
	if fs := sc.Findings(); len(fs) != 0 {
		t.Fatalf("every copy rewrites </script, so there is no way through; got %d findings", len(fs))
	}
	if n := sc.Stats.PointsProtect.Load(); n != 1 {
		t.Errorf("every site was asked and refused, so this is protection holding; got %d protected", n)
	}
	if n := sc.Stats.PointsPartial.Load(); n != 0 {
		t.Errorf("nothing was left unasked, so nothing should be counted as unseen; got %d", n)
	}
}
