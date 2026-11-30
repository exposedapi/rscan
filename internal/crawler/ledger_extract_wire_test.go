package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The two degradations in the extraction stage (a dangerous form being dropped, an extremely deeply nested page falling back to
// the fallback tree) have to go into the "why it was not fetched / why there is less" ledger:
// otherwise all the user sees is "this page has fewer forms than expected", with no idea the scanner dropped them on purpose.
// Only the wiring is verified here: the counts travel from PageInfo to the ledger; the crawl result itself is unaffected.
func TestLedgerCountsDroppedFormsAndFallbackParses(t *testing.T) {
	deep := strings.Repeat("<div>", 600) + `<a href="/deep-link">x</a>` + strings.Repeat("</div>", 600)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<html><body>
<a href="/deep">deep</a>
<form method="post" action="/posts/5">
  <input type="hidden" name="_method" value="delete">
  <input type="hidden" name="authenticity_token" value="tok">
  <input type="submit" value="Destroy">
</form>
<form method="get" action="/search"><input name="q"><input type="submit" value="Search"></form>
</body></html>`)
		case "/deep":
			fmt.Fprint(w, "<html><body>"+deep+"</body></html>")
		default:
			fmt.Fprint(w, "<html><body>ok</body></html>")
		}
	}))
	defer srv.Close()

	c := ldRun(t, srv.URL+"/", nil)
	d := c.Diagnostics(nil)
	if d == nil || d.Render == nil {
		t.Fatalf("the ledger should hold the extraction-stage record, got %+v", d)
	}
	if d.Render.DroppedForms != 1 {
		t.Errorf("dropped dangerous forms = %d, want 1 (the Rails delete form)", d.Render.DroppedForms)
	}
	if d.Render.FallbackParses != 1 {
		t.Errorf("pages that fell back to the fallback tree = %d, want 1 (/deep nested 600 levels deep)", d.Render.FallbackParses)
	}

	// control: the counts are only bookkeeping, what really is on the site is still fetched (the search form's point is there,
	// and the link in the extremely deep page is read out).
	foundSearch := false
	for _, p := range c.Points() {
		if strings.Contains(p.Base.URL, "/search") {
			foundSearch = true
		}
	}
	if !foundSearch {
		t.Error("the harmless search form should still be registered as an injection point")
	}
	deepLinkSeen := false
	for _, p := range c.Pages() {
		if strings.HasSuffix(p, "/deep-link") {
			deepLinkSeen = true
		}
	}
	if !deepLinkSeen {
		t.Error("the link in the extremely deeply nested page should be read out by the fallback tree and fetched")
	}
}
