package crawler

import (
	"fmt"
	"strings"
	"testing"
)

// When deduping by endpoint signature, the number of links taken for the comparison has a cap,
// dataURLExtraDedupeLinks.
// Inside the window the dedupe is exactly as it was; links outside the window take part only in the
// dedupe of completely identical URLs.

// windowPage builds one page: filler links that all differ from each other, then one /search?q=hello,
// then a candidate on the same endpoint.
func windowPage(filler int) string {
	var b strings.Builder
	b.WriteString("<html><body>")
	for i := 0; i < filler; i++ {
		fmt.Fprintf(&b, `<a href="/f/%s">f</a>`, daName(i))
	}
	b.WriteString(`<a href="/search?q=hello">s</a>`)
	b.WriteString(`<div data-suggest-url="/search?q=v0"></div>`)
	b.WriteString("</body></html>")
	return b.String()
}

// control: a link in the very last position of the window can still stop a candidate on the same
// endpoint -- the dedupe on an ordinary page is not weakened in the slightest.
func TestDataAttrExtraDedupeWorksInsideWindow(t *testing.T) {
	links := linksOf(t, "https://a.com/", windowPage(dataURLExtraDedupeLinks-1))
	if len(links) != dataURLExtraDedupeLinks {
		t.Errorf("a same-endpoint candidate inside the window should be stopped, want %d links, got %d", dataURLExtraDedupeLinks, len(links))
	}
	if hasLink(links, "https://a.com/search?q=v0") {
		t.Errorf("a candidate on the same endpoint should not be accepted")
	}
}

// Links outside the window do not take part in signature dedupe: this is a deliberate trade-off (what
// it buys is a cap on the cost on very large pages), and the consequence is only one or two extra
// same-endpoint candidates being let in, bounded by dataURLExtraCap.
// It also pins the window size at 5000: changing it means changing the rationale in the comment too.
func TestDataAttrExtraDedupeWindowIsBounded(t *testing.T) {
	if dataURLExtraDedupeLinks != 5000 {
		t.Fatalf("dataURLExtraDedupeLinks is %d, want 5000", dataURLExtraDedupeLinks)
	}
	links := linksOf(t, "https://a.com/", windowPage(dataURLExtraDedupeLinks))
	if !hasLink(links, "https://a.com/search?q=v0") {
		t.Errorf("a same-endpoint link outside the window no longer takes part in signature dedupe, the candidate should be let in (%d in total)", len(links))
	}
	if len(links) != dataURLExtraDedupeLinks+2 {
		t.Errorf("want %d (filler + /search?q=hello + one candidate), got %d", dataURLExtraDedupeLinks+2, len(links))
	}
}
