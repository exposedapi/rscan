package passive

import (
	"testing"
)

// The sampling must cover the whole keyspace; that is the entire point of this change.
//
// The background is a failure that was measured: when scanning example.com, Wayback's limit=60000
// query returned 504 consistently and that source did not get a single record back; and it is the
// mainstay source of historical URLs. Taking a step back, even if that query had succeeded, CDX
// returns results in urlkey alphabetical order, so taking the first N records amounts to betting
// the whole sample on the beginning of the alphabet -- measured on blog.example.com, the first
// twenty thousand records were all stuck on Korean titles beginning with %22, and even real
// functional directories such as /mapview/ never got their turn.
//
// So what has to be held here is not "how many pages were fetched" but "whether the pages fetched
// are spread out".
func TestSamplePagesSpansWholeKeyspace(t *testing.T) {
	const pages = 40472 // the page count measured for *.example.com/*
	got := samplePages(pages, waybackPageSamples)

	if len(got) != waybackPageSamples {
		t.Fatalf("%d pages should be sampled, got %d", waybackPageSamples, len(got))
	}
	if got[0] != 0 {
		t.Errorf("the first page should start at 0, got %d", got[0])
	}

	// The last sample has to land in the tail region of the keyspace. This one aims squarely at
	// the old behaviour: when truncating in alphabetical order, the sample never reaches the
	// second half.
	last := got[len(got)-1]
	if last < pages*3/4 {
		t.Errorf("the last sample %d lands in the first three quarters of %d pages, the tail was not covered", last, pages)
	}

	// The samples have to increase monotonically and not repeat each other, otherwise the sampling
	// is for nothing.
	for i := 1; i < len(got); i++ {
		if got[i] <= got[i-1] {
			t.Fatalf("the samples do not increase strictly: number %d is %d, the previous one is %d", i, got[i], got[i-1])
		}
	}
	for _, p := range got {
		if p < 0 || p >= pages {
			t.Errorf("sample %d falls outside the range [0, %d)", p, pages)
		}
	}
}

// When there are not many pages it has to take them all; sampling must not end up obtaining less
// than before.
func TestSamplePagesTakesAllWhenFew(t *testing.T) {
	for _, pages := range []int{1, 5, waybackPageSamples} {
		got := samplePages(pages, waybackPageSamples)
		if len(got) != pages {
			t.Errorf("with %d pages all of them should be taken, got %d", pages, len(got))
		}
		for i, p := range got {
			if p != i {
				t.Errorf("when all %d pages are taken, number %d should be %d, got %d", pages, i, i, p)
			}
		}
	}
}

// Degenerate input must not let the sampling compute an out-of-range page number or fall into an
// infinite loop.
func TestSamplePagesHandlesDegenerateInput(t *testing.T) {
	cases := []struct{ pages, want int }{
		{0, 24}, {-1, 24}, {100, 0}, {100, -3}, {0, 0},
	}
	for _, c := range cases {
		if got := samplePages(c.pages, c.want); len(got) != 0 {
			t.Errorf("pages=%d want=%d should return empty, got %v", c.pages, c.want, got)
		}
	}
}

// The step must not degenerate to 0 because of integer division -- that would crowd every sample
// onto page 0, so that on the face of it 24 pages were sampled while in fact only one page was
// looked at.
func TestSamplePagesNeverCollapsesToOnePage(t *testing.T) {
	// The trap is easiest to fall into when the page count is only a little larger than the sample count
	for pages := waybackPageSamples + 1; pages < waybackPageSamples*3; pages++ {
		got := samplePages(pages, waybackPageSamples)
		if len(got) < 2 {
			t.Fatalf("with %d pages only %d samples were produced", pages, len(got))
		}
		distinct := map[int]bool{}
		for _, p := range got {
			distinct[p] = true
		}
		if len(distinct) != len(got) {
			t.Errorf("with %d pages duplicate page numbers were produced: %v", pages, got)
		}
	}
}

// The page URL must carry the paging parameters, and must take only a small stretch out of that
// one page.
//
// The meaning of limit here is completely different from what it was before the change; do not
// confuse the two. It used to be "the whole source sends one query only and takes the first N
// records", which truncates in alphabetical order and presses the whole sample onto the beginning
// of the keyspace; now it is "each page takes only the first M records", the page numbers
// themselves are already spread out, and taking fewer per page is exactly how the row budget is
// spread over more pages. So what has to be held here is that limit equals the per-page quota,
// and not the quota of the whole source.
func TestWaybackPageURLShape(t *testing.T) {
	u := waybackPageURL("*.example.com/*", 17)
	for _, must := range []string{
		"page=17", "collapse=urlkey", "fl=original", "output=text",
		"limit=" + itoa(waybackRowsPerPage),
	} {
		if !contains(u, must) {
			t.Errorf("the page URL is missing %q: %s", must, u)
		}
	}
	if contains(u, "limit="+itoa(maxPerSource)) {
		t.Errorf("a page should not be taken with the quota of the whole source, that would make the sampling fall back to alphabetical truncation: %s", u)
	}
	// The * and / in the range must be escaped, otherwise they are truncated as part of the query string
	if contains(u, "url=*.example.com/*") {
		t.Errorf("the range parameter was not escaped: %s", u)
	}
}

// The per-page quota times the page count must not exceed the single-source cap, otherwise the
// sampling gets cut off early by the row cap and the last few pages are taken for nothing -- which
// amounts to falling back again to looking only at the first half of the keyspace.
func TestPageQuotaFillsButDoesNotOverrunSourceCap(t *testing.T) {
	total := waybackRowsPerPage * waybackPageSamples
	if total > maxPerSource {
		t.Errorf("%d pages x %d rows per page = %d, exceeding the single-source cap %d",
			waybackPageSamples, waybackRowsPerPage, total, maxPerSource)
	}
	if waybackRowsPerPage <= 0 {
		t.Fatalf("the per-page quota must be positive, got %d", waybackRowsPerPage)
	}
	// If the quota is too small, a page yields barely any records and the sampling turns into
	// looking only at the beginning of each page
	if waybackRowsPerPage < 100 {
		t.Errorf("the per-page quota %d is too small, the sampling would degenerate into looking only at the beginning of each page", waybackRowsPerPage)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
