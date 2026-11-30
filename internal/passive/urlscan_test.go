package passive

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The cursor has to be passed back verbatim. sort is an array of mixed types (a timestamp + a
// uuid), and the string item carries JSON's quotes; without stripping them the quotes go out along
// with it and the server cannot make sense of it.
func TestSearchAfterCursorFormatting(t *testing.T) {
	raw := []json.RawMessage{
		json.RawMessage(`1789883229022`),
		json.RawMessage(`"01a0bd5a-2ec0-75aa-9ea1-0ed38c74cd7a"`),
	}
	got := searchAfter(raw)
	want := "1789883229022,01a0bd5a-2ec0-75aa-9ea1-0ed38c74cd7a"
	if got != want {
		t.Errorf("the cursor was built as %q, want %q", got, want)
	}
}

// When no cursor can be obtained it must stop. Forcing the page turn would keep fetching the same
// page back, the requests would be sent for nothing and the results would not grow.
func TestEmptyCursorStopsPaging(t *testing.T) {
	if got := searchAfter(nil); got != "" {
		t.Errorf("an empty sort should return an empty string, got %q", got)
	}
	if got := searchAfter([]json.RawMessage{json.RawMessage(`""`)}); got != "" {
		t.Errorf("an empty string item should return an empty string, got %q", got)
	}
}

// Verify the complete paging flow against a fake server.
//
// What this one has to hold is that a hundred is not the ceiling. The real API answers size=10000
// with only a hundred records all the same, yet the response says total 10000 and has_more true --
// ninety-nine percent of the data sits right there, and the old code never went to get it.
// Measured on example.com, 100 records became 1358, and among the URLs recovered was exactly the
// search endpoint on which an old scan had turned up three Reflected findings.
func TestURLScanPagesThroughResults(t *testing.T) {
	const perPage = 3
	pages := 4
	hits := 0

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		after := r.URL.Query().Get("search_after")
		idx := 0
		if after != "" {
			// The cursor has the form "<page number>,tok"
			fmt.Sscanf(after, "%d,", &idx)
		}
		hits++
		if idx >= pages {
			w.Write([]byte(`{"results":[],"has_more":false}`))
			return
		}
		var b strings.Builder
		b.WriteString(`{"results":[`)
		for i := 0; i < perPage; i++ {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `{"page":{"url":"https://a.example.com/p%d-%d","domain":"a.example.com"},"sort":[%d,"tok"]}`,
				idx, i, idx+1)
		}
		fmt.Fprintf(&b, `],"has_more":%v}`, idx+1 < pages)
		w.Write([]byte(b.String()))
	}))
	defer srv.Close()

	got, err := fetchURLScanFrom(context.Background(), srv.Client(), "example.com", srv.URL+"/?")
	if err != nil {
		t.Fatalf("failed: %v", err)
	}
	want := pages * perPage
	if len(got) != want {
		t.Errorf("turning %d pages should obtain %d records, got %d (%d requests sent)", pages, want, len(got), hits)
	}
	if hits < pages {
		t.Errorf("only %d requests were sent, which means the pages were not really turned", hits)
	}
}

// Results that do not belong to the target domain must be dropped -- otherwise the scanner takes
// somebody else's asset as its target.
func TestURLScanRejectsForeignHosts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"results":[
			{"page":{"url":"https://a.example.com/ok"},"sort":[1,"t"]},
			{"page":{"url":"https://evil.com/bad"},"sort":[1,"t"]},
			{"page":{"url":"https://notexample.com/bad"},"sort":[1,"t"]}
		],"has_more":false}`))
	}))
	defer srv.Close()

	got, err := fetchURLScanFrom(context.Background(), srv.Client(), "example.com", srv.URL+"/?")
	if err != nil {
		t.Fatalf("failed: %v", err)
	}
	if len(got) != 1 || !strings.Contains(got[0], "a.example.com") {
		t.Errorf("only the one under the target domain should be kept, got %v", got)
	}
}

// A failure halfway through paging must hold on to what has already been obtained; the whole
// source must not go to zero.
func TestURLScanKeepsPartialOnMidwayFailure(t *testing.T) {
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		if n > 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Write([]byte(`{"results":[{"page":{"url":"https://a.example.com/x"},"sort":[1,"t"]}],"has_more":true}`))
	}))
	defer srv.Close()

	got, err := fetchURLScanFrom(context.Background(), srv.Client(), "example.com", srv.URL+"/?")
	if err != nil {
		t.Fatalf("a failure midway should not make the whole source report an error: %v", err)
	}
	if len(got) != 1 {
		t.Errorf("the 1 record from the first page should be held on to, got %d", len(got))
	}
}

// A failure on the very first page means this source amounts to nothing queried, so it must report
// an error rather than quietly returning empty.
//
// The consequence of quietly returning empty has cost us elsewhere: the caller takes it as "this
// site has no record", while the truth is "we did not connect".
func TestURLScanFirstPageFailureIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	if _, err := fetchURLScanFrom(context.Background(), srv.Client(), "example.com", srv.URL+"/?"); err == nil {
		t.Error("the first page failed, yet no error was reported")
	}
}
