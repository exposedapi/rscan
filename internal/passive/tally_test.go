package passive

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

// fakeSource is a source that can succeed or fail on demand.
type fakeSource struct {
	name string
	urls []string
	err  error
}

func (f fakeSource) Name() string { return f.name }

func (f fakeSource) Fetch(context.Context, *http.Client, string) ([]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.urls, nil
}

func collectWith(t *testing.T, urlSrc []Source, subSrc []Source) Result {
	t.Helper()
	c := New()
	c.URLSources = urlSrc
	c.SubSources = subSrc
	return c.Collect(context.Background(), Query{
		URLScope: "example.com", Domain: "example.com",
		Subdomains: len(subSrc) > 0,
	})
}

// When every URL source fails, it must be possible to tell that apart from "it was queried, but it
// is empty".
//
// This line was only drawn at a price: when the two cannot be told apart, the caller says of a
// scan in which all four sources were wiped out that "this domain left no footprint in the major
// archives" -- the user judges from that that this asset has nothing to mine and stops right
// there, while the truth is only that the local machine could not connect to the archive services.
func TestAllURLSourcesFailedIsNotEmptyArchive(t *testing.T) {
	boom := errors.New("connection reset by peer")
	res := collectWith(t, []Source{
		fakeSource{name: "A", err: boom},
		fakeSource{name: "B", err: boom},
	}, nil)

	if len(res.URLs) != 0 {
		t.Fatalf("everything failed, yet %d URLs were obtained", len(res.URLs))
	}
	if !res.URL.AllFailed() {
		t.Errorf("both sources failed, AllFailed should be true (Tried=%d Failed=%d)",
			res.URL.Tried, res.URL.Failed)
	}
	if res.URL.Degraded() {
		t.Error("a total failure should not count as degraded at the same time, the two messages are completely different")
	}
	if got := len(res.URL.Reasons()); got != 2 {
		t.Errorf("there should be 2 failure reasons, got %d", got)
	}
	for _, r := range res.URL.Reasons() {
		if !strings.Contains(r, "connection reset by peer") {
			t.Errorf("the reason does not carry the real error: %s", r)
		}
	}
}

// Only when the sources really did query successfully and simply have no data does the sentence
// "no footprint in the archives" get its turn.
func TestSourcesSucceedButEmptyIsNotAFailure(t *testing.T) {
	res := collectWith(t, []Source{
		fakeSource{name: "A"},
		fakeSource{name: "B"},
	}, nil)

	if res.URL.AllFailed() {
		t.Error("the sources all succeeded, a total wipeout should not be reported")
	}
	if res.URL.Degraded() {
		t.Error("the sources all succeeded, degraded should not be reported")
	}
	if len(res.URLs) != 0 {
		t.Errorf("there was no data to begin with, yet %d were obtained", len(res.URLs))
	}
}

// Some of the sources falling behind = discounted coverage. The data is still there, but it has to
// be said out loud.
func TestPartialFailureIsReportedAsDegraded(t *testing.T) {
	res := collectWith(t, []Source{
		fakeSource{name: "good", urls: []string{"https://example.com/a"}},
		fakeSource{name: "bad", err: errors.New("status code 503")},
	}, nil)

	if res.URL.AllFailed() {
		t.Error("there are still sources alive, a total wipeout should not be reported")
	}
	if !res.URL.Degraded() {
		t.Errorf("one source falling behind should report degraded (Tried=%d Failed=%d)", res.URL.Tried, res.URL.Failed)
	}
	if len(res.URLs) != 1 {
		t.Errorf("the one record from the source that is alive should stay, got %d", len(res.URLs))
	}
}

// Subdomain sources are tallied separately, not mixed in with the URL sources.
//
// Mixed together, URL sources all fine and subdomain sources all down would be counted as
// "partially degraded", and then the fact that "not a single subdomain was found" would be papered
// over by one offhand remark.
func TestURLAndSubTalliesAreSeparate(t *testing.T) {
	res := collectWith(t,
		[]Source{fakeSource{name: "URL source", urls: []string{"https://example.com/a"}}},
		[]Source{fakeSource{name: "subdomain source", err: errors.New("status code 502")}},
	)

	if res.URL.Failed != 0 {
		t.Errorf("the URL source did not fail, yet Failed is %d", res.URL.Failed)
	}
	if !res.Sub.AllFailed() {
		t.Errorf("the subdomain sources are all down, Sub.AllFailed should be true (Tried=%d Failed=%d)",
			res.Sub.Tried, res.Sub.Failed)
	}
}

// With subdomain querying switched off, Sub means "not queried", not "the query failed".
func TestNotQueryingSubdomainsIsNotFailure(t *testing.T) {
	res := collectWith(t, []Source{fakeSource{name: "URL source"}}, nil)
	if res.Sub.AllFailed() || res.Sub.Degraded() {
		t.Errorf("subdomains were never queried at all, a failure should not be reported (Tried=%d Failed=%d)",
			res.Sub.Tried, res.Sub.Failed)
	}
}
