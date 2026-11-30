package passive

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// cdxStub impersonates the CDX API: it gives a different page count and different
// content per hostname.
//
// On the real API there is no way to construct, to order, the scenario of "this host has
// exactly 1 page, that host has 5000 pages", and that is exactly where the dividing line
// of the whole thing lies, so it must be testable.
func cdxStub(t *testing.T, pages map[string]int, fail map[string]bool) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		scope := q.Get("url")
		host := strings.TrimSuffix(scope, "/*")
		if fail[host] {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		n, ok := pages[host]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if q.Get("showNumPages") == "true" {
			fmt.Fprint(w, n)
			return
		}
		// three entries per page, with the page number in the URL so it can be checked
		p := q.Get("page")
		if p == "" {
			p = "0"
		}
		for i := 0; i < 3; i++ {
			fmt.Fprintf(w, "https://%s/p%s-%d\n", host, p, i)
		}
	}))
	t.Cleanup(srv.Close)
	cdxBaseOverride = srv.URL + "/cdx"
	t.Cleanup(func() { cdxBaseOverride = "" })
	return srv
}

// A small host must be fetched back in full, without a single entry missing -- that is
// the purpose of the whole change.
//
// Measured, sh.game / gf.game / isale.land all have only 1 page, while every reflected
// vulnerability this project has obtained came out of a host of this order.
func TestSmallHostIsFetchedCompletely(t *testing.T) {
	srv := cdxStub(t, map[string]int{"sh.game.example.com": 1, "admin.pay.example.com": 4}, nil)
	_ = srv

	res := FetchPerHost(context.Background(), http.DefaultClient,
		[]string{"sh.game.example.com", "admin.pay.example.com"})

	if len(res) != 2 {
		t.Fatalf("there should be 2 results, got %d", len(res))
	}
	for _, r := range res {
		if r.Err != nil {
			t.Errorf("%s failed: %v", r.Host, r.Err)
			continue
		}
		if !r.Complete {
			t.Errorf("%s has only %d pages, it should have been fetched back completely", r.Host, r.Pages)
		}
		if len(r.URLs) == 0 {
			t.Errorf("%s did not get a single URL", r.Host)
		}
	}
	// the four-page host must really have fetched all four pages
	for _, r := range res {
		if r.Host == "admin.pay.example.com" && len(r.URLs) != 4*3 {
			t.Errorf("four pages should fetch back 12 entries, got %d", len(r.URLs))
		}
	}
}

// A giant site is not sampled all over again here -- the domain-level query has already
// spent nearly the whole sampling quota on them.
// But "skipped because it is too big" must stay separable from "it was queried",
// otherwise the aggregate numbers are false.
func TestHugeHostIsLeftToDomainSampling(t *testing.T) {
	cdxStub(t, map[string]int{"blog.example.com": 5563}, nil)

	res := FetchPerHost(context.Background(), http.DefaultClient, []string{"blog.example.com"})
	if len(res) != 1 {
		t.Fatalf("there should be 1 result")
	}
	r := res[0]
	if r.Err != nil {
		t.Fatalf("it should not report an error: %v", r.Err)
	}
	if r.Complete {
		t.Error("five thousand-odd pages cannot possibly be fetched back completely, yet it was marked complete")
	}
	if len(r.URLs) != 0 {
		t.Errorf("a giant site should not fetch pages here, yet %d entries were fetched", len(r.URLs))
	}
	if r.Pages != 5563 {
		t.Errorf("the page count should be recorded truthfully, got %d", r.Pages)
	}

	_, st := Summarize(res)
	if st.TooBig != 1 || st.Complete != 0 {
		t.Errorf("the summary should record too big 1, got too big=%d complete=%d", st.TooBig, st.Complete)
	}
}

// One host failing must not drag the rest down. This kind of query is bound to have a part of it fail.
func TestOneHostFailureDoesNotAffectOthers(t *testing.T) {
	cdxStub(t,
		map[string]int{"a.example.com": 1, "b.example.com": 1, "c.example.com": 1},
		map[string]bool{"b.example.com": true})

	res := FetchPerHost(context.Background(), http.DefaultClient,
		[]string{"a.example.com", "b.example.com", "c.example.com"})

	urls, st := Summarize(res)
	if st.Failed != 1 {
		t.Errorf("there should be 1 failure, got %d", st.Failed)
	}
	if st.Complete != 2 {
		t.Errorf("the other 2 should be fetched back completely, got %d", st.Complete)
	}
	if len(urls) != 2*3 {
		t.Errorf("the two successful hosts should have 6 URLs in all, got %d", len(urls))
	}
}

// The host count must have a cap -- the archive services are someone else's free resource.
func TestHostCountIsCapped(t *testing.T) {
	pages := map[string]int{}
	var hosts []string
	for i := 0; i < perHostMaxHosts+40; i++ {
		h := fmt.Sprintf("h%d.example.com", i)
		pages[h] = 1
		hosts = append(hosts, h)
	}
	cdxStub(t, pages, nil)

	res := FetchPerHost(context.Background(), http.DefaultClient, hosts)
	if len(res) > perHostMaxHosts {
		t.Errorf("%d hosts were queried, over the cap %d", len(res), perHostMaxHosts)
	}
}

// The order of the summary must be stable. The completion order of concurrent queries
// differs every time, and without sorting, two scans of the same target would get seeds
// in a different order, so the result would no longer be reproducible.
func TestSummarizeOrderIsStable(t *testing.T) {
	cdxStub(t, map[string]int{
		"z.example.com": 1, "a.example.com": 1, "m.example.com": 1,
	}, nil)
	in := []string{"z.example.com", "a.example.com", "m.example.com"}

	first, _ := Summarize(FetchPerHost(context.Background(), http.DefaultClient, in))
	for i := 0; i < 3; i++ {
		got, _ := Summarize(FetchPerHost(context.Background(), http.DefaultClient, in))
		if len(got) != len(first) {
			t.Fatalf("the two runs fetched back a different number of entries: %d vs %d", len(first), len(got))
		}
		for j := range got {
			if got[j] != first[j] {
				t.Fatalf("entry %d does not match: %s vs %s", j, first[j], got[j])
			}
		}
	}
	// it really is sorted by hostname
	if !strings.Contains(first[0], "a.example.com") {
		t.Errorf("it should be sorted by hostname, yet the first entry is %s", first[0])
	}
}

// When the page count cannot be queried (the API misbehaves) it is recorded as a
// failure; it must not be taken as "this host has no archive".
func TestUnknownHostCountsAsFailure(t *testing.T) {
	cdxStub(t, map[string]int{"known.example.com": 1}, nil)

	res := FetchPerHost(context.Background(), http.DefaultClient,
		[]string{"known.example.com", "missing.example.com"})
	_, st := Summarize(res)
	if st.Failed != 1 {
		t.Errorf("a host that cannot be queried should be recorded as a failure, got %d failures", st.Failed)
	}
	if st.Complete != 1 {
		t.Errorf("the normal one should be recorded as complete, got %d", st.Complete)
	}
}
