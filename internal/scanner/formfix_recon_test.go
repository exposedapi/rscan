package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/httpx"
)

// reconRequests starts a local site (only "/" returns index, every other path reflects parameters such as body / note / q),
// crawls and reconnoitres it once, and returns every request the server received ("method path body-or-query-string").
func reconRequests(t *testing.T, index string) []string {
	t.Helper()
	var (
		mu   sync.Mutex
		reqs []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			fmt.Fprint(w, index)
			return
		}
		_ = r.ParseForm()
		mu.Lock()
		reqs = append(reqs, r.Method+" "+r.URL.Path+" "+r.Form.Encode())
		mu.Unlock()
		fmt.Fprintf(w, "<html><body><p>%s</p></body></html>", r.Form.Get("note")+r.Form.Get("q"))
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.RateLimit = 0
	cfg.Concurrency = 4
	cfg.MaxDepth = 2
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cli := httpx.New(cfg)
	cw := crawler.New(cfg, cli)
	if err := cw.Run(ctx); err != nil {
		t.Fatalf("crawl failed: %v", err)
	}
	New(cfg, cli, nil).ScanRecon(ctx, cw.Points())

	mu.Lock()
	defer mu.Unlock()
	return append([]string(nil), reqs...)
}

// Reproduction (reviewer, select placeholder option): a bulk_action select whose action field name is not in the verb-field table, with the placeholder option value="" followed by delete.
// Before the change (H1 skipped the placeholder option): recon POSTed bulk_action=delete. Now the default value is identical to before the change ("Choose an action"), and delete is never sent.
// The radio group [delete, keep] on the same page has nothing selected: the default is identical to before the change here too (take the last one, keep), and is not flipped to delete.
func TestReconNeverPostsDestructiveSelectOrRadioDefaults(t *testing.T) {
	const index = `<html><body>
<form method="post" action="/bulk">
  <select name="bulk_action"><option value="">Choose an action</option><option value="delete">Delete</option><option value="archive">Archive</option></select>
  <input name="note" value="n">
  <input type="submit" value="Apply">
</form>
<form method="post" action="/pick">
  <input type="radio" name="choice" value="delete"><input type="radio" name="choice" value="keep">
  <input name="note" value="n2">
  <input type="submit" value="Go">
</form>
</body></html>`
	reqs := reconRequests(t, index)
	// the field being probed is swapped for the probe value, so it only carries its default value in the requests where "the other field is being probed": the default value must be seen sent verbatim at least once
	bulk, pick := 0, 0
	for _, r := range reqs {
		parts := strings.SplitN(r, " ", 3)
		vals, _ := url.ParseQuery(parts[2])
		for k, vs := range vals {
			for _, v := range vs {
				if strings.EqualFold(v, "delete") {
					t.Errorf("the recon stage sent a destructive default value: %s (field %s)", r, k)
				}
			}
		}
		switch parts[1] {
		case "/bulk":
			if vals.Get("bulk_action") == "Choose an action" {
				bulk++ // identical to before the change (the placeholder option's text)
			}
		case "/pick":
			if vals.Get("choice") == "keep" {
				pick++ // identical to before the change (nothing selected, take the last one)
			}
		}
	}
	if bulk == 0 || pick == 0 {
		t.Errorf("the default values should be identical to before the change (%d requests with bulk_action=Choose an action, %d requests with choice=keep), got requests %v", bulk, pick, reqs)
	}
}

// Reproduction (reviewer, index mismatch): the Delete form in a table plus a fostered-out <ul><form>, so lexical order and DOM order swap places.
// Before the change: the benign /search was taken for a delete form and dropped, while the delete form /posts/5/x instead gained extra fields and was probed with POST (a real deletion carrying a valid token).
// Now not a single POST goes to /posts/5/x, and /search is probed as before.
func TestReconSwappedFormsNeverPostsDeleteEndpoint(t *testing.T) {
	const index = `<html><body><table><form action="/posts/5/x" method="post"><input type="hidden" name="authenticity_token" value="tok"><button type="submit">Delete</button></form><input name="hdr"><ul><form action="/search" method="get"><input name="q"><button>Search</button></form></ul></table></body></html>`
	reqs := reconRequests(t, index)
	search := 0
	for _, r := range reqs {
		if strings.HasPrefix(r, "POST /posts/5/x") {
			t.Errorf("the Delete form should not be probed with POST: %s", r)
		}
		if strings.HasPrefix(r, "GET /search") {
			search++
		}
	}
	if search == 0 {
		t.Errorf("the benign /search must still be probed, got requests %v", reqs)
	}
}
