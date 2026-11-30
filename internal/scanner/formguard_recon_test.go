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

// TestReconNeverPostsDestructiveFormDefaults guards this: the recon stage must not send out a form whose "default value says delete".
//
// The ban on destructive endpoints originally looked only at the action's URL. The Rails/Laravel
// delete button is <form method=post action=/posts/5> + _method=delete + a valid CSRF token, and a bulk operation with the hidden field action=remove_all is the same,
// with not a single dangerous word in the URL. Under a logged-in scan (--cookie), recon POSTs them out together with the default values of the remaining fields.
// Before the change: 3 of the 6 POSTs were destructive (/posts/5 with _method=delete, /admin/items with action=remove_all twice);
// the normal comment form on the same page must still be probed.
func TestReconNeverPostsDestructiveFormDefaults(t *testing.T) {
	const index = `<html><body>
<form method="post" action="/posts/5">
  <input type="hidden" name="_method" value="delete">
  <input type="hidden" name="authenticity_token" value="tok123">
  <input name="reason" value="x">
  <input type="submit" value="Destroy">
</form>
<form method="post" action="/admin/items">
  <input type="hidden" name="action" value="remove_all">
  <input name="confirm" value="yes">
  <input name="note" value="n">
</form>
<form method="post" action="/comment">
  <input name="body" value="hello">
  <input name="author" value="me">
  <input type="submit" value="Post">
</form>
<form method="post" action="/session"><button>Sign out</button></form>
</body></html>`

	var (
		mu    sync.Mutex
		posts []string // method + path + body
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			fmt.Fprint(w, index)
			return
		}
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			mu.Lock()
			posts = append(posts, r.URL.Path+" "+r.PostForm.Encode())
			mu.Unlock()
			// reflect body / reason back, so the comment form's probe has something to read
			fmt.Fprintf(w, "<html><body><p>%s</p></body></html>", r.PostForm.Get("body")+r.PostForm.Get("reason")+r.PostForm.Get("note"))
			return
		}
		fmt.Fprint(w, "<html><body>ok</body></html>")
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
	comment := 0
	for _, p := range posts {
		path, body, _ := strings.Cut(p, " ")
		vals, _ := url.ParseQuery(body)
		if strings.EqualFold(vals.Get("_method"), "delete") || vals.Get("action") == "remove_all" ||
			path == "/session" {
			t.Errorf("the recon stage sent a request for a destructive form: POST %s", p)
		}
		if path == "/comment" {
			comment++
		}
	}
	if comment == 0 {
		t.Errorf("the normal comment form must still be probed, got POST records: %v", posts)
	}
}
