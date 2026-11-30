package verify

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
)

// NetRequest is one request actually sent while the page was running.
type NetRequest struct {
	Method string
	URL    string
	Type   string // resource type: XHR, Fetch, Document and so on
}

// PageCapture is the result of one render with network capture.
type PageCapture struct {
	Links    []string
	Requests []NetRequest
	Blocked  bool
	Title    string
}

// CaptureNetwork renders the page and records every network request sent in the meantime.
//
// This is the key step towards "real crawler capability", and it is a different thing from guessing
// parameters.
// A front-end application's API URLs and parameter names are written into the bundled build output,
// and digging them out of several MB of minified code with a regex is neither complete nor accurate.
// Once the page starts running, though, it sends the real APIs out itself, along with the real
// parameters, exactly as they are -- just listen, no guessing needed.
//
// What comes back are solid endpoints: the method, the full URL, the query parameters, all of them
// produced by the application itself.
func (b *Browser) CaptureNetwork(ctx context.Context, rawURL string) (PageCapture, error) {
	var out PageCapture

	select {
	case b.sem <- struct{}{}:
	case <-ctx.Done():
		return out, ctx.Err()
	}
	defer func() { <-b.sem }()

	tabCtx, cancelTab, err := b.newTab(ctx)
	if err != nil {
		return out, err
	}
	defer cancelTab()

	var mu sync.Mutex
	seen := map[string]bool{}
	chromedp.ListenTarget(tabCtx, func(ev any) {
		e, ok := ev.(*network.EventRequestWillBeSent)
		if !ok {
			return
		}
		u := e.Request.URL
		if u == "" || strings.HasPrefix(u, "data:") || strings.HasPrefix(u, "blob:") {
			return
		}
		key := e.Request.Method + " " + u
		mu.Lock()
		defer mu.Unlock()
		if seen[key] || len(out.Requests) >= 400 {
			return
		}
		seen[key] = true
		out.Requests = append(out.Requests, NetRequest{
			Method: e.Request.Method,
			URL:    u,
			Type:   e.Type.String(),
		})
	})

	timeout := b.cfg.Timeout + renderSettle
	if timeout < 30*time.Second {
		timeout = 30 * time.Second
	}
	runCtx, cancelRun := context.WithTimeout(tabCtx, timeout)
	defer cancelRun()

	tasks := b.authTasks(rawURL)
	tasks = append(tasks,
		network.Enable(),
		chromedp.Navigate(rawURL),
		chromedp.Sleep(renderSettle),
		chromedp.Evaluate(extractLinksJS, &out.Links),
		chromedp.Title(&out.Title),
	)
	if err := chromedp.Run(runCtx, tasks); err != nil {
		// A timeout may still have captured part of it, use whatever there is
		mu.Lock()
		defer mu.Unlock()
		return out, nil
	}
	mu.Lock()
	defer mu.Unlock()
	return out, nil
}
