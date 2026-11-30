package verify

import (
	"context"
	"time"

	"github.com/chromedp/chromedp"
)

// renderSettle is how long to wait for the front-end framework to finish its first render.
//
// Longer than for an ordinary visit: an SPA has to download the bundle first, run the framework
// initialisation, then send API requests to fetch data, and the parts that contain links, such as
// the navigation bar and the lists, tend to be the last to appear.
const renderSettle = 2500 * time.Millisecond

// extractLinksJS pulls every followable URL out of the DOM once rendering has finished.
//
// What it takes are the href and src attribute values of elements, which the browser has already
// resolved into absolute URLs, saving the trouble of assembling relative paths ourselves and
// avoiding getting the effect of the base tag wrong.
const extractLinksJS = `(function () {
  var out = [];
  function push(u) {
    if (u && out.length < 800 && out.indexOf(u) === -1) { out.push(u); }
  }
  function each(sel, fn) {
    try {
      var els = document.querySelectorAll(sel);
      for (var i = 0; i < els.length; i++) { try { fn(els[i]); } catch (e) {} }
    } catch (e) {}
  }
  each("a[href]", function (el) { push(el.href); });
  each("area[href]", function (el) { push(el.href); });
  each("iframe[src]", function (el) { push(el.src); });
  each("frame[src]", function (el) { push(el.src); });
  each("form[action]", function (el) {
    push(new URL(el.getAttribute("action"), location.href).href);
  });
  return out;
})()`

// RenderLinks renders one page and extracts the links from the rendered DOM.
//
// A modern front end turns the whole site into an empty shell: the HTML the server returns holds
// nothing but a mount point and a bundle reference, while the navigation, the lists and the detail
// page URLs are all generated only after the JS has run.
// On a site like this a crawler that only parses the raw HTML finds not a single link, so the whole
// scan stops at the home page and finally prints "no vulnerabilities found" -- when in fact it saw
// nothing at all.
func (b *Browser) RenderLinks(ctx context.Context, rawURL string) ([]string, error) {
	select {
	case b.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-b.sem }()

	tabCtx, cancelTab, err := b.newTab(ctx)
	if err != nil {
		return nil, err
	}
	defer cancelTab()

	timeout := b.cfg.Timeout + renderSettle
	if timeout < 25*time.Second {
		timeout = 25 * time.Second
	}
	runCtx, cancelRun := context.WithTimeout(tabCtx, timeout)
	defer cancelRun()

	var links []string
	tasks := b.authTasks(rawURL)
	tasks = append(tasks,
		chromedp.Navigate(rawURL),
		chromedp.Sleep(renderSettle),
		chromedp.Evaluate(extractLinksJS, &links),
	)
	if err := chromedp.Run(runCtx, tasks); err != nil {
		// A timeout may still have rendered part of it, use whatever there is
		return links, nil
	}
	return links, nil
}
