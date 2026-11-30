package verify

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/target"
	"github.com/chromedp/chromedp"
)

// errNoBackgroundContext means the browser context dedicated to background page loads could not be
// obtained.
var errNoBackgroundContext = errors.New("could not create a separate browser context")

// ErrNoBackgroundContext is the exported alias of errNoBackgroundContext, which callers test with
// errors.Is (the fake browser in the tests also uses it to simulate this class of failure).
var ErrNoBackgroundContext = errNoBackgroundContext

// IsNoBackgroundContext lets the caller (parallel DOM) recognise this class of failure and disable
// early detection as a whole.
func IsNoBackgroundContext(err error) bool { return errors.Is(err, errNoBackgroundContext) }

// The separate browser context.
//
// Why it is needed: the browser hook (hook.go) seeds things into the profile directory the page
// lives in --
// redirect, returnUrl, next, lang, user, data, msg, theme, q in localStorage / sessionStorage,
// plus the cookies lang, theme, ref, msg. In the default flow DOM detection happens after the
// crawl, so what was seeded never touches the crawl; under parallel DOM the two run at the same
// time, crawl rendering reads these taints, and both the page behaviour and the links may be led
// astray.
// So the tab for a background page load is opened in another browser context: the same browser
// process (no extra process, no extra user directory), but cookies and storage fully isolated.
//
// Only one is created per browser generation and every background page load shares it (state is
// shared between DOM page loads the same way as in the default flow); it is destroyed when
// parallel DOM ends (Browser.ReleaseBackgroundContext).

const bgContextTimeout = 15 * time.Second

// backgroundContextID returns this browser generation's background context id, creating it on the
// first call. A creation failure is remembered and not retried over and over (the caller uses that
// to disable early detection as a whole).
func (g *gen) backgroundContextID() (cdp.BrowserContextID, error) {
	g.bgMu.Lock()
	defer g.bgMu.Unlock()
	if g.bgClosed {
		return "", errNoBackgroundContext
	}
	if g.bgErr != nil {
		return "", g.bgErr
	}
	if g.bgID != "" {
		return g.bgID, nil
	}
	c := chromedp.FromContext(g.baseCtx)
	if c == nil || c.Browser == nil {
		g.bgErr = fmt.Errorf("%w: browser not ready", errNoBackgroundContext)
		return "", g.bgErr
	}
	ctx, cancel := context.WithTimeout(g.baseCtx, bgContextTimeout)
	defer cancel()
	exec := cdp.WithExecutor(ctx, c.Browser)
	id, err := target.CreateBrowserContext().Do(exec)
	if err != nil {
		g.bgErr = fmt.Errorf("%w: %v", errNoBackgroundContext, err)
		return "", g.bgErr
	}
	// A freshly created context has no window in it yet, and opening a tab straight inside it
	// reports "no browser is open" (measured on both Edge and recent headless Chrome). So open a
	// blank window first as the "anchor", and every later tab is opened inside its window; it is
	// destroyed along with the context.
	if _, err := target.CreateTarget("about:blank").WithBrowserContextID(id).WithNewWindow(true).Do(exec); err != nil {
		_ = target.DisposeBrowserContext(id).Do(exec)
		g.bgErr = fmt.Errorf("%w: opening the anchor window failed: %v", errNoBackgroundContext, err)
		return "", g.bgErr
	}
	g.bgID = id
	return id, nil
}

// releaseBackgroundContext destroys this generation's background context (any tab left in it is
// closed with it), and no new one may be created afterwards.
func (g *gen) releaseBackgroundContext() {
	g.bgMu.Lock()
	id := g.bgID
	g.bgID = ""
	g.bgClosed = true
	g.bgMu.Unlock()
	if id == "" {
		return
	}
	c := chromedp.FromContext(g.baseCtx)
	if c == nil || c.Browser == nil {
		return
	}
	ctx, cancel := context.WithTimeout(g.baseCtx, 5*time.Second)
	defer cancel()
	// A failure does no harm: the context is destroyed when the browser exits.
	_ = target.DisposeBrowserContext(id).Do(cdp.WithExecutor(ctx, c.Browser))
}

// hasBackgroundContext reports whether this generation currently holds a background context (for
// tests).
func (g *gen) hasBackgroundContext() bool {
	g.bgMu.Lock()
	defer g.bgMu.Unlock()
	return g.bgID != ""
}

// ReleaseBackgroundContext destroys the background context of every generation. Called when
// parallel DOM ends; a background page load arriving after that fails
// (errNoBackgroundContext) -- by then there should be no background page load left.
func (b *Browser) ReleaseBackgroundContext() {
	for _, g := range b.pool.allGens() {
		g.releaseBackgroundContext()
	}
}
