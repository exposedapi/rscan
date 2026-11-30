package verify

import (
	"context"
	"fmt"
	"hash/fnv"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/storage"
	"github.com/chromedp/chromedp"
)

// Cookie synchronisation for the background context (parallel DOM).
//
// A background page load is opened in a separate browser context (bgcontext.go), whereas in the
// default flow DOM detection happens after the crawl and shares one profile directory with crawl
// rendering, so the page scripts read the cookies piled up during the crawl (consent banners,
// session ids...).
// The separate context starts out empty: a page that depends on these cookies is tested "cold" and
// reaches a different conclusion from the default flow.
// So before every background page load the default context's cookies are copied in, one way and
// incrementally:
//   - only the changes are copied (everything the first time, after that only the new ones / the
//     ones whose value changed); cookies the background context obtained from the server itself
//     are never overwritten with an old value;
//   - a sync happens at most once every cookieSyncEvery and copies at most cookieSyncMax of them,
//     both bounded;
//   - a copy failure (after the whole batch fails, only individual cookies still fail on the
//     one-by-one retry) must not let a page load succeed out of thin air:
//     if the whole fetch / write errors out this page load fails, and the caller treats it as "the
//     early stage failed" and records nothing in the ledger;
//   - at page-load time the cookie names visible to this URL in the background context are read
//     once more and reported to the caller through BGObserver --
//     the caller uses that in the final stage to judge "whether the cookie state at the time is
//     identical to the one now" (see scanner/domincr.go).
//
// What cannot be done: localStorage / sessionStorage / IndexedDB are stored per origin and there is
// no cheap way to copy them across contexts (one tab per origin would be needed), so they are not
// copied -- state that a script in a crawl-rendered page wrote into storage is invisible in the
// background context.
// The taints the hook seeds into storage are exactly what is meant to be isolated, see
// bgcontext.go. This is one of the known sources of coverage difference.

const (
	cookieSyncEvery = 750 * time.Millisecond
	cookieSyncMax   = 2000
	cookieNamesMax  = 128
	cookieCallTO    = 12 * time.Second
)

// BGObserver records the cookie names visible to this URL in the background context at the moment
// of the first page load in a batch of background page loads.
type BGObserver struct {
	mu    sync.Mutex
	names []string
	ok    bool
}

// NewBGObserver builds an observer.
func NewBGObserver() *BGObserver { return &BGObserver{} }

// Note records once (only the first call takes effect). The real browser calls it inside a
// background page load; the fake browser in the tests may call it too.
func (o *BGObserver) Note(names []string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.ok {
		return
	}
	o.names, o.ok = append([]string(nil), names...), true
}

// Cookies returns the recorded cookie names (ascending, deduplicated). ok false means no background
// page load ever reported (the state at the time is unknown).
func (o *BGObserver) Cookies() (names []string, ok bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.names, o.ok
}

// NoteBGCookies reports to the observer in ctx the cookie names a background page load holds (it
// does nothing when there is no observer).
// The real browser uses it internally; the fake browser in the tests also uses it to simulate the
// separate context.
func NoteBGCookies(ctx context.Context, names []string) {
	if o := bgObserverOf(ctx); o != nil {
		o.Note(names)
	}
}

type bgObsKey struct{}

// WithBGObserver returns a context carrying the observer; background page loads derived from it
// report their cookie names to the observer.
func WithBGObserver(ctx context.Context, o *BGObserver) context.Context {
	return context.WithValue(ctx, bgObsKey{}, o)
}

func bgObserverOf(ctx context.Context) *BGObserver {
	o, _ := ctx.Value(bgObsKey{}).(*BGObserver)
	return o
}

// cookieSync is one browser generation's synchronisation state (protected by gen.ckMu).
type cookieSync struct {
	last time.Time
	sent map[string]uint64 // key -> the digest of the version already copied
}

func cookieKey(c *network.Cookie) string { return c.Domain + "\x00" + c.Path + "\x00" + c.Name }

func cookieDigest(c *network.Cookie) uint64 {
	h := fnv.New64a()
	fmt.Fprintf(h, "%s\x00%v\x00%v\x00%v\x00%s", c.Value, c.Expires, c.Secure, c.HTTPOnly, c.SameSite)
	return h.Sum64()
}

// cookieParamFrom turns a cookie that was read into a writable parameter. A host-only cookie
// (Domain does not start with a dot) must be written with a URL so that it does not turn into a
// domain cookie.
func cookieParamFrom(c *network.Cookie) *network.CookieParam {
	p := &network.CookieParam{
		Name: c.Name, Value: c.Value, Path: c.Path,
		Secure: c.Secure, HTTPOnly: c.HTTPOnly, SameSite: c.SameSite, Priority: c.Priority,
	}
	if strings.HasPrefix(c.Domain, ".") {
		p.Domain = c.Domain
	} else {
		scheme := "http"
		if c.Secure {
			scheme = "https"
		}
		path := c.Path
		if path == "" {
			path = "/"
		}
		p.URL = scheme + "://" + c.Domain + path
	}
	if !c.Session && c.Expires > 0 {
		sec := int64(c.Expires)
		t := cdp.TimeSinceEpoch(time.Unix(sec, int64((c.Expires-float64(sec))*1e9)))
		p.Expires = &t
	}
	if c.PartitionKey != nil && !c.PartitionKeyOpaque {
		p.PartitionKey = c.PartitionKey
	}
	return p
}

// cookieApplies decides whether a cookie will be sent with this page URL / be visible to its
// scripts (SameSite is not considered).
func cookieApplies(c *network.Cookie, u *url.URL) bool {
	host := strings.ToLower(u.Hostname())
	d := strings.ToLower(c.Domain)
	if strings.HasPrefix(d, ".") {
		if host != d[1:] && !strings.HasSuffix(host, d) {
			return false
		}
	} else if host != d {
		return false
	}
	if c.Secure && u.Scheme != "https" {
		return false
	}
	p := c.Path
	if p == "" {
		p = "/"
	}
	rp := u.EscapedPath()
	if rp == "" {
		rp = "/"
	}
	if rp == p {
		return true
	}
	if !strings.HasPrefix(rp, p) {
		return false
	}
	return strings.HasSuffix(p, "/") || rp[len(p)] == '/'
}

// cookieNamesFor returns the cookie names valid for this page URL (ascending, deduplicated,
// capped).
func cookieNamesFor(cookies []*network.Cookie, pageURL string) []string {
	u, err := url.Parse(pageURL)
	if err != nil || u.Hostname() == "" {
		return nil
	}
	set := map[string]struct{}{}
	for _, c := range cookies {
		if cookieApplies(c, u) {
			set[c.Name] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	if len(out) > cookieNamesMax {
		out = out[:cookieNamesMax]
	}
	return out
}

func (g *gen) browserExec(ctx context.Context) (context.Context, context.CancelFunc, error) {
	c := chromedp.FromContext(g.baseCtx)
	if c == nil || c.Browser == nil {
		return nil, nil, fmt.Errorf("browser not ready")
	}
	cctx, cancel := context.WithTimeout(ctx, cookieCallTO)
	return cdp.WithExecutor(cctx, c.Browser), cancel, nil
}

// syncCookiesToBackground copies the cookies that are new / have changed in the default context
// into the background context (throttled), and returns the cookie names currently visible to this
// page URL in the background context. An error in the CDP call of any step is returned as an error.
func (g *gen) syncCookiesToBackground(ctx context.Context, bg cdp.BrowserContextID, pageURL string) ([]string, error) {
	g.ckMu.Lock()
	defer g.ckMu.Unlock()
	exec, cancel, err := g.browserExec(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()

	if g.ck.sent == nil || time.Since(g.ck.last) >= cookieSyncEvery {
		def, err := storage.GetCookies().Do(exec)
		if err != nil {
			return nil, fmt.Errorf("reading the default context cookies failed: %w", err)
		}
		if len(def) > cookieSyncMax {
			def = def[:cookieSyncMax]
		}
		next := make(map[string]uint64, len(def))
		var delta []*network.CookieParam
		for _, c := range def {
			k := cookieKey(c)
			d := cookieDigest(c)
			next[k] = d
			if old, ok := g.ck.sent[k]; !ok || old != d {
				delta = append(delta, cookieParamFrom(c))
			}
		}
		if len(delta) > 0 {
			if err := storage.SetCookies(delta).WithBrowserContextID(bg).Do(exec); err != nil {
				// The whole batch failed: retry one by one. An individual cookie that will not go in
				// (its format is not accepted) must not make the whole sync fail; it will not appear
				// among the background cookie names read back below, so the caller knows it was
				// missing at the time.
				for _, p := range delta {
					if err1 := storage.SetCookies([]*network.CookieParam{p}).WithBrowserContextID(bg).Do(exec); err1 != nil && ctx.Err() != nil {
						return nil, ctx.Err()
					}
				}
			}
		}
		g.ck.sent = next
		g.ck.last = time.Now()
	}
	cur, err := storage.GetCookies().WithBrowserContextID(bg).Do(exec)
	if err != nil {
		return nil, fmt.Errorf("reading the background context cookies failed: %w", err)
	}
	return cookieNamesFor(cur, pageURL), nil
}

// DefaultCookieNames returns the cookie names valid for this page URL in the default context (the
// one crawl rendering lives in).
// Parallel DOM's final stage uses it to judge "whether the cookies the background context got
// during early detection have gone stale".
func (b *Browser) DefaultCookieNames(ctx context.Context, pageURL string) ([]string, error) {
	g, release, err := b.pool.acquire()
	if err != nil {
		return nil, err
	}
	defer release()
	g.ckMu.Lock()
	defer g.ckMu.Unlock()
	if g.ckDef == nil || time.Since(g.ckDefAt) >= cookieSyncEvery {
		exec, cancel, err := g.browserExec(ctx)
		if err != nil {
			return nil, err
		}
		defer cancel()
		def, err := storage.GetCookies().Do(exec)
		if err != nil {
			return nil, fmt.Errorf("reading the default context cookies failed: %w", err)
		}
		if len(def) > cookieSyncMax {
			def = def[:cookieSyncMax]
		}
		g.ckDef, g.ckDefAt = def, time.Now()
	}
	return cookieNamesFor(g.ckDef, pageURL), nil
}
