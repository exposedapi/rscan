// Package verify confirms with a headless browser whether a payload really executes.
//
// A payload appearing in the response body counts only as a clue, not as a vulnerability: the
// front-end framework may escape it a second time, CSP may block execution, and the payload may
// also land in a position that is never actually rendered.
// The evidence that really makes a record stand up is that the script in the browser did run.
package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
)

// Hit is one event captured in the browser.
type Hit struct {
	Kind  string `json:"kind"`  // the likes of exec:alert or sink:innerHTML
	Value string `json:"value"` // the actual content that came in
}

// IsExec means this is a script execution, not merely a data flow reaching a dangerous position.
func (h Hit) IsExec() bool { return strings.HasPrefix(h.Kind, "exec:") }

// SinkName returns the sink name; for a non-sink event it returns an empty string.
func (h Hit) SinkName() string {
	if strings.HasPrefix(h.Kind, "sink:") {
		return strings.TrimPrefix(h.Kind, "sink:")
	}
	return ""
}

// Browser is one controlled headless browser instance.
//
// From the outside it is a single browser; inside, the processes are managed by "generation" (see
// browsergen.go): one that has run too long is replaced by a new one, which puts a ceiling on disk
// cache and memory instead of letting them grow with the scan duration.
type Browser struct {
	cfg  *config.Config
	pool *genPool
	sem  chan struct{} // cap on the number of tabs open at once

	// lanes limits how many tabs page loads carrying the background mark (parallel DOM) occupy at
	// once; unlimited by default, see background.go.
	lanes laneGate
	// prio manages the browser's scheduling priority during parallel DOM's overlap, see lowprio_*.go.
	prio prioCtl

	// Log receives process information such as browser recycling; when nil nothing is printed.
	Log func(format string, args ...any)

	mu     sync.Mutex
	closed bool
}

// Browser cache caps.
//
// Chrome's default disk cache is dynamically sized; measured, a single scan can grow it by 0.2 GB
// in an hour. 256 MB is about the same as the measured common usage (after two hours
// Default\Cache is about 227 MB), so a scan of normal size behaves no differently, it is only on a
// long run that it no longer grows without bound.
const (
	browserDiskCacheBytes  = 256 << 20
	browserMediaCacheBytes = 64 << 20
)

// extraBrowserFlags are the parameters given to the browser on top of chromedp's default options.
// It is a function of its own so that a test can pin it down: only with the user directory inside a
// directory we created ourselves can its size be measured.
func extraBrowserFlags(userDataDir string) map[string]any {
	return map[string]any{
		"user-data-dir":    userDataDir,
		"disk-cache-size":  strconv.Itoa(browserDiskCacheBytes),
		"media-cache-size": strconv.Itoa(browserMediaCacheBytes),
	}
}

// startGen starts one browser generation.
func startGen(ctx context.Context, cfg *config.Config) (*gen, error) {
	// The temporary user directory is created by us, keeping chromedp's prefix in the name, so that
	// the sweep logic (sweep.go) treats old and new directories alike.
	dir, err := os.MkdirTemp("", profilePrefix)
	if err != nil {
		return nil, fmt.Errorf("headless browser startup failed: %w", err)
	}

	opts := append([]chromedp.ExecAllocatorOption{},
		chromedp.NoFirstRun,
		chromedp.NoDefaultBrowserCheck,
		chromedp.Headless,
		chromedp.DisableGPU,
		chromedp.NoSandbox,
		// scan targets are mostly test environments on an internal network with a self-signed certificate
		chromedp.Flag("ignore-certificate-errors", true),
		chromedp.Flag("disable-background-networking", true),
		chromedp.Flag("disable-sync", true),
		chromedp.Flag("disable-translate", true),
		chromedp.Flag("disable-extensions", true),
		chromedp.Flag("mute-audio", true),
		chromedp.Flag("hide-scrollbars", true),
		// forbid real dialogs from popping up, the hook script has already taken over these calls
		chromedp.Flag("disable-popup-blocking", false),
	)
	for name, value := range extraBrowserFlags(dir) {
		opts = append(opts, chromedp.Flag(name, value))
	}
	if cfg.BrowserPath != "" {
		opts = append(opts, chromedp.ExecPath(cfg.BrowserPath))
	}
	if cfg.UserAgent != "" {
		opts = append(opts, chromedp.UserAgent(cfg.UserAgent))
	}

	allocCtx, allocCancel := chromedp.NewExecAllocator(ctx, opts...)
	baseCtx, baseCancel := chromedp.NewContext(allocCtx)

	// Run one no-op first to confirm the browser really starts.
	// A failure must be reported immediately, otherwise every verification request afterwards times
	// out and the whole scan round is dragged down.
	//
	// baseCtx must be used directly here, with no WithTimeout wrapped around it. chromedp binds the
	// browser process's lifetime to "the context used by the first Run", and if what is passed in is
	// a short-lived timeout context, the browser process is killed the moment the probe ends and
	// every later verification gets context canceled. The timeout is controlled from the outside with
	// a select instead.
	startErr := make(chan error, 1)
	go func() { startErr <- chromedp.Run(baseCtx) }()

	select {
	case err = <-startErr:
	case <-time.After(45 * time.Second):
		err = errors.New("startup timeout")
	case <-ctx.Done():
		err = ctx.Err()
	}
	if err != nil {
		baseCancel()
		allocCancel()
		// delete synchronously (about 2 seconds at most): this path must guarantee nothing is left
		// behind after it returns
		removeDirRetry(dir)
		return nil, fmt.Errorf("headless browser startup failed: %w", err)
	}

	pid := 0
	if c := chromedp.FromContext(baseCtx); c != nil && c.Browser != nil {
		if p := c.Browser.Process(); p != nil {
			pid = p.Pid
		}
	}
	if pid > 0 {
		// Make the browser process tree die together with this process. A failure only means this
		// layer of backstop is missing, and does not affect the scan.
		_ = bindToKillJob(pid)
	}

	g := &gen{baseCtx: baseCtx, born: time.Now(), dir: dir, pid: pid}
	g.kill = func() {
		baseCancel()
		allocCancel()
	}
	g.cleanup = func() {
		// Deleting the user directory before the process exits does not work, the files are still held
		// open (Windows). When g.kill cancelled the context chromedp already waited for the main
		// process to exit, so this is only a backstop wait for the child processes to finish up, and
		// there is no need to wait long.
		waitProcessExit(pid, 2*time.Second)
		removeDirRetry(dir)
	}
	return g, nil
}

// NewBrowser starts the headless browser. The caller is responsible for Close.
func NewBrowser(ctx context.Context, cfg *config.Config) (*Browser, error) {
	// First clear away the temporary user directories left behind by scans that were forcibly ended
	// before (only those no browser is holding).
	// Done in the background: when a lot has piled up one round takes a dozen-odd seconds, and it
	// must not hold up the scan's startup. A freshly created directory has a two-minute protection
	// window, so it will not fight with the browser started below.
	go SweepStaleProfiles()

	first, err := startGen(ctx, cfg)
	if err != nil {
		return nil, err
	}

	pool := cfg.BrowserPool
	if pool < 1 {
		pool = 1
	}
	b := &Browser{
		cfg: cfg,
		sem: make(chan struct{}, pool),
	}
	b.pool = newGenPool(ctx, first, func(c context.Context) (*gen, error) { return startGen(c, cfg) })
	b.pool.sizeOf = func(g *gen) int64 { return dirSize(g.dir) }
	b.pool.onNewGen = func(g *gen) { b.prio.onNewGen(g.pid) }
	b.pool.logf = func(format string, args ...any) {
		if b.Log != nil {
			b.Log(format, args...)
		}
	}
	return b, nil
}

// Close closes the browser.
func (b *Browser) Close() {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	b.mu.Unlock()
	b.pool.close()
	b.prio.close()
}

// settleDelay is how long to wait after the page loads for asynchronous scripts to run.
//
// Too short misses payloads triggered inside setTimeout, and data flows such as postMessage that
// have to wait for the listener to be installed before being delivered; too long drags the whole
// scan round down.
const settleDelay = 900 * time.Millisecond

// pageState is the state snapshot read back from the page in one go.
type pageState struct {
	Hits  []Hit  `json:"hits"`
	Title string `json:"title"`
	Len   int    `json:"len"`
	Body  string `json:"body"`
	URL   string `json:"url"`
	// Framework is the front-end template framework that was detected; empty means none.
	Framework string `json:"framework"`
	// Eval is the template evaluation result that appeared in the page, used to judge client-side template injection.
	Eval bool `json:"eval"`
	// Polluted means our mark appeared on Object.prototype.
	//
	// Prototype-chain pollution is not XSS in itself, it is a primitive: once something can be
	// written onto Object.prototype, any later code that reads an optional parameter may be led
	// astray -- a library's option merging, a template engine's default values and the concatenation
	// of a script src all belong to this class.
	// Bounty platforms grade this one separately, so it is worth reporting on its own.
	Polluted bool `json:"polluted"`
	// PollutedBy is the address of the script that actually wrote to Object.prototype.
	//
	// Reporting only "it was polluted" is of limited value, the user still has to go and find the
	// pollution point in a megabyte of bundled output themselves. The hook installs a setter on the
	// mark name and records the call stack on write, and what is taken here is the first frame in the
	// stack that belongs to the page itself. Measured on post.ch it points straight at
	// www.post.ch/api/headerjs -- one shared script, the same root cause for three hundred-odd pages.
	PollutedBy string `json:"pollutedBy"`
	// Libs are the front-end libraries the page actually loaded, with their versions.
	//
	// The version must be taken at runtime, not read off the script file name alone. The file name
	// can be jquery.min.js or vendor.bundle.js, and may not even match the actual version; whereas a
	// property like jQuery.fn.jquery is written by the library itself and is always right.
	Libs []LibVersion `json:"libs"`
}

// LibVersion is the name and version of one front-end library on the page.
type LibVersion struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// pageStateJS fetches back both the captured events and the page's own state.
// Merged into one evaluation instead of three, which saves two round trips.
const pageStateJS = `(function () {
  var b = document.body;
  var fw = "";
  try {
    // A client-side template framework evaluates {{...}} as an expression.
    // Only once the framework is recognised is there any point in testing template injection --
    // on a page with no framework, {{7*7}} is just seven characters.
    if (window.angular) { fw = "AngularJS"; }
    else if (window.Vue || document.querySelector("[v-cloak],[v-if],[v-for],[data-v-app]")) { fw = "Vue"; }
    else if (document.querySelector("[ng-app],[ng-controller],[ng-bind],[data-ng-app]")) { fw = "AngularJS"; }
    else if (window.Alpine || document.querySelector("[x-data]")) { fw = "Alpine"; }
  } catch (e) {}

  // The versions of the front-end libraries.
  //
  // Recognising "jQuery is used" is of no use, recognising "3.2.1 is used" is --
  // every known exploitable construct is tied to a specific version range. These properties are
  // written by the library itself, which is far more reliable than guessing from the script file
  // name: the file name can be called vendor.bundle.js, and it can also fail to match the actual
  // version.
  // Whether the prototype chain has been polluted.
  //
  // What is read is an ordinary empty object: the property is not on it, so if it can be read it
  // can only have been inherited from Object.prototype, and that is the evidence that the pollution
  // holds.
  var polluted = false;
  try { polluted = ({})["__rscanPP__"] !== undefined; } catch (e) {}

  // Pick the pollution source out of the call stack.
  //
  // The top few frames are the hook's own setter and must be skipped; the first frame below them
  // with an http address is the page's code. Measured on post.ch this step locates
  // www.post.ch/api/headerjs, a shared header script, straight away -- one library, three
  // hundred-odd pages; reporting the root cause and reporting only "it was polluted" are two
  // different things.
  var pollutedBy = "";
  try {
    var frames = String(window.__rscanPPStack || "").split(String.fromCharCode(10));
    for (var fi = 0; fi < frames.length; fi++) {
      var fr = frames[fi];
      if (fr.indexOf("http") < 0) { continue; }
      if (fr.indexOf("<anonymous>") >= 0) { continue; }
      var m = fr.match(/(https?:[^ )]+)/);
      if (m) { pollutedBy = m[1]; break; }
    }
  } catch (e) {}

  var libs = [];
  function lib(n, v) { try { if (v) { libs.push({ name: n, version: String(v) }); } } catch (e) {} }
  try {
    var jq = window.jQuery || window.$;
    if (jq && jq.fn && jq.fn.jquery) { lib("jQuery", jq.fn.jquery); }
    if (window.angular && window.angular.version) { lib("AngularJS", window.angular.version.full); }
    if (window.Vue && window.Vue.version) { lib("Vue", window.Vue.version); }
    if (window.React && window.React.version) { lib("React", window.React.version); }
    if (window.DOMPurify && window.DOMPurify.version) { lib("DOMPurify", window.DOMPurify.version); }
    if (window._ && window._.VERSION) { lib("Underscore", window._.VERSION); }
    if (window.Handlebars && window.Handlebars.VERSION) { lib("Handlebars", window.Handlebars.VERSION); }
  } catch (e) {}
  var html = b ? b.innerHTML : "";
  return {
    hits: window.__rscanHits || [],
    title: document.title || "",
    len: html.length,
    body: html.slice(0, 1500),
    url: location.href,
    framework: fw,
    libs: libs,
    polluted: polluted,
    pollutedBy: pollutedBy,
    eval: html.indexOf("__RSCAN_EVAL_1764__") !== -1
  };
})()`

// visit performs the given navigation action in a new tab and returns the page state and the
// captured events.
func (b *Browser) visit(ctx context.Context, taint, targetURL string, src SourceTaints, nav chromedp.Tasks) (VisitResult, error) {
	var out VisitResult

	// A background page load (parallel DOM) passes the lane gate before grabbing a tab: the lanes
	// limit how large a share they may take at most, which secures crawl rendering's share.
	// Page loads without the mark do not come through here.
	if isBackground(ctx) {
		releaseLane, err := b.lanes.acquire(ctx)
		if err != nil {
			return out, err
		}
		defer releaseLane()
	}

	select {
	case b.sem <- struct{}{}:
	case <-ctx.Done():
		return out, ctx.Err()
	}
	defer func() { <-b.sem }()

	// Really create the tab first. ListenTarget requires that a target is already attached to the
	// context; calling it before that panics outright.
	tabCtx, cancelTab, err := b.newTabFor(ctx, targetURL)
	if err != nil {
		return out, err
	}
	defer cancelTab()

	// The dialog backstop. Normally the hook script has already taken over alert, but the page may
	// pop a dialog some other way; without handling it the tab blocks until the timeout.
	// The callback must start another goroutine: running Run synchronously inside the listener
	// deadlocks.
	// A native dialog must be both dismissed and recorded.
	//
	// The hook script only takes over the current document's alert. If the payload executes inside a
	// subframe (srcdoc and dynamic iframes both reach this point), what is called is that frame's own
	// alert, which the parent page's hook cannot catch at all. Dialog events, on the other hand, are
	// browser-level and frame-agnostic, and only using them as the backstop can confirm cross-frame
	// execution.
	var dialogMu sync.Mutex
	var dialogMsgs []string
	chromedp.ListenTarget(tabCtx, func(ev any) {
		e, ok := ev.(*page.EventJavascriptDialogOpening)
		if !ok {
			return
		}
		dialogMu.Lock()
		if len(dialogMsgs) < 32 {
			dialogMsgs = append(dialogMsgs, e.Message)
		}
		dialogMu.Unlock()
		go func() {
			_ = chromedp.Run(tabCtx, page.HandleJavaScriptDialog(true))
		}()
	})

	takeDialogs := func() []string {
		dialogMu.Lock()
		defer dialogMu.Unlock()
		return append([]string(nil), dialogMsgs...)
	}

	timeout := b.cfg.Timeout
	if timeout < 15*time.Second {
		timeout = 15 * time.Second
	}
	runCtx, cancelRun := context.WithTimeout(tabCtx, timeout)
	defer cancelRun()

	var st pageState
	tasks := b.authTasks(targetURL)
	tasks = append(tasks, chromedp.ActionFunc(func(c context.Context) error {
		// must be injected before any script of the page, otherwise the hook cannot be installed
		_, err := page.AddScriptToEvaluateOnNewDocument(buildHook(taint, src)).Do(c)
		return err
	}))
	tasks = append(tasks, nav...)
	tasks = append(tasks,
		chromedp.Sleep(settleDelay),
		chromedp.Evaluate(pageStateJS, &st),
	)

	if err := chromedp.Run(runCtx, tasks); err != nil {
		// even on a timeout events may already have been caught, so return the results on hand rather
		// than discarding them outright
		if errors.Is(err, context.DeadlineExceeded) {
			return fromState(st, takeDialogs()), nil
		}
		return fromState(st, takeDialogs()), err
	}

	// When no execution has been observed yet, dispatch one round of interaction events on purpose
	// and look again.
	// Handlers such as onfocus and onmouseover are never triggered naturally in a headless
	// environment; without topping up this step, a payload that plainly injected successfully can
	// only stay at probable.
	if !hasAnyExec(st.Hits) && len(takeDialogs()) == 0 {
		var more pageState
		err := chromedp.Run(runCtx,
			chromedp.ActionFunc(func(c context.Context) error {
				_, exc, err := runtime.Evaluate(interactionJS).Do(c)
				if err != nil {
					return err
				}
				if exc != nil {
					return fmt.Errorf("interaction script execution failed: %s", exc.Text)
				}
				return nil
			}),
			chromedp.Sleep(interactDelay),
			chromedp.Evaluate(pageStateJS, &more),
		)
		if err == nil && len(more.Hits) > len(st.Hits) {
			st = more
		}
	}
	return fromState(st, takeDialogs()), nil
}

// fromState merges the events captured inside the page with the browser-level dialog records.
func fromState(st pageState, dialogs []string) VisitResult {
	hits := st.Hits
	for _, m := range dialogs {
		hits = append(hits, Hit{Kind: "exec:dialog", Value: m})
	}
	return VisitResult{
		Framework:    st.Framework,
		Libs:         st.Libs,
		Polluted:     st.Polluted,
		PollutedBy:   st.PollutedBy,
		TemplateEval: st.Eval,
		Hits:         hits,
		Title:        st.Title,
		BodyLen:      st.Len,
		URL:          st.URL,
		Blocked:      LooksBlocked(st.Title, st.Body, st.Len),
	}
}

// interactDelay is how long to wait after dispatching the interaction events for the handlers to
// run.
const interactDelay = 350 * time.Millisecond

// hasAnyExec decides whether any script execution has been observed.
func hasAnyExec(hits []Hit) bool {
	for _, h := range hits {
		if h.IsExec() {
			return true
		}
	}
	return false
}

// Visit loads one URL. When taint is non-empty it also does DOM taint tracking.
func (b *Browser) Visit(ctx context.Context, rawURL, taint string) (VisitResult, error) {
	return b.visit(ctx, taint, rawURL, SourceTaints{}, chromedp.Tasks{chromedp.Navigate(rawURL)})
}

// VisitWithSources lays out the non-URL input sources while loading the page.
//
// window.name, document.referrer, postMessage, storage and cookie are all controllable data the
// page can read, but they are not in the URL and must be written before the page scripts run,
// otherwise the page reads empty values and these data flows can never be found.
func (b *Browser) VisitWithSources(ctx context.Context, rawURL, taint string, src SourceTaints) (VisitResult, error) {
	return b.visit(ctx, taint, rawURL, src, chromedp.Tasks{chromedp.Navigate(rawURL)})
}

// ConfirmURL loads the URL and decides whether the token really executed.
func (b *Browser) ConfirmURL(ctx context.Context, rawURL, token string) (bool, error) {
	res, err := b.Visit(ctx, rawURL, "")
	if err != nil {
		return false, err
	}
	return hasExec(res.Hits, token), nil
}

// ConfirmRequest replays a request in the browser and decides whether the token really executed.
func (b *Browser) ConfirmRequest(ctx context.Context, r *model.Request, token string) (bool, error) {
	nav, err := navigationFor(r)
	if err != nil {
		return false, err
	}
	res, err := b.visit(ctx, "", r.URL, SourceTaints{}, nav)
	if err != nil {
		return false, err
	}
	return hasExec(res.Hits, token), nil
}

// hasExec decides whether the events contain an execution record for the target token.
// The token must be compared, otherwise a dialog the page popped itself is mistaken for the payload
// taking effect.
func hasExec(hits []Hit, token string) bool {
	for _, h := range hits {
		if h.IsExec() && strings.Contains(h.Value, token) {
			return true
		}
	}
	return false
}

// Sinks picks the sinks the taint reached out of the events.
func Sinks(hits []Hit) []Hit {
	var out []Hit
	for _, h := range hits {
		if h.SinkName() != "" {
			out = append(out, h)
		}
	}
	return out
}

// ErrNavigationUnsupported means this request cannot be replayed in the browser.
var ErrNavigationUnsupported = errors.New("this body kind cannot be replayed in the browser")

// authTasks synchronises the Cookie and the request headers from the configuration to the browser.
//
// The headless browser uses a brand-new profile directory and carries no login state at all.
// Without this step every page that requires a login to reach is redirected to the login page, the
// verification stage is wiped out, and it shows up as "the scanner cannot confirm anything".
func (b *Browser) authTasks(targetURL string) chromedp.Tasks {
	tasks := chromedp.Tasks{network.Enable()}

	if len(b.cfg.Headers) > 0 {
		hdrs := network.Headers{}
		for k, v := range b.cfg.Headers {
			hdrs[k] = v
		}
		tasks = append(tasks, network.SetExtraHTTPHeaders(hdrs))
	}

	if b.cfg.Cookies != "" && targetURL != "" {
		if u, err := url.Parse(targetURL); err == nil && u.Hostname() != "" {
			host := u.Hostname()
			secure := u.Scheme == "https"
			for _, kv := range parseCookiePairs(b.cfg.Cookies) {
				name, value := kv[0], kv[1]
				tasks = append(tasks, chromedp.ActionFunc(func(c context.Context) error {
					return network.SetCookie(name, value).
						WithDomain(host).
						WithPath("/").
						WithSecure(secure).
						Do(c)
				}))
			}
		}
	}
	return tasks
}

// parseCookiePairs splits a Cookie header into name-value pairs.
func parseCookiePairs(raw string) [][2]string {
	var out [][2]string
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			continue
		}
		name := strings.TrimSpace(kv[0])
		if name == "" {
			continue
		}
		out = append(out, [2]string{name, strings.TrimSpace(kv[1])})
	}
	return out
}

// navigationFor translates a request into a navigation action in the browser.
func navigationFor(r *model.Request) (chromedp.Tasks, error) {
	switch r.BodyKind {
	case model.BodyNone:
		target := r.URL
		if len(r.Params) > 0 {
			merged, err := httpx.MergeQuery(r.URL, r.Params)
			if err != nil {
				return nil, err
			}
			target = merged
		}
		return chromedp.Tasks{chromedp.Navigate(target)}, nil

	case model.BodyForm, model.BodyMultipart:
		// A request with a body cannot be navigated to directly. Land on the same-origin root page
		// first, then send the request with a self-submitting form. That way the Cookie, the Referer
		// and the same-origin policy are all identical to real browsing behaviour, and the response is
		// really rendered as a page.
		origin, err := originOf(r.URL)
		if err != nil {
			return nil, err
		}
		js, err := autoSubmitFormJS(r)
		if err != nil {
			return nil, err
		}
		return chromedp.Tasks{
			chromedp.Navigate(origin),
			chromedp.ActionFunc(func(c context.Context) error {
				_, exc, err := runtime.Evaluate(js).Do(c)
				if err != nil {
					return err
				}
				if exc != nil {
					return fmt.Errorf("form submission script execution failed: %s", exc.Text)
				}
				return nil
			}),
			// wait for the navigation triggered by the submission to finish
			chromedp.Sleep(500 * time.Millisecond),
		}, nil
	}

	// JSON and raw request bodies have no corresponding browser navigation.
	// The response of such an endpoint is usually not text/html either, so a reflection on its own
	// hardly amounts to exploitable XSS; stay honest: no confirmation is done and the result stays at
	// probable.
	return nil, ErrNavigationUnsupported
}

// originOf returns the URL's same-origin root address.
func originOf(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("the URL has no scheme or host: %s", raw)
	}
	return u.Scheme + "://" + u.Host + "/", nil
}

// autoSubmitFormJS generates a script that builds a form and submits it automatically.
func autoSubmitFormJS(r *model.Request) (string, error) {
	params, err := json.Marshal(r.Params)
	if err != nil {
		return "", err
	}
	action, err := json.Marshal(r.URL)
	if err != nil {
		return "", err
	}
	enctype := "application/x-www-form-urlencoded"
	if r.BodyKind == model.BodyMultipart {
		enctype = "multipart/form-data"
	}
	enc, _ := json.Marshal(enctype)
	method, _ := json.Marshal(strings.ToUpper(r.Method))

	const tmpl = `(function(){
  var d = %s;
  var f = document.createElement('form');
  f.method = %s; f.action = %s; f.enctype = %s;
  for (var k in d) {
    for (var i = 0; i < d[k].length; i++) {
      var inp = document.createElement('input');
      inp.type = 'hidden'; inp.name = k; inp.value = d[k][i];
      f.appendChild(inp);
    }
  }
  (document.body || document.documentElement).appendChild(f);
  f.submit();
})();`
	return fmt.Sprintf(tmpl, params, method, action, enc), nil
}

// tabInitTimeout is the timeout for creating a tab.
//
// Without this timeout it really does hang: the browser occasionally enters an unresponsive state,
// and chromedp.Run then waits forever, while tabCtx is derived from the whole scan round's baseCtx
// and has no deadline at all. What the user sees is the progress stopping on one line and never
// moving again.
const tabInitTimeout = 25 * time.Second

// newTab creates a new tab, with a timeout.
//
// The timeout is implemented with a goroutine plus a timer rather than by wrapping tabCtx in a
// WithTimeout. chromedp binds a resource's lifetime to "the context used by the first Run", and
// with a timeout context wrapped around it the tab is reclaimed the moment the timeout fires and
// every later operation fails.
func (b *Browser) newTab(ctx context.Context) (context.Context, context.CancelFunc, error) {
	return b.newTabFor(ctx, "")
}

// newTabFor is the same as newTab; pageURL is the address about to be loaded, which a background
// page load uses to decide which of the cookies synced into the separate context are visible to it.
func (b *Browser) newTabFor(ctx context.Context, pageURL string) (context.Context, context.CancelFunc, error) {
	// Open the tab from the "current generation" browser; it must be returned when done, which is
	// how an old generation knows when it may be closed.
	g, release, err := b.pool.acquire()
	if err != nil {
		return nil, nil, err
	}
	var tabCtx context.Context
	var cancelTab context.CancelFunc
	if isBackground(ctx) {
		// A background page load is opened in a separate browser context and shares no cookies /
		// storage with crawl rendering (see bgcontext.go).
		id, err := g.backgroundContextID()
		if err != nil {
			release()
			return nil, nil, err
		}
		// Copy in the cookies crawl rendering piled up (one way, incrementally, throttled), and report
		// to the observer the cookie names visible to this address in the background context.
		// An error in the copy makes this page load fail: the caller (the early stage) does not record
		// this step as done.
		names, err := g.syncCookiesToBackground(ctx, id, pageURL)
		if err != nil {
			release()
			return nil, nil, fmt.Errorf("syncing the cookies to the separate context failed: %w", err)
		}
		NoteBGCookies(ctx, names)
		tabCtx, cancelTab = chromedp.NewContext(g.baseCtx, chromedp.WithExistingBrowserContext(id))
	} else {
		tabCtx, cancelTab = chromedp.NewContext(g.baseCtx)
	}

	done := make(chan error, 1)
	go func() { done <- chromedp.Run(tabCtx) }()

	select {
	case err := <-done:
		if err != nil {
			cancelTab()
			release()
			return nil, nil, fmt.Errorf("tab creation failed: %w", err)
		}
		var once sync.Once
		return tabCtx, func() {
			once.Do(func() {
				cancelTab()
				release()
			})
		}, nil
	case <-time.After(tabInitTimeout):
		cancelTab()
		release()
		return nil, nil, errors.New("tab creation timeout, the browser may be unresponsive")
	case <-ctx.Done():
		cancelTab()
		release()
		return nil, nil, ctx.Err()
	}
}
