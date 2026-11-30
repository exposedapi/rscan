// Package httpx provides a rate-limited, budget-constrained, scope-enforcing HTTP client.
// All outbound traffic must pass through here; the scope check is done once more at the transport layer, which is defence in depth.
package httpx

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/r1s1226/rscan/internal/block"
	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/model"
)

// ErrBudgetExhausted means the global request budget is exhausted.
var ErrBudgetExhausted = errors.New("the request budget is exhausted")

// ErrOutOfScope means the request target is not within the authorised range.
var ErrOutOfScope = errors.New("the target is outside the authorised scope")

const maxBodyBytes = 8 << 20 // read at most 8MB per response, so a big file cannot drag us down

// Response is a snapshot of the result of one request.
type Response struct {
	Status      int
	Header      http.Header
	Body        []byte
	URL         string // the final URL after redirects
	Elapsed     time.Duration
	ContentType string
	// Blocked means this response came from the WAF, not from the target application's own output.
	Blocked bool
	// RateLimited means the target is rate limiting: HTTP 429, or a 503 carrying a Retry-After header.
	//
	// It is orthogonal to Blocked and the two do not affect each other: a short 429 with no title is still judged Blocked, and RateLimited is true at the same time.
	// A rate limited response contains none of the application's own output, so a conclusion such as "no reflection" cannot be built on it --
	// the caller therefore records the corresponding probe as "inconclusive", not as "no reflection / protection holds".
	RateLimited bool
	// RetryAfter is the wait the target asked for in Retry-After (a number of seconds or an HTTP date, clamped to 0..10 minutes; 0 when missing or malformed).
	// Informational only: the client does not wait or retry because of it.
	RetryAfter time.Duration
}

// IsHTML judges whether the response is worth HTML parsing and reflection analysis.
func (r *Response) IsHTML() bool {
	ct := strings.ToLower(r.ContentType)
	return strings.Contains(ct, "html") || strings.Contains(ct, "xml") || ct == ""
}

// Text returns the response body as a string.
func (r *Response) Text() string { return string(r.Body) }

// Client is an HTTP client with rate limiting and budget control.
type Client struct {
	cfg     *config.Config
	http    *http.Client
	limiter *rate.Limiter
	// gate limits how many requests are in flight at the same time.
	//
	// The crawl and the reconnaissance can run in parallel, and each side has its own pool of worker goroutines; without this global gate
	// the concurrency the target sees is the sum of the two stages, which quietly doubles the --concurrency the user set.
	// It sits here rather than inside each stage because "the pressure on the target" should be counted per client in the first place,
	// not by how many callers there are.
	gate     chan struct{}
	sent     atomic.Int64
	budget   int64
	failures atomic.Int64
	blocked  atomic.Int64
	// rate is the per-host read-only rate limit counting, see ratelimit.go.
	rate rateCounters
	// dead remembers the hostnames for which "the domain does not exist" has been confirmed, see deadhost.go.
	dead deadHosts
	// answered is the hosts that have answered, authoritative is the scan target's own hosts:
	// neither of them ever enters the dead list, see markDeadIfConfirmed.
	// authoritative is also appended to by MarkAuthoritative after New (hosts a wildcard scan discovered alive).
	answered      hostSet
	authoritative hostSet
	// sleep is a stand-in for the backoff wait between retries, for test injection only; when it is nil the wait is real, see backoffWait.
	sleep func(ctx context.Context, d time.Duration) error
}

// New constructs the client.
func New(cfg *config.Config) *Client {
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:        200,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		// Internal test environments commonly use self-signed certificates, so they are allowed here.
		// The scanner only detects and transmits no sensitive data, and the targets are limited to authorised assets.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}

	c := &Client{cfg: cfg, budget: int64(cfg.MaxRequests)}
	c.authoritative.limit = maxAuthoritativeHosts
	c.markTargets(cfg.Targets)
	c.MarkAuthoritative(cfg.SeedURLs...)
	if n := cfg.Concurrency; n > 0 {
		c.gate = make(chan struct{}, n)
	}
	if cfg.RateLimit > 0 {
		burst := int(cfg.RateLimit)
		if burst < 1 {
			burst = 1
		}
		c.limiter = rate.NewLimiter(rate.Limit(cfg.RateLimit), burst)
	}
	c.http = &http.Client{
		Transport: tr,
		Timeout:   cfg.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 8 {
				return errors.New("too many redirect hops")
			}
			// the redirect target must be in scope too, so a 302 cannot carry us out of the authorised range
			if !cfg.InScope(req.URL.String()) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	return c
}

// Sent returns the number of requests already sent.
func (c *Client) Sent() int64 { return c.sent.Load() }

// Failures returns the cumulative number of failures.
func (c *Client) Failures() int64 { return c.failures.Load() }

// Blocked returns the number of responses blocked by the WAF.
//
// This number must be exposed. Once blocked the scanner can find nothing at all, and if the report only says
// "no vulnerabilities found" without mentioning how many times it was blocked, that report is handing people a false sense of security.
func (c *Client) Blocked() int64 { return c.blocked.Load() }

// Remaining returns the remaining request budget.
func (c *Client) Remaining() int64 {
	if c.budget <= 0 {
		return 1 << 30
	}
	if r := c.budget - c.sent.Load(); r > 0 {
		return r
	}
	return 0
}

// Do executes one model.Request, handling rate limiting, budget and retries internally.
func (c *Client) Do(ctx context.Context, r *model.Request) (*Response, error) {
	if !c.cfg.InScope(r.URL) {
		return nil, fmt.Errorf("%w: %s", ErrOutOfScope, r.URL)
	}
	if c.budget > 0 && c.sent.Load() >= c.budget {
		return nil, ErrBudgetExhausted
	}
	// the domain was already confirmed non-existent (see deadhost.go): most requests send no traffic at all and fail on one attempt;
	// every deadHostProbeGap requests, one serves as the probe (probe is true), and its first attempt decides whether this memory stays.
	deadHost, probe, err := c.admitDeadHost(r.URL)
	if err != nil {
		return nil, err
	}

	var lastErr error
	allNoSuchHost := true // only when every attempt is a clean NXDOMAIN does it count as "confirmed"
	deadName := ""
	for attempt := 0; attempt <= c.cfg.Retries; attempt++ {
		if attempt > 0 {
			// exponential backoff, capped at 2s, so the target is not hammered over
			backoff := time.Duration(1<<uint(attempt-1)) * 200 * time.Millisecond
			if backoff > 2*time.Second {
				backoff = 2 * time.Second
			}
			if err := c.backoffWait(ctx, backoff); err != nil {
				return nil, err
			}
		}

		if c.limiter != nil {
			if err := c.limiter.Wait(ctx); err != nil {
				return nil, err
			}
		}
		if err := c.spend(); err != nil {
			return nil, err
		}

		resp, err := c.doGated(ctx, r)
		if err == nil {
			// the host's "has answered" is already recorded inside once (before the memory is forgotten: the other way round,
			// if another request in the gap in between happened to hit NXDOMAIN three times, it would record it as a dead domain again)
			if probe {
				c.dead.remove(deadHost) // the probe got an answer: this domain is alive, forget that memory
			}
			return resp, nil
		}
		lastErr = err
		// a cancelled context is not retried
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		c.failures.Add(1)
		// the domain does not exist (DNS answers NXDOMAIN) is retried as usual too: a false NXDOMAIN is not rare (network jitter, a dropped VPN),
		// and the little time between backoff retries is just enough to absorb them. Only three NXDOMAINs in a row count as confirmed, see markDeadIfConfirmed.
		name, isNX := noSuchHost(err)
		if isNX {
			deadName = name
		} else {
			allNoSuchHost = false
		}
		if probe {
			// the probe's first attempt produced a result. Still a clean NXDOMAIN for the same hostname: the memory is renewed, no further retry
			// (the memory came from three confirmations in the first place, and skipping the backoff wait here is exactly where the speed-up lies).
			// Any other result (a different error, a DNS name that does not match -- a redirect to another dead domain, say) cannot prove it is still dead:
			// forget the memory and let this request run through the remaining retries, just as it would with no memory at all.
			probe = false
			if isNX && name == deadHost {
				c.dead.confirm(deadHost)
				return nil, err
			}
			c.dead.remove(deadHost)
		}
	}
	if allNoSuchHost && deadName != "" {
		c.markDeadIfConfirmed(deadName)
	} else if c.dead.sn.Load() > 0 {
		// this request's result is not "every attempt is a clean NXDOMAIN" (connection refused, timeout, some other DNS error, or no name given at all):
		// the evidence broke off for consecutive confirmations, the suspect record is voided, and the next confirmation counts the grace period afresh (see deadHostGrace).
		// The URL is parsed only when a suspect record really exists, so a routine scan (with no suspect record) pays nothing extra for this.
		//
		// A DNS timeout and a transient DNS failure also count as "the evidence broke off", and that is deliberate (R5G, review R5F proved the counterexample):
		// treating them as neutral (neither confirming nor voiding) was tried, and the result was that "a lossy resolver + a false NXDOMAIN outage lasting several seconds"
		// lost more queued requests under closed-loop draining than BASE, and more than before the change (at an outage >= about 3.2 seconds the suspicion is strung
		// into one run by the clean NXDOMAINs sandwiched inside the outage, crosses the grace period and gets recorded, and the queue is drained within microseconds;
		// 24 of the 36 rows in the review's grid were below BASE).
		// A genuinely dead host and "a false outage on a lossy resolver" look exactly alike until the outage ends, the local signals cannot tell them apart, so it is better not to record.
		// The cost is stated plainly: a dead host hiding behind a lossy resolver is not recorded, every request still pays the full three attempts, the cost equals before the change
		// (it is never worse), and the speed-up is not gained -- this is the same as base_v8 after the grace period was added, but slower than the already deployed version,
		// which had no grace period yet and recorded on a single confirmation (see deadhost_lossy_test.go).
		c.dead.forgetSuspect(requestHost(r.URL))
		c.dead.forgetSuspect(deadName)
	}
	return nil, lastErr
}

// backoffWait waits out the backoff between retries; if the context is cancelled first it returns the context's error.
//
// Tests can inject c.sleep to make "time" pass deterministically (the closed-loop draining fixture runs several hundred requests and outages of several seconds, and waiting for real is both slow and sensitive to machine load).
func (c *Client) backoffWait(ctx context.Context, d time.Duration) error {
	if c.sleep != nil {
		return c.sleep(ctx, d)
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// spend takes one budget unit; it returns ErrBudgetExhausted when the budget is exhausted.
//
// It uses compare-and-swap rather than "increment then compare": with the latter, at the moment the budget runs out every concurrent caller
// first adds to the counter and is only then refused, so Sent() overshoots the budget by up to "the concurrency" (the review measured a budget of 200
// with eight goroutines reporting 208~212, while the real number of transport calls was always exactly 200). The admitted set does not change
// (exactly the first budget calls are admitted, the rest refused), only that a refused call no longer leaves a count behind, so the
// "requests sent" in the report never exceeds the budget.
func (c *Client) spend() error {
	if c.budget > 0 {
		for {
			cur := c.sent.Load()
			if cur >= c.budget {
				return ErrBudgetExhausted
			}
			if c.sent.CompareAndSwap(cur, cur+1) {
				return nil
			}
		}
	}
	c.sent.Add(1)
	return nil
}

func (c *Client) once(ctx context.Context, r *model.Request) (*Response, error) {
	body, contentType, err := buildBody(r)
	if err != nil {
		return nil, err
	}

	method := r.Method
	if method == "" {
		method = http.MethodGet
	}
	targetURL := r.URL
	// for a request with no body, encode Params into the query string
	if r.BodyKind == model.BodyNone && len(r.Params) > 0 {
		targetURL, err = MergeQuery(r.URL, r.Params)
		if err != nil {
			return nil, err
		}
	}

	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, rdr)
	if err != nil {
		return nil, err
	}
	if r.Headers != nil {
		req.Header = r.Headers.Clone()
	}
	c.cfg.ApplyAuth(req.Header)
	if contentType != "" && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", contentType)
	}
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	}
	// ask the server not to return a cached copy, otherwise an injected payload may read an old response
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Pragma", "no-cache")

	start := time.Now()
	// a fresh temporary copy per request: it still shares the same Transport (the connection pool is unchanged), it only lets the
	// redirect chain carry the cookies the server sets along the way. The cookie jar is thrown away together with this request, see withChainCookies.
	hc := *c.http
	if next := hc.CheckRedirect; next != nil {
		hc.CheckRedirect = withChainCookies(next)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	// getting an HTTP response means it has answered (see deadhost.go). It is recorded here because NewRequest has already parsed the URL,
	// so there is no need to parse it again just to record this one fact (every successful Do used to cost one extra url.Parse and 5 allocations).
	c.noteAnswered(req.URL.Hostname())

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}

	out := &Response{
		Status:      resp.StatusCode,
		Header:      resp.Header,
		Body:        data,
		URL:         resp.Request.URL.String(),
		Elapsed:     time.Since(start),
		ContentType: resp.Header.Get("Content-Type"),
	}
	if block.LooksHTTP(out.Status, out.Text()) {
		out.Blocked = true
		c.blocked.Add(1)
	}
	// rate limiting only marks and counts (see ratelimit.go), it does not change the Blocked verdict above, and it does not affect any request.
	// It is counted by the landing host (the one that really answered after the redirects), which matches who is doing the rate limiting.
	out.RateLimited = block.RateLimited(out.Status, out.Header)
	if out.RateLimited {
		out.RetryAfter = block.RetryAfter(out.Header, time.Now())
	}
	c.rate.note(strings.ToLower(resp.Request.URL.Hostname()), out.RateLimited, out.RetryAfter)
	return out, nil
}

// buildBody serialises the request body by BodyKind and returns the body bytes and the Content-Type.
func buildBody(r *model.Request) ([]byte, string, error) {
	switch r.BodyKind {
	case model.BodyNone:
		return nil, "", nil
	case model.BodyForm:
		v := url.Values{}
		for k, vals := range r.Params {
			for _, s := range vals {
				v.Add(k, s)
			}
		}
		return []byte(v.Encode()), "application/x-www-form-urlencoded", nil
	case model.BodyJSON:
		// JSONBody is already a complete JSON text, rewritten directly by the injection layer.
		// Once special characters are injected it may no longer be valid JSON, which is itself a valuable test signal, so it is sent anyway.
		return []byte(r.JSONBody), "application/json", nil
	case model.BodyMultipart:
		var buf bytes.Buffer
		w := multipart.NewWriter(&buf)
		for k, vals := range r.Params {
			for _, s := range vals {
				if err := w.WriteField(k, s); err != nil {
					return nil, "", err
				}
			}
		}
		if err := w.Close(); err != nil {
			return nil, "", err
		}
		return buf.Bytes(), w.FormDataContentType(), nil
	case model.BodyRaw:
		return r.RawBody, "application/octet-stream", nil
	}
	return nil, "", fmt.Errorf("unknown request body type: %s", r.BodyKind)
}

// MergeQuery merges the parameter table into the URL query string, overwriting parameters of the same name.
func MergeQuery(raw string, params map[string][]string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	q := u.Query()
	for k, vals := range params {
		q.Del(k)
		for _, s := range vals {
			q.Add(k, s)
		}
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// CURL builds a curl command that can be pasted straight in to reproduce, used in the report so the developers can reproduce the vulnerability.
func CURL(r *model.Request, cfg *config.Config) string {
	var b strings.Builder
	b.WriteString("curl -i -sk")
	if r.Method != "" && r.Method != http.MethodGet {
		fmt.Fprintf(&b, " -X %s", r.Method)
	}
	targetURL := r.URL
	if r.BodyKind == model.BodyNone && len(r.Params) > 0 {
		if m, err := MergeQuery(r.URL, r.Params); err == nil {
			targetURL = m
		}
	}
	hdr := http.Header{}
	if r.Headers != nil {
		hdr = r.Headers.Clone()
	}
	if cfg != nil {
		cfg.ApplyAuth(hdr)
	}
	for k, vals := range hdr {
		for _, v := range vals {
			fmt.Fprintf(&b, " -H %s", shellQuote(k+": "+v))
		}
	}
	switch r.BodyKind {
	case model.BodyForm:
		v := url.Values{}
		for k, vals := range r.Params {
			for _, s := range vals {
				v.Add(k, s)
			}
		}
		fmt.Fprintf(&b, " --data-raw %s", shellQuote(v.Encode()))
	case model.BodyJSON:
		fmt.Fprintf(&b, " --data-raw %s", shellQuote(r.JSONBody))
	case model.BodyMultipart:
		for k, vals := range r.Params {
			for _, s := range vals {
				fmt.Fprintf(&b, " -F %s", shellQuote(k+"="+s))
			}
		}
	}
	fmt.Fprintf(&b, " %s", shellQuote(targetURL))
	return b.String()
}

// shellQuote wraps the string in single quotes, escaping inner single quotes by the POSIX rule.
func shellQuote(s string) string {
	q := "\x27"
	esc := "\x27\x5c\x27\x27" // that is, '\''
	return q + strings.ReplaceAll(s, q, esc) + q
}

// doGated executes one request within the global in-flight cap.
//
// The gate only encloses the stretch that really sends the request, not the backoff wait between retries --
// during backoff the connection is already released, and holding a slot would only lower overall throughput for nothing.
func (c *Client) doGated(ctx context.Context, r *model.Request) (*Response, error) {
	if c.gate == nil {
		return c.once(ctx, r)
	}
	select {
	case c.gate <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-c.gate }()
	return c.once(ctx, r)
}
