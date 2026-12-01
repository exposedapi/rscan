// Package config is responsible for the scan configuration and scope control.
// The scope is a security tool's first gate: a scanner must never send traffic to assets outside the authorised range.
package config

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Config is the complete configuration of one scan job.
type Config struct {
	// ---- targets and scope ----
	Targets      []string // starting URLs
	SeedURLs     []string // extra known URLs fed in, they take no part in the scope verdict but are crawled directly
	AllowHosts   []string // hosts the scan may reach, *.example.com wildcards supported
	ExcludeRe    []string // URL regexes; a match means skip
	IncludeRe    []string // when non-empty, only URLs that match are scanned
	AllowSubdoms bool     // whether to allow subdomains of the target domain automatically
	TestPath     bool     // whether URL path segments count as injection points too
	TestCombo    bool     // whether to run multi-parameter combination injection detection

	// ---- crawler ----
	MaxDepth    int // max hops from the starting URL
	MaxPages    int // max pages to crawl
	MaxRequests int // global request budget, a hard cap

	// ---- concurrency and rate limit ----
	Concurrency int           // number of concurrent workers
	RateLimit   float64       // max requests per second, 0 means unlimited
	Timeout     time.Duration // per-request timeout
	Retries     int           // number of retries after a failure

	// ---- authentication ----
	Headers   map[string]string // extra request headers, usually carrying Authorization
	Cookies   string            // raw Cookie header
	UserAgent string

	// ---- detection ----
	SkipParams  []string // parameter names that are not injected, such as csrf_token
	TestHeaders bool     // whether request headers such as Referer/UA count as injection points too
	// ReadOnly drops every injection point whose request is not GET or HEAD: POST forms, and the
	// JSON bodies seen at runtime.
	//
	// The probe itself is harmless, but the form is still submitted -- a comment posted, a contact
	// request filed, an order placed. Default() leaves this off so that library callers and the
	// existing tests keep the old behaviour; the CLI turns it on unless --test-post or --stored is
	// given, and the web UI always turns it on.
	ReadOnly     bool
	EnableDOM    bool   // whether to run DOM XSS runtime taint detection
	EnableStored bool   // whether to run the Stored two-stage detection
	VerifyExec   bool   // whether to verify actual execution with a headless browser
	BrowserPath  string // path to the Chrome/Edge executable, empty means probe for it automatically
	BrowserPool  int    // number of concurrent browser tabs

	// ---- output ----
	OutJSON string
	OutHTML string
	Verbose bool

	// internal state after compiling
	allowMatchers []hostMatcher
	excludeRes    []*regexp.Regexp
	includeRes    []*regexp.Regexp
}

// The default dangerous path keywords. If the scanner clicks these links it logs itself out, or deletes business data.
var defaultDangerous = []string{
	"logout", "signout", "sign-out", "log-out", "exit",
	"delete", "remove", "destroy", "drop", "purge",
	"reset-password", "deactivate", "unsubscribe",
}

// defaultSkipParams is the set of parameter names that are not injected by default.
//
// Two kinds: one kind is the CSRF token, changing it makes the server reject the request outright,
// so testing it is wasted effort; the other kind is the click identifiers of the ad platforms,
// which are opaque random strings that the server merely passes through for statistics and that
// never enter page rendering. Parameters of this kind make up a high share of the archive URLs,
// and not excluding them eats up a great deal of probe quota for nothing.
//
// The utm_* family is deliberately kept: it is often reflected into the canonical link or into
// analytics scripts, so it is a real injection point.
func defaultSkipParams() []string {
	return []string{
		// CSRF tokens
		"csrf_token", "csrfmiddlewaretoken", "_token", "authenticity_token",
		"__RequestVerificationToken", "_csrf", "csrfToken",
		// click identifiers of the ad and analytics platforms
		"gclid", "gclsrc", "fbclid", "msclkid", "dclid", "wbraid", "gbraid",
		"ttclid", "twclid", "yclid", "igshid", "li_fat_id", "s_kwcid",
		"mc_cid", "mc_eid", "_ga", "_gl", "epik", "rdt_cid",
	}
}

// DefaultMaxPages is the default cap on the number of pages.
//
// Fifteen hundred. This number is not the answer to "how many pages can be scanned", it is a
// backstop against running out of control --
// what really decides how many pages can be scanned is MaxRequests, and it is almost always
// MaxRequests that binds first.
//
// Measured on a research site (depth 3): fetching 89 pages used up 5491 requests, about 62 per
// page. The vast majority of the requests go on injection point reconnaissance, not on fetching
// the pages themselves. At that ratio a request budget of twenty thousand runs out at around three
// hundred and twenty pages. Which is to say that the old 500 was never even reached
// on this kind of site -- tuning it changed nothing, because what bound was a different gate.
//
// Sites with sparse pages are the opposite: on the same target at depth 2 each page needs only 25
// requests, so the budget stretches to seven hundred-odd pages, and there 500 became the real gate
// and truncated for nothing.
//
// Hence fifteen hundred: let the request budget be the only control valve in every realistic
// situation, and leave the page cap responsible only for blocking the bottomless-pit kind of crawl
// such as paging through a calendar.
// What to raise for fuller coverage is --max-requests, not this number.
//
// The cost must be stated plainly: more pages means more pages for DOM detection to run on, so
// time and memory rise with it. Budget exhaustion is now reported explicitly, it no longer stops
// discovering things silently.
const DefaultMaxPages = 5000

// DefaultMaxRequests is the default global request budget, and the real master gate on coverage.
//
// Sixty thousand. It used to be twenty thousand, which measurement showed runs out half way
// through on medium and large targets.
//
// Measured on an example.com wildcard scan (2026-09-26): 1502 pages, 4355 endpoints and
// 20584 injection points were found, and 8522 pages still had to go through DOM detection
// afterwards. A budget of twenty thousand ran out once the per-parameter reconnaissance had
// finished, and the whole DOM round did not send a single request --
// which is to say the DOM conclusion of that scan was empty, not "no problem".
// Estimating from the actual usage of each stage, that target needs at least thirty thousand, and
// once the budget is raised the archive quota and the script quota rise with it, so even more
// injection points are found; hence sixty thousand.
//
// The cost must be stated plainly:
//
//	Time. The default rate limit is 20 requests per second, so sixty thousand requests take fifty
//	minutes just to send, and with rendering and browser verification on top, one scan of a large
//	target may take two or three hours.
//	Small targets are unaffected -- the budget is a cap, not a quota, and the scan ends when it is done.
//
//	Memory. Pages, injection points and findings all have to stay in memory. This machine has had
//	an incident where a single process committed 48.92 GB, which is why serve has always carried
//	--mem-limit.
//	The resident data for sixty thousand requests is on the order of tens of MB, not the order of
//	that incident, but if the budget is raised further memory has to be watched along with it.
//
// The two other gates derived from it are relaxed along with it:
//
//	archive endpoint quota 3200 -> 9600
//	in-site script quota    600 -> 1800
const DefaultMaxRequests = 60000

// Default returns a conservative default configuration.
func Default() *Config {
	return &Config{
		AllowSubdoms: true,
		TestPath:     true,
		TestCombo:    true,
		MaxDepth:     3,
		MaxPages:     DefaultMaxPages,
		MaxRequests:  DefaultMaxRequests,
		Concurrency:  10,
		RateLimit:    20,
		Timeout:      15 * time.Second,
		Retries:      2,
		UserAgent:    DefaultUserAgent,
		Headers:      map[string]string{},
		SkipParams:   defaultSkipParams(),
		EnableDOM:    true,
		EnableStored: true,
		VerifyExec:   true,
		BrowserPool:  4,
	}
}

type hostMatcher struct {
	wildcard bool
	host     string // when wildcard is true this holds the .example.com suffix
}

func (m hostMatcher) match(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if i := strings.LastIndexByte(host, ':'); i > 0 && !strings.Contains(host[i:], "]") {
		host = host[:i]
	}
	if m.wildcard {
		return host == strings.TrimPrefix(m.host, ".") || strings.HasSuffix(host, m.host)
	}
	return host == m.host
}

// Compile validates the configuration and compiles the internal matchers. It must be called once before the scan starts.
func (c *Config) Compile() error {
	if len(c.Targets) == 0 {
		return fmt.Errorf("no scan target specified")
	}
	// the target's own host is always within the allowed range
	seen := map[string]bool{}
	add := func(h string, wild bool) {
		h = strings.ToLower(h)
		key := fmt.Sprintf("%v|%s", wild, h)
		if seen[key] {
			return
		}
		seen[key] = true
		c.allowMatchers = append(c.allowMatchers, hostMatcher{wildcard: wild, host: h})
	}

	for _, t := range c.Targets {
		u, err := url.Parse(t)
		if err != nil {
			return fmt.Errorf("target URL cannot be parsed %q: %w", t, err)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return fmt.Errorf("target URL must be http/https: %q", t)
		}
		if u.Hostname() == "" {
			return fmt.Errorf("target URL has no hostname: %q", t)
		}
		add(u.Hostname(), false)
		if c.AllowSubdoms {
			add("."+u.Hostname(), true)
		}
	}

	for _, h := range c.AllowHosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if strings.HasPrefix(h, "*.") {
			add("."+strings.TrimPrefix(h, "*."), true)
		} else {
			add(h, false)
		}
	}

	for _, re := range c.ExcludeRe {
		r, err := regexp.Compile(re)
		if err != nil {
			return fmt.Errorf("invalid exclude regex %q: %w", re, err)
		}
		c.excludeRes = append(c.excludeRes, r)
	}
	for _, re := range c.IncludeRe {
		r, err := regexp.Compile(re)
		if err != nil {
			return fmt.Errorf("invalid include regex %q: %w", re, err)
		}
		c.includeRes = append(c.includeRes, r)
	}

	if c.Concurrency < 1 {
		c.Concurrency = 1
	}
	if c.BrowserPool < 1 {
		c.BrowserPool = 1
	}
	if c.Timeout <= 0 {
		c.Timeout = 15 * time.Second
	}
	return nil
}

// InScope decides whether a URL is within the authorised scan range.
// This is the gate the crawler and the scanner have to pass before every request they send.
func (c *Config) InScope(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	host := u.Hostname()
	if host == "" {
		return false
	}
	ok := false
	for _, m := range c.allowMatchers {
		if m.match(host) {
			ok = true
			break
		}
	}
	if !ok {
		return false
	}
	// The user's --exclude / --include regexes are written in "a human-readable form" (删除 ("delete"), name='x'), while in the URLs
	// the crawler hands over, the non-ASCII bytes, the quotes and the spaces have already been encoded into %XX by the
	// browser's rules (normalizeURL), so a regex matched against the encoded form does not match --
	// and a link of the "删除" kind that should have been excluded gets let in and scanned. So both forms are tried: for
	// exclude, any match excludes; for include, any match counts as a match. That can only exclude more / include more
	// than looking at the raw form alone, it never lets through a URL that was excluded before. When no regex is
	// configured (the default), or when the URL has no %, nothing extra is done.
	decoded := ""
	if (len(c.excludeRes) > 0 || len(c.includeRes) > 0) && strings.IndexByte(rawURL, '%') >= 0 {
		decoded = percentDecodeLenient(rawURL)
	}
	for _, r := range c.excludeRes {
		if r.MatchString(rawURL) || (decoded != "" && r.MatchString(decoded)) {
			return false
		}
	}
	if len(c.includeRes) > 0 {
		hit := false
		for _, r := range c.includeRes {
			if r.MatchString(rawURL) || (decoded != "" && r.MatchString(decoded)) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

// percentDecodeLenient decodes the valid %XX in a string into bytes and leaves the invalid ones (a lone %, %zz) as they are.
// url.PathUnescape cannot be used: it errors out on the whole string at the first bad escape, and a URL mixing in a bare
// percent sign such as "?q=100%&op=%E5%88%A0" is exactly the common crawler input. The result is only used for regex
// matching, it is never taken to a request.
func percentDecodeLenient(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHexByte(s[i+1]) && isHexByte(s[i+2]) {
			b.WriteByte(unhexByte(s[i+1])<<4 | unhexByte(s[i+2]))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isHexByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhexByte(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

// IsDangerous decides whether a URL points at a destructive action. The crawler should not click links of this kind on its own.
//
// The verdict looks only at the part after the scheme and the host: the path, the query string and
// the fragment. The keyword table is there to recognise an "action", and a hostname is not an
// action -- the old code did a substring match against the whole URL, so as soon as the target
// hostname carried drop / exit / remove / delete / purge (dropzone.example.com, exit.example.org),
// every single URL on that site became a "destructive link", even the starting URL itself was
// skipped, and the whole scan could not fetch a single page.
//
// Every keyword verdict on the path and the query string is exactly as strict as before
// (?action=delete, ?redirect=/logout, /admin/delete/1 all still match); the only thing relaxed is
// the hostname.
func (c *Config) IsDangerous(rawURL string) bool {
	low := strings.ToLower(withoutHost(rawURL))
	for _, kw := range defaultDangerous {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// DangerousKeyword returns the first keyword that made rawURL be judged a destructive action, or an empty string when nothing matched.
//
// It is only used in the ledger to explain "why this link was skipped" (shown to the user in the
// coverage notice); whether a URL is let through is still decided by IsDangerous alone -- the two
// use the same table and the same verdict text, and a caller should ask IsDangerous first and only
// then use this to get the keyword, never take its result to decide whether to let a URL through.
func (c *Config) DangerousKeyword(rawURL string) string {
	low := strings.ToLower(withoutHost(rawURL))
	for _, kw := range defaultDangerous {
		if strings.Contains(low, kw) {
			return kw
		}
	}
	return ""
}

// HostInScope looks only at whether the hostname falls within the allowed range, not at the --exclude / --include regexes.
//
// Also only for the ledger: when a link is turned away by InScope, it tells apart "the host is
// outside the authorised range" (the user may want to add --scope) from "the host has no problem,
// an exclude rule blocked it". The scope gate itself is still InScope.
func (c *Config) HostInScope(host string) bool {
	for _, m := range c.allowMatchers {
		if m.match(host) {
			return true
		}
	}
	return false
}

// withoutHost strips the "scheme://host[:port]" prefix and returns the path, query string and fragment after it.
//
// Anything uncertain returns the whole string unchanged (keeping the verdict as strict as before):
// no scheme://, a "://" appearing inside the path or the query string (/go?u=http://x/logout), a
// host part carrying unusual characters (user info user:pw@, a semicolon, whitespace, a non-numeric
// port) -- in these shapes it is better to judge a few extra URLs dangerous than to let one
// genuinely destructive URL through because the parse came out misshapen.
func withoutHost(raw string) string {
	i := strings.Index(raw, "://")
	if i <= 0 || !isSchemeToken(raw[:i]) {
		return raw
	}
	rest := raw[i+3:]
	// A backslash also ends the host: a browser treats http://a.com\logout as /logout.
	end := strings.IndexAny(rest, "/?#\\")
	if end < 0 {
		end = len(rest)
	}
	if !isPlainHostPort(rest[:end]) {
		return raw
	}
	return rest[end:]
}

// isSchemeToken decides whether s is a valid URL scheme (starts with a letter, then letters, digits and +-.).
func isSchemeToken(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case i > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.'):
		default:
			return false
		}
	}
	return len(s) > 0
}

// isPlainHostPort decides whether s is an ordinary "host[:port]": the host is made of letters, digits and . - _
// (including the IPv6 bracket form and non-ASCII internationalised domain names), and the port can only be digits.
func isPlainHostPort(s string) bool {
	host, port := s, ""
	if strings.HasPrefix(s, "[") { // an IPv6 literal, such as [::1]:8080
		j := strings.IndexByte(s, ']')
		if j < 0 {
			return false
		}
		for k := 1; k < j; k++ {
			c := s[k]
			if !(c == ':' || c == '.' || c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return false
			}
		}
		host, port = "", s[j+1:]
		if port != "" {
			if port[0] != ':' {
				return false
			}
			port = port[1:]
		}
	} else if j := strings.LastIndexByte(s, ':'); j >= 0 {
		host, port = s[:j], s[j+1:]
	}
	for k := 0; k < len(port); k++ {
		if port[k] < '0' || port[k] > '9' {
			return false
		}
	}
	for k := 0; k < len(host); k++ {
		c := host[k]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '.' || c == '-' || c == '_' || c >= 0x80) {
			return false
		}
	}
	return true
}

// SkipParam decides whether a given parameter should be skipped for injection.
func (c *Config) SkipParam(name string) bool {
	low := strings.ToLower(name)
	for _, s := range c.SkipParams {
		if strings.ToLower(s) == low {
			return true
		}
	}
	return false
}

// PinnedHeader reports whether the user fixed the value of this request header.
//
// Bug bounty programs often require an identifying User-Agent, or a custom header, on every single
// request. A header probe replaces that header's value with the probe string, so a header the user
// pinned must never be taken as an injection point: that one request would go out without the
// value the program demands.
func (c *Config) PinnedHeader(name string) bool {
	for k := range c.Headers {
		if strings.EqualFold(k, name) {
			return true
		}
	}
	if strings.EqualFold(name, "User-Agent") {
		return c.UserAgent != "" && c.UserAgent != DefaultUserAgent
	}
	return false
}

// ApplyAuth attaches the authentication information from the configuration to the request headers.
//
// It fills one in only when the request has not set that header yet. A request header is itself one
// of the injection points, and if this overwrote unconditionally, an injection aimed at User-Agent
// or Referer would be wiped out by us.
func (c *Config) ApplyAuth(h http.Header) {
	if h == nil {
		return
	}
	setIfAbsent := func(k, v string) {
		if v != "" && h.Get(k) == "" {
			h.Set(k, v)
		}
	}
	for k, v := range c.Headers {
		setIfAbsent(k, v)
	}
	setIfAbsent("Cookie", c.Cookies)
	setIfAbsent("User-Agent", c.UserAgent)
	ApplyFingerprint(h)
}
