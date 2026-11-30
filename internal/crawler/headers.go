package crawler

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// Response-header reconnaissance.
//
// What this adds is a zero-cost channel: the headers of every response are already in hand, and
// previously not a single byte of them was read.
//
// The most valuable one is the CSP. In order for its own front end to run, a site has to write
// every host it calls into connect-src / script-src / frame-src -- that is an authoritative
// host list written by the application itself, more accurate than any passive data source.
// Measured in practice, a single response from the github.com home page reports
// api.github.com, uploads.github.com, collector.github.com,
// gist.github.com, github.githubassets.com. Under a wildcard scan these are all in scope,
// and several of them are not necessarily findable in certificate transparency logs or in the archives.
//
// Not one extra request has to be sent.

// linkHeaderRe takes the URL inside the angle brackets of a Link header.
var linkHeaderRe = regexp.MustCompile(`<([^>]{1,600})>`)

// cspSkipDirectives are the directives whose values are not URLs.
//
// The value of trusted-types is a policy name (default dompurify), the value of report-to is
// a reporting group name -- visiting them as hosts is nothing but a wasted request.
var cspSkipDirectives = map[string]bool{
	"sandbox": true, "report-to": true, "trusted-types": true,
	"require-trusted-types-for": true, "upgrade-insecure-requests": true,
	"block-all-mixed-content": true, "plugin-types": true, "referrer": true,
}

// maxHeaderURLs is the maximum number of URLs adopted from the headers of a single response.
//
// A large site's CSP can list hundreds of hosts, the vast majority of them third-party analytics and ads.
// The scope check blocks all of them, but cutting first saves pointless parsing.
const maxHeaderURLs = 80

// MineHeaders mines hosts and endpoints out of the response headers.
//
// It only parses and normalises, it makes no scope decision -- the authorised range is the business of the crawler layer.
func MineHeaders(base *url.URL, h http.Header) []string {
	if base == nil || h == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		if len(out) >= maxHeaderURLs {
			return
		}
		u := headerURL(base, raw)
		if u == "" || seen[u] {
			return
		}
		seen[u] = true
		out = append(out, u)
	}

	for _, key := range []string{"Content-Security-Policy", "Content-Security-Policy-Report-Only"} {
		for _, v := range h.Values(key) {
			for _, src := range cspSources(v) {
				add(src)
			}
		}
	}

	// The Link header carries preloads and pagination. The stylesheets, scripts and fonts of rel=preload are not entries,
	// but what rel=alternate / canonical / next / prev point at are real pages.
	for _, v := range h.Values("Link") {
		for _, m := range linkHeaderRe.FindAllStringSubmatch(v, 40) {
			add(m[1])
		}
	}

	// A redirect handed down by the server. The front end follows it; if the crawler does not, the whole path breaks off.
	for _, v := range h.Values("Refresh") {
		if u := refreshURL(v); u != "" {
			add(u)
		}
	}

	// WordPress writes its xmlrpc entry straight into the header, and it is a genuine endpoint.
	for _, v := range h.Values("X-Pingback") {
		add(v)
	}

	// A specific cross-origin allow-list entry -- a partner host the site admits to itself. * carries no information.
	for _, v := range h.Values("Access-Control-Allow-Origin") {
		if v != "*" {
			add(v)
		}
	}
	return out
}

// cspSources takes every source that looks like a URL out of one CSP value.
func cspSources(v string) []string {
	var out []string
	for _, part := range strings.Split(v, ";") {
		fields := strings.Fields(part)
		if len(fields) < 2 {
			continue
		}
		if cspSkipDirectives[strings.ToLower(fields[0])] {
			continue
		}
		for _, tok := range fields[1:] {
			// 'self' 'none' 'unsafe-inline' 'nonce-xxx' 'sha256-xxx'
			if strings.HasPrefix(tok, "'") {
				continue
			}
			// data: blob: https: ws: -- a scheme allow-list, not a host
			if strings.HasSuffix(tok, ":") {
				continue
			}
			if tok == "*" || tok == "" {
				continue
			}
			// *.example.com does not name names, but the apex domain is usually real and worth a try.
			//
			// The asterisk can follow the scheme (https://*.example.com), so stripping only the beginning is not enough --
			// missing that form builds a fake hostname "*.example.com" that cannot be resolved,
			// wastes one request for nothing, and looks like a real finding in the log.
			tok = strings.Replace(tok, "://*.", "://", 1)
			tok = strings.TrimPrefix(tok, "*.")
			if strings.Contains(tok, "*") {
				continue // an asterisk in the middle (a.*.b.com) cannot be assembled into a specific host
			}
			out = append(out, tok)
		}
	}
	return out
}

// headerURL normalises one fragment from the headers into an absolute URL, and returns an empty string if it does not look like a URL.
func headerURL(base *url.URL, raw string) string {
	sameOrigin := base.Scheme + "://" + strings.ToLower(base.Host) // hostnames are case-insensitive, lowercase both sides before comparing
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 700 {
		return ""
	}
	// A bare host in the headers has no scheme, one has to be added before it can be parsed.
	// Follow the page's own scheme -- if the site is on HTTPS, its sibling hosts usually are too.
	if !strings.Contains(raw, "//") && !strings.HasPrefix(raw, "/") {
		raw = base.Scheme + "://" + raw
	}
	abs := resolve(base, raw)
	if abs == "" {
		return ""
	}
	u, err := url.Parse(abs)
	if err != nil || u.Host == "" {
		return ""
	}
	// A hostname has to look like a hostname. The CSP mixes in policy names (default dompurify) and hashes,
	// and this check is the one that keeps them out -- but only for fragments where "the host changed".
	//
	// A same-origin path does not have to pass it: report-uri /csp-report writes a path on this very site,
	// and the host is the current one. Checking everything alike would kill this site off too -- measured in practice, when scanning by IP
	// the top-level domain of 127.0.0.1 is "1", and both the CSP and the Link header channels break off entirely.
	if sameOrigin != "" && u.Scheme+"://"+strings.ToLower(u.Host) == sameOrigin {
		if hasStaticSuffix(u.Path) {
			return ""
		}
		return abs
	}
	host := strings.ToLower(u.Hostname())
	if !hostLooksReal(host) {
		return ""
	}
	if specHosts[host] || hasStaticSuffix(u.Path) {
		return ""
	}
	return abs
}
