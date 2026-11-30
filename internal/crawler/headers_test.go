package crawler

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func hdr(pairs ...string) http.Header {
	h := http.Header{}
	for i := 0; i+1 < len(pairs); i += 2 {
		h.Add(pairs[i], pairs[i+1])
	}
	return h
}

func mustBase(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("base URL parse failed: %v", err)
	}
	return u
}

// The real CSP of github.com, copied over verbatim.
//
// A single response reports five hosts, three of which -- api / uploads / collector -- are genuine
// API hosts. Under a wildcard scan they are all inside the authorised range -- and this list is
// written by the application itself, more authoritative than any passive data source.
const githubCSP = `default-src 'none'; base-uri 'self'; ` +
	`child-src github.githubassets.com github.com/assets-cdn/worker/ gist.github.com/assets-cdn/worker/; ` +
	`connect-src 'self' uploads.github.com www.githubstatus.com collector.github.com api.github.com; ` +
	`script-src github.githubassets.com; ` +
	`require-trusted-types-for 'script'; trusted-types default dompurify`

func TestCSPRevealsHosts(t *testing.T) {
	got := MineHeaders(mustBase(t, "https://github.com/"), hdr("Content-Security-Policy", githubCSP))
	for _, want := range []string{
		"https://uploads.github.com/",
		"https://collector.github.com/",
		"https://api.github.com/",
		"https://gist.github.com/assets-cdn/worker/",
	} {
		if !hasStr(got, want) {
			t.Errorf("%s in the CSP was not adopted, got %v", want, got)
		}
	}
}

// The CSP mixes in keywords, scheme names and policy names, and none of them is a host.
//
// Without blocking them, every response would stuff a pile of junk URLs like 'self', data: and
// dompurify into the queue -- what gets mined is not intelligence, it is wasted requests.
func TestCSPKeywordsAreNotHosts(t *testing.T) {
	got := MineHeaders(mustBase(t, "https://github.com/"), hdr("Content-Security-Policy", githubCSP))
	for _, bad := range got {
		for _, frag := range []string{"self", "none", "dompurify", "data:", "script'"} {
			if u, _ := url.Parse(bad); u != nil && u.Hostname() == frag {
				t.Errorf("treated %s as a host: %s", frag, bad)
			}
		}
	}
	// a policy name has no dot, it should not become a URL
	if hasStr(got, "https://dompurify/") || hasStr(got, "https://default/") {
		t.Errorf("the trusted-types policy name was treated as a host: %v", got)
	}
}

// A wildcard source takes its apex domain -- the specific subdomain cannot be guessed, but the apex one is usually real.
func TestCSPWildcardTakesApex(t *testing.T) {
	got := MineHeaders(mustBase(t, "https://x.example.net/"),
		hdr("Content-Security-Policy", "connect-src *.api.example.net"))
	if !hasStr(got, "https://api.example.net/") {
		t.Errorf("the wildcard source did not take the apex domain, got %v", got)
	}
}

// Static resources in the Link header are not entries, but alternate / next point at real pages.
func TestLinkHeaderSkipsStaticKeepsPages(t *testing.T) {
	got := MineHeaders(mustBase(t, "https://a.example.net/"), hdr("Link",
		`</app/main.css>; rel=preload; as=style, </list?page=2>; rel=next`))
	if hasStr(got, "https://a.example.net/app/main.css") {
		t.Errorf("a stylesheet should not enter the queue: %v", got)
	}
	if !hasStr(got, "https://a.example.net/list?page=2") {
		t.Errorf("the next page was not adopted: %v", got)
	}
}

// A redirect handed down by the server. The front end follows it; if the crawler does not, the whole path breaks off.
func TestRefreshHeaderIsFollowed(t *testing.T) {
	got := MineHeaders(mustBase(t, "https://a.example.net/"), hdr("Refresh", "0;url=/portal/home"))
	if !hasStr(got, "https://a.example.net/portal/home") {
		t.Errorf("the Refresh header was not followed, got %v", got)
	}
}

// WordPress writes its xmlrpc entry straight into the header, and that is a genuine endpoint.
func TestPingbackIsAnEndpoint(t *testing.T) {
	got := MineHeaders(mustBase(t, "https://blog.example.net/"),
		hdr("X-Pingback", "https://blog.example.net/xmlrpc.php"))
	if !hasStr(got, "https://blog.example.net/xmlrpc.php") {
		t.Errorf("X-Pingback was not adopted, got %v", got)
	}
}

// Allowing * carries no information; allowing one specific origin is the real hint.
func TestCORSStarIsIgnored(t *testing.T) {
	if got := MineHeaders(mustBase(t, "https://a.example.net/"),
		hdr("Access-Control-Allow-Origin", "*")); len(got) != 0 {
		t.Errorf("* should produce no URL, got %v", got)
	}
	got := MineHeaders(mustBase(t, "https://a.example.net/"),
		hdr("Access-Control-Allow-Origin", "https://partner.example.net"))
	if !hasStr(got, "https://partner.example.net/") {
		t.Errorf("the specific origin was not adopted, got %v", got)
	}
}

func TestHeadersEmptyIsSafe(t *testing.T) {
	if got := MineHeaders(mustBase(t, "https://a.example.net/"), http.Header{}); len(got) != 0 {
		t.Errorf("empty headers should return empty, got %v", got)
	}
	if got := MineHeaders(nil, hdr("Content-Security-Policy", githubCSP)); len(got) != 0 {
		t.Errorf("should return empty when there is no base URL")
	}
}

// A wildcard source with a scheme must not build a fake hostname.
//
// In https://*.example.net the asterisk cannot be stripped by stripping only the beginning; the
// result is an unresolvable "*.example.net" -- one request wasted for nothing, and it looks like a real finding in the log.
func TestWildcardWithSchemeIsHandled(t *testing.T) {
	got := MineHeaders(mustBase(t, "https://a.example.net/"),
		hdr("Content-Security-Policy", "connect-src https://*.api.example.net http://*.cdn.example.net"))
	for _, u := range got {
		if strings.Contains(u, "*") {
			t.Errorf("built a fake host with an asterisk: %s", u)
		}
	}
	if !hasStr(got, "https://api.example.net/") {
		t.Errorf("the apex domain was not taken, got %v", got)
	}
}

// An asterisk in the middle cannot be assembled into a specific host, so give up outright.
func TestMidWildcardIsDropped(t *testing.T) {
	got := MineHeaders(mustBase(t, "https://a.example.net/"),
		hdr("Content-Security-Policy", "connect-src a.*.example.net"))
	for _, u := range got {
		if strings.Contains(u, "*") {
			t.Errorf("built a fake host with an asterisk: %s", u)
		}
	}
}
