package crawler

import (
	"net/url"
	"strings"
	"testing"
)

// c2OldNormalizePassiveScheme is a verbatim copy of normalizePassive from before
// the single change to the port/scheme handling (the session token step is left
// out, the corpus has no tokens); it is used to compare entry by entry.
func c2OldNormalizePassive(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "//") {
		raw = "https:" + raw
	}
	if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	if u.Port() == "80" || u.Port() == "443" {
		u.Host = u.Hostname()
	}
	if u.Scheme == "http" {
		u.Scheme = "https"
	}
	u.Fragment = ""
	if u.Path == "" {
		u.Path = "/"
	}
	if strings.ContainsAny(u.Path, " \"<>{}|^") {
		return ""
	}
	return u.String()
}

// An http URL on a non-default port must not be rewritten to https: that is
// speaking TLS at a cleartext port, so the handshake is bound to fail.
func TestNormalizePassiveKeepsHTTPOnNonDefaultPort(t *testing.T) {
	for in, want := range map[string]string{
		// the change: a non-default port stays http
		"http://a.com:8080/x?y=1":      "http://a.com:8080/x?y=1",
		"http://a.com:8000/":           "http://a.com:8000/",
		"http://a.com:8080":            "http://a.com:8080/",
		"http://[::1]:8000/p":          "http://[::1]:8000/p",
		"http://127.0.0.1:3000/a#frag": "http://127.0.0.1:3000/a",
		// existing behaviour unchanged: http on the default port (or with no port written) is still unified to https
		"http://a.com:80/x":  "https://a.com/x",
		"http://a.com/x":     "https://a.com/x",
		"http://a.com":       "https://a.com/",
		"http://a.com:443/x": "https://a.com/x",
		"//a.com/x":          "https://a.com/x",
		"//a.com:8080/x":     "https://a.com:8080/x", // the protocol-relative form fills in https anyway
		// https is unaffected: a non-default port is kept, the default port is stripped
		"https://a.com:8443/x":     "https://a.com:8443/x",
		"https://a.com:443/x":      "https://a.com/x",
		"https://a.com:80/x":       "https://a.com/x",
		"https://a.com/x":          "https://a.com/x",
		"https://a.com:8080/x?q=1": "https://a.com:8080/x?q=1",
	} {
		if got := normalizePassive(in); got != want {
			t.Errorf("normalizePassive(%q) = %q, want %q", in, got, want)
		}
	}
}

// Comparison: across a large batch of scheme x host x port x path combinations
// the old and the new implementation differ in exactly one way --
// "http, and a port that is neither empty nor 80/443" -- and the difference is
// precisely that the scheme stays http.
func TestNormalizePassiveOnlyDiffersOnNonDefaultHTTPPort(t *testing.T) {
	schemes := []string{"http://", "https://", "//"}
	hosts := []string{"a.com", "www.a.com", "127.0.0.1", "[::1]", "a-b.c_d.com"}
	ports := []string{"", ":80", ":443", ":8080", ":8443", ":8000", ":3000", ":0", ":65535", ":81", ":4430"}
	paths := []string{"", "/", "/a/b?c=d", "/a b", "/%22", "/x#f"}

	diffs := 0
	for _, s := range schemes {
		for _, h := range hosts {
			for _, p := range ports {
				for _, path := range paths {
					in := s + h + p + path
					old, got := c2OldNormalizePassive(in), normalizePassive(in)
					if old == got {
						continue
					}
					diffs++
					nonDefault := s == "http://" && p != "" && p != ":80" && p != ":443"
					if !nonDefault {
						t.Errorf("normalizePassive(%q) = %q, before the change %q: only \"http + non-default port\" is allowed to differ", in, got, old)
						continue
					}
					if !strings.HasPrefix(old, "https://") || got != "http://"+strings.TrimPrefix(old, "https://") {
						t.Errorf("normalizePassive(%q) = %q, should be exactly the http version of %q from before the change", in, got, old)
					}
				}
			}
		}
	}
	if diffs == 0 {
		t.Fatal("no difference at all: the comparison corpus does not cover http URLs on a non-default port")
	}
	t.Logf("comparison: %d entries differ between old and new, all of them http + non-default port", diffs)
}

// Archive absorption: an http URL on a non-default port stays http both as a
// seed and as an injection point's base URL.
func TestAbsorbPassiveKeepsPlainHTTPPortSeeds(t *testing.T) {
	c := c2NewCrawler(t, "https://example.com/")
	seeds, _ := c.AbsorbPassive([]string{
		"http://example.com:8080/app/search?q=1",
		"http://example.com/home?x=1",
	})
	got := strings.Join(seeds, "\n")
	if !strings.Contains(got, "http://example.com:8080/app/search?q=1") {
		t.Errorf("the seed on port 8080 should stay http, got:\n%s", got)
	}
	if strings.Contains(got, "https://example.com:8080") {
		t.Errorf("https://example.com:8080 should not appear:\n%s", got)
	}
	if !strings.Contains(got, "https://example.com/home?x=1") {
		t.Errorf("an http seed on the default port is still changed to https:\n%s", got)
	}
	for _, p := range c.Points() {
		if strings.Contains(p.Base.URL, ":8080") && !strings.HasPrefix(p.Base.URL, "http://example.com:8080/") {
			t.Errorf("the injection point base URL has the wrong scheme: %s", p.Base.URL)
		}
	}
}

// On real archives: every difference between the old and the new
// normalizePassive is "http + non-default port", and how many there are is
// counted. The corpus is not distributed with the repository, see
// c2EachRealArchive.
func TestNormalizePassivePortOnRealArchives(t *testing.T) {
	total, diffs := 0, 0
	c2EachRealArchive(t, func(name string, urls []string) {
		n := 0
		for _, raw := range urls {
			total++
			old, got := c2OldNormalizePassive(raw), normalizePassive(raw)
			if old == got {
				continue
			}
			n++
			diffs++
			if !strings.HasPrefix(raw, "http://") || got != "http://"+strings.TrimPrefix(old, "https://") {
				t.Errorf("%s: %q differs between old and new (%q vs %q), but is not http + non-default port", name, raw, got, old)
			}
		}
		t.Logf("%s: %d entries, %d of them stay http because of a non-default port", name, len(urls), n)
	})
	t.Logf("%d entries in total, %d changed", total, diffs)
}
