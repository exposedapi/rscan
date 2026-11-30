package config

import (
	"net/http"
	"strings"
	"testing"
)

// TestUserAgentLooksLikeBrowser is a guard test.
//
// As soon as the default User-Agent carries a word such as scanner, bot or crawler, a CDN like
// Akamai returns a 403 outright. Measured: a UA carrying "scanner" got a 403, the "HeadlessChrome"
// that headless Chrome reports for itself got a 403 just the same, and only an ordinary Chrome UA
// got through.
// Once blocked, the whole scan ends with "no vulnerabilities found", and that conclusion is false.
func TestUserAgentLooksLikeBrowser(t *testing.T) {
	ua := strings.ToLower(DefaultUserAgent)
	for _, bad := range []string{"scan", "bot", "crawler", "spider", "headless", "python", "curl", "go-http"} {
		if strings.Contains(ua, bad) {
			t.Errorf("the default UA must not contain a word like %q that a CDN refuses outright: %s", bad, DefaultUserAgent)
		}
	}
	for _, want := range []string{"mozilla/5.0", "applewebkit", "chrome", "safari"} {
		if !strings.Contains(ua, want) {
			t.Errorf("the default UA should be a complete browser identifier, missing %q: %s", want, DefaultUserAgent)
		}
	}
}

// TestFingerprintHeadersComplete verifies the fingerprint headers are complete.
// Changing the User-Agent alone is not enough: measured on the same target, swapping the UA alone
// still got a 403, and only filling in Sec-Fetch-* and Sec-Ch-Ua-* got it through. What the CDN
// checks is the self-consistency of the whole set of headers.
func TestFingerprintHeadersComplete(t *testing.T) {
	h := http.Header{}
	ApplyFingerprint(h)

	required := []string{
		"Accept", "Accept-Language", "Upgrade-Insecure-Requests",
		"Sec-Fetch-Dest", "Sec-Fetch-Mode", "Sec-Fetch-Site", "Sec-Fetch-User",
		"Sec-Ch-Ua", "Sec-Ch-Ua-Mobile", "Sec-Ch-Ua-Platform",
	}
	for _, k := range required {
		if h.Get(k) == "" {
			t.Errorf("missing browser fingerprint header %s", k)
		}
	}
}

// TestFingerprintDoesNotOverride verifies a header that already exists does not get overwritten.
// A request header is itself one of the injection points, and overwriting would wipe out the test
// aimed at request headers.
func TestFingerprintDoesNotOverride(t *testing.T) {
	h := http.Header{}
	h.Set("Accept-Language", "custom value")
	h.Set("Sec-Fetch-Site", "same-origin")
	ApplyFingerprint(h)

	if h.Get("Accept-Language") != "custom value" {
		t.Errorf("a header already set should not be overwritten, got %q", h.Get("Accept-Language"))
	}
	if h.Get("Sec-Fetch-Site") != "same-origin" {
		t.Errorf("a header already set should not be overwritten, got %q", h.Get("Sec-Fetch-Site"))
	}
	if h.Get("Sec-Fetch-Dest") == "" {
		t.Error("a header that was not set should still be filled in")
	}
}

// TestApplyAuthKeepsInjectedHeaders verifies a request header injection is not wiped out by the authentication configuration.
func TestApplyAuthKeepsInjectedHeaders(t *testing.T) {
	cfg := Default()
	cfg.UserAgent = "the UA from the config"
	cfg.Cookies = "a=1"

	h := http.Header{}
	h.Set("User-Agent", "the injected payload")
	cfg.ApplyAuth(h)

	if h.Get("User-Agent") != "the injected payload" {
		t.Errorf("the injection aimed at User-Agent was overwritten by the config, got %q", h.Get("User-Agent"))
	}
	if h.Get("Cookie") != "a=1" {
		t.Errorf("the Cookie that was not set should still be filled in, got %q", h.Get("Cookie"))
	}
}

// TestSeedURLsStillScoped verifies URLs fed in from outside are bound by the scope just the same.
// If a URL list could get around the scope, the scan would hit assets outside the authorised range.
func TestSeedURLsStillScoped(t *testing.T) {
	cfg := Default()
	cfg.Targets = []string{"https://inside.com/"}
	cfg.SeedURLs = []string{"https://outside.com/a", "https://inside.com/b"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	if cfg.InScope("https://outside.com/a") {
		t.Error("a fed URL should not widen the scope")
	}
	if !cfg.InScope("https://inside.com/b") {
		t.Error("a fed URL inside the scope should be accepted")
	}
}
