package config

import "net/http"

// DefaultUserAgent is the User-Agent the scanner uses by default.
//
// It has to disguise itself as a real browser here. Measurement shows CDNs such as Akamai refuse
// outright on the User-Agent: one carrying the word "scanner" gets a 403, and the "HeadlessChrome"
// that headless Chrome reports for itself gets a 403 just the same.
// Once refused, the crawler cannot even get the home page, and the whole scan ends with
// "no vulnerabilities found", a conclusion that is false -- more dangerous than an error, because
// it makes people believe the target is safe.
const DefaultUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) " +
	"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"

// browserFingerprint is the full set of request headers a modern Chrome carries when it starts a document navigation.
//
// Changing the User-Agent alone is not enough. Measured on the same target: swapping the UA alone
// still got a 403, and only filling in Sec-Fetch-* and Sec-Ch-Ua-* got it through.
// What the CDN checks is the self-consistency of the whole set of request headers, and a missing
// item is itself a bot signature.
var browserFingerprint = map[string]string{
	"Accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
	"Accept-Language":           "en-US,en;q=0.9",
	"Sec-Ch-Ua":                 `"Chromium";v="140", "Not=A?Brand";v="24", "Google Chrome";v="140"`,
	"Sec-Ch-Ua-Mobile":          "?0",
	"Sec-Ch-Ua-Platform":        `"Windows"`,
	"Sec-Fetch-Dest":            "document",
	"Sec-Fetch-Mode":            "navigate",
	"Sec-Fetch-Site":            "none",
	"Sec-Fetch-User":            "?1",
	"Upgrade-Insecure-Requests": "1",
}

// ApplyFingerprint fills in the browser fingerprint headers on a request.
// Headers that already exist are left alone, so that neither the request header injection test nor the user's own custom headers get overwritten.
func ApplyFingerprint(h http.Header) {
	if h == nil {
		return
	}
	for k, v := range browserFingerprint {
		if h.Get(k) == "" {
			h.Set(k, v)
		}
	}
}

// FingerprintHeaders returns a copy of the fingerprint headers, for the headless browser to use in sync.
func FingerprintHeaders() map[string]string {
	out := make(map[string]string, len(browserFingerprint))
	for k, v := range browserFingerprint {
		out[k] = v
	}
	return out
}
