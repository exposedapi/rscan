package block

import (
	"strings"
	"testing"
)

// TestLargePageNeverBlocked is the most important one in this layer.
//
// Words like cloudflare and forbidden turning up inside a normal application page is a very
// common thing. If the page is judged a block page because of that, the scanner gives up
// outright on a site it could have scanned, and it also prints the false verdict "blocked by
// the WAF" against a healthy target.
func TestLargePageNeverBlocked(t *testing.T) {
	big := "<html><head><title>TV5MONDE - Recherche</title></head><body>" +
		strings.Repeat("the normal body text of a news article.", 8000) +
		"<script src=\"https://cdnjs.cloudflare.com/ajax/libs/jquery/3.6.0/jquery.min.js\"></script>" +
		"</body></html>"
	if len(big) < 100000 {
		t.Fatalf("the test data should be large enough, got %d", len(big))
	}
	if Looks(ExtractTitle(big), big, len(big)) {
		t.Error("a large normal page should not be judged a block page")
	}
	if LooksHTTP(200, big) {
		t.Error("a large page with status 200 should not be judged blocked")
	}
	// Even with a suspicious status code, enough content still shows it is a real page
	if LooksHTTP(403, big) {
		t.Error("a large page should be real content even at 403, not a block page")
	}
}

// TestForbiddenCityArticle covers a normal article whose title contains a sensitive word.
func TestForbiddenCityArticle(t *testing.T) {
	body := "<html><head><title>The Forbidden City reopens</title></head><body>" +
		strings.Repeat("article text ", 3000) + "</body></html>"
	if Looks("The Forbidden City reopens", body, len(body)) {
		t.Error("a normal article whose title contains forbidden should not be judged a block page")
	}
}

func TestRealBlockPagesDetected(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
	}{
		{"Akamai", 403, "<HTML><HEAD><TITLE>Access Denied</TITLE></HEAD><BODY><H1>Access Denied</H1>" +
			"You don't have permission to access this on this server. https://errors.edgesuite.net/18.af</BODY></HTML>"},
		{"Cloudflare challenge", 503, "<html><head><title>Just a moment...</title></head><body>cloudflare ray id</body></html>"},
		{"F5 ASM", 403, "<html><body>The requested URL was rejected. Please consult with your administrator.</body></html>"},
		{"extremely short page with no title", 403, "<html><body>denied</body></html>"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if !LooksHTTP(c.status, c.body) {
				t.Errorf("should be recognised as a block page (status %d, %d bytes)", c.status, len(c.body))
			}
		})
	}
}

// TestNormalSmallResponses covers responses that are small in size but normal.
func TestNormalSmallResponses(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
	}{
		{"normal 404", 404, "<html><head><title>Page Not Found</title></head><body>The page could not be found</body></html>"},
		{"normal permission refusal", 403, "<html><head><title>No Permission</title></head><body>You do not have permission to view this order</body></html>"},
		{"short application page", 200, "<html><head><title>Order Details</title></head><body>Order number 12345</body></html>"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if LooksHTTP(c.status, c.body) {
				t.Errorf("a normal response should not be judged a block page")
			}
		})
	}
}

func TestExtractTitle(t *testing.T) {
	cases := map[string]string{
		"<html><head><title>Hello</title></head></html>": "Hello",
		"<TITLE>  Spaced  </TITLE>":                      "Spaced",
		"<title lang=\"en\">With Attr</title>":           "With Attr",
		"<html><body>no title</body></html>":             "",
		"<title>unclosed":                                "",
	}
	for in, want := range cases {
		if got := ExtractTitle(in); got != want {
			t.Errorf("ExtractTitle(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestNotFoundPageIsNotBlocked covers a misjudgement that was hit for real.
//
// The 404 page of the Go standard library is one single line of plain text, both short and
// without a title. The earlier grounds were "short and without a title counts as blocked", and
// the result was that an ordinary 404 on the local practice target made the scanner report
// "blocked by the WAF", and switched off the query string probe into the bargain.
func TestNotFoundPageIsNotBlocked(t *testing.T) {
	body := "404 page not found" + string(rune(10))
	if Looks(ExtractTitle(body), body, len(body)) {
		t.Error("an ordinary 404 page should not be judged a block page")
	}
	if LooksHTTP(404, body) {
		t.Error("status 404 should not be judged blocked")
	}
	// Only the same page together with a 403 gives reason to suspect a protection device
	if !LooksHTTP(403, body) {
		t.Error("an extremely short response with 403 and no title should be judged blocked")
	}
}
