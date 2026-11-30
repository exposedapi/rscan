package verify

import (
	"context"
	"net/url"
	"reflect"
	"testing"

	"github.com/chromedp/cdproto/network"
)

func TestCookieAppliesRules(t *testing.T) {
	mk := func(domain, path string, secure bool) *network.Cookie {
		return &network.Cookie{Name: "n", Domain: domain, Path: path, Secure: secure}
	}
	cases := []struct {
		c    *network.Cookie
		url  string
		want bool
	}{
		{mk("example.com", "/", false), "http://example.com/a", true},               // host-only
		{mk("example.com", "/", false), "http://sub.example.com/a", false},          // host-only does not include subdomains
		{mk(".example.com", "/", false), "http://sub.example.com/a", true},          // a domain cookie includes subdomains
		{mk(".example.com", "/", false), "http://example.com/", true},               // ... and the apex domain itself
		{mk(".example.com", "/", false), "http://notexample.com/", false},           // a mere suffix string is not enough
		{mk("example.com", "/", true), "http://example.com/", false},                // Secure is not given to http
		{mk("example.com", "/", true), "https://example.com/", true},                //
		{mk("example.com", "/app", false), "http://example.com/app", true},          // exact path
		{mk("example.com", "/app", false), "http://example.com/app/x", true},        // path prefix + slash
		{mk("example.com", "/app", false), "http://example.com/application", false}, // path prefix but not at a separator
		{mk("example.com", "/app/", false), "http://example.com/app/x", true},
		{mk("example.com", "/other", false), "http://example.com/", false},
	}
	for _, c := range cases {
		u := mustURL(t, c.url)
		if got := cookieApplies(c.c, u); got != c.want {
			t.Errorf("%+v %s: got %v want %v", *c.c, c.url, got, c.want)
		}
	}
}

func TestCookieNamesForIsSortedDedupedAndBounded(t *testing.T) {
	cs := []*network.Cookie{
		{Name: "b", Domain: "example.com", Path: "/"},
		{Name: "a", Domain: ".example.com", Path: "/"},
		{Name: "a", Domain: "example.com", Path: "/x"}, // the same name is not repeated
		{Name: "other", Domain: "other.com", Path: "/"},
	}
	got := cookieNamesFor(cs, "http://example.com/x/y")
	if !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("got %v", got)
	}
	var many []*network.Cookie
	for i := 0; i < cookieNamesMax+50; i++ {
		many = append(many, &network.Cookie{Name: string(rune('a'+i%26)) + string(rune('a'+i/26)), Domain: "example.com", Path: "/"})
	}
	if n := len(cookieNamesFor(many, "http://example.com/")); n != cookieNamesMax {
		t.Fatalf("should be capped at %d: %d", cookieNamesMax, n)
	}
	if cookieNamesFor(cs, "::bad") != nil {
		t.Fatal("a bad address returns empty")
	}
}

func TestCookieParamFromKeepsHostOnlyAndDomainScope(t *testing.T) {
	hostOnly := cookieParamFrom(&network.Cookie{Name: "a", Value: "1", Domain: "example.com", Path: "/p", Secure: true, Session: true})
	if hostOnly.Domain != "" || hostOnly.URL != "https://example.com/p" || hostOnly.Expires != nil {
		t.Fatalf("host-only must be written with a URL, and a session cookie carries no expiry: %+v", hostOnly)
	}
	dom := cookieParamFrom(&network.Cookie{Name: "a", Value: "1", Domain: ".example.com", Path: "/", Expires: 4102444800})
	if dom.Domain != ".example.com" || dom.URL != "" || dom.Expires == nil {
		t.Fatalf("a domain cookie must carry Domain and an expiry: %+v", dom)
	}
}

func TestCookieDigestChangesWithValue(t *testing.T) {
	a := &network.Cookie{Name: "a", Value: "1", Domain: "x.com", Path: "/"}
	b := &network.Cookie{Name: "a", Value: "2", Domain: "x.com", Path: "/"}
	if cookieDigest(a) == cookieDigest(b) || cookieKey(a) != cookieKey(b) {
		t.Fatal("when the value of one cookie changes the digest should change and the key should not")
	}
}

func TestBGObserverRecordsFirstOnly(t *testing.T) {
	o := NewBGObserver()
	if _, ok := o.Cookies(); ok {
		t.Fatal("there should be no value while nobody has reported")
	}
	ctx := WithBGObserver(context.Background(), o)
	NoteBGCookies(ctx, []string{"a", "b"})
	NoteBGCookies(ctx, []string{"c"})
	if got, ok := o.Cookies(); !ok || !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("records the first time only: %v %v", got, ok)
	}
	NoteBGCookies(context.Background(), []string{"x"}) // no observer: nothing happens
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
