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
		{mk("example.com", "/", false), "http://sub.example.com/a", false},          // host-only 不含子域
		{mk(".example.com", "/", false), "http://sub.example.com/a", true},          // 域 cookie 含子域
		{mk(".example.com", "/", false), "http://example.com/", true},               // ... 和主域本身
		{mk(".example.com", "/", false), "http://notexample.com/", false},           // 不能只是后缀字符串
		{mk("example.com", "/", true), "http://example.com/", false},                // Secure 不给 http
		{mk("example.com", "/", true), "https://example.com/", true},                //
		{mk("example.com", "/app", false), "http://example.com/app", true},          // 路径精确
		{mk("example.com", "/app", false), "http://example.com/app/x", true},        // 路径前缀 + 斜杠
		{mk("example.com", "/app", false), "http://example.com/application", false}, // 路径前缀但不在分隔处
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
		{Name: "a", Domain: "example.com", Path: "/x"}, // 同名不重复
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
		t.Fatalf("应当封顶 %d: %d", cookieNamesMax, n)
	}
	if cookieNamesFor(cs, "::bad") != nil {
		t.Fatal("坏地址返回空")
	}
}

func TestCookieParamFromKeepsHostOnlyAndDomainScope(t *testing.T) {
	hostOnly := cookieParamFrom(&network.Cookie{Name: "a", Value: "1", Domain: "example.com", Path: "/p", Secure: true, Session: true})
	if hostOnly.Domain != "" || hostOnly.URL != "https://example.com/p" || hostOnly.Expires != nil {
		t.Fatalf("host-only 要用 URL 写入, 会话 cookie 不带过期: %+v", hostOnly)
	}
	dom := cookieParamFrom(&network.Cookie{Name: "a", Value: "1", Domain: ".example.com", Path: "/", Expires: 4102444800})
	if dom.Domain != ".example.com" || dom.URL != "" || dom.Expires == nil {
		t.Fatalf("域 cookie 要带 Domain 和过期: %+v", dom)
	}
}

func TestCookieDigestChangesWithValue(t *testing.T) {
	a := &network.Cookie{Name: "a", Value: "1", Domain: "x.com", Path: "/"}
	b := &network.Cookie{Name: "a", Value: "2", Domain: "x.com", Path: "/"}
	if cookieDigest(a) == cookieDigest(b) || cookieKey(a) != cookieKey(b) {
		t.Fatal("同一个 cookie 值变了摘要应当变, 键不变")
	}
}

func TestBGObserverRecordsFirstOnly(t *testing.T) {
	o := NewBGObserver()
	if _, ok := o.Cookies(); ok {
		t.Fatal("没人报告时不该有值")
	}
	ctx := WithBGObserver(context.Background(), o)
	NoteBGCookies(ctx, []string{"a", "b"})
	NoteBGCookies(ctx, []string{"c"})
	if got, ok := o.Cookies(); !ok || !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("只记第一次: %v %v", got, ok)
	}
	NoteBGCookies(context.Background(), []string{"x"}) // 没有观察者: 无事发生
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
