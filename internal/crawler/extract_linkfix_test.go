package crawler

import (
	"bufio"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// Link fidelity: however the browser writes the link, that is how we send it.
//
// Three places where we differed from the browser:
//   - a Tab / line feed / carriage return embedded in an href: the browser deletes them entirely
//     before parsing; Go's url.Parse simply errors out and the whole link is lost;
//   - a bare space / quote / angle bracket / non-ASCII byte in the query string: the browser encodes
//     it as %XX; we sent it verbatim, which is a malformed three-token request line, the server
//     answers 400, and this page can never be fetched (its parameters did get registered as
//     injection points, yet not one real request was ever made);
//   - hostname case: HTTP://EX.COM/a and ex.com/a are the same page, yet they are two different
//     dedup keys, so the same page is fetched twice.
//
// normalizeURL is the dedup-key entry point for every source (crawl, start target, sitemap, passive
// archive, ...), so the control cases cover the spellings that must not change as well.

func TestNormalizeURLFoldsHostCaseOnly(t *testing.T) {
	if a, b := normalizeURL("HTTP://EX.COM/a"), normalizeURL("http://ex.com/a"); a != b {
		t.Errorf("hostnames differing only in case should be the same dedup key: %q vs %q", a, b)
	}
	cases := map[string]string{
		"http://EX.COM:8080/x?A=B": "http://ex.com:8080/x?A=B",
		"https://Ex.Com:443/P/Q":   "https://ex.com/P/Q",
		"http://ex.com:80/a#frag":  "http://ex.com/a",
		"http://EX.com":            "http://ex.com/",
	}
	for in, want := range cases {
		if got := normalizeURL(in); got != want {
			t.Errorf("normalizeURL(%q) = %q, want %q (only the hostname is folded, the case of the path and the query string must be kept)", in, got, want)
		}
	}
}

func TestNormalizeURLEncodesRawQueryBytes(t *testing.T) {
	cases := map[string]string{
		"http://ex.com/z?q=a b":                      "http://ex.com/z?q=a%20b",
		"http://ex.com/s?kw=中文&b=1":                  "http://ex.com/s?kw=%E4%B8%AD%E6%96%87&b=1",
		"http://ex.com/q?x='a'&y=<b>":                "http://ex.com/q?x=%27a%27&y=%3Cb%3E",
		`http://ex.com/q?x="a"`:                      "http://ex.com/q?x=%22a%22",
		"http://ex.com/g?name=\xd6\xd0\xce\xc4":      "http://ex.com/g?name=%D6%D0%CE%C4", // raw bytes from a GBK page
		"http://ex.com/m?a=%41 b":                    "http://ex.com/m?a=%41%20b",         // an existing %XX is left alone, the rest is encoded
		"http://ex.com/e?x=%E4%B8%AD&r=a%20b&p=100%": "http://ex.com/e?x=%E4%B8%AD&r=a%20b&p=100%",
	}
	for in, want := range cases {
		if got := normalizeURL(in); got != want {
			t.Errorf("normalizeURL(%q) = %q, want %q", in, got, want)
		}
	}
	// control: an already valid spelling does not change by a single byte (including + ; ~ , : @ ,
	// the characters the browser does not encode either)
	for _, same := range []string{
		"http://ex.com/p?a=1&b=2",
		"http://ex.com/p?a=b+c;d=~e,f:g@h",
		"http://ex.com/p?q=%E4%B8%AD%E6%96%87",
		"http://ex.com/p?",
		"http://ex.com/p?a[]=1&a[]=2",
		"http://ex.com/a%20b/c?x=1",
	} {
		if got := normalizeURL(same); got != same {
			t.Errorf("a valid spelling should not change: %q -> %q", same, got)
		}
	}
}

// When there is no byte to encode, return it verbatim and allocate nothing (every link goes through
// here, no overhead may be added to the hot path).
func TestEncodeRawQueryDoesNotAllocateWhenClean(t *testing.T) {
	q := "a=1&b=%E4%B8%AD&c=x+y"
	if n := testing.AllocsPerRun(100, func() { _ = encodeRawQuery(q) }); n != 0 {
		t.Errorf("a clean query string should not allocate, got %.0f times", n)
	}
}

func TestResolveDeletesTabAndNewlineLikeABrowser(t *testing.T) {
	base, _ := url.Parse("https://ex.com/dir/page.html")
	cases := map[string]string{
		"/se\tarch?q=1":            "https://ex.com/search?q=1",
		"/search?q=a&\n  page=2":   "https://ex.com/search?q=a&%20%20page=2", // the line feed is deleted, the spaces after it are real spaces and get encoded
		"/a\r\n/b":                 "https://ex.com/a/b",
		"\n  /lead?x=1  \n":        "https://ex.com/lead?x=1",
		"java\nscript:alert(1)":    "",
		"jav\tascript:alert(1)":    "",
		"ma\nilto:a@b.c":           "",
		"/plain?x=1&y=2":           "https://ex.com/plain?x=1&y=2",
		"rel/a?x=1":                "https://ex.com/dir/rel/a?x=1",
		"\t\n":                     "",
		"HTTPS://OTHER.COM/Up?A=1": "https://other.com/Up?A=1",
	}
	for in, want := range cases {
		if got := resolve(base, in); got != want {
			t.Errorf("resolve(%q) = %q, want %q", in, got, want)
		}
	}
}

// rawHTTPSite is a small site that takes requests over raw TCP: it records the verbatim text of every
// request line (net/http's server would rewrite or reject a malformed request line for us, so we
// could not see what the client actually sent). Page content is looked up by path; a path that is
// not in the table gets an empty page back.
type rawHTTPSite struct {
	ln    net.Listener
	mu    sync.Mutex
	lines []string
	pages map[string]string
}

func newRawHTTPSite(t *testing.T, pages map[string]string) *rawHTTPSite {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &rawHTTPSite{ln: ln, pages: pages}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(conn)
		}
	}()
	return s
}

func (s *rawHTTPSite) serve(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	line, err := r.ReadString('\n')
	if err != nil {
		return
	}
	line = strings.TrimRight(line, "\r\n")
	for { // eat the request headers
		h, err := r.ReadString('\n')
		if err != nil || strings.TrimRight(h, "\r\n") == "" {
			break
		}
	}
	s.mu.Lock()
	s.lines = append(s.lines, line)
	s.mu.Unlock()
	path := ""
	if f := strings.Fields(line); len(f) >= 2 {
		path = f[1]
	}
	body := s.pages[path]
	if body == "" {
		body = "<html><body>empty</body></html>"
	}
	fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
}

func (s *rawHTTPSite) url(path string) string { return "http://" + s.ln.Addr().String() + path }

func (s *rawHTTPSite) requestLines() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.lines...)
}

// When the extracted links actually go out on the wire they are encoded and the request line is a
// valid three-token one; a link with an embedded line feed must still be fetched; and a page that was
// fetched can carry on downwards (before the change the bare-space page returned 400 and every link
// behind it was cut off).
func TestExtractedLinkHitsTheWireEncoded(t *testing.T) {
	site := newRawHTTPSite(t, map[string]string{
		"/": "<html><body>" +
			"<a href=\"/z?q=a b\">space</a>" +
			"<a href=\"/s?kw=中文&b=1\">utf8</a>" +
			"<a href=\"/q?x='a'&y=<b>\">quote</a>" +
			"<a href=\"/nl\n?x=1\">newline</a>" +
			"<a href=\"/e?x=%E4%B8%AD&r=a%20b\">encoded</a>" +
			"</body></html>",
		"/z?q=a%20b": `<html><body><a href="/after/space">next</a></body></html>`,
	})
	c := c2Crawl(t, []string{site.url("/")}, nil)

	lines := site.requestLines()
	have := func(want string) bool {
		for _, l := range lines {
			if l == want {
				return true
			}
		}
		return false
	}
	for _, want := range []string{
		"GET /z?q=a%20b HTTP/1.1",
		"GET /s?kw=%E4%B8%AD%E6%96%87&b=1 HTTP/1.1",
		"GET /q?x=%27a%27&y=%3Cb%3E HTTP/1.1",
		"GET /nl?x=1 HTTP/1.1",
		"GET /e?x=%E4%B8%AD&r=a%20b HTTP/1.1", // what is already encoded must not be encoded twice
		"GET /after/space HTTP/1.1",           // the bare-space page was fetched, only then can the links behind it be followed
	} {
		if !have(want) {
			t.Errorf("the request line %q is missing from the wire\ngot: %q", want, lines)
		}
	}
	for _, l := range lines {
		if n := len(strings.Fields(l)); n != 3 {
			t.Errorf("a request line must be three tokens, method URL protocol, got %d tokens: %q", n, l)
		}
	}
	for _, p := range c.Pages() {
		if strings.ContainsAny(p, " <>\"'") {
			t.Errorf("a registered page URL should hold no bare space / quote / angle bracket: %q", p)
		}
	}
}

// Two spellings that differ only in hostname case are the same page: fetch it only once.
func TestHostCaseVariantsAreFetchedOnce(t *testing.T) {
	site := newRawHTTPSite(t, map[string]string{})
	_, port, _ := net.SplitHostPort(site.ln.Addr().String())
	site.pages["/"] = fmt.Sprintf(`<html><body><a href="HTTP://LocalHost:%s/same">a</a><a href="http://localhost:%s/same">b</a></body></html>`, port, port)
	c2Crawl(t, []string{"http://localhost:" + port + "/"}, nil)
	n := 0
	for _, l := range site.requestLines() {
		if strings.HasPrefix(l, "GET /same ") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("/same should be fetched only once, got %d times: %q", n, site.requestLines())
	}
}

// control (differential): normalizeURL differs from the implementation before the change on only two
// kinds of input -- a hostname with upper case in it, or a query string with a byte the browser would
// encode; for any other input it is identical byte for byte.
// It covers the dedup-key entry point shared by every source (target, sitemap, archive, session token
// URLs, ...), so two ready-made corpora plus a batch of tricky spellings are used for the comparison.
func TestNormalizeURLDiffersFromBeforeOnlyWhereIntended(t *testing.T) {
	old := func(raw string) string { // a verbatim copy of normalizeURL before the change
		u, err := url.Parse(raw)
		if err != nil {
			return raw
		}
		u.Fragment = ""
		if u.Path == "" {
			u.Path = "/"
		}
		if (u.Scheme == "http" && u.Port() == "80") || (u.Scheme == "https" && u.Port() == "443") {
			u.Host = u.Hostname()
		}
		return u.String()
	}
	extra := []string{
		"http://a.com/p?x=1#frag", "http://a.com", "HTTP://A.COM/P", "http://a.com/p?x=a b", "http://a.com/p?x=中文",
		"http://a.com/p?x=%zz", "http://a.com/p?x=%", "http://a.com/a b", "http://a.com/中文?x=1", "http://[::1]:8080/p?x=1",
		"http://[FE80::1]/p", "http://user:pw@A.com/p?x='1'", "mailto:a@b.c", "/relative?x=a b", "relative", "", "http://a.com/p?x=1&y=2;z=3",
		"http://a.com/p?q=%E4%B8%AD", "http://a.com/p?a=b#c d", "ftp://A.com/x", "http://a.com/p?a=1\x7f",
	}
	// The intended differences, each expected value hard-coded (it cannot be computed with
	// encodeRawQuery on the fly: computing the expectation with the encoder under test would let a
	// broken encoder pass). Every other URL in the corpus must be identical byte for byte to what it
	// was before the change.
	intended := map[string]string{
		"HTTP://A.COM/P":               "http://a.com/P",
		"http://a.com/p?x=a b":         "http://a.com/p?x=a%20b",
		"http://a.com/p?x=中文":          "http://a.com/p?x=%E4%B8%AD%E6%96%87",
		"http://[FE80::1]/p":           "http://[fe80::1]/p",
		"http://user:pw@A.com/p?x='1'": "http://user:pw@a.com/p?x=%271%27",
		"/relative?x=a b":              "/relative?x=a%20b",
		"ftp://A.com/x":                "ftp://a.com/x",
	}
	corpus := append(append(c2TokenlessCorpus(), c2TokenisedCorpus()...), extra...)
	changed := 0
	for _, in := range corpus {
		got, was := normalizeURL(in), old(in)
		want, isIntended := intended[in]
		if !isIntended {
			if got != was {
				t.Errorf("normalizeURL(%q) = %q, the difference from %q before the change is not among the intended ones", in, got, was)
			}
			continue
		}
		changed++
		if got != want {
			t.Errorf("normalizeURL(%q) = %q, want %q", in, got, want)
		}
		if was == want {
			t.Errorf("the intended difference %q is in fact identical to before the change, this case is meaningless", in)
		}
	}
	if changed != len(intended) {
		t.Errorf("there are %d intended differences, only %d of them were met in the corpus", len(intended), changed)
	}
	t.Logf("control over %d URLs, %d of which have an intended difference", len(corpus), changed)
}
