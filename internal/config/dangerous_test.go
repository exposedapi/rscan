package config

import (
	"strings"
	"testing"
)

// oldIsDangerous is a verbatim copy of IsDangerous from before the change (a substring match
// against the whole URL), used to cross-check the new implementation item by item.
func oldIsDangerous(rawURL string) bool {
	low := strings.ToLower(rawURL)
	for _, kw := range defaultDangerous {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func hasKeyword(s string) bool {
	low := strings.ToLower(s)
	for _, kw := range defaultDangerous {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func newDangerCfg(t *testing.T, target string) *Config {
	t.Helper()
	cfg := Default()
	cfg.Targets = []string{target}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// A site whose hostname carries a keyword (dropzone.example.com has drop in it) should not have its whole site treated as destructive links.
func TestIsDangerousIgnoresHostName(t *testing.T) {
	cfg := newDangerCfg(t, "https://www.dropzone.example.com/")
	for _, u := range []string{
		"https://www.dropzone.example.com/",
		"https://www.dropzone.example.com",
		"https://www.dropzone.example.com/home",
		"https://www.dropzone.example.com/search?q=1",
		"https://www.dropzone.example.com:8443/home",
		"http://exit.example.org/",
		"https://remove.bg/upload",
		"https://www.purgecss.com/docs/getting-started#install",
		"https://delete.me/faq",
		"https://destroy-all.example.com/a",
		"https://logout.example.com/",
		"https://drop.例え.jp/a",
		"https://[::1]:8080/a",
		"HTTPS://DropBox.COM/Home",
	} {
		if cfg.IsDangerous(u) {
			t.Errorf("%s: only the hostname carries a keyword, should not be judged destructive", u)
		}
	}
}

// Not one verdict on the path or the query string may be loosened.
func TestIsDangerousStillCatchesPathAndQuery(t *testing.T) {
	cfg := newDangerCfg(t, "https://www.dropzone.example.com/")
	for _, u := range []string{
		// path
		"https://a.com/logout",
		"https://a.com/account/delete?id=1",
		"https://a.com/admin/delete/1",
		"https://a.com/user/reset-password",
		"https://a.com/items/remove/5",
		"https://a.com/x/LOGOUT",
		"https://a.com/x/Sign-Out",
		"https://a.com/api/v1/users/12/deactivate",
		"https://a.com/newsletter/unsubscribe",
		"https://a.com/cache/purge",
		"https://a.com/session/destroy",
		"https://a.com/dropdown/menu",     // a substring match is just this strict, kept unchanged
		"https://a.com/exiting",           // same as above
		"https://a.com/products/backdrop", // same as above
		// query string
		"https://a.com/?action=delete",
		"https://a.com/x?redirect=/logout",
		"https://a.com/x?a=1&op=remove&b=2",
		"https://a.com/search?q=how+to+remove+stains",
		"https://a.com/?utm_campaign=summer_drop",
		"https://a.com/x?next=https://b.com/logout",
		// fragment (the hash route of a single-page app)
		"https://a.com/#/logout",
		"https://a.com/app#!/delete/3",
		// hostname and path both carry one
		"https://www.dropzone.example.com/delete",
		"https://www.dropzone.example.com/x?action=drop",
		"https://exit.example.org/logout",
		// with no query string the keyword comes straight after the host
		"https://a.com?x=logout",
		"https://a.com#logout",
		"http://a.com\\logout", // backslash: a browser treats it as /logout
		// the path after the port
		"https://a.com:8443/logout",
		"http://127.0.0.1:8080/account/delete",
		"https://[::1]:8080/logout",
	} {
		if !cfg.IsDangerous(u) {
			t.Errorf("%s: the path/query string/fragment has a keyword in it, must be judged destructive", u)
		}
	}
}

// Shapes whose structure cannot be made out are all checked as a whole string, as strict as before the change.
func TestIsDangerousFallsBackToWholeStringWhenUnsure(t *testing.T) {
	cfg := newDangerCfg(t, "https://a.com/")
	for _, u := range []string{
		"logout",                                    // no scheme://
		"/logout",                                   // a relative path
		"dropzone.example.com/home",                 // no scheme, no way to tell which part is the host: check the whole string
		"//dropzone.example.com/home",               // the protocol-relative form, same as above
		"/go?u=http://x.com/ok&drop=1",              // "://" appears inside the query string, it is not a scheme separator
		"/go?u=http://x.com/logout",                 // same as above
		"https://user:pw@dropzone.example.com/home", // carries user info: do not guess, check the whole string
		"https://a.com;logout/",                     // the host part has a semicolon
		"https://a.com:80logout/",                   // a non-numeric port
		"https://a b.com/x drop",                    // whitespace
		"https://[::1/logout",                       // the bracket is not closed
		"1http://dropzone.example.com/x",            // not a valid scheme
		"https://%64rop.example.com/",               // a percent-encoded host: do not guess
		"https://a.com/x?u=://logout",               // what comes before "://" is already the path
		"data://a.com/x;logout,",                    // another scheme also has only its host stripped, a keyword in the path still matches
		"http://a.com:8080:9090/x;delete=1",         // several colons
	} {
		want := oldIsDangerous(u)
		if got := cfg.IsDangerous(u); got != want {
			t.Errorf("IsDangerous(%q) = %v, want identical to before the change %v", u, got, want)
		}
	}
}

// isPlainHostPort has three "check the whole string when uncertain" branches, each pinned
// separately: every one of them is a form where "the keyword appears only in the host part" --
// as soon as someone relaxes one of them, that URL goes from dangerous to safe because "the host
// part was stripped off", and the destructive-endpoint ban springs a leak.
//
//	'@' in the authority but no colon   http://logout@a.com/x   (user info, do not guess which part is the host)
//	'%' in the authority                http://exit%2eorg/      (a percent-encoded host, do not guess)
//	'[' not closed                      http://[exit/x          (a truncated IPv6 form)
//
// In the three existing URLs "https://user:pw@dropzone.example.com/home",
// "https://%64rop.example.com/" and "https://[::1/logout" the keyword is either in the path or
// comes with a colon, so relaxing these three branches would still let them pass, which means they
// cannot catch these three ways of changing the code.
func TestIsDangerousKeepsWholeStringForOddAuthorities(t *testing.T) {
	cfg := newDangerCfg(t, "https://a.com/")
	for _, u := range []string{
		"http://logout@a.com/x",
		"http://exit%2eorg/",
		"http://[exit/x",
		// variants of the same branch: the keyword in another position, another scheme, with a path or a query string
		"https://drop@a.com/",
		"https://user@remove.example.com/home",
		"ftp://delete%2eexample.com/",
		"https://a.com%2fexit/",
		"https://[drop/",
		"https://[purge?x=1",
	} {
		if !cfg.IsDangerous(u) {
			t.Errorf("%s: the host part cannot be made out, the whole string must be checked, and a keyword inside it should be judged destructive", u)
		}
		if got := withoutHost(u); got != u {
			t.Errorf("withoutHost(%q) = %q, an unusual host part must return the whole string unchanged", u, got)
		}
		if got, want := cfg.IsDangerous(u), oldIsDangerous(u); got != want {
			t.Errorf("IsDangerous(%q) = %v, want identical to before the change %v", u, got, want)
		}
	}
	// control: the same shapes with an ordinary host and no keyword anywhere else are still safe -- which shows the
	// verdicts above come from "check the whole string when it cannot be made out", not from these shapes themselves
	// being judged dangerous across the board.
	for _, u := range []string{
		"http://a.com/x",
		"http://a.com:8080/x",
		"http://[::1]/x",
		"http://[2001:db8::1]:8443/x",
	} {
		if cfg.IsDangerous(u) {
			t.Errorf("%s: an ordinary host and no keyword in the path, should not be judged destructive", u)
		}
	}
}

// Cross-check: compare the old and the new implementation over a large batch of
// host x path x query string x fragment combinations, proving the only behavioural difference is
// "the hostname no longer counts".
//
// Three assertions:
//  1. the new implementation's result is exactly "whether the path+query string+fragment has a
//     keyword" (known by construction);
//  2. the new implementation never judges a URL dangerous that was judged safe before the change
//     (only relax, never tighten);
//  3. every URL on which old and new differ is one where "the hostname carries a keyword while the
//     path+query string+fragment does not".
func TestIsDangerousBeforeAfterTable(t *testing.T) {
	cfg := newDangerCfg(t, "https://a.com/")

	hosts := []string{
		"a.com", "www.a.com", "www.a.com:8443", "127.0.0.1:8080", "[::1]:9000", "[2001:db8::1]",
		"a-b.c_d.com", "xn--e1afmkfd.xn--p1ai", "例え.jp", "a.com:80", "a.com:",
	}
	for _, kw := range defaultDangerous {
		hosts = append(hosts, kw+"box.com", "www."+kw+".example.org:8080")
	}
	schemes := []string{"http://", "https://", "HTTP://"}

	paths := []string{
		"", "/", "/index.html", "/a/b/c", "/search", "/products/12", "/about-us", "/a;b=c", "/news/2026-09-05",
		"/dir/file.php", "/%E4%B8%AD%E6%96%87", "/a%2Fb", "/api/v1/users", "/static/app.js",
	}
	for _, kw := range defaultDangerous {
		paths = append(paths, "/"+kw, "/a/"+kw+"/1", "/x/"+kw+".do", "/"+strings.ToUpper(kw))
	}
	queries := []string{
		"", "?", "?a=1", "?a=1&b=2", "?q=hello+world", "?next=/home", "?p=%2Fa%2Fb", "?a=1;b=2",
		"?next=https://b.com/ok",
	}
	for _, kw := range defaultDangerous {
		queries = append(queries, "?"+kw+"=1", "?a="+kw, "?redirect=/"+strings.ToUpper(kw))
	}
	frags := []string{"", "#top", "#/route/logout"}

	total, flipped := 0, 0
	byKw := map[string]int{}
	for _, h := range hosts {
		for _, s := range schemes {
			for _, p := range paths {
				for _, q := range queries {
					for _, f := range frags {
						u := s + h + p + q + f
						total++
						rest := p + q + f
						wantNew := hasKeyword(rest)
						got, old := cfg.IsDangerous(u), oldIsDangerous(u)

						if got != wantNew {
							t.Fatalf("IsDangerous(%q) = %v, the path+query string+fragment has a keyword=%v", u, got, wantNew)
						}
						if got && !old {
							t.Fatalf("IsDangerous(%q): it was safe before the change and has turned dangerous now -- only relaxing is allowed, tightening is not", u)
						}
						if got != old {
							flipped++
							if !hasKeyword(h) || hasKeyword(rest) {
								t.Fatalf("IsDangerous(%q): old and new differ, but not because \"only the hostname carries a keyword\"", u)
							}
							for _, kw := range defaultDangerous {
								if strings.Contains(strings.ToLower(h), kw) {
									byKw[kw]++
									break
								}
							}
						}
					}
				}
			}
		}
	}
	if flipped == 0 {
		t.Fatal("not a single difference: the cross-check corpus does not cover the case of a hostname carrying a keyword")
	}
	t.Logf("cross-checked %d URLs: old and new differ on %d, all of them \"only the hostname carries a keyword\"; by keyword: %v", total, flipped, byKw)
}

// The keyword table itself was never touched: it is the entire content of the destructive-endpoint ban.
func TestDefaultDangerousKeywordsUnchanged(t *testing.T) {
	want := "logout,signout,sign-out,log-out,exit,delete,remove,destroy,drop,purge,reset-password,deactivate,unsubscribe"
	if got := strings.Join(defaultDangerous, ","); got != want {
		t.Errorf("the default dangerous keywords changed:\n got %s\nwant %s", got, want)
	}
}

// List the output of withoutHost item by item, so that where the cut falls can be seen at a glance.
func TestWithoutHost(t *testing.T) {
	for in, want := range map[string]string{
		"https://a.com/x?y=1#z":       "/x?y=1#z",
		"https://a.com":               "",
		"https://a.com?x=1":           "?x=1",
		"https://a.com#f":             "#f",
		"http://a.com:8080/p":         "/p",
		"http://[::1]:8080/p":         "/p",
		"http://[::1]/p":              "/p",
		"http://a.com\\p":             "\\p",
		"HTTP://A.COM/P":              "/P",
		"https:///p":                  "/p",
		"https://例え.jp/p":             "/p",
		"https://a.com/go?u=http://b": "/go?u=http://b",
		"/go?u=http://b/x":            "/go?u=http://b/x",
		"a.com/p":                     "a.com/p",
		"https://u:p@a.com/p":         "https://u:p@a.com/p",
		"https://a.com:x/p":           "https://a.com:x/p",
	} {
		if got := withoutHost(in); got != want {
			t.Errorf("withoutHost(%q) = %q, want %q", in, got, want)
		}
	}
}
