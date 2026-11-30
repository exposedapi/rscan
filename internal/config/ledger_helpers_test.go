package config

import "testing"

// DangerousKeyword is only there for the ledger to explain "why this link was skipped": it must always move in step with
// IsDangerous -- for any URL, IsDangerous is true if and only if DangerousKeyword is non-empty. Whether a URL is let
// through still depends on IsDangerous alone.
func TestDangerousKeywordAgreesWithIsDangerous(t *testing.T) {
	cfg := Default()
	var urls []string
	for _, kw := range defaultDangerous {
		urls = append(urls,
			"http://t.example/"+kw,
			"http://t.example/a/"+kw+"/1",
			"http://t.example/x?do="+kw,
			"http://t.example/x?next=/"+kw+"#f",
			"http://t.example/X/"+kw+"Z",
			"http://"+kw+".t.example/", // a keyword in the hostname does not count (see IsDangerous)
			"http://t.example:8080/"+kw,
		)
	}
	urls = append(urls, "http://t.example/", "http://t.example/a/b?c=d", "javascript:void(0)", "/relative/logout", "/relative/ok", "")
	for _, u := range urls {
		if got, want := cfg.DangerousKeyword(u) != "", cfg.IsDangerous(u); got != want {
			t.Errorf("%q: DangerousKeyword non-empty = %v, IsDangerous = %v", u, got, want)
		}
	}
	for u, want := range map[string]string{
		"http://t.example/logout":      "logout",
		"http://t.example/exit-poll":   "exit",
		"http://t.example/a?x=DELETE":  "delete",
		"http://t.example/ok":          "",
		"http://exit.example.org/safe": "",
	} {
		if got := cfg.DangerousKeyword(u); got != want {
			t.Errorf("DangerousKeyword(%q) = %q, want %q", u, got, want)
		}
	}
}

// HostInScope looks only at the host: its relation to InScope is InScope = HostInScope && not turned away by an exclude rule (and http/https).
func TestHostInScopeMatchesInScopeWithoutRegexes(t *testing.T) {
	cfg := Default()
	cfg.Targets = []string{"https://www.example.com/"}
	cfg.AllowHosts = []string{"*.cdn.example.net", "api.partner.org"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{
		"www.example.com", "WWW.EXAMPLE.COM", "sub.www.example.com", "example.com", "x.cdn.example.net",
		"cdn.example.net", "api.partner.org", "evil.partner.org", "other.org", "127.0.0.1", "www.example.com.evil.org",
	} {
		in := cfg.InScope("https://" + host + "/p")
		if got := cfg.HostInScope(host); got != in {
			t.Errorf("%s: HostInScope = %v, InScope = %v (should be identical when there is no exclude rule)", host, got, in)
		}
	}
	// a link turned away by an exclude rule: the host is in scope and InScope is false -- this is how the ledger tells "off-site" apart from "excluded".
	cfg2 := Default()
	cfg2.Targets = []string{"https://www.example.com/"}
	cfg2.ExcludeRe = []string{`/private`}
	if err := cfg2.Compile(); err != nil {
		t.Fatal(err)
	}
	if cfg2.InScope("https://www.example.com/private/x") || !cfg2.HostInScope("www.example.com") {
		t.Error("a link turned away by an exclude rule: InScope should be false, HostInScope should be true")
	}
}
