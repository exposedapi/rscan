package config

import "testing"

// The user's --exclude / --include regexes are written in "a human-readable form" (删除 ("delete"), name='x'), while in the URLs the
// crawler hands over, the non-ASCII bytes, the quotes and the spaces have already been encoded into %XX by normalizeURL.
// InScope has to try both forms: for exclude, any match excludes; for include, any match counts as a match -- that can
// only exclude more / include more than looking at the raw form alone, it never lets through a URL that was excluded before.

func compiled(t *testing.T, tune func(*Config)) *Config {
	t.Helper()
	c := Default()
	c.Targets = []string{"https://ex.com/"}
	tune(c)
	if err := c.Compile(); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestInScopeExcludeMatchesReadableAndEncodedForm(t *testing.T) {
	c := compiled(t, func(c *Config) { c.ExcludeRe = []string{`删除`, `name='x'`, `op=drop table`} })
	cases := []struct {
		url  string
		want bool
	}{
		// the encoded form (what the crawler actually hands over): a regex written in the readable form must be able to exclude it
		{"https://ex.com/admin?op=%E5%88%A0%E9%99%A4&id=3", false},
		{"https://ex.com/q?name=%27x%27", false},
		{"https://ex.com/q?op=drop%20table", false},
		{"https://ex.com/q?op=%64rop%20table", false}, // a form where the letters are encoded too
		// the raw form: excluded just as before the change
		{"https://ex.com/admin?op=删除&id=3", false},
		{"https://ex.com/q?name='x'", false},
		// URLs mixing in a bare percent sign (url.PathUnescape errors out on the whole string): the other valid escapes are still decoded
		{"https://ex.com/admin?q=100%&op=%E5%88%A0%E9%99%A4", false},
		{"https://ex.com/admin?q=%zz&op=%E5%88%A0%E9%99%A4", false},
		{"https://ex.com/admin?op=%E5%88%A", true}, // an incomplete escape is not decoded, so it does not match either
		// control: unrelated URLs are unaffected
		{"https://ex.com/admin?op=ok&id=4", true},
		{"https://ex.com/q?name=%27y%27", true},
		{"https://ex.com/a%20b?x=1", true},
		{"https://ex.com/", true},
	}
	for _, tc := range cases {
		if got := c.InScope(tc.url); got != tc.want {
			t.Errorf("InScope(%q) = %v, want %v", tc.url, got, tc.want)
		}
	}
}

// A regex written in the encoded form (%E5%88%A0) still works: the raw match is still tried.
func TestInScopeExcludeWrittenInEncodedFormStillWorks(t *testing.T) {
	c := compiled(t, func(c *Config) { c.ExcludeRe = []string{`%E5%88%A0%E9%99%A4`} })
	if c.InScope("https://ex.com/admin?op=%E5%88%A0%E9%99%A4") {
		t.Error("an exclude regex written in the encoded form should still take effect")
	}
	if !c.InScope("https://ex.com/admin?op=ok") {
		t.Error("control: an unrelated URL should be in scope")
	}
}

func TestInScopeIncludeMatchesReadableAndEncodedForm(t *testing.T) {
	c := compiled(t, func(c *Config) { c.IncludeRe = []string{`搜索`, `^https://ex\.com/news/`} })
	cases := []struct {
		url  string
		want bool
	}{
		{"https://ex.com/s?kw=%E6%90%9C%E7%B4%A2", true}, // the encoded form matches via the decode
		{"https://ex.com/s?kw=搜索", true},                 // the raw form matches
		{"https://ex.com/news/1", true},
		{"https://ex.com/other?kw=%E5%85%B6%E4%BB%96", false},
		{"https://ex.com/other", false},
	}
	for _, tc := range cases {
		if got := c.InScope(tc.url); got != tc.want {
			t.Errorf("InScope(%q) = %v, want %v", tc.url, got, tc.want)
		}
	}
}

// control: with no regex configured nothing extra is done (the scope verdict is exactly as before the change), and the host allowlist is still the first gate.
func TestInScopeWithoutRegexesUnchanged(t *testing.T) {
	c := compiled(t, func(c *Config) {})
	for _, u := range []string{"https://ex.com/a?x=%E4%B8%AD", "https://ex.com/a?x=%zz", "https://sub.ex.com/"} {
		if !c.InScope(u) {
			t.Errorf("InScope(%q) should be true", u)
		}
	}
	if c.InScope("https://evil.com/a?x=%E4%B8%AD") {
		t.Error("a host not on the allowlist must be out of scope")
	}
	// an exclude regex must not flip "the host is out of scope" into "in scope"
	c2 := compiled(t, func(c *Config) { c.ExcludeRe = []string{`zzz`} })
	if c2.InScope("https://evil.com/%7A%7A%7A") {
		t.Error("when the host is not on the allowlist it is out of scope no matter how the regexes match")
	}
}

func TestPercentDecodeLenient(t *testing.T) {
	cases := map[string]string{
		"":                              "",
		"abc":                           "abc",
		"%41%62c":                       "Abc",
		"%e4%b8%ad":                     "中",
		"100%":                          "100%",
		"%zz%41":                        "%zzA",
		"%4":                            "%4",
		"a%2":                           "a%2",
		"%%41":                          "%A",
		"x%25y":                         "x%y",
		"%E5%88%A0%E9%99%A4&id=%27x%27": "删除&id='x'",
	}
	for in, want := range cases {
		if got := percentDecodeLenient(in); got != want {
			t.Errorf("percentDecodeLenient(%q) = %q, want %q", in, got, want)
		}
	}
}
