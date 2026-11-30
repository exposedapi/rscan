package engine

import (
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
)

func wildcardCfg(t *testing.T, seeds ...string) *config.Config {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{"https://example.com/"}
	cfg.AllowHosts = []string{"*.example.com"}
	cfg.SeedURLs = seeds
	if err := cfg.Compile(); err != nil {
		t.Fatalf("config compile failed: %v", err)
	}
	return cfg
}

func has(hosts []string, want string) bool {
	for _, h := range hosts {
		if h == want {
			return true
		}
	}
	return false
}

// The hosts a wildcard scan discovers must each be queried against the archives.
//
// This one was bought with a silent failure. The first version looked only at the subdomains
// passive.Collect returns, and that list only has values once --passive-subdomains is on; a
// wildcard scan takes another route -- discoverHosts queries the subdomains, probes them for
// liveness, merges them, and then writes them into cfg.SeedURLs.
//
// The result was that the per-host query never ran once on a wildcard scan, with not a single line
// in the log, and that is precisely its only genuinely useful case: the domain-level query of a
// single-host scan only ever queries that one host; it is when dozens of hosts are crammed into one
// domain-level sample that the small hosts have their quota eaten up by the giant site.
func TestWildcardDiscoveredHostsAreQueried(t *testing.T) {
	cfg := wildcardCfg(t,
		"https://sh.game.example.com/",
		"https://gf.game.example.com/",
		"https://isale.land.example.com/",
	)
	got := inScopeHosts(cfg, nil, "example.com")

	for _, want := range []string{"sh.game.example.com", "gf.game.example.com", "isale.land.example.com"} {
		if !has(got, want) {
			t.Errorf("host %s discovered by the wildcard did not enter the per-host query list: %v", want, got)
		}
	}
	if !has(got, "example.com") {
		t.Errorf("the target host itself should be queried too: %v", got)
	}
}

// Both sources must be accepted: the ones the wildcard discovered, and the ones
// --passive-subdomains found.
func TestBothHostSourcesAreMerged(t *testing.T) {
	cfg := wildcardCfg(t, "https://a.example.com/")
	got := inScopeHosts(cfg, []string{"b.example.com"}, "example.com")

	if !has(got, "a.example.com") || !has(got, "b.example.com") {
		t.Errorf("the two sources should be merged, got %v", got)
	}
}

// A duplicate host counts only once.
func TestDuplicateHostsAreDeduped(t *testing.T) {
	cfg := wildcardCfg(t,
		"https://a.example.com/", "https://a.example.com/x", "http://a.example.com/")
	got := inScopeHosts(cfg, []string{"a.example.com"}, "example.com")

	n := 0
	for _, h := range got {
		if h == "a.example.com" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("the same host appeared %d times: %v", n, got)
	}
}

// Not one host outside the scope may be queried.
//
// This boundary must not be loosened: a domain turned up by certificate transparency or by the
// archives does not mean there is permission to scan it.
func TestOutOfScopeHostsAreRejected(t *testing.T) {
	cfg := wildcardCfg(t, "https://ok.example.com/", "https://evil.com/", "https://example.com.evil.com/")
	got := inScopeHosts(cfg, []string{"also-evil.net"}, "example.com")

	for _, bad := range []string{"evil.com", "example.com.evil.com", "also-evil.net"} {
		if has(got, bad) {
			t.Errorf("host %s outside the scope was let in: %v", bad, got)
		}
	}
	if !has(got, "ok.example.com") {
		t.Errorf("a host in scope was lost instead: %v", got)
	}
}

// Internal hosts are not sent off to third-party archives -- those services will not find anything,
// while the very fact that "we are scanning this domain" leaks to a third party instead.
func TestInternalHostsAreNotQueried(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []string{"https://app.internal/"}
	cfg.AllowHosts = []string{"*.internal", "localhost"}
	cfg.SeedURLs = []string{"https://api.internal/", "http://localhost:8080/"}
	if err := cfg.Compile(); err != nil {
		t.Fatalf("config compile failed: %v", err)
	}
	for _, h := range inScopeHosts(cfg, nil, "app.internal") {
		if strings.HasSuffix(h, ".internal") || h == "localhost" {
			t.Errorf("internal host %s should not be sent off to the archives", h)
		}
	}
}

// The result order must be stable: the target host first, the other hosts sorted by name.
// Without the sort, two scans of the same target would each query a different subset of hosts
// (there is a cap that truncates).
func TestHostOrderIsStable(t *testing.T) {
	cfg := wildcardCfg(t, "https://z.example.com/", "https://a.example.com/", "https://m.example.com/")
	first := inScopeHosts(cfg, nil, "example.com")
	for i := 0; i < 3; i++ {
		got := inScopeHosts(cfg, nil, "example.com")
		if strings.Join(got, ",") != strings.Join(first, ",") {
			t.Fatalf("the two results differ:\n  %v\n  %v", first, got)
		}
	}
	if first[0] != "example.com" {
		t.Errorf("the target host should come first, got %v", first)
	}
	rest := first[1:]
	for i := 1; i < len(rest); i++ {
		if rest[i-1] > rest[i] {
			t.Errorf("the other hosts should be sorted by name, got %v", rest)
			break
		}
	}
}

func TestHostOfSeed(t *testing.T) {
	cases := map[string]string{
		"https://a.example.com/":      "a.example.com",
		"http://b.example.com:8080/x": "b.example.com",
		"  https://c.example.com/  ":  "c.example.com",
		"not a url":                   "",
		"":                            "",
	}
	for in, want := range cases {
		if got := hostOfSeed(in); got != want {
			t.Errorf("hostOfSeed(%q) = %q, want %q", in, got, want)
		}
	}
}
