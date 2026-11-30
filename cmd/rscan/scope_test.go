package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/engine"
)

// The range the historical URLs are queried over must hug the scope.
//
// This line guards a real failure: scanning dg.example.net, the query went out for the registered domain example.net,
// and of the 60000 entries the archives returned, 0 belonged to the target host -- the quota was filled up by bbs.example.net,
// and what came back was all shut out by the scope, so the query was wasted and took a minute longer as well.
func TestPassiveURLScopeFollowsScope(t *testing.T) {
	cases := []struct {
		name  string
		host  string
		allow []string
		want  string
	}{
		{"by default only the target host is scanned, so only the target host is queried", "dg.example.net", nil, "dg.example.net"},
		{"the wildcard covers the target, query the apex domain", "dg.example.net", []string{"*.example.net"}, "example.net"},
		{"the wildcard does not cover the target, do not widen", "dg.example.net", []string{"*.example.com"}, "dg.example.net"},
		{"take the widest one", "a.b.example.net", []string{"*.b.example.net", "*.example.net"}, "example.net"},
		{"a non-wildcard entry does not widen the range", "dg.example.net", []string{"other.example.net"}, "dg.example.net"},
		{"the wildcard is exactly equal to the target host", "example.net", []string{"*.example.net"}, "example.net"},
		{"the target is the apex domain in the first place", "example.net", nil, "example.net"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := &config.Config{AllowHosts: c.allow}
			if got := engine.PassiveURLScope(cfg, c.host); got != c.want {
				t.Fatalf("host %q scope %v: got %q, want %q", c.host, c.allow, got, c.want)
			}
		})
	}
}

// A wildcard target has to widen the archive query to the apex domain.
//
// Under a wildcard the whole apex domain is inside the scope, and only querying the archives by the apex domain gets everything;
// the other way round, without a wildcard only the target host can be queried. This one depends on buildConfig leaving the wildcard apex domain in AllowHosts.
func TestWildcardTargetWidensArchiveQuery(t *testing.T) {
	cfg, err := buildConfig([]string{"*.example.net"}, &flags{})
	if err != nil {
		t.Fatalf("building the config failed: %v", err)
	}
	if got := engine.PassiveURLScope(cfg, "dg.example.net"); got != "example.net" {
		t.Fatalf("the range the archives are queried over under a wildcard target is %q, want example.net", got)
	}

	plain, err := buildConfig([]string{"https://dg.example.net/"}, &flags{})
	if err != nil {
		t.Fatalf("building the config failed: %v", err)
	}
	if got := engine.PassiveURLScope(plain, "dg.example.net"); got != "dg.example.net" {
		t.Fatalf("the range the archives are queried over under an ordinary target is %q, want dg.example.net", got)
	}
}

// With only --url-file given, the targets have to be derivable from the list itself.
//
// The targets also decide the scope, and if they cannot be derived the URLs fed in by hand are the very ones the scope keeps outside the door.
func TestURLFileDerivesTargets(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, "urls.txt")
	body := "https://a.example.com/x?p=1\nhttps://a.example.com/y\nhttps://b.example.com/z\n"
	if err := os.WriteFile(list, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := buildConfig(nil, &flags{urlFile: list})
	if err != nil {
		t.Fatalf("building the config with only the list given failed: %v", err)
	}
	if len(cfg.Targets) != 2 {
		t.Fatalf("the derived targets are %v, want one for each of the two hosts", cfg.Targets)
	}
	for _, u := range []string{"https://a.example.com/x?p=1", "https://b.example.com/z"} {
		if !cfg.InScope(u) {
			t.Errorf("the URL %s from the list is not in the scope after all", u)
		}
	}
	if cfg.InScope("https://c.example.com/z") {
		t.Error("a host that is not in the list should not be in the scope")
	}
}
