package crawler

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// A target whose hostname contains drop/exit/remove/delete/purge (dropzone.example.com): the start
// URL must not be treated as a destructive link and skipped just because of the hostname -- that
// would leave the whole scan without a single page fetched.
//
// Run is driven with an already-cancelled context: only the "start URL admission" stretch runs, no
// request is sent at all.
func TestRunAdmitsStartURLWhoseHostContainsKeyword(t *testing.T) {
	for _, target := range []string{
		"https://www.dropzone.example.com/",
		"https://exit.example.org/",
		"http://purgecss.com:8080/docs",
	} {
		cfg := config.Default()
		cfg.Targets = []string{target}
		cfg.RateLimit = 0
		if err := cfg.Compile(); err != nil {
			t.Fatal(err)
		}
		c := New(cfg, httpx.New(cfg))
		var sink c2LogSink
		c.Log = sink.log
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_ = c.Run(ctx)

		if n := sink.count("skipped"); n != 0 {
			t.Errorf("%s: the start URL was skipped as out of scope / destructive: %v", target, sink.lines)
		}
		if !c.seenURL[normalizeURL(target)] {
			t.Errorf("%s: the start URL did not enter the crawl queue", target)
		}
	}

	// control: a start URL that really does carry a destructive keyword in its path is still skipped.
	for _, target := range []string{
		"https://www.dropzone.example.com/logout",
		"https://www.dropzone.example.com/account/delete",
	} {
		cfg := config.Default()
		cfg.Targets = []string{target}
		cfg.RateLimit = 0
		if err := cfg.Compile(); err != nil {
			t.Fatal(err)
		}
		c := New(cfg, httpx.New(cfg))
		var sink c2LogSink
		c.Log = sink.log
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_ = c.Run(ctx)
		if sink.count("skipped") != 1 || c.seenURL[normalizeURL(target)] {
			t.Errorf("%s: it carries a destructive keyword in its path and must be skipped: %v", target, sink.lines)
		}
	}
}

// Every destructive gate along the crawl path looks only at the path and the query string for a
// host like this too.
func TestCrawlerGatesIgnoreKeywordInHost(t *testing.T) {
	c := c2NewCrawler(t, "https://www.dropzone.example.com/")

	// seed admission
	got := c.admitSeeds([]string{
		"https://www.dropzone.example.com/home",
		"https://www.dropzone.example.com/logout",
		"https://www.dropzone.example.com/x?action=delete",
		"https://www.dropzone.example.com/search?q=1",
	})
	if strings.Join(got, ",") != "https://www.dropzone.example.com/home,https://www.dropzone.example.com/search?q=1" {
		t.Errorf("admitSeeds = %v", got)
	}

	// link filtering
	next := c.collect([]string{
		"https://www.dropzone.example.com/about",
		"https://www.dropzone.example.com/account/delete",
		"https://www.dropzone.example.com/help?redirect=/logout",
	})
	if len(next) != 1 || next[0] != "https://www.dropzone.example.com/about" {
		t.Errorf("collect = %v", next)
	}

	// injection point registration
	c.pointsFromURL("https://www.dropzone.example.com/find?q=1")
	if len(c.Points()) == 0 {
		t.Error("a URL with parameters on dropzone.example.com should register an injection point")
	}
	before := len(c.Points())
	c.pointsFromURL("https://www.dropzone.example.com/find2?action=drop")
	if len(c.Points()) != before {
		t.Error("a URL with drop in its query string should not register an injection point")
	}

	// archive absorption
	_, st := c.AbsorbPassive([]string{
		"https://www.dropzone.example.com/a?x=1",
		"https://www.dropzone.example.com/b?x=1",
		"https://www.dropzone.example.com/delete?x=1",
		fmt.Sprintf("https://www.dropzone.example.com/%s", "logout"),
	})
	if st.Dangerous != 2 {
		t.Errorf("only the two entries /delete and /logout in the archive are destructive, got %d", st.Dangerous)
	}
	if st.Distinct != 2 {
		t.Errorf("the other two should each become an endpoint, got %d", st.Distinct)
	}
}
