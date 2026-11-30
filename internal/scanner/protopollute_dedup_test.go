package scanner

import (
	"sync"
	"testing"
)

// Only one prototype-chain pollution report per host.
//
// This one was bought with three hundred and seven pieces of noise. Measured on post.ch: the
// polluting code sits in the shared header script www.post.ch/api/headerjs, and every page that
// loads that header is judged "polluted", so one library's problem was reported three hundred and
// seven times.
//
// For the user that is a disaster: filing three hundred and seven reports off that gets you banned
// outright by the project, while what really has to be filed is a single one -- one unmaintained
// library, one shared asset, one fix point.
func TestPollutedHostReportedOnce(t *testing.T) {
	s := &Scanner{}
	base := "https://docucenter.post.ch/pi.php/it/Moduli/"
	pages := []string{
		base + "etikette-inco-term-20-dap.html#__proto__[x]=1",
		base + "etikette-inco-term-50-ddp-low-value.html#__proto__[x]=1",
		base + "Spedizione-Svizzera/distinta-dimpostazione.html#__proto__[x]=1",
	}
	taken := 0
	for _, p := range pages {
		if s.takePollutedHost(p) {
			taken++
		}
	}
	if taken != 1 {
		t.Errorf("%d pages on the same host reported %d times, only 1 report should be made", len(pages), taken)
	}
}

// Different hosts each get a report -- deduplication must not merge away assets that really are
// different.
//
// Measured: uniform.post.ch and docucenter.post.ch are two different front ends
// (jQuery 1.11 + purl vs jQuery 3.6 + the shared header script), and each has to be reported on
// its own.
func TestDifferentHostsEachReported(t *testing.T) {
	s := &Scanner{}
	hosts := []string{
		"https://uniform.post.ch/#__proto__[x]=1",
		"https://docucenter.post.ch/a.html#__proto__[x]=1",
		"https://service.post.ch/b#__proto__[x]=1",
	}
	taken := 0
	for _, h := range hosts {
		if s.takePollutedHost(h) {
			taken++
		}
	}
	if taken != len(hosts) {
		t.Errorf("%d different hosts reported only %d times, every one should be reported", len(hosts), taken)
	}
}

// A different port counts as a different host.
func TestHostDedupIncludesPort(t *testing.T) {
	s := &Scanner{}
	if !s.takePollutedHost("https://a.example.com/x") {
		t.Fatal("refused on the very first call")
	}
	if !s.takePollutedHost("https://a.example.com:8443/x") {
		t.Error("a different port should be counted separately")
	}
}

// Different case is the same host.
func TestHostDedupIsCaseInsensitive(t *testing.T) {
	s := &Scanner{}
	s.takePollutedHost("https://A.Example.COM/x")
	if s.takePollutedHost("https://a.example.com/y") {
		t.Error("different case should count as the same host")
	}
}

// No deduplication when no host can be parsed out of the URL -- better to over-report than to miss.
func TestUnparsableURLIsNotDeduped(t *testing.T) {
	s := &Scanner{}
	if !s.takePollutedHost("::: not a URL") {
		t.Error("it should be let through when the host cannot be parsed out")
	}
	if !s.takePollutedHost("::: not a URL") {
		t.Error("it should be let through every time the host cannot be parsed out, they must not be taken for the same one")
	}
}

// Concurrent calls must neither lose nor duplicate. The scan runs on many goroutines.
func TestHostDedupIsConcurrencySafe(t *testing.T) {
	s := &Scanner{}
	const n = 64
	var wg sync.WaitGroup
	var mu sync.Mutex
	taken := 0
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if s.takePollutedHost("https://same.example.com/p") {
				mu.Lock()
				taken++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if taken != 1 {
		t.Errorf("%d goroutines raced for the same host, %d were let through, there should be only 1", n, taken)
	}
}
