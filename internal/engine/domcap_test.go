package engine

import (
	"fmt"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/scanner"
)

// The criteria of capDOMTargets: 0 means unlimited, a positive number means truncate, and a
// truncation must be explained.
func TestCapDOMTargets(t *testing.T) {
	mk := func(n int) []scanner.DOMTarget {
		out := make([]scanner.DOMTarget, n)
		for i := range out {
			out[i] = scanner.DOMTarget{URL: fmt.Sprintf("http://x/%d", i)}
		}
		return out
	}

	// Both 0 and a negative number mean unlimited -- the latter is defensive: should anyone ever
	// compute a negative number, the whole set of targets must not be wiped out.
	for _, cap := range []int{0, -1} {
		if got := capDOMTargets(mk(50), cap, quietSink{}); len(got) != 50 {
			t.Errorf("a cap of %d should be unlimited, got %d", cap, len(got))
		}
	}

	// Exactly equal to the cap should not truncate.
	if got := capDOMTargets(mk(10), 10, quietSink{}); len(got) != 10 {
		t.Errorf("exactly equal to the cap should not truncate, got %d", len(got))
	}

	// Going over must truncate, and must make "how many were left untested" clear in the log.
	sink := &captureSink{}
	got := capDOMTargets(mk(3685), 300, sink)
	if len(got) != 300 {
		t.Fatalf("should truncate to 300, got %d", len(got))
	}
	// Taken from the front: the earlier targets are the ones the crawler found first, so they have
	// the higher priority.
	if got[0].URL != "http://x/0" || got[299].URL != "http://x/299" {
		t.Errorf("truncation should take from the front: first=%s last=%s", got[0].URL, got[299].URL)
	}
	joined := strings.Join(sink.logs, "\n")
	if len(sink.logs) == 0 {
		t.Fatal("a truncation must be explained in the log -- without it the user will think the untested part has no problem")
	}
	for _, want := range []string{"3685", "300", "3385", "not that there is no problem"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the truncation note should mention %q, actual log:\n%s", want, joined)
		}
	}
}

// captureSink only collects the log.
type captureSink struct{ logs []string }

func (c *captureSink) Log(format string, args ...any) {
	c.logs = append(c.logs, fmt.Sprintf(format, args...))
}
func (c *captureSink) Verbose(string, ...any)                 {}
func (c *captureSink) CrawlProgress(int, int, string, string) {}
func (c *captureSink) ScanProgress(scanner.Event)             {}
func (c *captureSink) Finding(*model.Finding, int)            {}

// quietSink does nothing at all.
type quietSink struct{}

func (quietSink) Log(string, ...any)                     {}
func (quietSink) Verbose(string, ...any)                 {}
func (quietSink) CrawlProgress(int, int, string, string) {}
func (quietSink) ScanProgress(scanner.Event)             {}
func (quietSink) Finding(*model.Finding, int)            {}
