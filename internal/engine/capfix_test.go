package engine

import (
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/report"
)

// A few advice strings added during the RL3 review (pure functions only, the text comes from
// counters cap_advice already has).

// The global quota is exactly used up and only the per-host share got in the way: the text must
// name both options together and explain why they have to be raised together.
func TestDeepAdviceTextCoversGlobalWhenOnlyHostBlocked(t *testing.T) {
	d := &report.DeepAdvice{Limit: 120, HostShare: 30, OverHost: 30, NeedHost: 60, NeedGlobal: 150, MaxEffectiveGlobal: 5000}
	text := strings.Join(deepAdviceLines(d), "\n")
	for _, want := range []string{"--deep-fetches", "150", "--deep-per-host", "60", "squeezed out"} {
		if !strings.Contains(text, want) {
			t.Errorf("advice text is missing %q:\n%s", want, text)
		}
	}
	// control: when the global quota is not exactly used up (NeedGlobal == 0), do not mention the global one.
	quiet := strings.Join(deepAdviceLines(&report.DeepAdvice{Limit: 120, HostShare: 30, OverHost: 10, NeedHost: 40}), "\n")
	if strings.Contains(quiet, "--deep-fetches") {
		t.Errorf("should not name --deep-fetches while the global quota has room left:\n%s", quiet)
	}
}

// By default the total never got in the way, but raising the per-host value makes the total reach
// its cap: the advice for the total must appear all the same; when the per-host suggestion exceeds
// half of the pages, say how much takes effect at most.
func TestHostAdviceTextGivesTotalAndPagesLimit(t *testing.T) {
	h := &report.HostEntriesAdvice{PerHost: 15, Total: 300, PerHostDropped: 900, NeedPerHost: 60, MaxEffectivePerHost: 25, NeedTotal: 500, MaxEffectiveTotal: 1200}
	text := strings.Join(hostAdviceLines(h), "\n")
	for _, want := range []string{"--host-entries", "60", "at most 25 takes effect", "--pages-per-host", "--host-entries-total", "500"} {
		if !strings.Contains(text, want) {
			t.Errorf("advice text is missing %q:\n%s", want, text)
		}
	}
	// control: when the total does not exceed the existing cap (NeedTotal == 0) do not mention the total; when the per-host suggestion does not exceed half of the pages do not mention the pages.
	plain := strings.Join(hostAdviceLines(&report.HostEntriesAdvice{PerHost: 15, Total: 300, PerHostDropped: 5, NeedPerHost: 20, MaxEffectivePerHost: 100}), "\n")
	if strings.Contains(plain, "--host-entries-total") || strings.Contains(plain, "--pages-per-host") {
		t.Errorf("should say no more when the total was not reached and half of the pages was not exceeded:\n%s", plain)
	}
}
