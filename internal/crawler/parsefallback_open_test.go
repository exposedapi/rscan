package crawler

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
)

// The count table in the fallback parser holding "how many of each tag name are open in the stack"
// (open) must be cleaned up as the stack pops: the key is deleted once the count reaches zero.
//
// Hostile page: first push the stack top to 520 levels to force html.Parse to error out and enter
// the fallback, then 290,000 mutually distinct tag names (it runs into the node cap and is
// truncated, so the map can grow to at most as many names as that cap) <t000001>x</t000001> ...
// each opened and closed again. Without deleting the key the map only ever grows, all the way up to
// the node cap (measured: 14 MB more allocated); with the delete it only ever holds the handful of
// names genuinely open in the stack.
//
// The criterion is the allocation volume, not the elapsed time, so the result is deterministic: the
// control page and the test page are byte-for-byte the same length -- the control page uses the same
// tag name 290,000 times, the test page 290,000 mutually distinct names (fixed width, so the string
// allocation is the same size), and the only difference is whether the map has to hold 290,000 keys.
func TestFallbackOpenCountMapIsCleanedUp(t *testing.T) {
	deep := strings.Repeat("<div>", 520) + strings.Repeat("</div>", 520)
	build := func(unique bool) []byte {
		var sb strings.Builder
		sb.WriteString(deep)
		for i := 0; i < 290000; i++ {
			n := i
			if !unique {
				n = 0
			}
			fmt.Fprintf(&sb, "<t%06d>x</t%06d>", n, n)
		}
		return []byte(sb.String())
	}
	alloc := func(body []byte) uint64 {
		best := ^uint64(0)
		for r := 0; r < 3; r++ {
			runtime.GC()
			var a, b runtime.MemStats
			runtime.ReadMemStats(&a)
			doc, res := parseBounded(body)
			runtime.ReadMemStats(&b)
			// 290,000 tag pairs (two nodes each) are far beyond the node cap, so the fallback tree
			// gets truncated at maxFallbackNodes -- which is exactly what is wanted: the largest the
			// map can grow to is as many mutually distinct names as that cap.
			if doc == nil || !res.truncated {
				t.Fatalf("the case is void: doc=%v truncated=%v", doc != nil, res.truncated)
			}
			if d := b.TotalAlloc - a.TotalAlloc; d < best {
				best = d
			}
		}
		return best
	}
	same, uniq := alloc(build(false)), alloc(build(true))
	t.Logf("same name %.1f MB, 290,000 distinct names %.1f MB", float64(same)/1e6, float64(uniq)/1e6)
	// If the map keys for the distinct names are not deleted, that is about 14 MB more; leave 6 MB of
	// headroom for counting noise
	if uniq > same+6<<20 {
		t.Errorf("the open count table is not cleaned up as the stack pops: distinct names allocated %.1f MB more than the same name", float64(uniq-same)/1e6)
	}
}

// Deleting the key must not change the semantics: an end tag arriving after the name has gone to
// zero is an orphan (ignored), and once the name is opened again it matches normally.
func TestFallbackOpenCountReopenAfterCleanup(t *testing.T) {
	in := `<div><b>1</b></b><b>2</b></div><b>3</b></b>`
	doc, _ := parseBounded([]byte(in))
	if got, want := strings.TrimSpace(dumpTree(doc)), `div(b(1) b(2)) b(3)`; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}
