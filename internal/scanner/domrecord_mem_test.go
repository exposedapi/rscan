package scanner

import (
	"context"
	"fmt"
	"runtime"
	"testing"

	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/verify"
)

// quietVer notes nothing down and only returns a normal page state: when measuring memory, the fake
// browser's visit log must not get mixed in.
type quietVer struct{}

func (quietVer) ConfirmRequest(context.Context, *model.Request, string) (bool, error) {
	return false, nil
}
func (quietVer) ConfirmURL(context.Context, string, string) (bool, error) { return false, nil }
func (quietVer) Visit(_ context.Context, u, _ string) (verify.VisitResult, error) {
	return verify.VisitResult{URL: u}, nil
}
func (quietVer) VisitWithSources(_ context.Context, u, _ string, _ verify.SourceTaints) (verify.VisitResult, error) {
	return verify.VisitResult{URL: u}, nil
}

// Each page's ledger averages no more than 2 KB: the ledger count is capped at 8192 entries, which
// adds up to somewhere in the teens of MB.
// (The ledger only stores the slice headers of the names -- the strings themselves are shared with
// the crawler's list; the site-wide name list is not copied for any target.)
func TestRecordsAverageUnder2KB(t *testing.T) {
	s := newTestScanner(quietVer{})
	const n = 6000
	shared := make([]string, 40)
	for i := range shared {
		shared[i] = fmt.Sprintf("name_%02d", i)
	}
	targets := make([]DOMTarget, n)
	for i := range targets {
		targets[i] = DOMTarget{URL: fmt.Sprintf("http://mem.test/p/%05d", i), Params: shared[:12+(i%20)]}
	}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	recs := make([]*domRecord, n)
	for i, tg := range targets {
		rec := &domRecord{dep: i%3 == 0, mined: shared[:5], handlers: nil}
		rec.mu.Lock()
		s.scanDOMIncremental(context.Background(), tg, rec, domPhase{early: true})
		rec.mu.Unlock()
		recs[i] = rec
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	per := (int64(after.HeapAlloc) - int64(before.HeapAlloc)) / n
	t.Logf("each ledger averages %d bytes", per)
	if per > 2048 {
		t.Fatalf("each ledger averages %d bytes, over 2 KB", per)
	}
	runtime.KeepAlive(recs)
	runtime.KeepAlive(targets)
}
