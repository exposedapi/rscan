package scanner

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/verify"
)

// The disabling switch of the query string probe is recorded per host (taught by the 2026-10-01 wildcard scan of a logistics site):
// the old form used a globally accumulated block count, and 3 accumulated blocks on any host switched off the DOM query string probe of the whole scan,
// so one noisy CDN host could make the other few dozen hosts lose this round.

// qpFakeVer is a fake browser that only watches "which host got a query string probe sent to it": the fragment round always returns normally,
// and the query string round (Visit with a taint prefix) returns a block page for the hosts in blockHosts.
type qpFakeVer struct {
	mu         sync.Mutex
	blockHosts map[string]bool
	fragBlock  map[string]bool // hosts blocked already in the fragment round (VisitWithSources)
	queryCalls map[string]int  // host -> how many query string probes it received
}

func newQPFakeVer(block ...string) *qpFakeVer {
	v := &qpFakeVer{blockHosts: map[string]bool{}, fragBlock: map[string]bool{}, queryCalls: map[string]int{}}
	for _, h := range block {
		v.blockHosts[h] = true
	}
	return v
}

func (v *qpFakeVer) ConfirmRequest(context.Context, *model.Request, string) (bool, error) {
	return false, nil
}
func (v *qpFakeVer) ConfirmURL(context.Context, string, string) (bool, error) { return false, nil }

func (v *qpFakeVer) Visit(_ context.Context, raw, taint string) (verify.VisitResult, error) {
	if taint == "" { // other probes such as prototype-chain pollution: unrelated to this test
		return verify.VisitResult{}, nil
	}
	host := hostOf(raw)
	v.mu.Lock()
	defer v.mu.Unlock()
	v.queryCalls[host]++
	return verify.VisitResult{Blocked: v.blockHosts[host]}, nil
}

func (v *qpFakeVer) VisitWithSources(_ context.Context, raw, _ string, _ verify.SourceTaints) (verify.VisitResult, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return verify.VisitResult{Blocked: v.fragBlock[hostOf(raw)]}, nil
}

func (v *qpFakeVer) calls(host string) int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.queryCalls[host]
}

func qpScanner(t *testing.T, ver Verifier) (*Scanner, *[]string) {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{"http://noisy.example.test/"} // these tests send no real request, this is only to pass config validation
	cfg.BrowserPool = 1                                  // serial, which makes the "A first, then B" order deterministic
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	sc := New(cfg, httpx.New(cfg), ver)
	var mu sync.Mutex
	var logs []string
	sc.Log = func(f string, a ...any) {
		mu.Lock()
		logs = append(logs, fmt.Sprintf(f, a...))
		mu.Unlock()
	}
	return sc, &logs
}

// qpBatches is how many batches the query string probe of one page sends (cut the same way as scanDOMTarget does).
func qpBatches(page string) int {
	tg := DOMTarget{URL: page}
	return len(QueryProbeURL(page, QuerySlots(buildSlots(tg, "xqtest", maxDOMParamsPerPage))))
}

// One host being blocked must not make another host lose its query string probe. Under the old form the first 3 batches of A being blocked switched B off too, and B was never probed once.
func TestQueryProbeBlocksOnOneHostDoNotDisableOthers(t *testing.T) {
	const a, b = "noisy.example.test", "quiet.example.test"
	ver := newQPFakeVer(a)
	sc, logs := qpScanner(t, ver)

	a1, a2 := "http://"+a+"/one", "http://"+a+"/two"
	b1, b2 := "http://"+b+"/one", "http://"+b+"/two"
	// A is scanned first: its first page runs all 3 batches into the wall, and the second page must send not a single batch
	sc.ScanDOM(context.Background(), []DOMTarget{{URL: a1}, {URL: a2}, {URL: b1}, {URL: b2}})

	if got := ver.calls(a); got != blockedThreshold {
		t.Errorf("host A should switch off the query string probe after block %d (the second page sends no more), actually sent %d batches", blockedThreshold, got)
	}
	if want := qpBatches(b1) + qpBatches(b2); ver.calls(b) != want {
		t.Errorf("host B was not blocked, the query string probe of its two pages must send the full %d batches, got %d (dragged down by A's blocks)", want, ver.calls(b))
	}
	if !sc.queryProbeDisabled(a) || sc.queryProbeDisabled(b) {
		t.Errorf("the switch state is wrong: A should be disabled=%v, B should be kept=%v", sc.queryProbeDisabled(a), !sc.queryProbeDisabled(b))
	}
	// the log has to name the host
	found := false
	for _, l := range *logs {
		if strings.Contains(l, "is disabled") && strings.Contains(l, a) {
			found = true
		}
		if strings.Contains(l, "is disabled") && strings.Contains(l, b) {
			t.Errorf("the log should not say B was disabled: %q", l)
		}
	}
	if !found {
		t.Errorf("the log should name the disabled host %s: %v", a, *logs)
	}
	// Stats.Blocked is still a global accumulation (used for display only)
	if got := sc.Stats.Blocked.Load(); got != blockedThreshold {
		t.Errorf("Stats.Blocked should be the global accumulation %d, got %d", blockedThreshold, got)
	}
	names, total := sc.QueryProbeOffHosts()
	if total != 1 || len(names) != 1 || names[0] != a {
		t.Errorf("the coverage list should hold A only: %v (total %d)", names, total)
	}
}

// control: single-host scanning behaviour is unchanged, 3 accumulated blocks on the same host switch it off, and after that not a single batch is sent.
func TestQueryProbeSingleHostUnchanged(t *testing.T) {
	const h = "only.example.test"
	ver := newQPFakeVer(h)
	sc, _ := qpScanner(t, ver)
	sc.ScanDOM(context.Background(), []DOMTarget{
		{URL: "http://" + h + "/1"}, {URL: "http://" + h + "/2"}, {URL: "http://" + h + "/3"},
	})
	if got := ver.calls(h); got != blockedThreshold {
		t.Errorf("single host: it must stop after 3 blocks, actually sent %d batches", got)
	}
	if !sc.queryProbeDisabled(h) {
		t.Error("single host: it should already be disabled after 3 blocks")
	}
}

// control: with no block at all the switch never moves and the list is empty (nothing extra turns up in the coverage record).
func TestQueryProbeNoBlocksNoChange(t *testing.T) {
	ver := newQPFakeVer()
	sc, logs := qpScanner(t, ver)
	pages := []string{"http://a.example.test/1", "http://b.example.test/1"}
	sc.ScanDOM(context.Background(), []DOMTarget{{URL: pages[0]}, {URL: pages[1]}})
	for _, p := range pages {
		if got, want := ver.calls(hostOf(p)), qpBatches(p); got != want {
			t.Errorf("%s: the full %d batches should be sent when there is no block, got %d", p, want, got)
		}
	}
	if names, total := sc.QueryProbeOffHosts(); len(names) != 0 || total != 0 {
		t.Errorf("with no block there should be no disabled list: %v %d", names, total)
	}
	if len(*logs) != 0 {
		t.Errorf("with no block there should be no log: %v", *logs)
	}
}

// Blocks from the other stages (recon, multi-parameter, fuzzing, blind, stored) are also recorded against their own host, with the same meaning the old form had on one single host:
// 3 accumulated across stages on the same host switch it off; blocks on another host do not count against this one.
func TestNoteBlockedCountsPerHostAcrossStages(t *testing.T) {
	sc, _ := qpScanner(t, nil)
	sc.noteBlocked("http://a.example.test/recon?x=1") // the recon stage
	sc.noteBlocked("http://b.example.test/recon?x=1") // another host
	sc.noteBlocked("http://a.example.test/multi?y=1") // the multi-parameter stage
	sc.noteBlocked("http://B.EXAMPLE.test/other")     // the hostname differs in case, still B
	if sc.queryProbeDisabled("a.example.test") || sc.queryProbeDisabled("b.example.test") {
		t.Fatal("A and B were each blocked 2 times, neither should be disabled (the old form had already switched the whole scan off here)")
	}
	sc.noteBlocked("http://a.example.test/stored")
	if !sc.queryProbeDisabled("a.example.test") {
		t.Error("A accumulated 3 across stages, it should be disabled")
	}
	if sc.queryProbeDisabled("b.example.test") {
		t.Error("B was blocked only 2 times, it should not be disabled because of A")
	}
	if sc.queryProbeDisabled("c.example.test") {
		t.Error("a host that was never blocked should not be disabled")
	}
	if !sc.queryProbeDisabled("A.Example.TEST") {
		t.Error("the case of the hostname in the query should not affect the result")
	}
	if got := sc.Stats.Blocked.Load(); got != 5 {
		t.Errorf("Stats.Blocked should be the global accumulation 5, got %d", got)
	}
	// block B once more (a different case included) up to 3
	sc.noteBlocked("http://b.example.test/x")
	if !sc.queryProbeDisabled("b.example.test") {
		t.Error("B accumulated 3, it should be disabled")
	}
}

// URLs with no hostname to take (parse failure) share one count, do not panic, and the behaviour falls back to the old form.
func TestQueryProbeUnparseableURLSharesOneBucket(t *testing.T) {
	sc, _ := qpScanner(t, nil)
	for i := 0; i < blockedThreshold; i++ {
		sc.noteBlocked("http://%zz")
	}
	if !sc.queryProbeDisabled("") {
		t.Error("a URL with no hostname accumulating 3 should be disabled (the empty-string bucket)")
	}
	if sc.queryProbeDisabled("ok.example.test") {
		t.Error("it should not drag down hosts that do have a name")
	}
}

// The count table must have an upper bound: endlessly many different hostnames must not grow the map without limit; the hosts beyond it are merged into one "the other hosts" bucket,
// which keeps the old behaviour only in this corner (3 between them all switches them off together) and never probes more than the old form did.
func TestQueryProbeTrackingIsBounded(t *testing.T) {
	sc, _ := qpScanner(t, nil)
	n := maxQueryProbeTracked + 500
	for i := 0; i < n; i++ {
		sc.noteBlocked(fmt.Sprintf("http://h%05d.example.test/", i))
	}
	sc.qp.mu.Lock()
	tracked, offN := len(sc.qp.blocked), len(sc.qp.off)
	sc.qp.mu.Unlock()
	if tracked > maxQueryProbeTracked {
		t.Fatalf("the count table exceeded its upper bound: %d > %d", tracked, maxQueryProbeTracked)
	}
	if offN > maxQueryProbeTracked {
		t.Fatalf("the disabled set exceeded its upper bound: %d", offN)
	}
	// the new hosts after the table is full are blocked far more than 3 times between them: the other hosts bucket is already disabled, and an untracked host counts as disabled
	late := fmt.Sprintf("h%05d.example.test", n-1)
	if !sc.queryProbeDisabled(late) {
		t.Error("a host beyond the tracking cap is merged into the other hosts bucket, that bucket has accumulated past the threshold, so it should count as disabled")
	}
	// a host tracked individually early on and blocked only once is unaffected
	if sc.queryProbeDisabled("h00000.example.test") {
		t.Error("a host tracked individually and blocked only once should not be disabled")
	}
	// only a host whose DOM stage really did skip this round because of the disabling enters the list: the untracked late host is merged into the other hosts bucket
	sc.queryRoundSkipped(late)
	names, total := sc.QueryProbeOffHosts()
	if total != 1 || len(names) != 1 || names[0] != queryProbeOverflowKey {
		t.Errorf("only the other hosts bucket is disabled: the list should be [%s], got %v total %d", queryProbeOverflowKey, names, total)
	}
	// keep pouring in (new hosts included) and the table still does not grow
	for i := 0; i < 2000; i++ {
		sc.noteBlocked(fmt.Sprintf("http://x%05d.example.test/", i))
	}
	sc.qp.mu.Lock()
	tracked = len(sc.qp.blocked)
	sc.qp.mu.Unlock()
	if tracked > maxQueryProbeTracked {
		t.Errorf("the count table grew to %d after more pouring in", tracked)
	}
}

// A host disabled before the table filled stays disabled after it fills (a host already tracked is never squeezed into "the other hosts").
func TestQueryProbeTrackedHostStaysOffAfterTableFills(t *testing.T) {
	sc, _ := qpScanner(t, nil)
	for i := 0; i < blockedThreshold; i++ {
		sc.noteBlocked("http://early.example.test/")
	}
	for i := 0; i < maxQueryProbeTracked+10; i++ {
		sc.noteBlocked(fmt.Sprintf("http://f%05d.example.test/", i))
	}
	if !sc.queryProbeDisabled("early.example.test") {
		t.Error("a host disabled early should still be disabled after the table fills")
	}
	// a tracked host blocked once more after the table fills is still counted on its own
	if sc.queryProbeDisabled("f00001.example.test") {
		t.Error("the tracked f00001 was blocked only once, it should not be disabled because of the other hosts bucket")
	}
}

// The recorded list is capped and sorted, and the total is the real one.
func TestQueryProbeOffHostsCappedSortedWithRealTotal(t *testing.T) {
	sc, _ := qpScanner(t, nil)
	total := maxQueryProbeOffKept + 40
	for i := total - 1; i >= 0; i-- { // pour in in reverse order, to verify the output is sorted
		for j := 0; j < blockedThreshold; j++ {
			sc.noteBlocked(fmt.Sprintf("http://g%04d.example.test/", i))
		}
	}
	for i := 0; i < total; i++ { // the DOM query string round of every host was skipped because of the disabling
		sc.queryRoundSkipped(fmt.Sprintf("g%04d.example.test", i))
	}
	names, tot := sc.QueryProbeOffHosts()
	if tot != total {
		t.Errorf("the total should be the real %d, got %d", total, tot)
	}
	if len(names) != maxQueryProbeOffKept {
		t.Fatalf("the list should be capped at %d, got %d", maxQueryProbeOffKept, len(names))
	}
	if names[0] != "g0000.example.test" || names[len(names)-1] != fmt.Sprintf("g%04d.example.test", maxQueryProbeOffKept-1) {
		t.Errorf("the list should be the first %d after sorting: first %s last %s", maxQueryProbeOffKept, names[0], names[len(names)-1])
	}
	// what comes back is a copy: changing it does not affect the internal state
	names[0] = "changed"
	if n2, _ := sc.QueryProbeOffHosts(); n2[0] == "changed" {
		t.Error("the list must be a copy")
	}
}

// blockGuard (25 in a row gives up on the whole host) is untouched: it still counts per host and consecutively, independently of the query string switch.
func TestQueryProbeIndependentOfBlockGuard(t *testing.T) {
	sc, _ := qpScanner(t, nil)
	for i := 0; i < blockTripThreshold-1; i++ {
		sc.noteBlocked("http://z.example.test/")
	}
	if got := sc.BlockedHosts(); len(got) != 0 {
		t.Fatalf("%d in a row has not reached the give-up line yet: %v", blockTripThreshold-1, got)
	}
	sc.noteBlocked("http://z.example.test/")
	if got := sc.BlockedHosts(); len(got) != 1 || got[0] != "z.example.test" {
		t.Errorf("%d in a row should give up on that host: %v", blockTripThreshold, got)
	}
	if !sc.queryProbeDisabled("z.example.test") {
		t.Error("the query string switch of the same host should also be disabled already")
	}
}

// A host that merely got blocked enough times while the DOM stage never ran (--no-dom, the browser would not start, the scan was interrupted; the 429/403 of the recon and crawl stages
// alone can push the count to the threshold) has no "the query string probe was switched off" to show: it must not enter the coverage list.
// The lesson from practice: the first version reported them too, and threw in the assurance that "fragment probing continues as usual", while the DOM stage had never run at all.
func TestQueryProbeOffHostsEmptyWhenDOMNeverRan(t *testing.T) {
	sc, _ := qpScanner(t, nil)
	for i := 0; i < blockedThreshold+2; i++ {
		sc.noteBlocked("http://crawl-blocked.example.test/page")
	}
	if !sc.queryProbeDisabled("crawl-blocked.example.test") {
		t.Fatal("precondition: the count has reached the threshold, the switch should already be off")
	}
	if names, total := sc.QueryProbeOffHosts(); len(names) != 0 || total != 0 {
		t.Errorf("the DOM stage did not run, there should be no host that 'was switched off' at all: %v %d", names, total)
	}
}

// A page that blocks the host to a stop exactly on the last batch has no batch skipped because of it: that is not a coverage gap.
// The query string round of one page is 3 batches, all 3 are blocked, and after the 3rd batch the loop ends of its own accord.
func TestQueryProbeOffHostsNotReportedWhenNothingSkipped(t *testing.T) {
	const h = "lastbatch.example.test"
	if qpBatches("http://"+h+"/only") != blockedThreshold {
		t.Skip("precondition: one page is exactly 3 batches")
	}
	ver := newQPFakeVer(h)
	sc, _ := qpScanner(t, ver)
	sc.ScanDOM(context.Background(), []DOMTarget{{URL: "http://" + h + "/only"}})
	if !sc.queryProbeDisabled(h) {
		t.Fatal("precondition: all 3 batches were blocked, the host should already be disabled")
	}
	if names, total := sc.QueryProbeOffHosts(); len(names) != 0 || total != 0 {
		t.Errorf("not one batch was skipped, nothing should be reported: %v %d", names, total)
	}
}

// A page cut off half way (another page blocked this host to a stop) counts too: this host should be in the list.
// With a pool size of 1 the order is deterministic: the 3 batches of page 1 block the host to a stop, and the whole round of page 2 is skipped.
func TestQueryProbeOffHostsReportedWhenRoundSkipped(t *testing.T) {
	const h = "skipped.example.test"
	ver := newQPFakeVer(h)
	sc, _ := qpScanner(t, ver)
	sc.ScanDOM(context.Background(), []DOMTarget{{URL: "http://" + h + "/1"}, {URL: "http://" + h + "/2"}})
	names, total := sc.QueryProbeOffHosts()
	if total != 1 || len(names) != 1 || names[0] != h {
		t.Errorf("the whole round of the second page was skipped because of the disabling, that host should be in the list: %v %d", names, total)
	}
}

// Cut off half way: with a pool larger than 1 another page blocks the host to a stop between two batches of this page.
// Reproduced deterministically with a scripted fake browser: by the time batch 1 of page X returns, the host has already been blocked up to the threshold.
func TestQueryProbeOffHostsReportedWhenRoundCutShort(t *testing.T) {
	const h = "cut.example.test"
	sc, _ := qpScanner(t, nil)
	sc.ver = &qpCutVer{onFirst: func() {
		for i := 0; i < blockedThreshold; i++ { // another stage/page of the same host blocks it to a stop
			sc.noteBlocked("http://" + h + "/elsewhere")
		}
	}}
	sc.ScanDOM(context.Background(), []DOMTarget{{URL: "http://" + h + "/x"}})
	names, total := sc.QueryProbeOffHosts()
	if total != 1 || len(names) != 1 || names[0] != h {
		t.Errorf("it was disabled after batch 1 and the remaining batches were skipped, it should be reported: %v %d", names, total)
	}
}

// qpCutVer runs onFirst on the first query string probe and returns normally for everything else.
type qpCutVer struct {
	once    sync.Once
	onFirst func()
}

func (v *qpCutVer) ConfirmRequest(context.Context, *model.Request, string) (bool, error) {
	return false, nil
}
func (v *qpCutVer) ConfirmURL(context.Context, string, string) (bool, error) { return false, nil }
func (v *qpCutVer) Visit(_ context.Context, _, taint string) (verify.VisitResult, error) {
	if taint != "" {
		v.once.Do(v.onFirst)
	}
	return verify.VisitResult{}, nil
}
func (v *qpCutVer) VisitWithSources(context.Context, string, string, verify.SourceTaints) (verify.VisitResult, error) {
	return verify.VisitResult{}, nil
}

// A page blocked already in the fragment round returns right away, and its query string round is likewise not done. When the host is blocked to a stop in the course of this, it should be reported.
// The threshold is not reached yet when the first two pages are blocked (not reported), after the 3rd page is blocked the host is disabled and the query string round of that page was not done -> reported.
func TestQueryProbeOffHostsReportedWhenFragmentBlockedHost(t *testing.T) {
	const h = "fragblocked.example.test"
	ver := newQPFakeVer()
	ver.fragBlock[h] = true
	sc, _ := qpScanner(t, ver)
	sc.ScanDOM(context.Background(), []DOMTarget{{URL: "http://" + h + "/1"}, {URL: "http://" + h + "/2"}})
	if names, _ := sc.QueryProbeOffHosts(); len(names) != 0 {
		t.Fatalf("2 blocks have not reached the threshold, nothing should be reported: %v", names)
	}
	sc.ScanDOM(context.Background(), []DOMTarget{{URL: "http://" + h + "/3"}})
	names, total := sc.QueryProbeOffHosts()
	if total != 1 || len(names) != 1 || names[0] != h {
		t.Errorf("after the 3rd block the host is disabled and the query string round of that page was not done, it should be reported: %v %d", names, total)
	}
	if got := ver.calls(h); got != 0 {
		t.Errorf("a page blocked in the fragment round sends no query string probe (identical to before), got %d", got)
	}
}
