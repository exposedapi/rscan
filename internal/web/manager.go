// Package web provides the local web UI for rscan.
//
// The scan always runs on the user's own machine, and the requests go out from their own IP --
// bounty programmes often require the scan source IP to be registered, which a hosted scanner
// cannot satisfy, and which would also make the service provider liable for every single scan.
// This package is only the UI; it is not a proxy.
package web

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/engine"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/report"
	"github.com/r1s1226/rscan/internal/scanner"
)

// State is the state of one scan.
type State string

const (
	StateRunning State = "running"
	StateDone    State = "done"
	StateFailed  State = "failed"
	StateStopped State = "stopped"
)

// Event is one live message pushed to the UI.
type Event struct {
	Seq  int             `json:"seq"`
	Kind string          `json:"kind"` // log | crawl | probe | finding | state
	At   time.Time       `json:"at"`
	Text string          `json:"text,omitempty"`
	Data json.RawMessage `json:"data,omitempty"`
}

// CrawlTick is crawl progress.
type CrawlTick struct {
	Done   int    `json:"done"`
	Queued int    `json:"queued"`
	URL    string `json:"url"`
	Note   string `json:"note"`
}

// ProbeTick is detection progress.
type ProbeTick struct {
	Stage  string `json:"stage"`
	Done   int    `json:"done"`
	Total  int    `json:"total"`
	Method string `json:"method"`
	URL    string `json:"url"`
	Param  string `json:"param"`
	Result string `json:"result"`
}

// Scan is the complete record of one scan.
type Scan struct {
	ID       string    `json:"id"`
	Target   string    `json:"target"`
	State    State     `json:"state"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished,omitempty"`
	Error    string    `json:"error,omitempty"`

	// Findings is ordered by discovery order; the number is the index plus one.
	Findings []*model.Finding `json:"findings"`
	Summary  *report.Summary  `json:"summary,omitempty"`

	// Opts records how this scan was configured, which makes "run it again like this" easy.
	Opts ScanRequest `json:"opts"`

	// CapHits are the kinds of cap already reached while the scan is running (engine.CapPages and so on).
	//
	// The hint in the console gets washed away by the tens of thousands of progress lines that follow,
	// and the event log only keeps the last few thousand, so that sentence is no longer visible when
	// you page back to a scan that ran for hours. Keep a separate copy so the UI can fetch it at any
	// time. Once the scan has finished, Summary.Coverage is authoritative.
	CapHits []string `json:"capHits,omitempty"`

	mu      sync.RWMutex
	events  []Event
	seq     int
	subs    map[chan Event]struct{}
	cancel  context.CancelFunc
	maxKeep int

	// pmu serialises writing to disk; removed marks the record as deleted (both are guarded by pmu).
	//
	// Writing to disk now has two writers (the periodic checkpoint and the finishing step), and
	// without serialising them a snapshot taken earlier could overwrite a newer one; a record that
	// has already been deleted must also not be written back to disk by a scan that is still
	// finishing up.
	pmu     sync.Mutex
	removed bool
}

// ScanRequest holds the parameters the UI gives when it starts a scan.
type ScanRequest struct {
	Target      string  `json:"target"`
	Depth       int     `json:"depth"`
	MaxPages    int     `json:"maxPages"`
	MaxRequests int     `json:"maxRequests"`
	Rate        float64 `json:"rate"`
	Concurrency int     `json:"concurrency"`
	// PagesPerHost is how many pages a wildcard scan fetches at most from a single host; 0 or absent
	// means use the default.
	PagesPerHost int    `json:"pagesPerHost"`
	Cookie       string `json:"cookie"`
	NoBrowser    bool   `json:"noBrowser"`
	NoPassive    bool   `json:"noPassive"`
	NoPath       bool   `json:"noPath"`
	NoCombo      bool   `json:"noCombo"`
	Sequential   bool   `json:"sequential"`
	Wildcard     bool   `json:"wildcard"`
	// ParallelDOM true means DOM detection is done early, during the crawl, on pages already fetched
	// (--parallel-dom). An old record does not have this item; it reads back as false, which is the
	// default behaviour.
	ParallelDOM bool `json:"parallelDom"`

	// The five adjustable fixed caps (advanced parameters); 0 or absent = default. For their meaning
	// and value ranges see crawler.CapOptions.
	// Records kept by older versions do not have these items; they read back as 0 and are handled as
	// the default.
	DeepFetches      int `json:"deepFetches"`      // deep-mining global quota; 0 = derived from the request budget automatically
	DeepPerHost      int `json:"deepPerHost"`      // deep-mining per-host share; 0 = default
	SitemapEntries   int `json:"sitemapEntries"`   // entries adopted from the target site robots/sitemap; 0 = default
	HostEntries      int `json:"hostEntries"`      // entries adopted per host discovered by the wildcard; 0 = default
	HostEntriesTotal int `json:"hostEntriesTotal"` // total entries adopted across the hosts discovered by the wildcard; 0 = default
}

// The fixed gates of a wildcard scan.
//
// Pages per host used to be hard-coded in buildScanConfig, where the UI could neither see it nor
// change it, and it said nothing when it was reached -- the user only felt that "the scan stopped
// before the page cap". It can be set from the UI now, with the default unchanged. The maximum
// number of hosts is not exposed yet: the per-host archive query path (passive.perHostMaxHosts) is
// held back by the same number, so changing only this end would take effect half way.
const (
	DefaultPagesPerHost = 200
	defaultMaxHosts     = 40
)

// maxEventsKept limits how many events one scan keeps in memory.
//
// One large-site scan can produce tens of thousands of progress lines; keeping all of them eats the
// memory and the UI can no longer render. The findings themselves are not subject to this limit --
// those are the results, and not one of them may be lost.
const maxEventsKept = 4000

// Manager manages all scans.
type Manager struct {
	mu    sync.RWMutex
	scans map[string]*Scan
	order []string // in reverse order of start time
	dir   string   // the directory history is written to
}

// NewManager builds the manager; dir is used to write the scan history to disk.
func NewManager(dir string) *Manager {
	m := &Manager{scans: map[string]*Scan{}, dir: dir}
	m.loadHistory()
	return m
}

// Start kicks off a scan, returns immediately, and the scan runs in the background.
func (m *Manager) Start(req ScanRequest) (*Scan, error) {
	cfg, opts, err := buildScanConfig(req)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &Scan{
		ID:      newID(),
		Target:  req.Target,
		State:   StateRunning,
		Started: time.Now(),
		Opts:    effectiveRequest(req, cfg, opts),
		subs:    map[chan Event]struct{}{},
		cancel:  cancel,
		maxKeep: maxEventsKept,
	}

	m.mu.Lock()
	m.scans[s.ID] = s
	m.order = append([]string{s.ID}, m.order...)
	m.trimEventsLocked()
	m.mu.Unlock()

	// Save a copy as soon as the scan starts, and then save the current findings every so often
	// (see checkpointLoop).
	// It used to write to disk only when finishing up, so if the service process disappeared half
	// way, the scan left not even a trace of having run.
	m.persist(s)
	done := make(chan struct{})
	go m.checkpointLoop(s, done)

	go func() {
		defer cancel()
		sink := &scanSink{s: s}
		res, err := engine.Run(ctx, cfg, opts, sink)
		// Before finishing up, flush the last progress line still held in the merge buffer.
		//
		// Progress is sampled and emitted at a fixed rate, so the last line is most likely still in
		// the buffer. Without the flush, the counters in the UI stop at the moment of the last
		// sample -- which is especially obvious on a short scan, where the whole round only sampled
		// once or twice and the numbers make it look as if the scan found nothing to do.
		sink.close()
		s.finish(res, err, ctx.Err() != nil)
		close(done)
		m.persist(s)
	}()
	return s, nil
}

// checkpointEvery is the interval at which the current result is written to disk while the scan runs
// (a variable: the tests need to shorten it).
var checkpointEvery = 15 * time.Second

// checkpointLoop periodically saves the current findings to disk while the scan runs.
//
// The service process may disappear in the middle of a scan (killed, the machine running short of
// memory, a power cut), and the findings in memory are then all gone. With the checkpoint, a restart
// only loses the findings from the last interval, and the record stays in the history as "Stopped".
// It only writes when the finding count or the cap-hit record changed: an interval with no change
// does nothing, so the cost on a large scan is one small file write every few tens of seconds.
func (m *Manager) checkpointLoop(s *Scan, done <-chan struct{}) {
	t := time.NewTicker(checkpointEvery)
	defer t.Stop()
	lastFindings, lastCaps := -1, -1
	for {
		select {
		case <-done:
			return
		case <-t.C:
			s.mu.RLock()
			running := s.State == StateRunning
			nf, nc := len(s.Findings), len(s.CapHits)
			s.mu.RUnlock()
			if !running || (nf == lastFindings && nc == lastCaps) {
				continue
			}
			// Only count it as "saved" once the write succeeded: on failure (disk full, file in use)
			// the next interval has to try again.
			if m.persist(s) {
				lastFindings, lastCaps = nf, nc
			}
		}
	}
}

// Get fetches one scan.
func (m *Manager) Get(id string) (*Scan, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.scans[id]
	return s, ok
}

// List returns every scan in reverse order of start time.
func (m *Manager) List() []*Scan {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Scan, 0, len(m.order))
	for _, id := range m.order {
		if s, ok := m.scans[id]; ok {
			out = append(out, s)
		}
	}
	return out
}

// Stop asks for a scan to stop. The results already produced are kept.
func (m *Manager) Stop(id string) bool {
	s, ok := m.Get(id)
	if !ok {
		return false
	}
	s.mu.Lock()
	cancel := s.cancel
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return true
}

// Delete removes the record of one scan.
func (m *Manager) Delete(id string) bool {
	m.mu.Lock()
	s, ok := m.scans[id]
	if ok {
		delete(m.scans, id)
		for i, v := range m.order {
			if v == id {
				m.order = append(m.order[:i], m.order[i+1:]...)
				break
			}
		}
	}
	m.mu.Unlock()
	if !ok {
		return false
	}
	if s.cancel != nil {
		s.cancel()
	}
	if m.dir != "" {
		s.pmu.Lock()
		s.removed = true // a scan that is still finishing up must not write it back to disk
		_ = os.Remove(filepath.Join(m.dir, s.ID+".json"))
		s.pmu.Unlock()
	}
	return true
}

// ---- Scan's own event send and receive ----

// Subscribe subscribes to live events and returns the events that have already happened plus a
// channel for the ones that follow.
//
// The history comes first and the increments second, with no unlocked gap in between; otherwise a
// page refresh would miss the few events happening right then.
func (s *Scan) Subscribe() ([]Event, chan Event, func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	past := make([]Event, len(s.events))
	copy(past, s.events)

	ch := make(chan Event, 256)
	s.subs[ch] = struct{}{}
	cancel := func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, ok := s.subs[ch]; ok {
			delete(s.subs, ch)
			close(ch)
		}
	}
	return past, ch, cancel
}

// emit records and broadcasts one event.
func (s *Scan) emit(kind, text string, data any) {
	var raw json.RawMessage
	if data != nil {
		b, err := json.Marshal(data)
		if err == nil {
			raw = b
		}
	}
	s.mu.Lock()
	s.seq++
	ev := Event{Seq: s.seq, Kind: kind, At: time.Now(), Text: text, Data: raw}
	s.events = append(s.events, ev)
	if len(s.events) > s.maxKeep {
		// Drop the oldest. Paging back to progress from tens of thousands of lines ago is pointless
		// in the UI, and the results that really have to be kept are in Findings, which is unaffected.
		s.events = s.events[len(s.events)-s.maxKeep:]
	}
	s.broadcastLocked(ev)
	s.mu.Unlock()
}

// broadcastLocked pushes the event to every subscriber; s.mu must already be held when calling it.
//
// The send has to happen inside the lock: a subscriber cancelling and a scan finishing up both
// close(ch) under that same lock, so if we unlocked first and sent afterwards, we could send on a
// channel that was just closed -- that is an unrecoverable panic, and it would take the whole
// service process down with it (along with the other long scans still running).
// The send is non-blocking: if a subscriber cannot keep up, this event is dropped rather than being
// allowed to hold the scan back, so doing it inside the lock carries no deadlock risk.
func (s *Scan) broadcastLocked(ev Event) {
	for ch := range s.subs {
		select {
		case ch <- ev:
		default:
		}
	}
}

// emitRaw emits an event that is already serialised. Used when the merge buffer flushes a late one.
func (s *Scan) emitRaw(kind string, raw json.RawMessage) {
	s.mu.Lock()
	s.seq++
	ev := Event{Seq: s.seq, Kind: kind, At: time.Now(), Data: raw}
	s.events = append(s.events, ev)
	if len(s.events) > s.maxKeep {
		s.events = s.events[len(s.events)-s.maxKeep:]
	}
	s.broadcastLocked(ev)
	s.mu.Unlock()
}

// Events returns a copy of the events recorded so far.
func (s *Scan) Events() []Event {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Event, len(s.events))
	copy(out, s.events)
	return out
}

// Snapshot returns a copy that can be serialised directly.
func (s *Scan) Snapshot() *Scan {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c := &Scan{
		ID: s.ID, Target: s.Target, State: s.State,
		Started: s.Started, Finished: s.Finished, Error: s.Error,
		Summary: s.Summary, Opts: s.Opts,
		CapHits: append([]string(nil), s.CapHits...),
	}
	c.Findings = make([]*model.Finding, len(s.Findings))
	copy(c.Findings, s.Findings)
	return c
}

func (s *Scan) finish(res *engine.Result, err error, canceled bool) {
	s.mu.Lock()
	s.Finished = time.Now()
	switch {
	case err != nil:
		s.State = StateFailed
		s.Error = err.Error()
	case canceled:
		s.State = StateStopped
	default:
		s.State = StateDone
	}
	if res != nil && res.Report != nil {
		sum := res.Report.Summary
		// The engine does not write the coverage when no cap held anything back (the JSON report of
		// the command line stays as it is).
		// The history record of the web version has to tell "genuinely not truncated" from "an old
		// record from before this feature" by whether there is a coverage item, so here we fill in
		// an all-zero one.
		if sum.Coverage == nil {
			sum.Coverage = &report.Coverage{}
		}
		// A history record always carries the full crawl ledger (the command-line JSON only carries
		// it for a degenerate scan): the UI has to be able to tell the user "why discovered URLs were
		// not fetched" even when no cap was reached at all. An old record does not have this item,
		// and the UI treats it as absent.
		if res.Diagnostics != nil {
			sum.Diagnostics = res.Diagnostics
		}
		s.Summary = &sum
	}
	s.cancel = nil
	subs := make([]chan Event, 0, len(s.subs))
	for ch := range s.subs {
		subs = append(subs, ch)
	}
	state := s.State
	s.mu.Unlock()

	s.emit("state", string(state), map[string]any{"state": state})
	// On finishing up, close every subscription so the SSE connections end cleanly instead of
	// hanging around forever.
	s.mu.Lock()
	for _, ch := range subs {
		if _, ok := s.subs[ch]; ok {
			delete(s.subs, ch)
			close(ch)
		}
	}
	s.mu.Unlock()
}

// ---- engine callbacks ----

// progressHz is the maximum rate at which progress events are pushed to the UI.
//
// The scanner calls back once for every injection point it finishes, and one large scan can push
// out tens of thousands of them. The browser has to schedule a separate task for each SSE message,
// and once the volume is high the main thread is filled with those tasks -- which shows up as a
// stuttering page where even moving the mouse feels sticky.
//
// Progress is the kind of thing where "the latest one wins": dropping a few in between loses
// nothing, because every one of them carries the complete done/total. So taking the latest one at a
// fixed rate and pushing that is enough, and twenty times a second is already far beyond the update
// rate the human eye can tell apart.
const progressHz = 20

// Findings and logs are not subject to this limit. They are results, not progress; not one of them
// may be lost, and they are sparse to begin with, so they put no pressure on anything.
type scanSink struct {
	s *Scan

	mu       sync.Mutex
	lastSent time.Time
	pending  *Event // the latest progress line held back, to be sent when the time comes
	timer    *time.Timer
}

// throttle emits one progress event within the rate limit.
//
// If the time has not come, it records the line, overwriting the previous one, and schedules a timer
// to send this last one later -- otherwise the last few lines before the scan ends would be stuck in
// the buffer forever and the numbers in the UI would stop half way.
func (k *scanSink) throttle(kind string, data any) {
	raw, err := json.Marshal(data)
	if err != nil {
		return
	}
	const interval = time.Second / progressHz

	k.mu.Lock()
	if time.Since(k.lastSent) >= interval {
		k.lastSent = time.Now()
		k.mu.Unlock()
		k.s.emitRaw(kind, raw)
		return
	}
	// The time has not come yet: overwrite the previous held-back line and schedule the late send.
	// Overwriting is right -- every progress line carries its own complete done/total, so the old
	// one no longer means anything.
	k.pending = &Event{Kind: kind, Data: raw}
	if k.timer == nil {
		k.timer = time.AfterFunc(interval, k.flushPending)
	} else {
		k.timer.Reset(interval)
	}
	k.mu.Unlock()
}

// close stops the timer and immediately emits the last pending progress line.
func (k *scanSink) close() {
	k.mu.Lock()
	if k.timer != nil {
		k.timer.Stop()
		k.timer = nil
	}
	k.mu.Unlock()
	k.flushPending()
}

func (k *scanSink) flushPending() {
	k.mu.Lock()
	ev := k.pending
	k.pending = nil
	k.lastSent = time.Now()
	k.mu.Unlock()
	if ev != nil {
		k.s.emitRaw(ev.Kind, ev.Data)
	}
}

func (k *scanSink) Log(format string, args ...any) {
	k.s.emit("log", strings.TrimRight(fmt.Sprintf(format, args...), "\n"), nil)
}

// Confirm at compile time that scanSink satisfies the optional CapNotifier -- the moment a method
// name is changed wrongly, the type assertion fails silently and the UI never receives a cap-hit
// notification again.
var _ engine.CapNotifier = (*scanSink)(nil)

// CapHit implements engine.CapNotifier: when some cap is reached for the first time, record it and
// push it to the UI.
func (k *scanSink) CapHit(kind string) {
	k.s.mu.Lock()
	for _, h := range k.s.CapHits {
		if h == kind {
			k.s.mu.Unlock()
			return
		}
	}
	k.s.CapHits = append(k.s.CapHits, kind)
	k.s.mu.Unlock()
	k.s.emit("cap", kind, nil)
}

// Verbose is not pushed to the UI. The volume of verbose logging is too large, and it means nothing
// to the user -- when it is needed for troubleshooting, use the command line with -v.
func (k *scanSink) Verbose(format string, args ...any) {}

func (k *scanSink) CrawlProgress(done, queued int, url, note string) {
	k.throttle("crawl", CrawlTick{Done: done, Queued: queued, URL: url, Note: note})
}

func (k *scanSink) ScanProgress(ev scanner.Event) {
	k.throttle("probe", ProbeTick{
		Stage: ev.Stage, Done: ev.Done, Total: ev.Total,
		Method: ev.Method, URL: ev.URL, Param: ev.Param, Result: ev.Result,
	})
}

func (k *scanSink) Finding(f *model.Finding, seq int) {
	k.s.mu.Lock()
	k.s.Findings = append(k.s.Findings, f)
	k.s.mu.Unlock()
	k.s.emit("finding", "", map[string]any{"seq": seq, "finding": f})
}

// ---- configuration conversion ----

// buildScanConfig turns the parameters sent by the UI into the configuration the engine needs.
func buildScanConfig(req ScanRequest) (*config.Config, engine.Options, error) {
	var opts engine.Options
	target := strings.TrimSpace(req.Target)
	if target == "" {
		return nil, opts, fmt.Errorf("enter a scan target")
	}

	// Validate the adjustable caps first: a negative value or one above the max value is reported as
	// an error, stating the max value, instead of being quietly clamped.
	caps := crawler.CapOptions{
		DeepFetches: req.DeepFetches, DeepPerHost: req.DeepPerHost, SitemapEntries: req.SitemapEntries,
		HostEntries: req.HostEntries, HostEntriesTotal: req.HostEntriesTotal,
	}
	if err := caps.Validate(); err != nil {
		return nil, opts, err
	}
	opts.Caps = caps

	cfg := config.Default()
	if req.Wildcard || strings.HasPrefix(target, "*.") {
		domain := strings.TrimPrefix(target, "*.")
		opts.Wildcards = []string{domain}
		cfg.AllowHosts = append(cfg.AllowHosts, "*."+domain, domain)
		target = "https://" + domain + "/"
	} else if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	cfg.Targets = []string{target}

	if req.Depth > 0 {
		cfg.MaxDepth = req.Depth
	}
	if req.MaxPages > 0 {
		cfg.MaxPages = req.MaxPages
	}
	if req.MaxRequests > 0 {
		cfg.MaxRequests = req.MaxRequests
	}
	if req.Rate >= 0 {
		cfg.RateLimit = req.Rate
	}
	if req.Concurrency > 0 {
		cfg.Concurrency = req.Concurrency
	}
	cfg.Cookies = req.Cookie
	cfg.TestPath = !req.NoPath
	cfg.TestCombo = !req.NoCombo
	// The UI offers no switch for "send attack payloads" or for "stored".
	//
	// The former exposes the scan's signature to the WAF, and only a human can judge whether that
	// risk is worth taking; behind a button it is far too easy to click by mistake. The latter writes
	// data into the target system. Both are things that should be asked for explicitly on the command
	// line (--confirm / --stored), not be a checkbox in the UI.
	cfg.EnableStored = false
	// Same reasoning for POST forms: probing one submits it, which writes to the target. The UI is
	// always read-only; --test-post exists on the command line only.
	cfg.ReadOnly = true
	cfg.VerifyExec = !req.NoBrowser
	cfg.EnableDOM = !req.NoBrowser

	opts.NoPassive = req.NoPassive
	opts.Sequential = req.Sequential
	// Passed to the engine as it is, not folded together with Sequential / NoBrowser: when they are
	// checked at the same time the engine explains in the log why it was ignored.
	opts.ParallelDOM = req.ParallelDOM
	// 0 derives it from the request budget automatically.
	//
	// This used to be hard-coded at 3000 while the command line was hard-coded at 800 -- one tool
	// with two coverage figures, and nobody ever said why. Both sides now go through the same
	// derivation, so raising the budget makes the coverage grow with it.
	//
	// Unifying them was right in itself, but the first version unified them onto the wrong base: the
	// requestsPerEndpoint used in the derivation overestimated by more than twentyfold, so the
	// default budget only derived 914 endpoints -- which cut the archive coverage of the web version
	// by two thirds. On example.com the consequence was that Reflected findings fell from 8 to 2,
	// and everything lost was an endpoint that existed only in the archives. After the base was
	// recalibrated the default derives three thousand two hundred, back near that original empirical
	// value. The lesson: before unifying two numbers into one, confirm that the new one is not worse
	// than the old one.
	opts.PassiveMax = 0
	opts.PagesPerHost = DefaultPagesPerHost
	if req.PagesPerHost > 0 {
		opts.PagesPerHost = req.PagesPerHost
	}
	opts.MaxHosts = defaultMaxHosts

	if err := cfg.Compile(); err != nil {
		return nil, opts, err
	}
	return cfg, opts, nil
}

// effectiveRequest replaces the numbers in the request with the values the engine actually adopted.
//
// When the UI sends 0 or a negative number the engine quietly puts the default back (requests per
// second excepted: the API passing 0 means no rate limit, and the engine does as it is told). If the
// record copied the request verbatim, the history would say "concurrency -3" while what actually ran
// was 10 -- and afterwards there would be no way to reconstruct from the record how this scan was
// configured.
func effectiveRequest(req ScanRequest, cfg *config.Config, opts engine.Options) ScanRequest {
	// A target written as *.example.com is wildcard mode even without the checkbox (buildScanConfig
	// recognises it), and the record has to note the mode that took effect, so the UI knows to show
	// Pages per host and so a rescan has it checked.
	req.Wildcard = len(opts.Wildcards) > 0
	// ParallelDOM is a pure switch, recorded exactly as the request gave it ("scan it again" will
	// carry it along).
	req.Depth = cfg.MaxDepth
	req.MaxPages = cfg.MaxPages
	req.MaxRequests = cfg.MaxRequests
	req.Rate = cfg.RateLimit
	req.Concurrency = cfg.Concurrency
	req.PagesPerHost = opts.PagesPerHost
	// The five adjustable caps are recorded as they are: they have already been through Validate on
	// the way in (no negative value, nothing over the limit), and an absent 0 is the default; an old
	// record does not have these items and also reads back as 0 -- the UI always displays "0 =
	// default", so there is no need to turn them into numbers here.
	return req
}

// ---- writing the history to disk ----

// persist writes the current record of one scan to disk and returns whether the write succeeded.
func (m *Manager) persist(s *Scan) bool {
	if m.dir == "" {
		return false
	}
	// The snapshot has to be taken inside the lock: the writer that gets the lock later is certain to
	// take the newer content.
	s.pmu.Lock()
	defer s.pmu.Unlock()
	if s.removed {
		return false
	}
	if err := os.MkdirAll(m.dir, 0o755); err != nil {
		return false
	}
	b, err := json.MarshalIndent(s.Snapshot(), "", "  ")
	if err != nil {
		return false
	}
	return writeFileSafely(filepath.Join(m.dir, s.ID+".json"), b)
}

// writeFileSafely writes a temporary file first and then renames it: if the process dies half way
// through the write, the old complete record is still there and no unreadable half file is left
// behind (an unreadable one is skipped entirely when loading).
//
// On Windows, renaming over a file that another process has open fails (common when antivirus or
// the indexing service is scanning it), so the rename is retried a few times; if it still does not
// work, it falls back to overwriting directly -- that is what was done before the change, so at
// least it is no worse than before.
func writeFileSafely(path string, b []byte) bool {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		for i := 0; i < 5; i++ {
			if err := os.Rename(tmp, path); err == nil {
				return true
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	_ = os.Remove(tmp)
	return os.WriteFile(path, b, 0o600) == nil
}

func (m *Manager) loadHistory() {
	if m.dir == "" {
		return
	}
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		return
	}
	var loaded []*Scan
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(m.dir, e.Name()))
		if err != nil {
			continue
		}
		var s Scan
		if err := json.Unmarshal(b, &s); err != nil || s.ID == "" {
			continue
		}
		// One that exited last time before finishing has its state stuck at running; correct it to
		// interrupted.
		// The finish time is taken from the moment the record file was last written (the last time
		// there was any progress), which the UI needs to work out the elapsed time; Error explains
		// the reason, telling it apart from a "Stop" the user clicked themselves.
		if s.State == StateRunning {
			s.State = StateStopped
			if s.Error == "" {
				s.Error = "the service exited while the scan was running; what is kept are the findings as of the last checkpoint"
			}
			if s.Finished.IsZero() {
				if fi, err := e.Info(); err == nil {
					s.Finished = fi.ModTime()
				}
			}
		}
		s.subs = map[chan Event]struct{}{}
		s.maxKeep = maxEventsKept
		loaded = append(loaded, &s)
	}
	sort.Slice(loaded, func(i, j int) bool { return loaded[i].Started.After(loaded[j].Started) })
	for _, s := range loaded {
		m.scans[s.ID] = s
		m.order = append(m.order, s.ID)
	}
}

// maxScansWithEvents limits how many scans keep their event log in memory.
//
// Events are the live progress used by a UI that is "watching right now", at most maxEventsKept per
// scan. Service mode is started and left running for days, and every round that runs leaves one more
// copy behind, growing and never shrinking -- this is the only thing on that map with no upper bound.
//
// An old scan that has finished does not need its events: the real results are in Findings and
// Summary, and those are not touched at all; events are not written to disk anyway (see Snapshot),
// so after a restart they are empty just the same. So past this number the events of the older ones
// are released, and the memory use changes from "growing linearly with uptime" to having an upper
// bound.
const maxScansWithEvents = 20

// trimEventsLocked releases the event logs of the older finished scans. The caller must hold m.mu.
func (m *Manager) trimEventsLocked() {
	if len(m.order) <= maxScansWithEvents {
		return
	}
	for _, id := range m.order[maxScansWithEvents:] {
		s, ok := m.scans[id]
		if !ok {
			continue
		}
		s.mu.Lock()
		// One still running, or one that still has a UI connected watching the progress, must not be
		// touched -- the former is still writing into it, and the latter needs it to fill in the
		// history when the page is refreshed.
		if s.State != StateRunning && len(s.subs) == 0 {
			s.events = nil
		}
		s.mu.Unlock()
	}
}
