package crawler

import (
	"sync/atomic"

	"github.com/r1s1226/rscan/internal/model"
)

// maxDoneLog is the cap on the number of entries in the done-page log (about 20 MB). Once it is
// full, newly arriving pages are no longer registered; they are left to the post-crawl DOM stage
// to handle by the default flow, they only lose the chance of early detection.
const maxDoneLog = 200000

// DonePage is an HTML page that "a crawl goroutine has already processed in full": its links,
// forms, injection points, the parameter names mined out of its scripts and its message handlers
// are all registered. Parallel DOM mode only starts an early browser visit for pages like this.
//
// Mined and Handlers are the very same slices stored in jsParams / jsMessages (never modified
// again after registration), so only references are kept here, nothing is copied.
type DonePage struct {
	URL      string
	Mined    []string
	Handlers []MessageHandler
	// Seq is the serial number taken under c.mu when jsParams / jsMessages is written (0 when
	// neither was written).
	//
	// The same landing URL can be fetched from several entries, and jsParams lets a later write
	// overwrite an earlier one, while this event is only registered at the end of fetchOne, so
	// the order of the events and the order of the writes can disagree. The consumer uses Seq to
	// reconstruct "who the last writer was", which is what lets it get the same set of script
	// names as BuildDOMTargets does after the crawl ends.
	Seq uint64
}

// domFeed is all the state parallel DOM mode keeps inside the crawler. Off by default: while it is
// off the crawl path only does one extra atomic read, with no locking and no allocation.
type domFeed struct {
	on  atomic.Bool
	log []DonePage // append-only, guarded by c.mu
	seq uint64     // guarded by c.mu
}

// EnableDOMFeed turns on the registration of done pages. It must be called before Run.
func (c *Crawler) EnableDOMFeed() { c.dom.on.Store(true) }

// nextDOMSeqLocked takes a serial number. The caller must hold c.mu; when it is not enabled it
// returns 0 (and touches no state).
func (c *Crawler) nextDOMSeqLocked() uint64 {
	if !c.dom.on.Load() {
		return 0
	}
	c.dom.seq++
	return c.dom.seq
}

// noteDonePage registers one entry when an HTML page has finished being processed (only after
// EnableDOMFeed).
//
// It does a single append, notifies nobody and calls nothing back: the consumer fetches by cursor
// on its own, so a crawl goroutine is never held up by the DOM side.
func (c *Crawler) noteDonePage(key string, mined []string, handlers []MessageHandler, seq uint64) {
	if !c.dom.on.Load() {
		return
	}
	c.mu.Lock()
	if len(c.dom.log) < maxDoneLog {
		c.dom.log = append(c.dom.log, DonePage{URL: key, Mined: mined, Handlers: handlers, Seq: seq})
	}
	c.mu.Unlock()
}

// DOMFeedSince returns the injection points and done pages added after the cursor, plus the new
// cursor.
//
// The injection points and the done pages are both append-only logs, so reading incrementally by
// index cursor is enough; each call copies only the newly added part (pointers and small structs,
// not the whole list), so the time the lock is held is proportional to the number of new entries.
// An out-of-range cursor is treated as "read to the end".
func (c *Crawler) DOMFeedSince(pointCur, pageCur int) (pts []*model.InjectionPoint, pages []DonePage, nextPoint, nextPage int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if pointCur < 0 || pointCur > len(c.points) {
		pointCur = len(c.points)
	}
	if pageCur < 0 || pageCur > len(c.dom.log) {
		pageCur = len(c.dom.log)
	}
	if n := len(c.points) - pointCur; n > 0 {
		pts = make([]*model.InjectionPoint, n)
		copy(pts, c.points[pointCur:])
	}
	if n := len(c.dom.log) - pageCur; n > 0 {
		pages = make([]DonePage, n)
		copy(pages, c.dom.log[pageCur:])
	}
	return pts, pages, len(c.points), len(c.dom.log)
}
