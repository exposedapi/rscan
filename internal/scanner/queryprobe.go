package scanner

import (
	"sort"
	"strings"
	"sync"
)

// The query string probe switch is recorded per host, no longer one global switch for the whole scan.
//
// The problem seen in practice (2026-10-01, wildcard scan of a logistics site): the old form used a
// globally accumulated block count, and 3 accumulated blocks on any host at any stage switched off
// the DOM query string probe for the entire scan. In a wildcard scan one noisy CDN host blocked a
// few times made the other few dozen hosts lose this round altogether.
// The per-host blockGuard (25 in a row) is the right granularity, so the switch here is aligned to
// the host as well.

// maxQueryProbeTracked is how many hosts have their block count tracked individually at most.
//
// The host count of a wildcard scan is bounded by --max-hosts (40 by default), so tracking a few
// hundred is more than enough; it is set at 1024 only to give the map a definite upper bound, which
// keeps abnormal input (endlessly many hostnames) from growing it without limit.
// The hosts beyond it are merged into one single "the other hosts" bucket, where the behaviour falls
// back to the old form (3 blocks between them all switches them off together), which is to say the
// old behaviour is kept only in this corner that is almost impossible to reach, and it never probes
// more than the old form did.
const maxQueryProbeTracked = 1024

// queryProbeOverflowKey is the key of the "the other hosts" bucket. It is not a valid hostname, so it will not collide with a real host.
const queryProbeOverflowKey = "*"

// maxQueryProbeOffKept is how many hostnames of "the query string probe was switched off" the record keeps at most.
// It is on the same order as maxHostsDroppedKept: enough for the user to see which kind of host it is, with the total counted separately.
const maxQueryProbeOffKept = 100

// queryProbeState holds the per-host block count and the set of hosts already disabled. The zero
// value is usable.
//
// It uses a lock of its own rather than Scanner.mu: noteBlocked is called on every single block,
// several stages run concurrently, and it should not contend for the same lock as recording
// findings and counting patterns.
type queryProbeState struct {
	mu      sync.Mutex
	blocked map[string]int  // key: lowercase hostname (or queryProbeOverflowKey)
	off     map[string]bool // keys whose query string probe is disabled; the key set is ⊆ the key set of blocked, and bounded in the same way
	// skipped holds the keys where "it is disabled, and the query string round for the pages that do
	// exist was therefore not done (the whole round skipped, or cut off half way)".
	// The key set is ⊆ the key set of off, and bounded in the same way. The coverage record reports
	// only this set: a host that merely got blocked enough times while the DOM stage never ran at all
	// (--no-dom, the browser would not start, the scan was interrupted), or that had no page affected,
	// does not count as a coverage gap.
	skipped map[string]bool
}

// queryProbeKey normalises a hostname into the key used for counting (lowercase, and like blockGuard it carries no port).
func queryProbeKey(host string) string { return strings.ToLower(host) }

// slot finds the bucket for host; the caller must hold q.mu.
// A host already being tracked is returned directly; a new host while the table is not yet full is registered as a bucket of its own; a new host after it is full lands in the "the other hosts" bucket.
func (q *queryProbeState) slot(host string) string {
	k := queryProbeKey(host)
	if _, ok := q.blocked[k]; ok {
		return k
	}
	// Keep one slot for the "the other hosts" bucket, so that the whole table (it included) never exceeds maxQueryProbeTracked.
	if len(q.blocked) < maxQueryProbeTracked-1 {
		return k
	}
	return queryProbeOverflowKey
}

// note records one block for this host. It returns whether this one just reached the threshold and caused the disabling, and the key of the bucket disabled.
func (q *queryProbeState) note(host string) (justOff bool, key string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.blocked == nil {
		q.blocked = map[string]int{}
		q.off = map[string]bool{}
		q.skipped = map[string]bool{}
	}
	key = q.slot(host)
	q.blocked[key]++
	if q.blocked[key] >= blockedThreshold && !q.off[key] {
		q.off[key] = true
		return true, key
	}
	return false, key
}

// disabled decides whether the query string probe for this host is already disabled.
func (q *queryProbeState) disabled(host string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.off) == 0 {
		return false
	}
	return q.off[q.slot(host)]
}

// skip records that the query string round for this host really was left unfinished (or not done at all) because of the disabling.
// Only hosts already disabled are recorded: with nothing disabled there is no "skipped because of the disabling" to speak of. The caller is the DOM stage.
func (q *queryProbeState) skip(host string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	k := q.slot(host)
	if q.off[k] {
		q.skipped[k] = true
	}
}

// offHosts returns the hosts where "the query string probe is disabled and this round for the pages that do exist was therefore left unfinished"
// (sorted, at most maxQueryProbeOffKept of them) and the total.
// The "the other hosts" bucket, if it is among them, is ordered last as queryProbeOverflowKey and counted in the total.
func (q *queryProbeState) offHosts() (names []string, total int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	overflow := false
	for k := range q.skipped {
		if k == queryProbeOverflowKey {
			overflow = true
			continue
		}
		names = append(names, k)
	}
	sort.Strings(names)
	total = len(names)
	if len(names) > maxQueryProbeOffKept {
		names = names[:maxQueryProbeOffKept]
	}
	if overflow {
		total++
		if len(names) >= maxQueryProbeOffKept {
			names = names[:maxQueryProbeOffKept-1]
		}
		names = append(names, queryProbeOverflowKey)
	}
	return names, total
}

// noteQueryProbeBlock records one block, and disables the query string probe of that host when it reaches the threshold.
func (s *Scanner) noteQueryProbeBlock(u string) {
	host := hostOf(u)
	if justOff, key := s.qp.note(host); justOff {
		if key == queryProbeOverflowKey {
			s.Log("the query string probe is now disabled for the other hosts: together they were blocked continuously. Fragment probing is unaffected, because it never reaches the server.")
			return
		}
		s.Log("the query string probe is disabled for %s: the protection on this host keeps blocking. Fragment probing is unaffected, because it never reaches the server; other hosts are unaffected.", key)
	}
}

// queryProbeDisabled decides whether the query string probe for a host is already disabled (host is taken from the page's hostname).
func (s *Scanner) queryProbeDisabled(host string) bool { return s.qp.disabled(host) }

// queryRoundSkipped is called when the DOM stage finds that the query string round for a host was not done (or not finished) because of the disabling.
func (s *Scanner) queryRoundSkipped(host string) { s.qp.skip(host) }

// QueryProbeOffHosts returns the hosts where "the query string probe is disabled because of accumulated blocks, and this round for the pages that do exist was therefore left unfinished"
// and the total, so that the report can account for it clearly. It is always empty when the DOM stage never ran (--no-dom, the browser would not start, the scan was interrupted):
// in that case nothing of the query string probe "was switched off", and it must not be called a coverage gap.
func (s *Scanner) QueryProbeOffHosts() (names []string, total int) {
	return s.qp.offHosts()
}
