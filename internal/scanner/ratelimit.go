package scanner

import (
	"context"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/r1s1226/rscan/internal/httpx"
)

// How a rate limit (HTTP 429, or a 503 carrying Retry-After) is recorded in the probe verdict (RL1L).
//
// When the target is rate limiting, the response carries none of the application's own output.
// Recording such a probe as "no reflection" or "protection holds" means handing out a false "clean"
// verdict (2026-10-01, wildcard scan of a logistics site: 2342 probes were recorded as
// "no reflection" when they were really 429s). Only "how it is classified and accounted for" changes
// here:
//   - every place that interprets a response records this injection point (or this batch of
//     discovery probes) as "inconclusive" when it meets a rate limited response;
//   - which requests are sent, how many, in what order, how much budget is spent and how the
//     stop-loss counters are fed are exactly as they were without this accounting layer
//     (no waiting, no retrying, no resending, no skipping, and not one place in
//     Blocked / blockGuard / noteBlocked is changed);
//   - a probe that would have become a finding still becomes a finding.

// resultRateLimited is the verdict text for this kind of probe in the progress log (the UI's English
// mapping table carries the same sentence, a change has to be kept in sync).
const resultRateLimited = "inconclusive (rate limited)"

// rlMark records whether a rate limited response was received at any point while probing one
// injection point.
//
// It is carried on the context rather than by changing the signatures of the functions along the
// way: the main probe, the short-probe follow-up and the sequence confirmation are all sub-steps of
// the same injection point, the rate limited responses each of them sees have to converge on one
// verdict, and the signatures and return values of those functions should not change because of it.
type rlMark struct{ hit atomic.Bool }

type rlMarkKey struct{}

// withRLMark derives a context carrying the mark. Cancellation, deadlines and everything else are
// inherited, and it has no effect whatsoever on the HTTP client.
func withRLMark(ctx context.Context) (context.Context, *rlMark) {
	m := &rlMark{}
	return context.WithValue(ctx, rlMarkKey{}, m), m
}

// markRL sets the mark on the context when the response is rate limited (does nothing when there is
// no mark). Returns whether the response was rate limited.
func markRL(ctx context.Context, resp *httpx.Response) bool {
	if resp == nil || !resp.RateLimited {
		return false
	}
	if m, ok := ctx.Value(rlMarkKey{}).(*rlMark); ok {
		m.hit.Store(true)
	}
	return true
}

func (m *rlMark) seen() bool { return m != nil && m.hit.Load() }

// maxRLHosts is how many hosts have their "inconclusive" count tracked individually at most; those
// beyond it are merged into the other hosts bucket (the same cap as httpx / the query string probe).
const maxRLHosts = 1024

// rlOverflowKey is the key of the other hosts bucket. It is not a valid hostname.
const rlOverflowKey = "*"

// rlTally is the per-host "inconclusive" count; the zero value is usable and it carries its own leaf
// lock. Injection points and auxiliary probes share one table (the same set of host keys), so the
// whole table (the other hosts bucket included) never exceeds maxRLHosts entries.
type rlTally struct {
	mu    sync.Mutex
	hosts map[string]*HostInconclusive
}

func (t *rlTally) add(aux bool, host string) {
	if host == "" {
		host = rlOverflowKey // a URL with no hostname to take goes into the other hosts bucket
	}
	k := strings.ToLower(host)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.hosts == nil {
		t.hosts = map[string]*HostInconclusive{}
	}
	e := t.hosts[k]
	if e == nil {
		// Keep one slot for the other hosts bucket, so the whole table never exceeds maxRLHosts.
		if len(t.hosts) >= maxRLHosts-1 && k != rlOverflowKey {
			k = rlOverflowKey
			e = t.hosts[k]
		}
		if e == nil {
			e = &HostInconclusive{Host: strings.Clone(k)}
			t.hosts[k] = e
		}
	}
	if aux {
		e.Aux++
	} else {
		e.Probes++
	}
}

// noteInconclusive records one injection point as inconclusive because of rate limiting. At most
// once per injection point (the caller calls it where the verdict is made).
func (s *Scanner) noteInconclusive(rawURL string) {
	s.Stats.ProbesInconclusive.Add(1)
	s.rl.add(false, hostOf(rawURL))
}

// noteAuxInconclusive records one auxiliary probe (one batch of param discovery, one combo locate,
// one stored seeding or recheck, one blind planting) that reached no verdict because of rate
// limiting. They are not injection points, the unit is different, so they are counted separately.
func (s *Scanner) noteAuxInconclusive(rawURL string) {
	s.Stats.AuxInconclusive.Add(1)
	s.rl.add(true, hostOf(rawURL))
}

// HostInconclusive is the number of inconclusive probes on one host.
type HostInconclusive struct {
	Host   string
	Probes int // injection points
	Aux    int // auxiliary probes
}

// RateLimitStats returns the probes that are inconclusive because of rate limiting: the totals
// (injection points / auxiliary probes) and the per-host breakdown (the larger first, ties by
// hostname). The other hosts bucket, if it has any record, is listed among them as "*". Read-only.
func (s *Scanner) RateLimitStats() (probes, aux int64, hosts []HostInconclusive) {
	probes, aux = s.Stats.ProbesInconclusive.Load(), s.Stats.AuxInconclusive.Load()
	s.rl.mu.Lock()
	defer s.rl.mu.Unlock()
	for _, e := range s.rl.hosts {
		hosts = append(hosts, *e)
	}
	sort.Slice(hosts, func(i, j int) bool {
		a, b := hosts[i].Probes+hosts[i].Aux, hosts[j].Probes+hosts[j].Aux
		if a != b {
			return a > b
		}
		return hosts[i].Host < hosts[j].Host
	})
	return probes, aux, hosts
}
