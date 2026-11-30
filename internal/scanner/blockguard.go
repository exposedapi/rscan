package scanner

import (
	"net/url"
	"sync"
)

// blockTripThreshold is the number of consecutive blocks needed to decide that "this host has
// already blocked us wholesale".
//
// A consecutive count rather than a total: once a WAF decides a source is suspicious it blocks
// wholesale instead of letting the odd one slip through, so a consecutive count cleanly
// separates "we have been singled out" from "an individual request ran into a rule".
// A single request that comes back normally in between resets the count to zero.
//
// Twenty-five is a compromise: lower and a few occasional blocks would catch us out, higher and
// several hundred more requests would be sent for nothing.
const blockTripThreshold = 25

// blockGuard cuts the losses when the target keeps blocking.
//
// The consequence of not cutting the losses has been measured: scanning franceinfo it was
// blocked more than six thousand seven hundred times, the scanner spun against the firewall the
// whole way, and in the end reported "no vulnerabilities found". That sentence means nothing in
// this situation -- it wasted tens of minutes, and it may get the source IP a tightened policy
// from the other side, taking the chance of testing by hand down with it.
//
// Counted per host. Under a wildcard scan dozens of hosts share one scanner, and one of them
// being blocked should not drag the rest down with it.
type blockGuard struct {
	mu     sync.Mutex
	streak map[string]int
	down   map[string]bool
}

func newBlockGuard() *blockGuard {
	return &blockGuard{streak: map[string]int{}, down: map[string]bool{}}
}

// hostOf takes out the hostname used for counting, and returns an empty string when it cannot
// (an empty string takes no part in cutting the losses).
func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// blocked records one block, and returns whether this host has just tripped the stop-loss.
func (g *blockGuard) blocked(rawURL string) (justTripped bool) {
	h := hostOf(rawURL)
	if h == "" {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.down[h] {
		return false
	}
	g.streak[h]++
	if g.streak[h] >= blockTripThreshold {
		g.down[h] = true
		return true
	}
	return false
}

// ok records one normal response, and clears the consecutive count to zero.
func (g *blockGuard) ok(rawURL string) {
	h := hostOf(rawURL)
	if h == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.streak[h] != 0 {
		g.streak[h] = 0
	}
}

// isDown decides whether this host has already been given up on.
func (g *blockGuard) isDown(rawURL string) bool {
	h := hostOf(rawURL)
	if h == "" {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.down[h]
}

// downHosts returns the hosts given up on, so the report can account for them.
func (g *blockGuard) downHosts() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]string, 0, len(g.down))
	for h := range g.down {
		out = append(out, h)
	}
	return out
}

// BlockedHosts returns the hosts given up on because of sustained blocking.
func (s *Scanner) BlockedHosts() []string {
	if s.guard == nil {
		return nil
	}
	return s.guard.downHosts()
}
