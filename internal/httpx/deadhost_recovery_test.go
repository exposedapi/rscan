package httpx

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// This writes the accepted residual risk of "how long it takes to recover after a false NXDOMAIN"
// down as an explicit test.
//
// On Windows, network jitter, a VPN dropping out and unreachable DNS are often reported by Go as
// no such host (IsNotFound), and one misjudgement lasting longer than the grace period (see
// deadHostGrace) gets this hostname recorded as "does not exist". Before the change (BASE) that memory
// had to sit out the full 60-second lifetime before it expired, and every request to the host failed
// outright in the meantime; it is now half-open probing: every deadHostProbeGap one request is let out
// as a probe, so once the network recovers the host is usable at most one probe gap later. Therefore:
//   - the probe gap is nailed down at 100 milliseconds: whoever wants to change it has to change this
//     test as well, that is, to re-evaluate the trade-off between recovery delay and the volume of DNS
//     queries;
//   - requests inside the gap still fail fast (what that saves is exactly the cost of a genuinely dead
//     domain), and the first request once the gap is over is the probe, a successful probe meaning
//     recovery;
//   - the 60-second lifetime is now only the memory bound for a memory nobody refreshes, and is nailed
//     down just the same.
func TestDeadHostRecoveryWindowIsOneProbeGap(t *testing.T) {
	if deadHostProbeGap != 100*time.Millisecond {
		t.Fatalf("deadHostProbeGap = %v: the probe gap is the 100 milliseconds the review accepted, changing it means re-evaluating the trade-off between recovery delay and the volume of DNS queries", deadHostProbeGap)
	}
	if deadHostTTL != 60*time.Second {
		t.Fatalf("deadHostTTL = %v: with nobody refreshing it the memory's lifetime is 60 seconds (the bound on memory and staleness)", deadHostTTL)
	}

	live := liveServer(t)
	var dials dialLog
	var down atomic.Bool
	down.Store(true)
	c := newDeadHostClient(t, failingDial(&dials, live.Listener.Addr().String(), func(h string) error {
		if down.Load() {
			return nxdomain(h)
		}
		return nil
	}), nil)
	clk := simulate(c)

	// while the network is down: two full confirmations crossing the grace period (6 attempts in all)
	// + the one probe a freshly built memory is allowed (still NXDOMAIN, so it is refreshed)
	confirmDead(t, c, clk, "blip.example.test")
	if _, err := c.Do(t.Context(), getReq("http://blip.example.test/")); err == nil {
		t.Fatal("the probe should fail while the network is down")
	}
	// the network recovers. A probe has just gone out, so requests inside the gap still fail fast --
	// that is the recovery window
	down.Store(false)
	clk.Advance(deadHostProbeGap - time.Millisecond)
	if _, err := c.Do(t.Context(), getReq("http://blip.example.test/")); !errors.Is(err, ErrHostUnresolvable) {
		t.Fatalf("inside the probe gap it should fail fast, got %v", err)
	}
	// the moment the gap is over the first request is the probe, and the probe gets an answer: the host
	// is picked back up and the window closes
	clk.Advance(2 * time.Millisecond)
	resp, err := c.Do(t.Context(), getReq("http://blip.example.test/"))
	if err != nil || resp.Text() != "<html>live</html>" {
		t.Fatalf("the first request after the gap should succeed (the probe): %v", err)
	}
	// 6 for the two confirmations + 1 probe while the network was down + 1 probe after recovery; a fast
	// failure inside the gap does not dial
	if got := dials.get("blip.example.test"); got != 8 {
		t.Errorf("the whole run should dial 8 times, got %d", got)
	}
	// after recovery it is a host that answered: another false NXDOMAIN will not get it recorded as
	// non-existent
	if c.dead.size() != 0 || !c.answered.has("blip.example.test") {
		t.Errorf("after recovery the memory should be forgotten and it should be recorded as answered: dead=%d answered=%v", c.dead.size(), c.answered.has("blip.example.test"))
	}
}
