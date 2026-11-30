package crawler

import (
	"context"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
)

func gateCrawler(t *testing.T) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{"https://a.example.com/"}
	cfg.AllowHosts = []string{"a.example.com"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	return New(cfg, nil)
}

// Seeds that arrive in the middle of a crawl must be able to enter the queue, and they must pass
// the scope gate.
//
// The gate matters especially: the vast majority of the tens of thousands of URLs in the
// archives belong to sibling subdomains, and letting one slip through amounts to letting the
// scan run outside its authorised range.
func TestLateSeedsGoThroughScopeGate(t *testing.T) {
	c := gateCrawler(t)
	c.AddSeeds([]string{
		"https://a.example.com/in-scope",
		"https://evil.example.org/out",
		"https://a.example.com/in-scope", // duplicate
	})
	got := c.admitSeeds(c.takePendingSeeds())
	if len(got) != 1 {
		t.Fatalf("only one is in scope and not a duplicate, got %d admitted: %v", len(got), got)
	}
	if got[0] != "https://a.example.com/in-scope" {
		t.Errorf("the one admitted is not that one: %s", got[0])
	}
	// the queue should be empty once they have been taken
	if c.hasPendingSeeds() {
		t.Error("the queue should be empty after the seeds are taken")
	}
}

// With no external seed source, the crawl should wrap up as soon as the queue is empty; it must
// not wait around.
func TestNoGateMeansNoWaiting(t *testing.T) {
	c := gateCrawler(t)
	done := make(chan bool, 1)
	go func() { done <- c.awaitSeeds(context.Background()) }()
	select {
	case got := <-done:
		if got {
			t.Error("with no seed source it should not report that a seed arrived")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("awaitSeeds should not block when there is no seed source")
	}
}

// While the gate is still open it has to wait, and once a seed arrives it carries on.
//
// This one guards the whole point of running in parallel: without the wait, on a large site the
// crawl ends before the archives have come back, and those two or three minutes were spent for
// nothing.
func TestWaitsForSeedsWhileGateOpen(t *testing.T) {
	c := gateCrawler(t)
	gate := make(chan struct{})
	c.SetSeedGate(gate)

	go func() {
		time.Sleep(300 * time.Millisecond)
		c.AddSeeds([]string{"https://a.example.com/late"})
	}()

	done := make(chan bool, 1)
	go func() { done <- c.awaitSeeds(context.Background()) }()
	select {
	case got := <-done:
		if !got {
			t.Error("a seed arrived, it should report that one arrived")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for seeds")
	}
	close(gate)
}

// Once the gate has closed it should not go on waiting.
func TestStopsWaitingOnceGateCloses(t *testing.T) {
	c := gateCrawler(t)
	gate := make(chan struct{})
	c.SetSeedGate(gate)
	go func() {
		time.Sleep(200 * time.Millisecond)
		close(gate)
	}()

	done := make(chan bool, 1)
	go func() { done <- c.awaitSeeds(context.Background()) }()
	select {
	case got := <-done:
		if got {
			t.Error("with the gate closed and no seed, it should not report that one arrived")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting after the gate closed")
	}
}

// It must stop at once when the layer above cancels.
func TestAwaitSeedsHonoursCancel(t *testing.T) {
	c := gateCrawler(t)
	c.SetSeedGate(make(chan struct{})) // never closed
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()
	done := make(chan bool, 1)
	go func() { done <- c.awaitSeeds(ctx) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("still stuck waiting after the cancel")
	}
}
