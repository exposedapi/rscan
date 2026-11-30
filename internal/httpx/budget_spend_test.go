package httpx

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
)

// spend's ledger: a call refused by the budget leaves no count behind (R5F).
//
// Measured in review R5: with a budget of 200 and eight goroutines running concurrently, Sent() reported 208~212 (200~201 before the change), while the real number of transport calls was always exactly 200.
// The cause is "increment then compare" -- at the moment the budget runs out, every concurrent caller first adds to the counter and is only then refused.
// The "requests sent" in the report therefore exceeds the cap the user set, which looks as if the budget had been breached. The admitted set was right all along (exactly the first budget calls),
// and after switching to compare-and-swap a refused call no longer leaves a count behind.

func budgetClient(t *testing.T, budget int) *Client {
	t.Helper()
	return newTestClient(t, "http://target.example.test/", func(cfg *config.Config) {
		cfg.MaxRequests = budget
	})
}

// sequential calls reproduce it deterministically too: calling spend after the budget is exhausted no longer moves the counter up.
func TestSpendDoesNotCountRejectedCalls(t *testing.T) {
	const budget = 5
	c := budgetClient(t, budget)
	for i := 0; i < 20; i++ {
		err := c.spend()
		if i < budget && err != nil {
			t.Fatalf("call %d should be admitted: %v", i+1, err)
		}
		if i >= budget && !errors.Is(err, ErrBudgetExhausted) {
			t.Fatalf("call %d should be refused by the budget, got %v", i+1, err)
		}
	}
	if c.Sent() != budget {
		t.Errorf("a refused call should leave no count behind: Sent=%d, want %d", c.Sent(), budget)
	}
	if c.Remaining() != 0 {
		t.Errorf("Remaining should be 0 once the budget is exhausted, got %d", c.Remaining())
	}
}

// concurrency: exactly budget calls are admitted, and Sent is exactly budget (not budget plus the concurrency).
//
// The goroutines all start at once off a closed channel, and several rounds are run: with no starting line the goroutines that start first spend the whole budget before the later ones even begin,
// and compare-and-swap never meets any contention at all (proved in review by mutation: make spend ignore the result of CompareAndSwap and admit outright, and the version without a starting line still comes up all green,
// while the version with one reports "admitted 232, Sent 200" by round 6).
func TestSpendConcurrentAdmitsExactlyTheBudget(t *testing.T) {
	const budget, workers, each, rounds = 200, 32, 100, 100
	for round := 0; round < rounds; round++ {
		c := budgetClient(t, budget)
		var admitted atomic.Int64
		var wg sync.WaitGroup
		gate := make(chan struct{})
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-gate
				for i := 0; i < each; i++ {
					if c.spend() == nil {
						admitted.Add(1)
					}
				}
			}()
		}
		close(gate)
		wg.Wait()
		if admitted.Load() != budget || c.Sent() != budget {
			t.Fatalf("round %d: the admitted count and Sent should both be exactly %d: admitted %d, Sent %d", round, budget, admitted.Load(), c.Sent())
		}
	}
}

// control: with no budget cap (MaxRequests = 0) every call is still counted and never refused; Remaining reports "a lot".
func TestSpendWithoutBudgetCountsEveryCall(t *testing.T) {
	c := budgetClient(t, 0)
	for i := 0; i < 1000; i++ {
		if err := c.spend(); err != nil {
			t.Fatalf("with no budget cap nothing should be refused: %v", err)
		}
	}
	if c.Sent() != 1000 || c.Remaining() < 1<<20 {
		t.Errorf("counting should go on as usual when there is no cap: Sent=%d Remaining=%d", c.Sent(), c.Remaining())
	}
}

// control: the whole path through Do -- budget 3, 10 requests, exactly 3 real transport calls, Sent exactly 3, the rest failing with ErrBudgetExhausted.
func TestDoStopsAtTheBudgetAndSentMatchesTransportCalls(t *testing.T) {
	const budget = 3
	c, rt := newScriptedClient(t, nil, func(cfg *config.Config) { cfg.MaxRequests = budget })
	exhausted := 0
	for i := 0; i < 10; i++ {
		if _, err := c.Do(t.Context(), getReq(fmt.Sprintf("http://target.example.test/p%d", i))); errors.Is(err, ErrBudgetExhausted) {
			exhausted++
		}
	}
	if rt.totalCalls() != budget || c.Sent() != budget || exhausted != 10-budget {
		t.Errorf("transport calls %d, Sent %d, refused by the budget %d, want %d, %d, %d", rt.totalCalls(), c.Sent(), exhausted, budget, budget, 10-budget)
	}
}
