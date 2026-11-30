package httpx

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
)

// spend 的账: 被预算拒绝的调用不留下计数 (R5F)。
//
// 评审 R5 实测: 预算 200、八个协程并发时 Sent() 报告 208~212 (改动之前 200~201), 真实的传输调用数始终正好是 200。
// 原因是"先加一再比较"——预算用尽的那一刻每个并发的调用方都先把计数加上去、再被拒绝。
// 报告里的"已发请求数"因此会超过使用者设的上限, 看上去像预算被突破。放行的集合本来就是对的 (恰好前 budget 个),
// 改成比较并交换之后被拒绝的调用不再留下计数。

func budgetClient(t *testing.T, budget int) *Client {
	t.Helper()
	return newTestClient(t, "http://target.example.test/", func(cfg *config.Config) {
		cfg.MaxRequests = budget
	})
}

// 顺序调用也能确定地复现: 预算用尽之后再调用 spend, 计数不再往上走。
func TestSpendDoesNotCountRejectedCalls(t *testing.T) {
	const budget = 5
	c := budgetClient(t, budget)
	for i := 0; i < 20; i++ {
		err := c.spend()
		if i < budget && err != nil {
			t.Fatalf("第 %d 次应放行: %v", i+1, err)
		}
		if i >= budget && !errors.Is(err, ErrBudgetExhausted) {
			t.Fatalf("第 %d 次应被预算拒绝, 实际 %v", i+1, err)
		}
	}
	if c.Sent() != budget {
		t.Errorf("被拒绝的调用不该留下计数: Sent=%d, 期望 %d", c.Sent(), budget)
	}
	if c.Remaining() != 0 {
		t.Errorf("预算用尽后 Remaining 应为 0, 实际 %d", c.Remaining())
	}
}

// 并发: 放行的恰好是 budget 个, Sent 恰好等于 budget (不是 budget 加并发数)。
//
// 协程从一个关着的通道上同时起跑, 并且多跑几轮: 没有起跑线时, 先起的协程在后起的还没开始之前就把预算花光了,
// 比较并交换根本不会遇到竞争 (评审用变异证明过: 让 spend 忽略 CompareAndSwap 的结果直接放行, 无起跑线的版本照样全绿,
// 有起跑线的版本第 6 轮就报 "放行 232、Sent 200")。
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
			t.Fatalf("第 %d 轮: 放行数与 Sent 都应恰好是 %d: 放行 %d, Sent %d", round, budget, admitted.Load(), c.Sent())
		}
	}
}

// 控制: 没有预算上限 (MaxRequests = 0) 时每个调用照样计数、永不被拒; Remaining 报"很多"。
func TestSpendWithoutBudgetCountsEveryCall(t *testing.T) {
	c := budgetClient(t, 0)
	for i := 0; i < 1000; i++ {
		if err := c.spend(); err != nil {
			t.Fatalf("没有预算上限不该拒绝: %v", err)
		}
	}
	if c.Sent() != 1000 || c.Remaining() < 1<<20 {
		t.Errorf("无上限时应照常计数: Sent=%d Remaining=%d", c.Sent(), c.Remaining())
	}
}

// 控制: 经过 Do 的整条路径——预算 3, 请求 10 个, 真实的传输调用恰好 3 次, Sent 恰好 3, 其余以 ErrBudgetExhausted 失败。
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
		t.Errorf("传输调用 %d、Sent %d、被预算拒绝 %d, 期望 %d、%d、%d", rt.totalCalls(), c.Sent(), exhausted, budget, budget, 10-budget)
	}
}
