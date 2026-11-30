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

// 抓取中途到达的种子要能进队列, 而且必须过作用域闸门。
//
// 闸门这条尤其要紧: 归档里几万条地址绝大多数属于兄弟子域,
// 漏一次就等于让扫描跑出授权范围。
func TestLateSeedsGoThroughScopeGate(t *testing.T) {
	c := gateCrawler(t)
	c.AddSeeds([]string{
		"https://a.example.com/in-scope",
		"https://evil.example.org/out",
		"https://a.example.com/in-scope", // 重复
	})
	got := c.admitSeeds(c.takePendingSeeds())
	if len(got) != 1 {
		t.Fatalf("只有一条在范围内且不重复, 实际放行 %d 条: %v", len(got), got)
	}
	if got[0] != "https://a.example.com/in-scope" {
		t.Errorf("放行的不是那条: %s", got[0])
	}
	// 取走之后队列应当清空
	if c.hasPendingSeeds() {
		t.Error("种子取走后队列应当是空的")
	}
}

// 没有外部种子来源时, 队列一空就该收工, 不能干等。
func TestNoGateMeansNoWaiting(t *testing.T) {
	c := gateCrawler(t)
	done := make(chan bool, 1)
	go func() { done <- c.awaitSeeds(context.Background()) }()
	select {
	case got := <-done:
		if got {
			t.Error("没有种子来源时不该报告等到了种子")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("没有种子来源时 awaitSeeds 不该阻塞")
	}
}

// 门还开着时要等, 等到种子就继续。
//
// 这条守的是并行化的意义: 不等的话, 大站点上归档还没查回来抓取就结束了,
// 那两三分钟等于白花。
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
			t.Error("种子来了, 应当报告等到了")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("等种子超时")
	}
	close(gate)
}

// 门关上之后不该再等下去。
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
			t.Error("门关上且没有种子时, 不该报告等到了")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("门关上之后仍在等待")
	}
}

// 上层取消时要立刻收手。
func TestAwaitSeedsHonoursCancel(t *testing.T) {
	c := gateCrawler(t)
	c.SetSeedGate(make(chan struct{})) // 永不关闭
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
		t.Fatal("取消之后仍卡在等待里")
	}
}
