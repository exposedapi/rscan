package scanner

import (
	"sync"
	"testing"
)

// 同一个主机只报一条原型链污染。
//
// 这条是拿三百零七条噪声换来的。实测 post.ch: 污染代码在
// www.post.ch/api/headerjs 这个共用头部脚本里, 而每个加载这个头部的页面
// 都会被判成"有污染", 于是一个库的问题报了三百零七次。
//
// 对使用者是灾难: 照着提三百零七份报告会被项目方直接封号,
// 而真正要提的就一份 —— 一个停维护的库, 一处共用资产, 一个修复点。
func TestPollutedHostReportedOnce(t *testing.T) {
	s := &Scanner{}
	base := "https://docucenter.post.ch/pi.php/it/Moduli/"
	pages := []string{
		base + "etikette-inco-term-20-dap.html#__proto__[x]=1",
		base + "etikette-inco-term-50-ddp-low-value.html#__proto__[x]=1",
		base + "Spedizione-Svizzera/distinta-dimpostazione.html#__proto__[x]=1",
	}
	taken := 0
	for _, p := range pages {
		if s.takePollutedHost(p) {
			taken++
		}
	}
	if taken != 1 {
		t.Errorf("同一个主机的 %d 个页面报了 %d 条, 应该只报 1 条", len(pages), taken)
	}
}

// 不同主机各报一条 —— 去重不能把真正不同的资产也合掉。
//
// 实测 uniform.post.ch 和 docucenter.post.ch 是两套不同的前端
// (jQuery 1.11 + purl vs jQuery 3.6 + 共用头部脚本), 各自要单独报。
func TestDifferentHostsEachReported(t *testing.T) {
	s := &Scanner{}
	hosts := []string{
		"https://uniform.post.ch/#__proto__[x]=1",
		"https://docucenter.post.ch/a.html#__proto__[x]=1",
		"https://service.post.ch/b#__proto__[x]=1",
	}
	taken := 0
	for _, h := range hosts {
		if s.takePollutedHost(h) {
			taken++
		}
	}
	if taken != len(hosts) {
		t.Errorf("%d 个不同主机只报了 %d 条, 每个都该报", len(hosts), taken)
	}
}

// 端口不同算不同主机。
func TestHostDedupIncludesPort(t *testing.T) {
	s := &Scanner{}
	if !s.takePollutedHost("https://a.example.com/x") {
		t.Fatal("第一次就被拒了")
	}
	if !s.takePollutedHost("https://a.example.com:8443/x") {
		t.Error("不同端口应当分开算")
	}
}

// 大小写不同是同一个主机。
func TestHostDedupIsCaseInsensitive(t *testing.T) {
	s := &Scanner{}
	s.takePollutedHost("https://A.Example.COM/x")
	if s.takePollutedHost("https://a.example.com/y") {
		t.Error("大小写不同应当算同一个主机")
	}
}

// 地址解析不出主机时不去重 —— 宁可多报也不要漏。
func TestUnparsableURLIsNotDeduped(t *testing.T) {
	s := &Scanner{}
	if !s.takePollutedHost("::: 不是地址") {
		t.Error("解析不出主机时应当放行")
	}
	if !s.takePollutedHost("::: 不是地址") {
		t.Error("解析不出主机时每次都该放行, 不能误当成同一个")
	}
}

// 并发调用不能丢也不能重。扫描是多协程跑的。
func TestHostDedupIsConcurrencySafe(t *testing.T) {
	s := &Scanner{}
	const n = 64
	var wg sync.WaitGroup
	var mu sync.Mutex
	taken := 0
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if s.takePollutedHost("https://same.example.com/p") {
				mu.Lock()
				taken++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if taken != 1 {
		t.Errorf("%d 个协程抢同一个主机, 放行了 %d 次, 应该只有 1 次", n, taken)
	}
}
