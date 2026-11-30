package crawler

import (
	"fmt"
	"testing"
)

// 备用机制的内部状态测试: 占位记录 (variants) 的生命周期、上限与各道闸门。
// 行为层面的测试 (真实站点、服务端见到的请求) 在 sessionspare_test.go。

// 占位记录的生命周期: 抓完就删, 内存不随抓取量累积。
// 一次完整抓取 (含成功、失败、备用顶上三种结局) 结束之后, variants 必须是空的。
func TestVariantRecordsAreFreedOnceFetched(t *testing.T) {
	srv, _ := spareSite(t, []string{
		"/app/list;jsessionid=DEAD", "/app/list;jsessionid=VALID", // 失败 -> 备用顶上并成功
		"/p;jsessionid=AAAA", "/p;jsessionid=BBBB", // 成功, 备用作废
		"/q;jsessionid=X1", // 只有一个写法
	}, "404")
	c := rcCrawl(t, []string{srv.URL + "/"}, nil)
	c.mu.Lock()
	left := len(c.variants)
	c.mu.Unlock()
	if left != 0 {
		t.Errorf("抓取结束后还留着 %d 条占位记录", left)
	}
}

// 状态机, 逐步走一遍: 占位 -> 备用 -> 占位者失败 (备用转手) -> 转手的也失败 (名额释放)。
func TestVariantSlotStateMachine(t *testing.T) {
	c := rcBare(t)
	const a = "http://a.example.com/list;jsessionid=AAAA"
	const b = "http://a.example.com/list;jsessionid=BBBB"
	const d = "http://a.example.com/list;jsessionid=CCCC"
	key := sessionKey(a)

	next := c.collect([]string{a, a, b, d}) // 同一个写法重复出现不该占掉备用位; 第三个写法进不来
	if len(next) != 1 || next[0] != a {
		t.Fatalf("待抓地址 %v, 想要只有 %s", next, a)
	}
	if got := c.variants[key]; got.claimant != a || got.spare != b {
		t.Fatalf("占位记录 %+v, 想要 占位者 %s 备用 %s (先到的备用留着, 后来的不顶替)", got, a, b)
	}

	// 占位者失败: 名额转手给备用, 不释放
	if sp := c.releaseSessionKey(a); sp != b {
		t.Fatalf("占位者失败后应返回备用 %s, 实际 %q", b, sp)
	}
	if !c.seenURL[key] {
		t.Error("名额转手给备用时不该释放")
	}
	if !c.deadVariant[a] {
		t.Error("失败的写法应记进 deadVariant")
	}
	if got := c.variants[key]; got.claimant != b || got.spare != "" {
		t.Fatalf("转手之后占位记录 %+v, 想要 占位者 %s、没有备用", got, b)
	}

	// 转手的也失败: 没有备用了, 名额释放, 记录删除
	if sp := c.releaseSessionKey(b); sp != "" {
		t.Fatalf("没有备用时不该再返回地址, 实际 %q", sp)
	}
	if c.seenURL[key] {
		t.Error("备用也失败之后名额应当释放")
	}
	if _, ok := c.variants[key]; ok {
		t.Error("名额释放之后占位记录应当删除")
	}
	if !c.deadVariant[b] {
		t.Error("备用的写法也应记进 deadVariant")
	}
	// 之后到的新写法可以进
	if next := c.collect([]string{d}); len(next) != 1 || next[0] != d {
		t.Errorf("名额释放之后新写法应当放行, 实际 %v", next)
	}
	// 而失败过的写法不再放行
	if next := c.collect([]string{a, b}); len(next) != 0 {
		t.Errorf("失败过的写法不该再放行, 实际 %v", next)
	}
}

// 占位者抓成功之后记录收掉、备用作废; 名额照旧占着 (之后到的别的写法只放行先到的那个)。
func TestSettleDropsTheSpare(t *testing.T) {
	c := rcBare(t)
	const a = "http://a.example.com/list;jsessionid=AAAA"
	const b = "http://a.example.com/list;jsessionid=BBBB"
	key := sessionKey(a)
	c.collect([]string{a, b})
	c.settleSessionKey(a)
	if _, ok := c.variants[key]; ok {
		t.Error("占位者成功之后记录应当删除")
	}
	if !c.seenURL[key] {
		t.Error("占位者成功之后名额仍应占着")
	}
	// 迟到的、已经没有记录的写法: 什么都不发生
	if next := c.collect([]string{"http://a.example.com/list;jsessionid=CCCC"}); len(next) != 0 {
		t.Errorf("名额被成功的占位者占着, 新写法不该放行: %v", next)
	}
	if len(c.variants) != 0 {
		t.Errorf("成功之后不该再冒出记录: %v", c.variants)
	}
	// 不是占位者的地址来收尾, 不动别人的记录
	c.collect([]string{"http://a.example.com/x;jsessionid=AAAA"})
	c.settleSessionKey("http://a.example.com/x;jsessionid=OTHER")
	if _, ok := c.variants[sessionKey("http://a.example.com/x;jsessionid=AAAA")]; !ok {
		t.Error("非占位者的收尾不该删掉占位者的记录")
	}
}

// 占位记录有硬上限: 一层里带令牌的地址再多, variants 也不超过 maxVariantSlots。
// 超出的键没有备用名额, 行为退回先到先得 (放行照旧, 只是没有备用)。
func TestVariantSlotsAreBounded(t *testing.T) {
	c := rcBare(t)
	c.cfg.MaxPages = 1 << 20
	n := maxVariantSlots + 50
	var found []string
	for i := 0; i < n; i++ {
		found = append(found, fmt.Sprintf("http://a.example.com/page-%s%s;jsessionid=T%d", rcAlpha(i%676), rcAlpha(i/676), i))
	}
	next := c.collect(found)
	if len(next) != n {
		t.Fatalf("放行 %d 个, 想要 %d 个: 上限只能限制备用, 不能限制放行", len(next), n)
	}
	if len(c.variants) != maxVariantSlots {
		t.Errorf("占位记录 %d 条, 上限 %d", len(c.variants), maxVariantSlots)
	}
	// 没记上的键: 第二个写法照旧被挡下, 也不会凭空长出记录
	last := found[n-1]
	c.collect([]string{last + "x"})
	if len(c.variants) != maxVariantSlots {
		t.Errorf("满了之后不该再长记录: %d", len(c.variants))
	}
	// 没记上的占位者失败: 和以前一样释放名额, 不返回备用
	if sp := c.releaseSessionKey(last); sp != "" {
		t.Errorf("没有记录的占位者不该有备用: %q", sp)
	}
	if c.seenURL[sessionKey(last)] {
		t.Error("没有记录的占位者失败之后仍应释放名额 (改动之前的行为)")
	}
}

// 备用同样要过作用域和破坏性闸门: 令牌里带着危险关键字的写法在 collect 里先被跳过, 根本进不了备用。
// 破坏性端点的禁令没有因为备用而放松。
func TestSpareDoesNotBypassTheDangerGate(t *testing.T) {
	c := rcBare(t)
	const a = "http://a.example.com/list;jsessionid=AAAA"
	const danger = "http://a.example.com/list;jsessionid=logout"
	const outside = "http://elsewhere.example.org/list;jsessionid=BBBB"
	if !c.cfg.IsDangerous(danger) {
		t.Fatal("前提不成立: 令牌里的 logout 应当被当成破坏性关键字")
	}
	c.collect([]string{a, danger, outside})
	if got := c.variants[sessionKey(a)]; got.spare != "" {
		t.Errorf("破坏性写法不该成为备用: %+v", got)
	}
	if len(c.variants) != 1 {
		t.Errorf("作用域之外的地址不该有占位记录: %v", c.variants)
	}
}

// admitSeeds (后到的种子) 也留备用; 并且失败过的写法不会再作为种子放行 (改动之前同一个地址只抓一次)。
func TestAdmitSeedsParksASpareAndRefusesDeadVariants(t *testing.T) {
	c := rcBare(t)
	const a = "http://a.example.com/list;jsessionid=AAAA"
	const b = "http://a.example.com/list;jsessionid=BBBB"
	got := c.admitSeeds([]string{a, b})
	if len(got) != 1 || got[0] != a {
		t.Fatalf("admitSeeds %v, 想要只有 %s", got, a)
	}
	if sp := c.releaseSessionKey(a); sp != b {
		t.Fatalf("种子占位者失败后应转手给备用 %s, 实际 %q", b, sp)
	}
	if sp := c.releaseSessionKey(b); sp != "" {
		t.Fatalf("备用也失败之后不该再有备用: %q", sp)
	}
	if again := c.admitSeeds([]string{a, b}); len(again) != 0 {
		t.Errorf("失败过的写法不该再作为种子放行: %v", again)
	}
	if again := c.admitSeeds([]string{"http://a.example.com/list;jsessionid=CCCC"}); len(again) != 1 {
		t.Errorf("新写法应当放行: %v", again)
	}
}

// 名额归另一个写法时, 不是占位者的地址失败不动它的名额和记录 (兜底: 正常流程里同一个键
// 同一时刻只有一个占位者在抓, 走不到这里)。
func TestReleaseByANonClaimantLeavesTheSlotAlone(t *testing.T) {
	c := rcBare(t)
	const a = "http://a.example.com/list;jsessionid=AAAA"
	const b = "http://a.example.com/list;jsessionid=BBBB"
	const x = "http://a.example.com/list;jsessionid=XXXX"
	key := sessionKey(a)
	c.collect([]string{a, b})
	if sp := c.releaseSessionKey(x); sp != "" {
		t.Errorf("非占位者失败不该转手备用: %q", sp)
	}
	if !c.seenURL[key] {
		t.Error("非占位者失败不该释放别人占着的名额")
	}
	if got := c.variants[key]; got.claimant != a || got.spare != b {
		t.Errorf("非占位者失败不该动占位记录: %+v", got)
	}
}

// 占位者抓成功时备用作废、不抓: 成功不是失败, 不能顺手把备用也抓一遍 (那就是每个变体各抓一次的放大)。
// 这里直接看状态: 成功收尾之后, 即便再有人来"释放", 也不会有备用可转手。
func TestSuccessfulClaimantHasNoSpareToPromote(t *testing.T) {
	c := rcBare(t)
	const a = "http://a.example.com/list;jsessionid=AAAA"
	const b = "http://a.example.com/list;jsessionid=BBBB"
	c.collect([]string{a, b})
	c.settleSessionKey(a)
	if sp := c.releaseSessionKey(a); sp != "" {
		t.Errorf("占位者已成功收尾, 不该再有备用可转手: %q", sp)
	}
}
