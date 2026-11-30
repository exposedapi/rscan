package crawler

import (
	"strconv"
	"strings"
	"testing"
)

// mkSigs 造一批签名, 前 weak 个属于低分档。
func mkSigs(scored, weak int) ([]string, func(string) bool) {
	var out []string
	for i := 0; i < scored; i++ {
		out = append(out, "s"+strconv.Itoa(i))
	}
	for i := 0; i < weak; i++ {
		out = append(out, "w"+strconv.Itoa(i))
	}
	return out, func(s string) bool { return strings.HasPrefix(s, "w") }
}

func countWeak(sigs []string) int {
	n := 0
	for _, s := range sigs {
		if strings.HasPrefix(s, "w") {
			n++
		}
	}
	return n
}

// 核心那条: 高分端点再多, 低分档也不能一个都拿不到。
//
// 这正是 example.com 上发生的事 —— 25927 个端点、配额 914,
// 低分档零名额, 而真实出货的 8 条里有 7 条在那一档。
func TestWeakTierIsNeverStarved(t *testing.T) {
	sigs, isWeak := mkSigs(20000, 5000)
	got := takeByTier(sigs, 914, isWeak)

	if len(got) != 914 {
		t.Fatalf("取了 %d 个, 配额是 914", len(got))
	}
	w := countWeak(got)
	if w == 0 {
		t.Fatal("低分档一个都没取到 —— 这就是漏报的来源")
	}
	want := 914 * weakReservePercent / 100
	if w != want {
		t.Errorf("低分档拿到 %d 个, 保底应该是 %d 个", w, want)
	}
}

// 高分档也不能被反过来饿死。
func TestScoredTierKeepsItsShare(t *testing.T) {
	sigs, isWeak := mkSigs(5000, 20000)
	got := takeByTier(sigs, 1000, isWeak)

	scored := len(got) - countWeak(got)
	if scored == 0 {
		t.Fatal("高分档一个都没取到")
	}
	if scored < 1000*(100-weakReservePercent)/100 {
		t.Errorf("高分档只拿到 %d 个, 少于应得的 %d 个",
			scored, 1000*(100-weakReservePercent)/100)
	}
}

// 一方用不完, 名额要还给另一方, 不能浪费。
func TestUnusedReserveGoesToTheOtherTier(t *testing.T) {
	// 低分档只有 10 个, 保底给它 500 用不完
	sigs, isWeak := mkSigs(20000, 10)
	got := takeByTier(sigs, 1000, isWeak)

	if len(got) != 1000 {
		t.Fatalf("配额 1000 却只取了 %d 个, 名额被浪费了", len(got))
	}
	if countWeak(got) != 10 {
		t.Errorf("低分档一共才 10 个, 应该全取, 实际 %d", countWeak(got))
	}
}

// 反过来也一样: 高分档不够时, 剩额归低分档。
func TestUnusedScoredShareGoesToWeak(t *testing.T) {
	sigs, isWeak := mkSigs(10, 20000)
	got := takeByTier(sigs, 1000, isWeak)

	if len(got) != 1000 {
		t.Fatalf("配额 1000 却只取了 %d 个", len(got))
	}
	if scored := len(got) - countWeak(got); scored != 10 {
		t.Errorf("高分档一共才 10 个, 应该全取, 实际 %d", scored)
	}
}

// 总数没超过配额时原样返回, 一个都不能少。
func TestUnderQuotaKeepsEverything(t *testing.T) {
	sigs, isWeak := mkSigs(100, 200)
	got := takeByTier(sigs, 1000, isWeak)
	if len(got) != 300 {
		t.Errorf("没超配额却只留了 %d 个, 应该是 300 个", len(got))
	}
}

// 结果必须保持输入的相对顺序 —— 同样的输入永远得到同样的输出。
// 扫描结果可复现这一条不能因为换了取法就丢掉。
func TestOrderIsPreservedAndStable(t *testing.T) {
	sigs, isWeak := mkSigs(50, 50)
	a := takeByTier(sigs, 40, isWeak)
	b := takeByTier(sigs, 40, isWeak)

	if len(a) != len(b) {
		t.Fatalf("两次取的个数不同: %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("第 %d 个不一致: %s vs %s", i, a[i], b[i])
		}
	}
	// 相对顺序跟原列表一致
	pos := map[string]int{}
	for i, s := range sigs {
		pos[s] = i
	}
	for i := 1; i < len(a); i++ {
		if pos[a[i-1]] >= pos[a[i]] {
			t.Fatalf("顺序乱了: %s 排在了 %s 前面", a[i-1], a[i])
		}
	}
}

// 边界: 配额为零、列表为空都不能崩。
func TestQuotaEdgeCases(t *testing.T) {
	sigs, isWeak := mkSigs(10, 10)
	if got := takeByTier(sigs, 0, isWeak); len(got) != 20 {
		// limit <= 0 表示不限, 原样返回
		t.Errorf("配额 0 应原样返回 20 个, 实际 %d", len(got))
	}
	if got := takeByTier(nil, 10, isWeak); len(got) != 0 {
		t.Errorf("空列表应返回空, 实际 %d", len(got))
	}
	s, w := splitQuota(0, 100, 100)
	if s != 0 || w != 0 {
		t.Errorf("配额 0 时两边都该是 0, 实际 %d/%d", s, w)
	}
}

// 分配出来的两份加起来不能超过配额。
func TestSplitNeverExceedsQuota(t *testing.T) {
	cases := [][3]int{
		{914, 20000, 5000}, {1000, 10, 20000}, {1000, 20000, 10},
		{100, 0, 0}, {7, 3, 3}, {1, 1, 1}, {3000, 12000, 14000},
	}
	for _, c := range cases {
		limit, sc, wk := c[0], c[1], c[2]
		s, w := splitQuota(limit, sc, wk)
		if s+w > limit {
			t.Errorf("配额 %d (高分存量 %d, 低分存量 %d): 分出 %d+%d 超了",
				limit, sc, wk, s, w)
		}
		if s > sc || w > wk {
			t.Errorf("配额 %d: 分出的 %d/%d 超过了存量 %d/%d", limit, s, w, sc, wk)
		}
		// 两边存量够的话不该有名额闲置
		if sc+wk >= limit && s+w != limit {
			t.Errorf("配额 %d 存量充足 (%d+%d) 却只分出 %d+%d, 名额被浪费",
				limit, sc, wk, s, w)
		}
	}
}
