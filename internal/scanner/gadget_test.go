package scanner

import (
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/verify"
)

// 版本比较必须能吃下真实页面上的各种写法。
//
// jQuery.fn.jquery 在野外见过 3.2.1、1.12.4-rc1、2.1.4 这些形态,
// 严格解析会白白丢掉判断机会 —— 而判断不出版本就等于整条 gadget 通路作废。
func TestVersionBelow(t *testing.T) {
	cases := []struct {
		got, want string
		below     bool
	}{
		{"3.2.1", "3.5.0", true},
		{"3.5.0", "3.5.0", false},
		{"3.5.1", "3.5.0", false},
		{"2.1.4", "3.0.0", true},
		{"1.12.4", "3.0.0", true},
		{"1.12.4-rc1", "3.0.0", true}, // 预发布标记要忽略掉
		{"3.6.0", "3.5.0", false},
		{"3.4.9", "3.5.0", true},
		{"10.0.0", "9.0.0", false}, // 不能按字符串比, 10 > 9
		{"9.0.0", "10.0.0", true},
		{"3", "3.5.0", true},    // 只有主版本号
		{"3.5", "3.5.0", false}, // 缺的段按 0 补
	}
	for _, c := range cases {
		if got := versionBelow(c.got, c.want); got != c.below {
			t.Errorf("versionBelow(%q, %q) = %v, 期望 %v", c.got, c.want, got, c.below)
		}
	}
}

// 版本不明时绝不能猜。
//
// 宁可漏掉一条线索, 也不能对着一个版本未知的库报"你有已知漏洞" ——
// 那种报告提交上去只会显得工具不负责任。
func TestUnknownVersionNeverMatches(t *testing.T) {
	for _, v := range []string{"", "   ", "unknown"} {
		if versionBelow(v, "3.5.0") {
			t.Errorf("版本 %q 不明, 不该判成低于 3.5.0", v)
		}
		if n := len(matchGadgets("jQuery", v, false)); n != 0 {
			t.Errorf("版本 %q 不明, 不该命中任何构造, 实际 %d 条", v, n)
		}
	}
}

// jQuery 3.2.1 要命中那对 mXSS —— 这是用户目标上的实际情况。
//
// 实测 isale.land.example.com 和 blog.example.com 都跑着 3.2.1,
// 而前者正是这次唯一那条真发现所在的站点。
func TestRealWorldJQueryVersionMatches(t *testing.T) {
	got := matchGadgets("jQuery", "3.2.1", false)
	if len(got) == 0 {
		t.Fatal("3.2.1 应当命中已知构造")
	}
	var ids []string
	for _, g := range got {
		ids = append(ids, g.ID)
		if g.Payload == "" || g.Why == "" {
			t.Errorf("构造 %s 缺少载荷或说明, 报出来人没法验证", g.ID)
		}
	}
	if !strings.Contains(strings.Join(ids, ","), "CVE-2020-11022") {
		t.Errorf("3.2.1 应当命中 CVE-2020-11022, 实际 %v", ids)
	}
	// 3.6.0 不该命中那条 mXSS
	for _, g := range matchGadgets("jQuery", "3.6.0", false) {
		if strings.Contains(g.ID, "CVE-2020-11022") {
			t.Error("3.6.0 已经修了这对 mXSS, 不该命中")
		}
	}
}

// 库名不匹配时不能串台。
func TestGadgetsDoNotCrossLibraries(t *testing.T) {
	for _, g := range matchGadgets("AngularJS", "1.5.0", false) {
		if g.Lib != "AngularJS" {
			t.Errorf("查 AngularJS 却拿到了 %s 的构造", g.Lib)
		}
	}
	if n := len(matchGadgets("SomeUnknownLib", "1.0.0", false)); n != 0 {
		t.Errorf("没收录的库不该命中任何构造, 实际 %d 条", n)
	}
}

// 同一个构造在多个页面上只留一条。
//
// 一份 jQuery 会被站点的几十个页面引用, 不归并的话报告里全是重复,
// 真正有用的那条反而被埋掉。
func TestGadgetHitsAreDeduped(t *testing.T) {
	s := New(nil, nil, nil)
	libs := []verify.LibVersion{{Name: "jQuery", Version: "3.2.1"}}
	for i := 0; i < 5; i++ {
		s.noteLibs("https://a.com/page"+string(rune('a'+i)), libs)
	}
	hits := s.Gadgets()
	seen := map[string]int{}
	for _, h := range hits {
		seen[h.ID+h.Payload]++
	}
	for k, n := range seen {
		if n != 1 {
			t.Errorf("构造 %q 出现了 %d 次, 应当只留一条", k, n)
		}
	}
}

// 数据流对上的要排在只匹配了版本的前面。
//
// 两者分量差很多: 版本命中只说明"这里有把钥匙", 污点真的流到了
// 那个构造需要的接收点才说明"锁也在"。排序决定了人先看到哪一条。
func TestGadgetsWithDataflowRankFirst(t *testing.T) {
	s := New(nil, nil, nil)
	s.noteLibs("https://a.com/p1", []verify.LibVersion{{Name: "jQuery", Version: "3.2.1"}})
	s.noteLibs("https://a.com/p2", []verify.LibVersion{{Name: "AngularJS", Version: "1.5.0"}})

	// 只有 jQuery 那条挑接收点, 让污点流到它要求的位置
	s.noteGadgetSink("https://a.com/p1", "jQuery.html")

	hits := s.Gadgets()
	if len(hits) < 2 {
		t.Fatalf("应当有至少两条命中, 实际 %d 条", len(hits))
	}
	if hits[0].ReachedSink == "" {
		t.Errorf("数据流对上的那条应当排第一, 实际第一条是 %s (未对上数据流)", hits[0].Lib)
	}
}

// 不挑接收点的构造不该被数据流误标。
//
// AngularJS 的沙箱逃逸和某个具体 sink 无关, 把它标成"污点流到了 jQuery.html"
// 是在编造证据。
func TestSinklessGadgetIsNotMarkedByDataflow(t *testing.T) {
	s := New(nil, nil, nil)
	s.noteLibs("https://a.com/p", []verify.LibVersion{{Name: "AngularJS", Version: "1.5.0"}})
	s.noteGadgetSink("https://a.com/p", "jQuery.html")
	for _, h := range s.Gadgets() {
		if h.Lib == "AngularJS" && h.ReachedSink != "" {
			t.Errorf("不挑接收点的构造不该被标上数据流, 实际标了 %s", h.ReachedSink)
		}
	}
}

// 原型链污染系的构造, 只有在这个主机确实能被污染时才报。
//
// 这条界线是必要的: 库本身没有漏洞, 是"读了一个没有默认值的可选参数"
// 这件事在原型被污染之后才变成入口。不加条件的话, 每一个用了 Underscore
// 的页面都会挨一条, 而其中绝大多数根本污染不了 —— 那就是纯噪声。
func TestPollutionGadgetNeedsPollutedHost(t *testing.T) {
	libs := []verify.LibVersion{{Name: "Underscore", Version: "1.4.4"}}

	// 没确认污染: 不该报
	clean := &Scanner{}
	clean.noteLibs("https://a.example.com/x", libs)
	for _, g := range clean.Gadgets() {
		if g.NeedsPollution {
			t.Errorf("主机没确认可污染, 却报了 %s 的污染系构造", g.Lib)
		}
	}

	// 确认了污染: 该报
	dirty := &Scanner{}
	dirty.takePollutedHost("https://a.example.com/y#__proto__[x]=1")
	dirty.noteLibs("https://a.example.com/x", libs)
	found := false
	for _, g := range dirty.Gadgets() {
		if g.NeedsPollution && strings.EqualFold(g.Lib, "Underscore") {
			found = true
			if !strings.Contains(g.Payload, "__proto__[variable]") {
				t.Errorf("载荷里没有 variable 这个键: %s", g.Payload)
			}
		}
	}
	if !found {
		t.Error("主机已确认可污染, 却没报 Underscore 的 _.template 构造")
	}
}

// 同一条构造不能既在 noteLibs 里报一次, 又在 Gadgets 里再报一次。
func TestPollutionGadgetNotReportedTwice(t *testing.T) {
	s := &Scanner{}
	s.takePollutedHost("https://a.example.com/#__proto__[x]=1")
	s.noteLibs("https://a.example.com/p", []verify.LibVersion{{Name: "Underscore", Version: "1.4.4"}})

	n := 0
	for _, g := range s.Gadgets() {
		if g.NeedsPollution {
			n++
		}
	}
	if n != 1 {
		t.Errorf("同一条污染系构造报了 %d 次, 应该只报 1 次", n)
	}
}

// 不需要污染前提的构造照旧当场判定 —— 否则污点流到接收点时对不上,
// 而"钥匙和锁都在"正是这套知识库的价值所在。
func TestNormalGadgetStillMatchedImmediately(t *testing.T) {
	s := &Scanner{}
	s.noteLibs("https://a.example.com/p", []verify.LibVersion{{Name: "jQuery", Version: "1.11.0"}})
	if len(s.gadgetHits) == 0 {
		t.Error("jQuery 这类构造应当在 noteLibs 里就判定, 好让后面的数据流能对上")
	}
}
