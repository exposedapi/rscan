package httpx

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/r1s1226/rscan/internal/model"
)

// 这一组测试守的是跳转链 cookie 罐的"体积上界":
//   - 单个 cookie 的大小要把 Path、Domain 也算进去 (罐子会把它们再复制一份当索引键);
//   - 追加到后续请求 Cookie 头里的总字节数有上限, 不能让本来能抓下来的页面被服务端以"请求头过大"拒掉。
// 同时用对照测试证明: 正常大小的 cookie 照旧收留、照旧带出去, 改动前的收益一点没丢。

// sizedCookie 造一个 Name+Value 恰好 total 字节的 cookie (Name 固定 1 个字符加序号)。
func sizedCookie(name string, total int) *http.Cookie {
	return &http.Cookie{Name: name, Value: strings.Repeat("v", total-len(name)), Path: "/"}
}

// 单个 cookie 的体积要把 Path 和 Domain 一起算: RFC 6265 6.1 节对"每个 cookie 至少 4096 字节"
// 的口径就是名字、值、属性之和。只数 Name+Value 时, 恶意服务端给一个几 MB 的 Path 就能溜过去,
// 而罐子把 Path 复制进索引键, 一条链上白白多留一份。
func TestSaneCookiesCountPathAndDomain(t *testing.T) {
	huge := "/" + strings.Repeat("p", 3<<20)
	cases := []struct {
		name string
		ck   *http.Cookie
		keep bool
	}{
		{"Name+Value 恰好在上限内", &http.Cookie{Name: "a", Value: strings.Repeat("v", maxChainCookieBytes-1)}, true},
		{"Name+Value 超上限", &http.Cookie{Name: "a", Value: strings.Repeat("v", maxChainCookieBytes)}, false},
		{"Path 几 MB, Name+Value 很小", &http.Cookie{Name: "a", Value: "1", Path: huge}, false},
		{"Domain 超大", &http.Cookie{Name: "a", Value: "1", Domain: strings.Repeat("d", maxChainCookieBytes)}, false},
		{"Name+Value+Path 合计恰好等于上限", &http.Cookie{Name: "a", Value: "1", Path: "/" + strings.Repeat("p", maxChainCookieBytes-3)}, true},
		{"Name+Value+Path 合计比上限多 1", &http.Cookie{Name: "a", Value: "1", Path: "/" + strings.Repeat("p", maxChainCookieBytes-2)}, false},
		{"Name+Value+Path+Domain 合计超上限", &http.Cookie{Name: "a", Value: strings.Repeat("v", 2000), Path: "/" + strings.Repeat("p", 1500), Domain: strings.Repeat("d", 1000)}, false},
		{"寻常 cookie (带 Path 和 Domain)", &http.Cookie{Name: "sid", Value: strings.Repeat("x", 64), Path: "/", Domain: "example.test"}, true},
	}
	for _, tc := range cases {
		got := saneCookies([]*http.Cookie{tc.ck}, maxChainCookies, 0)
		if (len(got) == 1) != tc.keep {
			t.Errorf("%s: 期望收留=%v, 实际收留 %d 个", tc.name, tc.keep, len(got))
		}
	}
}

// Path 很长的 cookie 被丢掉之后, 后续请求也不会带上它。
//
// 让请求路径本身也很长, 使这条 Path 真的能匹配上, 于是"收留了就一定会被带出去",
// 这样才能从行为上 (而不只是看常量) 证明超大 Path 的 cookie 没进罐子。
// 中等长度的 Path、以及 Path 为 "/" 的 cookie 作为对照, 必须照旧带出去。
func TestOversizedCookiePathIsNotCarried(t *testing.T) {
	seg1 := strings.Repeat("a", 1000)
	seg2 := strings.Repeat("b", 4500) // 与 seg1 连起来的 Path 远超单个 cookie 的上限
	midPath := "/" + seg1
	bigPath := midPath + "/" + seg2

	var atNext strBox
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/next") {
			atNext.set(r.Header.Get("Cookie"))
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "root", Value: "1", Path: "/"})
		http.SetCookie(w, &http.Cookie{Name: "mid", Value: "1", Path: midPath})
		http.SetCookie(w, &http.Cookie{Name: "big", Value: "1", Path: bigPath})
		http.Redirect(w, r, bigPath+"/next", http.StatusFound)
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL+"/", nil)
	if _, err := c.Do(t.Context(), getReq(srv.URL+"/start")); err != nil {
		t.Fatal(err)
	}
	got := atNext.get()
	if strings.Contains(got, "big=") {
		t.Errorf("Path 超过单个 cookie 上限的 cookie 不该被收留、带出 (Cookie 头 %d 字节)", len(got))
	}
	for _, want := range []string{"root=1", "mid=1"} {
		if countItem(got, want) != 1 {
			t.Errorf("正常大小的 cookie %q 必须照旧带出去, 实际 Cookie 头 %q", want, got)
		}
	}
}

// 恶意服务端在每一跳都下发几个 Path 巨大的 cookie, 罐子不能因此把内存翻一倍。
//
// 这是评审时的复现: 7 跳 x 每跳 3 个 cookie x 每个 Path 3MB, 最后一跳强制 GC 后读堆。
// 改动前的基线 66MB, 罐子多留一份 Path 之后 129MB。这里把 Path 缩到 1MB 让测试更快:
// 各跳响应头本来就被重定向链持有 (一共约 21MB), 罐子不该再多出一半以上。
func TestHostileCookiePathDoesNotDoubleTheHeap(t *testing.T) {
	const (
		hops       = 7
		perHop     = 3
		pathLen    = 1 << 20
		wireVolume = hops * perHop * pathLen // 各跳响应头里 Set-Cookie 行的总量
	)
	big := "/" + strings.Repeat("a", pathLen)
	var heapAtEnd atomic.Uint64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var n int
		_, _ = fmt.Sscanf(r.URL.Path, "/h%d", &n)
		if n < hops {
			for i := 0; i < perHop; i++ {
				w.Header().Add("Set-Cookie", fmt.Sprintf("p%d_%d=1; Path=%s", n, i, big))
			}
			http.Redirect(w, r, fmt.Sprintf("/h%d", n+1), http.StatusFound)
			return
		}
		runtime.GC()
		runtime.GC()
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		heapAtEnd.Store(ms.HeapAlloc)
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL+"/", nil)
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, err := c.Do(t.Context(), getReq(srv.URL+"/h0")); err != nil {
		t.Fatal(err)
	}
	grown := int64(heapAtEnd.Load()) - int64(before.HeapAlloc)
	t.Logf("响应头总量 %d MB, 链尾堆增长 %d MB", wireVolume>>20, grown>>20)
	// 基线 (无罐子) 约 1.0 倍, 罐子多复制一份 Path 时约 2.0 倍; 1.5 倍两边都留足余量
	if limit := int64(wireVolume) * 3 / 2; grown > limit {
		t.Errorf("链尾堆增长 %d MB 超过响应头总量 %d MB 的 1.5 倍: 罐子收留了 Path 巨大的 cookie",
			grown>>20, wireVolume>>20)
	}
}

// bigCookieServer 先下发 sets 里的 cookie 再 302 到 /b, /b 把收到的 Cookie 头记下来。
func bigCookieServer(t *testing.T, sets []*http.Cookie, atB *strBox) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/b" {
			atB.set(r.Header.Get("Cookie"))
			return
		}
		for _, ck := range sets {
			http.SetCookie(w, ck)
		}
		http.Redirect(w, r, "/b", http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// 追加到后续请求上的 Cookie 头总长有上限, 超出的按确定的顺序丢: 先下发的先留。
//
// 50 个 x 4096 字节的个数/单个上限合起来允许约 200KB 的 Cookie 头, 而改动前这些 cookie
// 一个都不发。多数服务端 (nginx、Apache 默认约 8KB) 会直接拒绝这样的请求, 原本能抓到的页面就丢了。
func TestChainCookieHeaderIsCapped(t *testing.T) {
	var sets []*http.Cookie
	for i := 0; i < 50; i++ {
		sets = append(sets, sizedCookie(fmt.Sprintf("c%02d", i), 3000))
	}
	var atB strBox
	srv := bigCookieServer(t, sets, &atB)
	c := newTestClient(t, srv.URL+"/", nil)

	var first string
	for round := 0; round < 3; round++ { // 多跑几轮, 保证"丢哪些"是确定的
		if _, err := c.Do(t.Context(), getReq(srv.URL+"/a")); err != nil {
			t.Fatal(err)
		}
		got := atB.get()
		if round == 0 {
			first = got
		} else if got != first {
			t.Fatalf("第 %d 轮丢弃的 cookie 与第一轮不一致: 长度 %d vs %d", round, len(got), len(first))
		}
	}
	if len(first) > maxChainCookieHeaderBytes {
		t.Errorf("追加后的 Cookie 头 %d 字节, 超过上限 %d", len(first), maxChainCookieHeaderBytes)
	}
	items := cookieItems(first)
	if len(items) != 2 || !strings.HasPrefix(items[0], "c00=") || !strings.HasPrefix(items[1], "c01=") {
		var names []string
		for _, it := range items {
			names = append(names, it[:min(len(it), 4)])
		}
		t.Errorf("应恰好留下最先下发的 c00、c01, 实际 %v", names)
	}
}

// 对照: 大 cookie 占满了额度之后, 后面下发的小 cookie 只要放得下就照样带出去。
//
// 跳转链 cookie 的用途是"先种会话 cookie 再放行", 这种 cookie 都很小;
// 不能因为前面有几个大 cookie 占了位置, 就把它们也一并挤掉、让 cookie 门控的站点重新循环。
func TestChainCookieHeaderCapKeepsSmallGateCookie(t *testing.T) {
	sets := []*http.Cookie{
		sizedCookie("big0", 3000), sizedCookie("big1", 3000), sizedCookie("big2", 3000),
		{Name: "gate", Value: "1", Path: "/"},
	}
	var atB strBox
	srv := bigCookieServer(t, sets, &atB)
	c := newTestClient(t, srv.URL+"/", nil)
	if _, err := c.Do(t.Context(), getReq(srv.URL+"/a")); err != nil {
		t.Fatal(err)
	}
	got := atB.get()
	if countItem(got, "gate=1") != 1 {
		t.Errorf("放得下的小 cookie 必须带出去, 实际 Cookie 头 %d 字节, 含 gate=%v", len(got), strings.Contains(got, "gate="))
	}
	if strings.Contains(got, "big2=") {
		t.Errorf("放不下的第三个大 cookie 该被丢掉")
	}
	if len(got) > maxChainCookieHeaderBytes {
		t.Errorf("Cookie 头 %d 字节, 超过上限 %d", len(got), maxChainCookieHeaderBytes)
	}
}

// 对照: 个头合理的 cookie (Name+Value 接近单个上限) 仍然收留并带出去, 不因新增的总量上限被误伤。
func TestChainCookieHeaderCapKeepsRFCSizedCookie(t *testing.T) {
	sets := []*http.Cookie{sizedCookie("sess", maxChainCookieBytes-100), {Name: "gate", Value: "1", Path: "/"}}
	var atB strBox
	srv := bigCookieServer(t, sets, &atB)
	c := newTestClient(t, srv.URL+"/", nil)
	if _, err := c.Do(t.Context(), getReq(srv.URL+"/a")); err != nil {
		t.Fatal(err)
	}
	got := atB.get()
	if countItem(got, "gate=1") != 1 || !strings.Contains(got, "sess=") {
		t.Errorf("接近 4KB 的 cookie 与随后的小 cookie 都应带出去, 实际 Cookie 头 %d 字节", len(got))
	}
}

// 总量上限要把请求上已有的显式 Cookie 头 (cfg.Cookies、cookie 注入点) 一起算。
//
// 只限制"追加的"字节数是不够的: 显式头本身若已有 7KB, 再追加 8KB 就是 15KB,
// 改动前能通过的请求 (7KB) 反而被服务端拒掉。所以按整个头的长度留余量,
// 显式头本身一个字节都不动, 只是追加得少一些, 显式头已经超限时就什么都不追加。
func TestChainCookieHeaderCapCountsExplicitHeader(t *testing.T) {
	sets := []*http.Cookie{sizedCookie("filler", 2000), {Name: "gate", Value: "1", Path: "/"}}
	cases := []struct {
		name     string
		explicit string
		want     string // 到达 /b 的 Cookie 头
	}{
		{"显式头 7000 字节: 放得下的小 cookie 追加, 放不下的丢", "x=" + strings.Repeat("e", 6998), "x=" + strings.Repeat("e", 6998) + "; gate=1"},
		{"显式头已超上限: 一个都不追加, 显式头原样保留", "x=" + strings.Repeat("e", maxChainCookieHeaderBytes+500), "x=" + strings.Repeat("e", maxChainCookieHeaderBytes+500)},
		{"显式头很短: 两个 cookie 都追加", "k=v", "k=v; filler=" + strings.Repeat("v", 2000-len("filler")) + "; gate=1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var atB strBox
			srv := bigCookieServer(t, sets, &atB)
			c := newTestClient(t, srv.URL+"/", nil)
			req := &model.Request{Method: http.MethodGet, URL: srv.URL + "/a", Headers: http.Header{"Cookie": []string{tc.explicit}}}
			if _, err := c.Do(t.Context(), req); err != nil {
				t.Fatal(err)
			}
			got := atB.get()
			if got != tc.want {
				t.Errorf("到达 /b 的 Cookie 头不符: 长度 %d, 期望长度 %d", len(got), len(tc.want))
			}
			if len(tc.explicit) <= maxChainCookieHeaderBytes && len(got) > maxChainCookieHeaderBytes {
				t.Errorf("显式头没超限时, 追加后的头不该超过上限: %d > %d", len(got), maxChainCookieHeaderBytes)
			}
		})
	}
}

// 没写 Path 的 cookie 用请求所在目录做默认路径, 罐子会拷一份进自己的键 ——
// 请求路径很长时这份拷贝照样能撑大内存, 所以按请求路径的长度算。
func TestPathlessCookieCountsTheRequestPathLength(t *testing.T) {
	ck := &http.Cookie{Name: "k", Value: "1"}
	if got := saneCookies([]*http.Cookie{ck}, maxChainCookies, 100); len(got) != 1 {
		t.Errorf("请求路径不长时该收留, 实际 %d 个", len(got))
	}
	if got := saneCookies([]*http.Cookie{ck}, maxChainCookies, maxChainCookieBytes); len(got) != 0 {
		t.Errorf("没写 Path、请求路径长到超限的 cookie 不该收留, 实际 %d 个", len(got))
	}
	// 写了 Path 的按自己的 Path 算, 跟请求路径多长无关
	withPath := &http.Cookie{Name: "k", Value: "1", Path: "/x"}
	if got := saneCookies([]*http.Cookie{withPath}, maxChainCookies, maxChainCookieBytes); len(got) != 1 {
		t.Errorf("写了 Path 的 cookie 不该受请求路径长度影响, 实际 %d 个", len(got))
	}
	// Path 不以 / 开头时罐子同样会回退到默认路径
	odd := &http.Cookie{Name: "k", Value: "1", Path: "relative"}
	if got := saneCookies([]*http.Cookie{odd}, maxChainCookies, maxChainCookieBytes); len(got) != 0 {
		t.Errorf("Path 不以 / 开头会回退到默认路径, 也要按请求路径算, 实际 %d 个", len(got))
	}
}
