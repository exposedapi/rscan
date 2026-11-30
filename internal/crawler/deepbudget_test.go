package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// 深挖配额的用例。原来是一个写死的 30, 整轮扫描、所有主机共用, 撞顶时一声不吭。
// 这里锁住三件事: 每个主机都分得到份额、撞顶会被记下来说出去、
// 单主机没撞顶时行为跟原来一字不差。

func TestDeepBudgetForFollowsRequestBudget(t *testing.T) {
	for _, c := range []struct{ budget, want int }{
		{1, 30},        // 预算再小也不低于原来的 30
		{500, 30},      // 千分之二只有 1, 落在下限上
		{15000, 30},    // 千分之二刚好 30
		{30000, 60},    // 随预算放宽
		{60000, 120},   // 默认预算
		{150000, 300},  // 刚好到封顶
		{5000000, 300}, // 再大也封顶, 防止无限分包
		{0, 300},       // 0 表示不限预算, 用封顶值
		{-1, 300},
	} {
		if got := deepBudgetFor(c.budget); got != c.want {
			t.Errorf("deepBudgetFor(%d) = %d, 期望 %d", c.budget, got, c.want)
		}
	}
	if minDeepBudget != 30 {
		t.Errorf("下限必须是原来的 30, 否则小预算下行为会变: %d", minDeepBudget)
	}
	if deepHostShare > minDeepBudget {
		t.Errorf("主机份额 %d 不该超过全局下限 %d, 否则单主机小预算扫描的行为会变", deepHostShare, minDeepBudget)
	}
}

func newDeepUnitCrawler(t *testing.T, maxRequests int) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{"https://a.example.net/"}
	if maxRequests != 0 {
		cfg.MaxRequests = maxRequests
	}
	if err := cfg.Compile(); err != nil {
		t.Fatalf("配置编译失败: %v", err)
	}
	return New(cfg, httpx.New(cfg))
}

// 单个主机最多拿到自己的份额, 别的主机不受影响。
func TestTakeDeepPerHostShare(t *testing.T) {
	c := newDeepUnitCrawler(t, 0)
	granted := 0
	for i := 0; i < deepHostShare+10; i++ {
		if c.takeDeep(fmt.Sprintf("https://a.example.net/c%d.js", i)) {
			granted++
		}
	}
	if granted != deepHostShare {
		t.Fatalf("单个主机应恰好拿到 %d 个名额, 实际 %d", deepHostShare, granted)
	}
	// 另一个主机照样拿得到 —— 这就是"一个主机吃不光别人的"
	if !c.takeDeep("https://b.example.net/c0.js") {
		t.Error("A 主机份额用完之后 B 主机一个名额都拿不到, 份额没起作用")
	}
	// 端口不同是不同的站点
	if !c.takeDeep("https://a.example.net:8443/c0.js") {
		t.Error("同一主机名的另一个端口应当有自己的份额")
	}
	used, over, limit, share := c.DeepBudget()
	if used != deepHostShare+2 || over != 10 || limit != deepBudgetFor(60000) || share != deepHostShare {
		t.Errorf("用量不对: used=%d over=%d limit=%d share=%d", used, over, limit, share)
	}
}

// 没轮到的地址按地址去重: 同一个分包被十个入口脚本引用, 少读的是一个分包, 不是十个。
// 已经取过的地址再申请也不算"没轮到"。
func TestTakeDeepOverQuotaDedupesByURL(t *testing.T) {
	c := newDeepUnitCrawler(t, 0)
	for i := 0; i < deepHostShare; i++ {
		c.takeDeep(fmt.Sprintf("https://a.example.net/c%d.js", i))
	}
	for i := 0; i < 5; i++ {
		c.takeDeep("https://a.example.net/late.js")
	}
	if _, over, _, _ := c.DeepBudget(); over != 1 {
		t.Errorf("同一个没轮到的地址申请 5 次, 应当只记 1 个, 实际 %d", over)
	}
	c.takeDeep("https://a.example.net/c0.js") // 早就取过了
	if _, over, _, _ := c.DeepBudget(); over != 1 {
		t.Errorf("已取过的地址重复申请不该算作没轮到, 实际 %d", over)
	}
}

// 全局上限是总闸: 主机份额之和超过它的时候, 后来的主机拿不到。
func TestTakeDeepGlobalCap(t *testing.T) {
	c := newDeepUnitCrawler(t, 0) // 默认预算 60000 -> 全局 120
	total := deepBudgetFor(c.cfg.MaxRequests)
	perHostDemand := deepHostShare
	granted := 0
	for h := 0; h < total/perHostDemand+2; h++ {
		for i := 0; i < perHostDemand; i++ {
			if c.takeDeep(fmt.Sprintf("https://h%d.example.net/c%d.js", h, i)) {
				granted++
			}
		}
	}
	if granted != total {
		t.Errorf("全局上限 %d, 实际放行 %d", total, granted)
	}
	used, over, _, _ := c.DeepBudget()
	if used != total || over != 2*perHostDemand {
		t.Errorf("用量不对: used=%d over=%d, 期望 %d 和 %d", used, over, total, 2*perHostDemand)
	}
}

// 小预算下全局上限就是原来的 30: 行为跟改动之前一样。
func TestTakeDeepSmallBudgetKeepsOldCap(t *testing.T) {
	c := newDeepUnitCrawler(t, 1000)
	granted := 0
	for h := 0; h < 5; h++ {
		for i := 0; i < 20; i++ {
			if c.takeDeep(fmt.Sprintf("https://h%d.example.net/c%d.js", h, i)) {
				granted++
			}
		}
	}
	if granted != 30 {
		t.Errorf("预算 1000 时全局上限应仍是 30, 实际放行 %d", granted)
	}
}

// 累计体积到顶后不再放行, 并且记进"没轮到"。
func TestTakeDeepByteCap(t *testing.T) {
	c := newDeepUnitCrawler(t, 0)
	if !c.takeDeep("https://a.example.net/first.js") {
		t.Fatal("体积没到顶, 应当放行")
	}
	c.noteDeepBytes(maxDeepBytes - 1)
	if !c.takeDeep("https://a.example.net/second.js") {
		t.Error("差 1 字节到顶, 还应当放行")
	}
	c.noteDeepBytes(1)
	if c.takeDeep("https://a.example.net/third.js") {
		t.Error("累计体积到顶后不该再放行")
	}
	if _, over, _, _ := c.DeepBudget(); over != 1 {
		t.Errorf("体积到顶挡掉的地址要记进没轮到, 实际 %d", over)
	}
	// 不低于原来的理论最大值 30 x 8MB, 凡是原来能取完的扫描都不会被它截断
	if maxDeepBytes < 30*(8<<20) {
		t.Errorf("体积上限 %d MB 低于原来的理论最大值 240 MB, 会让原来取得完的扫描变少", maxDeepBytes>>20)
	}
}

// ---- 端到端: 真的抓几个单页应用 ----

type deepHits struct {
	mu   sync.Mutex
	hits []string
}

func (h *deepHits) add(s string) {
	h.mu.Lock()
	h.hits = append(h.hits, s)
	h.mu.Unlock()
}

func (h *deepHits) list() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.hits...)
}

// deepSPA 起一个单页应用: 首页 -> 入口脚本 (声明 source map, 字面量引用 nChunks 个分包)
// -> 每个分包和 source map。所有请求按 "站名 路径" 记进 hits。
func deepSPA(t *testing.T, name string, nChunks int, hits *deepHits) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.add(name + " " + r.URL.Path)
		p := r.URL.Path
		switch {
		case p == "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><body><div id=app></div><script src="/static/app.js"></script></body></html>`)
		case p == "/static/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			var b strings.Builder
			b.WriteString(`var routes=[{path:'/home'}];`)
			for i := 0; i < nChunks; i++ {
				fmt.Fprintf(&b, `import("./chunk-%02d.js");`, i)
			}
			b.WriteString("\n//# sourceMappingURL=app.js.map")
			fmt.Fprint(w, b.String())
		case strings.HasPrefix(p, "/static/chunk-"):
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprintf(w, `var r={path:'/%s/feature'};`, name)
		case p == "/static/app.js.map":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"version":3,"sources":["a.js"],"sourcesContent":["var q='/only-in-map/route?secretparam=1';"]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func runDeepCrawl(t *testing.T, targets []string) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = targets
	cfg.MaxDepth = 1
	cfg.RateLimit = 0
	cfg.Concurrency = 4
	if err := cfg.Compile(); err != nil {
		t.Fatalf("配置编译失败: %v", err)
	}
	c := New(cfg, httpx.New(cfg))
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatalf("抓取失败: %v", err)
	}
	return c
}

// deepFetches 统计每个站被深挖了多少次 (分包 + source map)。
func deepFetches(hits *deepHits) map[string]int {
	out := map[string]int{}
	for _, h := range hits.list() {
		f := strings.Fields(h)
		if strings.HasPrefix(f[1], "/static/chunk-") || f[1] == "/static/app.js.map" {
			out[f[0]]++
		}
	}
	return out
}

// 四个主机, 每个有一份 source map 加 35 个分包 (要求 36 个名额)。
//
// 原来 30 个名额全局共用, 谁先到谁拿光: 实测 {9, 7, 9, 5}。
// 现在每个主机各分到 30 个, 而且被挡掉的 6 个 x 4 要被记下来。
func TestDeepBudgetFourHostsEachGetTheirShare(t *testing.T) {
	hits := &deepHits{}
	var targets []string
	for i := 0; i < 4; i++ {
		targets = append(targets, deepSPA(t, fmt.Sprintf("spa%d", i), 35, hits).URL+"/")
	}
	c := runDeepCrawl(t, targets)

	per := deepFetches(hits)
	for i := 0; i < 4; i++ {
		name := fmt.Sprintf("spa%d", i)
		if per[name] < 25 {
			t.Errorf("%s 只被深挖了 %d 次, 主机份额没起作用 (各站: %v)", name, per[name], per)
		}
		if per[name] > deepHostShare {
			t.Errorf("%s 被深挖了 %d 次, 超过主机份额 %d", name, per[name], deepHostShare)
		}
	}
	used, over, limit, _ := c.DeepBudget()
	sum := 0
	for _, n := range per {
		sum += n
	}
	if used != sum {
		t.Errorf("记账的放行数 %d 和服务端实际看到的 %d 对不上", used, sum)
	}
	if want := 4 * (36 - deepHostShare); over != want {
		t.Errorf("需求 4 x 36, 供给 4 x %d, 应当记下 %d 个没轮到的, 实际 %d", deepHostShare, want, over)
	}
	if used > limit {
		t.Errorf("放行 %d 个, 超过全局上限 %d", used, limit)
	}
}

// 控制用例: 单主机、名额够用时, 深挖的请求清单和原来完全一致, 什么都没多什么都没少。
func TestDeepBudgetSingleHostUnchangedWhenNotExhausted(t *testing.T) {
	hits := &deepHits{}
	srv := deepSPA(t, "solo", 20, hits)
	c := runDeepCrawl(t, []string{srv.URL + "/"})

	var got []string
	for _, h := range hits.list() {
		f := strings.Fields(h)
		if strings.HasPrefix(f[1], "/static/chunk-") || f[1] == "/static/app.js.map" {
			got = append(got, f[1])
		}
	}
	sort.Strings(got)
	want := []string{"/static/app.js.map"}
	for i := 0; i < 20; i++ {
		want = append(want, fmt.Sprintf("/static/chunk-%02d.js", i))
	}
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("深挖请求清单变了:\n  期望 %v\n  实际 %v", want, got)
	}
	used, over, _, _ := c.DeepBudget()
	if used != 21 || over != 0 {
		t.Errorf("没撞顶时应当 used=21 over=0, 实际 used=%d over=%d", used, over)
	}
}

// 深挖取回的字节数要记账, 累计体积那道闸门才有数可看。
func TestDeepBudgetCountsFetchedBytes(t *testing.T) {
	hits := &deepHits{}
	srv := deepSPA(t, "solo", 3, hits)
	c := runDeepCrawl(t, []string{srv.URL + "/"})
	c.mu.Lock()
	bytes := c.deepAcct.bytes
	c.mu.Unlock()
	if bytes <= 0 {
		t.Error("深挖取回的字节数没有记账")
	}
}

// 控制用例: 单主机要求超过 30 个时, 放行的仍是原来那 30 个 (source map 加前 29 个分包),
// 只是现在多了一句交代: 少读了几个。
func TestDeepBudgetSingleHostStillCappedAtThirtyButReported(t *testing.T) {
	hits := &deepHits{}
	srv := deepSPA(t, "solo", 38, hits) // 加 source map 共 39 个需求 (单脚本最多认 40 个分包, 别撞上那一道)
	c := runDeepCrawl(t, []string{srv.URL + "/"})

	var got []string
	for _, h := range hits.list() {
		f := strings.Fields(h)
		if strings.HasPrefix(f[1], "/static/chunk-") || f[1] == "/static/app.js.map" {
			got = append(got, f[1])
		}
	}
	sort.Strings(got)
	want := []string{"/static/app.js.map"}
	for i := 0; i < 29; i++ {
		want = append(want, fmt.Sprintf("/static/chunk-%02d.js", i))
	}
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("单主机撞顶时的放行清单变了:\n  期望 %v\n  实际 %v", want, got)
	}
	if _, over, _, _ := c.DeepBudget(); over != 9 {
		t.Errorf("39 个需求放行 30 个, 应记下 9 个没轮到的, 实际 %d", over)
	}
}
