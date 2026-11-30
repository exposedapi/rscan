package crawler

import (
	"context"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// 本文件是 run.go / nonhtml.go / crawlgate.go 这一组改动的测试夹具:
// 起真实的本地站点、跑真实的抓取, 而不是去戳内部函数 —— 这几处改动的价值
// 都在"实际抓到了哪些页面", 单测内部函数证明不了这一点。

// rcHits 记录测试站点收到的每一个请求 (路径 + 查询串)。
type rcHits struct {
	mu   sync.Mutex
	list []string
}

func (h *rcHits) add(s string) {
	h.mu.Lock()
	h.list = append(h.list, s)
	h.mu.Unlock()
}

func (h *rcHits) all() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.list...)
}

// pathsWithPrefix 返回路径 (不含查询串) 以 prefix 开头的请求, 保持收到的顺序。
func (h *rcHits) pathsWithPrefix(prefix string) []string {
	var out []string
	for _, s := range h.all() {
		p := s
		if i := strings.IndexByte(p, '?'); i >= 0 {
			p = p[:i]
		}
		if strings.HasPrefix(p, prefix) {
			out = append(out, s)
		}
	}
	return out
}

// has 判断是否收到过恰好这个请求 (路径 + 查询串)。
func (h *rcHits) has(requestURI string) bool {
	for _, s := range h.all() {
		if s == requestURI {
			return true
		}
	}
	return false
}

// rcCrawl 对 targets 跑一遍真实抓取。tune 在配置编译之前调整配置与爬虫。
func rcCrawl(t *testing.T, targets []string, tune func(cfg *config.Config, c *Crawler)) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = targets
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 4
	c := New(cfg, nil)
	if tune != nil {
		tune(cfg, c)
	}
	if err := cfg.Compile(); err != nil {
		t.Fatalf("配置编译失败: %v", err)
	}
	c.cli = httpx.New(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatalf("抓取失败: %v", err)
	}
	return c
}

// rcBare 造一个编译好配置、不联网的爬虫, 用来直接喂 collect。
func rcBare(t *testing.T) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{"http://a.example.com/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	if err := cfg.Compile(); err != nil {
		t.Fatalf("配置编译失败: %v", err)
	}
	return New(cfg, nil)
}

// rcPointKeys 返回去重后的注入点键 (方法 + URL + 位置 + 参数名), 已排序。
// origin 是测试站点的地址, 会从键里去掉: 每次起的站点端口都不同, 不去掉就没法跨次比较。
func rcPointKeys(c *Crawler, origin string) []string {
	seen := map[string]bool{}
	var keys []string
	for _, p := range c.Points() {
		k := p.Base.Method + " " + strings.ReplaceAll(p.Base.URL, origin, "") + " " + string(p.Location) + ":" + p.Name
		if !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

func rcSameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// rcAlpha 把序号写成纯字母的取值名 (0 -> "haa", 1 -> "hab" ...), 用来造"许多个互不相同的处理器名"。
//
// 取值路由不把"字母前缀 + 数字" (v0、p2、page-2) 当处理器 —— 那是翻页 —— 也不放行带状态改变
// 动词的词, 所以测试里要的一批处理器名必须是纯字母, 且不能恰好是动词词。h 开头的三个字母
// 一个动词词也凑不出来。
func rcAlpha(i int) string {
	return "h" + string(rune('a'+i/26%26)) + string(rune('a'+i%26))
}
