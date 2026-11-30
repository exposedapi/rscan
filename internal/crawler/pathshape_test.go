package crawler

import (
	"fmt"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
)

func newTestCrawler(t *testing.T, target string) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{target}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	return New(cfg, httpx.New(cfg))
}

// 模板化的站点不该按篇数撑出路径注入点。
//
// 这条守的是一次真实观察: 某保险站 有五百多篇博客文章, 每篇的 slug 都不一样,
// 归一化规则又认不出 slug (不是数字、不是十六进制、不是 UUID), 于是每篇各生成
// 三个路径注入点, 加起来一千七百多个 —— 全部指向同一个 /blog/{slug} 处理器,
// 而且和真正值得测的查询参数端点抢同一份请求预算。
func TestPathPointsFoldTemplatedPaths(t *testing.T) {
	c := newTestCrawler(t, "https://blog.example.com/")

	slugs := []string{
		"recession-proof-retirement-tips", "improve-metabolism-after-40",
		"50s-retirement-planning", "4-must-have-insurances",
		"how-are-you-planning-for-retirement", "why-you-need-a-will",
		"travel-insurance-explained", "cpf-basics", "first-home-guide",
		"invest-in-your-30s",
	}
	total := 0
	for _, s := range slugs {
		r := newRequest("GET", "https://blog.example.com/blog/"+s)
		total += len(c.pathPointsFor(r))
	}

	// 十篇文章, 阈值 4: 前几篇各自生成一份, 之后全部折叠。
	// 没有折叠的话是 10 篇 x 3 个 = 30 个。
	if total >= 30 {
		t.Fatalf("%d 篇同模板文章产出 %d 个路径注入点, 完全没有折叠", len(slugs), total)
	}
	if total > varSlotThreshold*3 {
		t.Errorf("折叠得不够: %d 篇文章产出 %d 个注入点, 期望不超过 %d 个",
			len(slugs), total, varSlotThreshold*3)
	}
	t.Logf("%d 篇同模板文章 -> %d 个路径注入点 (未折叠时为 %d 个)",
		len(slugs), total, len(slugs)*3)
}

// 折叠不能把真正不同的路由混成一个。
func TestPathPointsKeepDistinctRoutes(t *testing.T) {
	c := newTestCrawler(t, "https://x.example.com/")

	// 先喂足够多的同模板路径, 让 /blog 下的第 1 段被认定为可变段
	for i := 0; i < varSlotThreshold+4; i++ {
		c.pathPointsFor(newRequest("GET", fmt.Sprintf("https://x.example.com/blog/post-%d-abc", i)))
	}

	// 顶层段不同的路由必须各自还能产出注入点
	for _, u := range []string{
		"https://x.example.com/admin/users",
		"https://x.example.com/api/v1/search",
		"https://x.example.com/shop/cart",
	} {
		if got := c.pathPointsFor(newRequest("GET", u)); len(got) == 0 {
			t.Errorf("%s 是另一条路由, 应当仍能产出路径注入点", u)
		}
	}

	// 段数不同也是不同的形状
	if got := c.pathPointsFor(newRequest("GET", "https://x.example.com/blog/author/lim-si-jie")); len(got) == 0 {
		t.Error("/blog/author/{name} 比 /blog/{slug} 多一段, 是另一个形状, 应当单独测")
	}
}

// 位置 0 不折叠: 顶层段区分的是彼此独立的应用, 混在一起会让整站只剩一个注入点。
func TestTopLevelSegmentNeverFolds(t *testing.T) {
	c := newTestCrawler(t, "https://x.example.com/")
	tops := []string{"blog", "admin", "api", "shop", "news", "help", "docs"}
	for _, tp := range tops {
		if got := c.pathPointsFor(newRequest("GET", "https://x.example.com/"+tp+"/index")); len(got) == 0 {
			t.Errorf("顶层段 /%s 被折叠掉了", tp)
		}
	}
}

// 同一条路径重复出现时不该重复登记。
func TestPathPointsDedupeSameURL(t *testing.T) {
	c := newTestCrawler(t, "https://x.example.com/")
	first := len(c.pathPointsFor(newRequest("GET", "https://x.example.com/a/b/c")))
	if first == 0 {
		t.Fatal("第一次应当产出注入点")
	}
	if again := len(c.pathPointsFor(newRequest("GET", "https://x.example.com/a/b/c"))); again != 0 {
		t.Errorf("同一条路径第二次出现时又产出了 %d 个注入点", again)
	}
}

// 数字 ID 这类原本就会被归一化的路径, 折叠后仍然只有一份。
func TestNumericIDPathsStillFold(t *testing.T) {
	c := newTestCrawler(t, "https://x.example.com/")
	total := 0
	for i := 1000; i < 1010; i++ {
		total += len(c.pathPointsFor(newRequest("GET", fmt.Sprintf("https://x.example.com/product/%d", i))))
	}
	if total > 3 {
		t.Errorf("十个数字 ID 路径产出 %d 个注入点, 期望折叠成一份 (3 个)", total)
	}
}

// 折叠只影响去重, 不该改变注入点本身的内容。
func TestFoldedPointsStillCarryRealValues(t *testing.T) {
	c := newTestCrawler(t, "https://x.example.com/")
	pts := c.pathPointsFor(newRequest("GET", "https://x.example.com/blog/hello-world"))
	var seg1 *model.InjectionPoint
	for _, p := range pts {
		if p.Name == model.PathSegPrefix+"1" {
			seg1 = p
		}
	}
	if seg1 == nil {
		t.Fatal("缺少第 1 段的注入点")
	}
	if seg1.Original != "hello-world" {
		t.Errorf("注入点记录的原值是 %q, 期望 hello-world", seg1.Original)
	}
	if seg1.Base.URL != "https://x.example.com/blog/hello-world" {
		t.Errorf("注入点的基准地址被改动了: %s", seg1.Base.URL)
	}
}
