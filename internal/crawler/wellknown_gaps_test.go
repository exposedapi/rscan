package crawler

import (
	"fmt"
	"net/http"
	"reflect"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
)

// 变异测试里存活下来的几处: 把 wellknown.go 里对应的一行改掉, 原来的测试全部照样通过。
// 每个测试都对应一个具体的变异, 改坏那一行它就会失败。

// 文本 sitemap 只认"整行就是地址"的行。
//
// 变异: 去掉 sitemapTextLineRe 的行首行尾锚点, 任何位置出现的 http 地址都会被收进来。
// 原来的夹具里唯一的杂行 ("not a url line") 里根本没有地址, 锚点掉了也看不出来。
// 真实的文本 sitemap 里混着说明文字的情形并不少见, 那些行里的链接不是 sitemap 条目。
func TestWellKnownTextSitemapOnlyTakesWholeLineURLs(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprintf(w, "Sitemap: %s/sitemap.txt\n", o)
		case "/sitemap.txt":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprintf(w, "%[1]s/ok-one\n"+
				"see %[1]s/mid-line-junk for details\n"+ // 地址在行中间
				"visit us at %[1]s/line-end-junk\n"+ // 地址在行尾, 前面有字
				"%[1]s/trailing-junk and some more words\n"+ // 地址后面还有字
				"href=\"%[1]s/in-attr\"\n"+ // 属性写法 (不带尖括号: 带了就会被当成 XML 根元素, 是另一条路径)
				"\"%[1]s/quoted\"\n"+ // 带引号
				"  %[1]s/ok-two  \r\n", o)
		default:
			http.NotFound(w, r)
		}
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	want := []string{site.origin() + "/ok-one", site.origin() + "/ok-two"}
	if !reflect.DeepEqual(seeds, want) {
		t.Errorf("文本 sitemap 只该读出整行是地址的两行\n期望 %v\n实际 %v", want, seeds)
	}
}

// 两个已发现主机声明同一份中央 sitemap: 里面的地址只采纳一次。
//
// 变异: 去掉合并阶段跨主机的 seen[u] 检查。两个主机各自读出同一批地址、各自挑进自己的入口,
// 没有跨主机去重就会各出一份: 同一个页面重复进第一层, 单主机页数账也被记了两遍。
// (复核里"一个中央 sitemap 被多个主机的 robots.txt 声明"是被明确列为已知形态的。)
func TestDiscoveredHostsSharingACentralSitemapAreNotDuplicated(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	a := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprintf(w, "Sitemap: %s/central.xml\n", o)
		case "/central.xml":
			fmt.Fprint(w, wktURLSet(o+"/x1", o+"/y2", o+"/z3"))
		default:
			http.NotFound(w, r)
		}
	})
	// b 的 robots.txt 声明的是 a 上的那份中央 sitemap
	b := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		if r.URL.Path == "/robots.txt" {
			fmt.Fprintf(w, "Sitemap: %s/central.xml\n", a.origin())
			return
		}
		http.NotFound(w, r)
	})
	c := wktCrawler(t, wktRoots(apex), wktRoots(a, b), func(_ *config.Config, cw *Crawler) { cw.MaxPagesPerHost = 40 })
	seeds := wktSeeds(t, c)

	want := []string{a.origin() + "/x1", a.origin() + "/y2", a.origin() + "/z3"}
	if !reflect.DeepEqual(seeds, want) {
		t.Errorf("同一份中央 sitemap 里的地址只该采纳一次\n期望 %v\n实际 %v", want, seeds)
	}
	c.mu.Lock()
	got := c.hostPages[hostOfURL(a.origin())]
	c.mu.Unlock()
	if got != 3 {
		t.Errorf("单主机页数账应记 3, 实际 %d", got)
	}
}

// 已发现主机读取的两个数字要钉死, 不能只跟着常量走。
//
// 变异: 把 maxDiscoveredOrigins 改成 1000、discoveredWorkers 改成 100。测试引用的是常量本身,
// 常量怎么改测试都跟着改, 等于没测。这两个数各有来历 (--max-hosts 默认 40 留出的余量;
// 全局在途闸门默认 10 之外不必再多排队), 要改得有意识地连测试一起改。
func TestDiscoveredReadingLimitsArePinned(t *testing.T) {
	if maxDiscoveredOrigins != 100 {
		t.Errorf("maxDiscoveredOrigins 应为 100, 实际 %d", maxDiscoveredOrigins)
	}
	if discoveredWorkers != 8 {
		t.Errorf("discoveredWorkers 应为 8, 实际 %d", discoveredWorkers)
	}
	if maxDiscoveredSitemapFiles != 4 || maxDiscoveredDeclared != 3 {
		t.Errorf("每主机的读取上限变了: sitemap 文件 %d (应为 4), 声明 %d (应为 3)", maxDiscoveredSitemapFiles, maxDiscoveredDeclared)
	}
	if maxDiscoveredSeedsPerOrigin != 15 || maxDiscoveredSeedsTotal != 300 {
		t.Errorf("入口上限变了: 每主机 %d (应为 15), 合计 %d (应为 300)", maxDiscoveredSeedsPerOrigin, maxDiscoveredSeedsTotal)
	}
}

// 已发现主机合计入口数按预算封顶: 预算的二百分之一, 默认预算六万正好是 300 (一字不变),
// 小预算下按比例缩, 没有预算限制时用封顶值。
func TestDiscoveredSeedsTotalScalesWithBudget(t *testing.T) {
	for _, tc := range []struct{ budget, want int }{
		{0, 300}, {-1, 300}, {60000, 300}, {200000, 300}, {30000, 150}, {3000, 15}, {199, 0},
	} {
		if got := discoveredSeedsTotalFor(tc.budget); got != tc.want {
			t.Errorf("预算 %d: 合计入口应为 %d, 实际 %d", tc.budget, tc.want, got)
		}
	}
}
