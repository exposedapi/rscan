package crawler

import (
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

// sitemap 索引子文件的两处收尾。
//
// 上一轮把索引里的每个子文件都当 sitemap 去读 (不再只认 .xml 结尾), 复核证明有两处比老代码差:
//  1. 写错的索引 (列的其实是 HTML 页面) 原先那些页面会被当入口抓, 现在读一遍发现不是 sitemap 就丢了;
//  2. 作用域外的非 .xml 子文件占了读取名额才发现不能读, 把后面作用域内的子文件挤成"没读"。
// 这个文件里的测试只用 seedWellKnown 和公共的构造函数, 不引用任何新增符号, 能原样放到修复之前的代码上跑。

// wktHTMLPage 回一个普通的 HTML 页面。
func wktHTMLPage(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html")
	fmt.Fprint(w, `<html><body><a href="/deeper">d</a></body></html>`)
}

// 写错的索引: <sitemapindex> 里列的是 HTML 页面。
//
// 老代码把非 .xml 的 loc 直接当页面入口, 这些页面照样会被抓。改成"先当 sitemap 读"之后,
// 读下来发现根本不是 sitemap (没有 sitemap 根元素, 也没有 <loc>), 就得退回老办法当页面入口,
// 否则请求照样花了, 页面却再也没人看。
func TestWellKnownIndexOfHTMLPagesStillSeedsThem(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/sitemap.xml":
			fmt.Fprint(w, wktIndex(o+"/a.html", o+"/b?x=1", o+"/c/d"))
		case "/a.html", "/b", "/c/d":
			wktHTMLPage(w)
		default:
			http.NotFound(w, r)
		}
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))

	want := []string{
		normalizeURL(site.origin() + "/a.html"), normalizeURL(site.origin() + "/b?x=1"), normalizeURL(site.origin() + "/c/d"),
	}
	if !reflect.DeepEqual(seeds, want) {
		t.Errorf("索引里列的 HTML 页面应当仍是入口 (老代码就是这样)\n期望 %v\n实际 %v", want, seeds)
	}
	// 请求数有界: robots.txt + 两个默认名 + 每个子文件读一次 (读完发现是页面, 抓取阶段还会再抓一次)
	if got := len(site.requests()); got != 6 {
		t.Errorf("应恰好 6 个请求 (robots + 两个默认名 + 3 个子文件), 实际 %d: %v", got, site.requests())
	}
}

// 对照: 读下来确实是 sitemap 的子文件不能因此变成页面入口。
//
// 真的 urlset (有地址的、没有地址的)、真的索引, 都是 sitemap, 不是页面;
// 只有"既不是 sitemap 根元素、也没有 <loc>"的才退回老办法。订阅源 (rss) 不是 sitemap, 老代码把它当页面。
func TestWellKnownIndexFallbackDoesNotSeedRealSitemaps(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/sitemap.xml":
			fmt.Fprint(w, wktIndex(o+"/real.php?t=1", o+"/page.html", o+"/empty.php", o+"/nested.php", o+"/feed"))
		case "/real.php":
			fmt.Fprint(w, wktURLSet(o+"/from-real"))
		case "/empty.php":
			fmt.Fprint(w, wktURLSet())
		case "/nested.php":
			fmt.Fprint(w, wktIndex(o+"/inner.php"))
		case "/inner.php":
			fmt.Fprint(w, wktURLSet(o+"/from-inner"))
		case "/page.html":
			wktHTMLPage(w)
		case "/feed":
			w.Header().Set("Content-Type", "application/rss+xml")
			fmt.Fprint(w, `<?xml version="1.0"?><rss version="2.0"><channel><item><link>http://x/y</link></item></channel></rss>`)
		default:
			http.NotFound(w, r)
		}
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))

	want := []string{
		site.origin() + "/from-real", site.origin() + "/page.html", site.origin() + "/feed", site.origin() + "/from-inner",
	}
	if !reflect.DeepEqual(seeds, want) {
		t.Errorf("入口应为 %v\n实际 %v", want, seeds)
	}
	for _, s := range seeds {
		if strings.Contains(s, "real.php") || strings.Contains(s, "empty.php") || strings.Contains(s, "nested.php") || strings.Contains(s, "inner.php") {
			t.Errorf("读下来是 sitemap 的子文件不该成为页面入口: %s", s)
		}
	}
}

// 对照: 索引里 .xml 结尾的子文件, 读下来即使不是 sitemap 也不当页面入口 —— 老代码从来不这么做
// (.xml 结尾的一律按 sitemap 读, 读不出东西就算了)。退回页面入口的口子只开给老代码当页面的那批
// (不带 .xml 的子文件), 不能顺带扩大到 .xml 上。
func TestWellKnownIndexXMLChildThatIsNotASitemapIsNotSeeded(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/sitemap.xml":
			fmt.Fprint(w, wktIndex(o+"/not-a-map.xml", o+"/real2.xml"))
		case "/not-a-map.xml":
			wktHTMLPage(w)
		case "/real2.xml":
			fmt.Fprint(w, wktURLSet(o+"/from-real2"))
		default:
			http.NotFound(w, r)
		}
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	if want := []string{site.origin() + "/from-real2"}; !reflect.DeepEqual(seeds, want) {
		t.Errorf("入口应只有 %v, 实际 %v", want, seeds)
	}
}

// 已发现主机同样: 那里没有老行为要保留, 但写错的索引里的页面一样不该丢。
func TestWellKnownDiscoveredHostIndexOfHTMLPagesStillSeedsThem(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	h := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/sitemap.xml":
			fmt.Fprint(w, wktIndex(o+"/h1.html", o+"/h2.html"))
		case "/h1.html", "/h2.html":
			wktHTMLPage(w)
		default:
			http.NotFound(w, r)
		}
	})
	seeds := wktSeeds(t, wktCrawler(t, wktRoots(apex), wktRoots(h), nil))
	want := []string{h.origin() + "/h1.html", h.origin() + "/h2.html"}
	if !reflect.DeepEqual(seeds, want) {
		t.Errorf("已发现主机的入口应为 %v, 实际 %v", want, seeds)
	}
	if got := len(h.requests()); got > 5 {
		t.Errorf("已发现主机每家最多 5 个请求, 实际 %d: %v", got, h.requests())
	}
}

// 作用域外的索引子文件不占读取名额。
//
// 名额是 12 个 (两个默认名占 2 个, 子文件 10 个)。作用域外的地址在真正发请求之前就会被拒,
// 但它们先占了名额: 索引前 10 个子文件在外面、后 10 个在里面时, 里面的一个也读不到。
func TestWellKnownOutOfScopeIndexChildrenDoNotTakeReadSlots(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch {
		case r.URL.Path == "/sitemap.xml":
			var locs []string
			for i := 0; i < 10; i++ {
				locs = append(locs, fmt.Sprintf("http://cdn-elsewhere.invalid/s.php?p=%d", i))
			}
			for i := 0; i < 10; i++ {
				locs = append(locs, fmt.Sprintf("%s/map.php?p=%d", o, i))
			}
			fmt.Fprint(w, wktIndex(locs...))
		case r.URL.Path == "/map.php":
			fmt.Fprint(w, wktURLSet(o+"/from-map-"+r.URL.Query().Get("p")))
		default:
			http.NotFound(w, r)
		}
	})
	c := wktCrawler(t, []string{site.origin() + "/"}, nil, nil)
	seeds := wktSeeds(t, c)

	if len(seeds) != 10 {
		t.Fatalf("作用域内的 10 个子文件应当都读到、各出一个入口, 实际 %d 个: %v", len(seeds), seeds)
	}
	for i := 0; i < 10; i++ {
		if want := fmt.Sprintf("%s/from-map-%d", site.origin(), i); !wktHas(seeds, want) {
			t.Errorf("缺少入口 %s, 实际 %v", want, seeds)
		}
	}
	if got := site.count("/map.php"); got != 10 {
		t.Errorf("作用域内的子文件应读 10 次, 实际 %d", got)
	}
	// 作用域外的不算"没读": 它们本来就读不了, 不该混进"读取上限截断了多少"的账里
	if st := c.WellKnownStats(); st.UnreadSitemaps != 0 {
		t.Errorf("作用域外的子文件不该记成因读取上限没读, 实际记了 %d", st.UnreadSitemaps)
	}
}

// 同上, 子文件都以 .xml 结尾 (老代码同样的毛病): 作用域外的先占名额, 里面的被挤出去,
// 落进 add() 成了页面入口 (一份 XML 当页面抓, 什么也长不出来)。修复后里面的照常当 sitemap 读。
func TestWellKnownOutOfScopeXMLIndexChildrenDoNotTakeReadSlots(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch {
		case r.URL.Path == "/sitemap.xml":
			var locs []string
			for i := 0; i < 10; i++ {
				locs = append(locs, fmt.Sprintf("http://cdn-elsewhere.invalid/s%d.xml", i))
			}
			for i := 0; i < 10; i++ {
				locs = append(locs, fmt.Sprintf("%s/map%d.xml", o, i))
			}
			fmt.Fprint(w, wktIndex(locs...))
		case strings.HasPrefix(r.URL.Path, "/map"):
			fmt.Fprint(w, wktURLSet(o+"/from"+strings.TrimSuffix(r.URL.Path, ".xml")))
		default:
			http.NotFound(w, r)
		}
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	if len(seeds) != 10 {
		t.Fatalf("应有 10 个入口 (每个子文件读出一条), 实际 %d: %v", len(seeds), seeds)
	}
	for _, s := range seeds {
		if strings.HasSuffix(s, ".xml") {
			t.Errorf("子 sitemap 被当成了页面入口: %s", s)
		}
	}
}

// 作用域外的子文件夹在作用域内的子文件中间时, 只有作用域内的才占名额、才计入"没读":
// 作用域内的超出读取名额时仍然如实记成"没读" (名额的语义没变)。
func TestWellKnownInScopeChildrenBeyondSlotsStillCountedUnread(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch {
		case r.URL.Path == "/sitemap.xml":
			var locs []string
			// 5 个作用域外的夹在中间, 不该影响作用域内 25 个的记账: 读 10 个, 15 个没读
			for i := 0; i < 25; i++ {
				locs = append(locs, fmt.Sprintf("%s/m.php?p=%d", o, i))
				if i == 3 {
					for j := 0; j < 5; j++ {
						locs = append(locs, fmt.Sprintf("http://cdn-elsewhere.invalid/x.php?p=%d", j))
					}
				}
			}
			fmt.Fprint(w, wktIndex(locs...))
		case r.URL.Path == "/m.php":
			fmt.Fprint(w, wktURLSet(o+"/from-m-"+r.URL.Query().Get("p")))
		default:
			http.NotFound(w, r)
		}
	})
	c := wktCrawler(t, []string{site.origin() + "/"}, nil, nil)
	seeds := wktSeeds(t, c)
	if len(seeds) != maxSitemapFetches-2 {
		t.Errorf("应读 10 个子文件, 出 10 个入口, 实际 %d", len(seeds))
	}
	if st := c.WellKnownStats(); st.UnreadSitemaps != 15 {
		t.Errorf("作用域内 25 个子文件读了 10 个, 应记 15 个没读, 实际 %d", st.UnreadSitemaps)
	}
}
