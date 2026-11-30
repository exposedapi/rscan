package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
)

// domFeedSite 起一个带脚本的小站: 每个页面都引用 /app.js (里面读了 getParameterByName('feed_name')),
// 页面之间用链接串起来。脚本只下载一次 (爬虫按脚本地址缓存挖掘结果)。
func domFeedSite(t *testing.T, pages int) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `var x = getParameterByName('feed_name'); document.title = x;`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><script src="/app.js"></script>`)
		for i := 0; i < pages; i++ {
			fmt.Fprintf(w, `<a href="/p%d?q=1">p%d</a>`, i, i)
		}
		fmt.Fprint(w, `</body></html>`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func runDomFeedCrawler(t *testing.T, srv *httptest.Server, feed bool) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 2
	cfg.RateLimit = 0
	cfg.Concurrency = 4
	if err := cfg.Compile(); err != nil {
		t.Fatalf("配置编译失败: %v", err)
	}
	c := New(cfg, httpx.New(cfg))
	if feed {
		c.EnableDOMFeed()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	if err := c.Run(ctx); err != nil {
		t.Fatalf("抓取失败: %v", err)
	}
	return c
}

// 默认关闭: 日志里一条都没有, 抓取结果也不受影响。
func TestDOMFeedOffByDefault(t *testing.T) {
	srv := domFeedSite(t, 5)
	c := runDomFeedCrawler(t, srv, false)
	pts, pages, np, ng := c.DOMFeedSince(0, 0)
	if len(pages) != 0 || ng != 0 {
		t.Fatalf("没开启时不该登记任何完成页面, 实际 %d 条", len(pages))
	}
	if len(pts) != len(c.Points()) || np != len(c.Points()) {
		t.Fatalf("注入点游标应当读到末尾: got %d/%d want %d", len(pts), np, len(c.Points()))
	}
}

// 开启后每个抓到的 HTML 页面恰好登记一次, Mined 就是 jsParams 里的那份, Seq 递增且不为 0。
func TestDOMFeedRegistersEveryHTMLPageOnce(t *testing.T) {
	srv := domFeedSite(t, 6)
	c := runDomFeedCrawler(t, srv, true)

	_, pages, _, ng := c.DOMFeedSince(0, 0)
	if ng != len(pages) || len(pages) == 0 {
		t.Fatalf("游标应当等于条数: ng=%d len=%d", ng, len(pages))
	}
	seen := map[string]int{}
	seqs := map[uint64]bool{}
	js := c.ScriptParams()
	for _, p := range pages {
		seen[p.URL]++
		if want := js[p.URL]; len(want) > 0 {
			if !reflect.DeepEqual(p.Mined, want) {
				t.Errorf("%s 的 Mined 与 jsParams 不一致: %v vs %v", p.URL, p.Mined, want)
			}
			if p.Seq == 0 || seqs[p.Seq] {
				t.Errorf("%s 的 Seq 应当非零且唯一, got %d", p.URL, p.Seq)
			}
			seqs[p.Seq] = true
		} else if p.Seq != 0 {
			t.Errorf("%s 没写 jsParams, Seq 应当是 0, got %d", p.URL, p.Seq)
		}
	}
	for u, n := range seen {
		if n != 1 {
			t.Errorf("%s 登记了 %d 次", u, n)
		}
	}
	// 每个抓到的页面都有登记 (测试站点上全是 HTML)
	pgs := c.Pages()
	sort.Strings(pgs)
	var got []string
	for u := range seen {
		got = append(got, u)
	}
	sort.Strings(got)
	if !reflect.DeepEqual(pgs, got) {
		t.Errorf("完成页面应与已抓页面一致:\n pages=%v\n feed =%v", pgs, got)
	}
	if len(seqs) == 0 {
		t.Fatalf("测试站点的脚本应当挖出参数名, 但没有任何页面带 Seq")
	}
}

// 游标: 只拷贝新增部分; 越界游标按"已读到末尾"处理, 不 panic、不重放。
func TestDOMFeedCursorsAndClamp(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []string{"http://example.test/"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c := New(cfg, httpx.New(cfg))
	c.EnableDOMFeed()
	for i := 0; i < 5; i++ {
		c.noteDonePage(fmt.Sprintf("http://example.test/%d", i), nil, nil, uint64(i))
	}
	c.mu.Lock()
	c.points = append(c.points, &model.InjectionPoint{Name: "a"}, &model.InjectionPoint{Name: "b"})
	c.mu.Unlock()

	pts, pages, np, ng := c.DOMFeedSince(0, 0)
	if len(pts) != 2 || len(pages) != 5 || np != 2 || ng != 5 {
		t.Fatalf("首次读取: %d %d %d %d", len(pts), len(pages), np, ng)
	}
	pts, pages, np, ng = c.DOMFeedSince(np, ng)
	if len(pts) != 0 || len(pages) != 0 || np != 2 || ng != 5 {
		t.Fatalf("没有新增时应当为空: %d %d %d %d", len(pts), len(pages), np, ng)
	}
	c.noteDonePage("http://example.test/new", nil, nil, 9)
	_, pages, _, ng = c.DOMFeedSince(2, 5)
	if len(pages) != 1 || pages[0].URL != "http://example.test/new" || ng != 6 {
		t.Fatalf("只应读到新增那一条: %+v ng=%d", pages, ng)
	}
	for _, cur := range [][2]int{{-1, -1}, {99, 99}} {
		pts, pages, np, ng = c.DOMFeedSince(cur[0], cur[1])
		if len(pts) != 0 || len(pages) != 0 || np != 2 || ng != 6 {
			t.Fatalf("越界游标 %v 应当按读到末尾处理: %d %d %d %d", cur, len(pts), len(pages), np, ng)
		}
	}
}

// 登记不阻塞: 多个抓取协程并发登记的同时有人反复读取, 都应当很快结束 (锁内只有 append / 拷贝新增)。
// 这里不比较耗时, 只证明并发下没有死锁、没有丢条、没有重复。
func TestDOMFeedConcurrentNoteAndRead(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []string{"http://example.test/"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c := New(cfg, httpx.New(cfg))
	c.EnableDOMFeed()

	const writers, per = 8, 2000
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < per; i++ {
				c.noteDonePage(fmt.Sprintf("http://example.test/%d/%d", w, i), nil, nil, 0)
			}
		}(w)
	}
	stop := make(chan struct{})
	total := 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		cur := 0
		for {
			_, pages, _, next := c.DOMFeedSince(0, cur)
			total += len(pages)
			cur = next
			select {
			case <-stop:
				_, pages, _, _ = c.DOMFeedSince(0, cur)
				total += len(pages)
				return
			default:
			}
		}
	}()
	wg.Wait()
	close(stop)
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("读取方没有退出")
	}
	if total != writers*per {
		t.Fatalf("读到 %d 条, 应当是 %d", total, writers*per)
	}
}

func TestDOMFeedLogIsCapped(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []string{"http://example.test/"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c := New(cfg, httpx.New(cfg))
	c.EnableDOMFeed()
	c.mu.Lock()
	c.dom.log = make([]DonePage, maxDoneLog)
	c.mu.Unlock()
	c.noteDonePage("http://example.test/over", nil, nil, 0)
	if _, _, _, ng := c.DOMFeedSince(0, 0); ng != maxDoneLog {
		t.Fatalf("超过上限不应再登记: %d", ng)
	}
}

func TestKnownParamNames(t *testing.T) {
	names := KnownParamNames()
	if len(names) < 60 || !sort.StringsAreSorted(names) {
		t.Fatalf("应当是已排序的静态名单 (约 68 个): %d", len(names))
	}
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			t.Errorf("重复: %s", n)
		}
		seen[n] = true
	}
	for _, want := range []string{"q", "redirect", "lang", "returnurl"} {
		if !seen[want] {
			t.Errorf("缺 %s", want)
		}
	}
}
