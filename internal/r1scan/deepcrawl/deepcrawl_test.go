package deepcrawl

import (
	"testing"
)

func TestMineHashRoutes(t *testing.T) {
	// 单页应用的路由在 # 后面。HTML 里一个可跟进的 href 都没有,
	// 爬虫不认这一段就整片后台入口看不见。
	body := `<html><body>
	  <a href="#/admin/users">用户管理</a>
	  <a href="#!/order/list">订单</a>
	  <a href="#top">锚点, 不是路由</a>
	  <a href="/plain/page">普通链接</a>
	</body></html>`
	urls, hashes, _ := mine("https://a.com/app/", body)
	got := map[string]bool{}
	for _, h := range hashes {
		got[h] = true
	}
	if !got["https://a.com/admin/users"] {
		t.Errorf("没有挖出 #/admin/users 对应的路由, 得到 %v", hashes)
	}
	if !got["https://a.com/order/list"] {
		t.Errorf("没有挖出 #!/order/list 对应的路由, 得到 %v", hashes)
	}
	if got["https://a.com/#top"] {
		t.Error("普通锚点不该被当成路由")
	}
	found := false
	for _, u := range urls {
		if u == "https://a.com/plain/page" {
			found = true
		}
	}
	if !found {
		t.Errorf("普通链接没有挖出来: %v", urls)
	}
}

func TestMineJSONLinks(t *testing.T) {
	// 接口返回的地址在响应体里, 页面上一个链接都没有。
	body := `{"next":"/api/list?page=2&size=20","total":100,
	  "items":[{"url":"/detail/1","name":"x"},{"href":"/detail/2"}],
	  "noise":"just a string value that is quite long and deep/a/b/c/d/e"}`
	urls, _, _ := mine("https://a.com/api/list?page=1", body)
	got := map[string]bool{}
	for _, u := range urls {
		got[u] = true
	}
	if !got["https://a.com/api/list?page=2&size=20"] {
		t.Errorf("next 里的地址没有被挖出来: %v", urls)
	}
	if !got["https://a.com/detail/1"] || !got["https://a.com/detail/2"] {
		t.Errorf("items 里的地址没有被挖出来: %v", urls)
	}
	if got["https://a.com/noise"] {
		t.Error("键名不像地址、值也没有查询串的深层路径不该被收进来")
	}
}

func TestMineAPILiterals(t *testing.T) {
	body := `var u = "/api/v1/orders/{orderId}/items";
	  var v = "/rest/user/profile";
	  var w = "https://evil.com/api/x";`
	_, _, apis := mine("https://a.com/app/", body)
	got := map[string]bool{}
	for _, a := range apis {
		got[a] = true
	}
	if !got["https://a.com/api/v1/orders/1/items"] {
		t.Errorf("带占位符的模板接口没有把占位符换掉: %v", apis)
	}
	if !got["https://a.com/rest/user/profile"] {
		t.Errorf("/rest/ 前缀的接口没有挖出来: %v", apis)
	}
	for a := range got {
		if len(a) > 8 && a[:8] == "https://" && a[8:11] == "evi" {
			t.Error("跨源接口不该被收进来")
		}
	}
}

func TestMineSkipsStaticAssets(t *testing.T) {
	body := `<a href="/img/logo.png">x</a><a href="/css/app.css">y</a><a href="/js/app.js">z</a>`
	urls, _, _ := mine("https://a.com/", body)
	for _, u := range urls {
		if u == "https://a.com/img/logo.png" || u == "https://a.com/css/app.css" {
			t.Errorf("静态资源不该进抓取队列: %v", urls)
		}
	}
	// .js 是例外: 它里面可能藏着一整片路由表, mine 的调用方负责决定要不要取。
	found := false
	for _, u := range urls {
		if u == "https://a.com/js/app.js" {
			found = true
		}
	}
	if !found {
		t.Errorf("js 文件应当被保留供调用方判断: %v", urls)
	}
}

func TestSkeletonIgnoresNumbers(t *testing.T) {
	// 列表页翻页时变化的是条目里的数字, 结构不变。
	// 骨架保留数字的话, 每一页都会被判成"内容变了", 然后就一路试下去。
	a := skeleton(`<ul><li>item 1</li><li>item 2</li><li>item 3</li></ul>`)
	b := skeleton(`<ul><li>item 91</li><li>item 92</li><li>item 93</li></ul>`)
	if a != b {
		t.Errorf("骨架应当忽略数字差异:\n%s\n%s", a, b)
	}
	c := skeleton(`<ol><li>完全不同</li></ol>`)
	if a == c {
		t.Error("结构变了骨架应当跟着变")
	}
}

func TestPageParamDetectedInProbe(t *testing.T) {
	// probePagination 的判据依赖 query 里那个参数名与数值。这里只验证
	// 参数名表能认出常见的几种写法 (真实探测需要网络, 由端到端测试覆盖)。
	for _, n := range []string{"page", "pageNo", "pageNum", "p", "offset", "start"} {
		hit := false
		for _, want := range pageParams {
			if want == n {
				hit = true
			}
		}
		if !hit {
			t.Errorf("分页参数 %q 不在识别表里", n)
		}
	}
}

func TestDecodeJSON(t *testing.T) {
	if DecodeJSON(`{"a":1}`) == nil {
		t.Error("合法 JSON 应当解析成功")
	}
	if DecodeJSON(`not json`) != nil {
		t.Error("非法 JSON 应当返回 nil")
	}
}

func TestMineKeepsSameOriginOnly(t *testing.T) {
	body := `<a href="https://cdn.other.com/x">a</a><a href="//other.com/y">b</a><a href="/z">c</a>`
	urls, _, _ := mine("https://a.com/", body)
	for _, u := range urls {
		if u != "https://a.com/z" {
			t.Errorf("只应当保留同源地址, 得到 %s", u)
		}
	}
}
