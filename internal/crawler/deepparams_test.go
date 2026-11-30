package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// 深挖挖出来的参数名要真的交到调用方手里。
//
// 深挖 (惰性分包与 source map) 的价值一半在地址和端点, 另一半在参数名: 分包和还原出来的
// 原文里写着应用自己读的参数。深挖改成"每个来源各出一份排好序的名单、最后按名次并成一份"之后,
// 有人把 out.Params 清空, 整个测试套件居然全绿 —— 没有任何用例检查这些名字到没到调用方。

// deepParamSPA 起一个带 source map 和分包的入口脚本, 返回入口脚本的地址和正文。
//
//	入口 app.js:   参数 entry_param, 声明 source map, 引用两个分包
//	app.js.map:    原文里有 map_param
//	c1.js:         参数 chunk1_param 和 chunk1_other, 自己也带一份 source map
//	c1.js.map:     原文里有 chunk1_map_param
//	c2.js:         参数 chunk2_param
func deepParamSPA(t *testing.T) (srv *httptest.Server, entryURL, entryBody string) {
	t.Helper()
	entryBody = `var s=location.search;import("./c1.js");import("./c2.js");x='/a?entry_param=1';` +
		"\n//# sourceMappingURL=app.js.map"
	mux := http.NewServeMux()
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, entryBody)
	})
	mux.HandleFunc("/static/c1.js", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `var s=location.search;y='/b?chunk1_param=1&chunk1_other=2';`+"\n//# sourceMappingURL=c1.js.map")
	})
	mux.HandleFunc("/static/c2.js", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `var s=location.search;y='/b?chunk2_param=1';`)
	})
	mux.HandleFunc("/static/app.js.map", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"version":3,"sources":["a.js"],"sourcesContent":["var s=location.search;var q='/x/y?map_param=1';"]}`)
	})
	mux.HandleFunc("/static/c1.js.map", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"version":3,"sources":["c1.js"],"sourcesContent":["var s=location.search;var q='/z?chunk1_map_param=1';"]}`)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, srv.URL + "/static/app.js", entryBody
}

func newParamsCrawler(t *testing.T, target string) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{target}
	cfg.RateLimit = 0
	if err := cfg.Compile(); err != nil {
		t.Fatalf("配置编译失败: %v", err)
	}
	return New(cfg, httpx.New(cfg))
}

var deepParamWant = []string{"chunk1_map_param", "chunk1_other", "chunk1_param", "chunk2_param", "map_param"}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

// deepMine 直接返回分包、source map、以及分包自己的 source map 里的参数名。
func TestDeepMineReturnsChunkAndSourceMapParamNames(t *testing.T) {
	srv, entry, body := deepParamSPA(t)
	c := newParamsCrawler(t, srv.URL+"/")
	got := c.deepMine(context.Background(), entry, body, 0)

	if g := sortedCopy(got.Params); strings.Join(g, ",") != strings.Join(deepParamWant, ",") {
		t.Errorf("深挖的参数名不对:\n  期望 %v\n  实际 %v", deepParamWant, g)
	}
	// 请求是真的发了: 一份 source map、两个分包、分包自己的 source map, 共 4 个名额
	if used, over, _, _ := c.DeepBudget(); used != 4 || over != 0 {
		t.Errorf("应当放行 4 个 (app.js.map, c1, c2, c1.js.map), 实际 used=%d over=%d", used, over)
	}
}

// mineScripts 把入口脚本自己、source map、分包的参数名一起交出来, 入口脚本的排最前。
func TestMineScriptsReturnsChunkAndSourceMapParamNames(t *testing.T) {
	srv, entry, _ := deepParamSPA(t)
	c := newParamsCrawler(t, srv.URL+"/")
	base, _ := url.Parse(srv.URL + "/")
	got := c.mineScripts(context.Background(), base, ScriptRefs{External: []string{entry}}).Params

	want := sortedCopy(append([]string{"entry_param"}, deepParamWant...))
	if g := sortedCopy(got); strings.Join(g, ",") != strings.Join(want, ",") {
		t.Errorf("mineScripts 的参数名不对:\n  期望 %v\n  实际 %v", want, g)
	}
	if len(got) == 0 || got[0] != "entry_param" {
		t.Errorf("入口脚本自己的名字应排最前, 实际 %v", got)
	}
}
