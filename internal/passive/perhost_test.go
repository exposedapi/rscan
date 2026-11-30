package passive

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// cdxStub 假扮 CDX 接口: 按主机名给出不同的页数和内容。
//
// 真实接口上没法按要求造出"这个主机正好 1 页、那个主机 5000 页"的场景,
// 而这正是整件事的分界线所在, 必须能测。
func cdxStub(t *testing.T, pages map[string]int, fail map[string]bool) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		scope := q.Get("url")
		host := strings.TrimSuffix(scope, "/*")
		if fail[host] {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		n, ok := pages[host]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if q.Get("showNumPages") == "true" {
			fmt.Fprint(w, n)
			return
		}
		// 每页回三条, 地址里带上页号好核对
		p := q.Get("page")
		if p == "" {
			p = "0"
		}
		for i := 0; i < 3; i++ {
			fmt.Fprintf(w, "https://%s/p%s-%d\n", host, p, i)
		}
	}))
	t.Cleanup(srv.Close)
	cdxBaseOverride = srv.URL + "/cdx"
	t.Cleanup(func() { cdxBaseOverride = "" })
	return srv
}

// 小主机要一条不漏地全部取回 —— 这是整个改动的目的。
//
// 实测 门户 的 sh.game / gf.game / isale.land 都只有 1 页, 而本项目
// 在 门户 上拿到过的反射型漏洞全部出自这种量级的主机。
func TestSmallHostIsFetchedCompletely(t *testing.T) {
	srv := cdxStub(t, map[string]int{"sh.game.example.com": 1, "admin.pay.example.com": 4}, nil)
	_ = srv

	res := FetchPerHost(context.Background(), http.DefaultClient,
		[]string{"sh.game.example.com", "admin.pay.example.com"})

	if len(res) != 2 {
		t.Fatalf("应有 2 个结果, 实际 %d", len(res))
	}
	for _, r := range res {
		if r.Err != nil {
			t.Errorf("%s 失败: %v", r.Host, r.Err)
			continue
		}
		if !r.Complete {
			t.Errorf("%s 只有 %d 页, 应该完整取回", r.Host, r.Pages)
		}
		if len(r.URLs) == 0 {
			t.Errorf("%s 一条地址都没取到", r.Host)
		}
	}
	// 四页的主机要真的把四页都取了
	for _, r := range res {
		if r.Host == "admin.pay.example.com" && len(r.URLs) != 4*3 {
			t.Errorf("四页应取回 12 条, 实际 %d 条", len(r.URLs))
		}
	}
}

// 巨站不在这里重复抽样 —— 域级查询已经把抽样额度几乎全花在它们身上了。
// 但"太大所以跳过"必须跟"查过了"分得开, 否则汇总数字是假的。
func TestHugeHostIsLeftToDomainSampling(t *testing.T) {
	cdxStub(t, map[string]int{"blog.example.com": 5563}, nil)

	res := FetchPerHost(context.Background(), http.DefaultClient, []string{"blog.example.com"})
	if len(res) != 1 {
		t.Fatalf("应有 1 个结果")
	}
	r := res[0]
	if r.Err != nil {
		t.Fatalf("不该报错: %v", r.Err)
	}
	if r.Complete {
		t.Error("五千多页不可能完整取回, 却标成了完整")
	}
	if len(r.URLs) != 0 {
		t.Errorf("巨站不该在这里取页, 实际取了 %d 条", len(r.URLs))
	}
	if r.Pages != 5563 {
		t.Errorf("页数应如实记下, 实际 %d", r.Pages)
	}

	_, st := Summarize(res)
	if st.TooBig != 1 || st.Complete != 0 {
		t.Errorf("汇总应记成 太大 1 个, 实际 太大=%d 完整=%d", st.TooBig, st.Complete)
	}
}

// 一个主机失败不能拖垮其余的。这类查询天生就有一部分会失败。
func TestOneHostFailureDoesNotAffectOthers(t *testing.T) {
	cdxStub(t,
		map[string]int{"a.example.com": 1, "b.example.com": 1, "c.example.com": 1},
		map[string]bool{"b.example.com": true})

	res := FetchPerHost(context.Background(), http.DefaultClient,
		[]string{"a.example.com", "b.example.com", "c.example.com"})

	urls, st := Summarize(res)
	if st.Failed != 1 {
		t.Errorf("应有 1 个失败, 实际 %d", st.Failed)
	}
	if st.Complete != 2 {
		t.Errorf("另外 2 个应完整取回, 实际 %d", st.Complete)
	}
	if len(urls) != 2*3 {
		t.Errorf("两个成功的主机应共 6 条地址, 实际 %d", len(urls))
	}
}

// 主机数要有上限 —— 归档服务是别人的免费资源。
func TestHostCountIsCapped(t *testing.T) {
	pages := map[string]int{}
	var hosts []string
	for i := 0; i < perHostMaxHosts+40; i++ {
		h := fmt.Sprintf("h%d.example.com", i)
		pages[h] = 1
		hosts = append(hosts, h)
	}
	cdxStub(t, pages, nil)

	res := FetchPerHost(context.Background(), http.DefaultClient, hosts)
	if len(res) > perHostMaxHosts {
		t.Errorf("查了 %d 个主机, 超过上限 %d", len(res), perHostMaxHosts)
	}
}

// 汇总的顺序必须稳定。并发查询的完成顺序每次都不一样,
// 不排序的话同一个目标两次扫描会得到不同顺序的种子, 结果就不可复现了。
func TestSummarizeOrderIsStable(t *testing.T) {
	cdxStub(t, map[string]int{
		"z.example.com": 1, "a.example.com": 1, "m.example.com": 1,
	}, nil)
	in := []string{"z.example.com", "a.example.com", "m.example.com"}

	first, _ := Summarize(FetchPerHost(context.Background(), http.DefaultClient, in))
	for i := 0; i < 3; i++ {
		got, _ := Summarize(FetchPerHost(context.Background(), http.DefaultClient, in))
		if len(got) != len(first) {
			t.Fatalf("两次取回条数不同: %d vs %d", len(first), len(got))
		}
		for j := range got {
			if got[j] != first[j] {
				t.Fatalf("第 %d 条不一致: %s vs %s", j, first[j], got[j])
			}
		}
	}
	// 确实是按主机名排的
	if !strings.Contains(first[0], "a.example.com") {
		t.Errorf("应按主机名排序, 第一条却是 %s", first[0])
	}
}

// 页数查不到 (接口异常) 时记成失败, 不能当成"这个主机没有归档"。
func TestUnknownHostCountsAsFailure(t *testing.T) {
	cdxStub(t, map[string]int{"known.example.com": 1}, nil)

	res := FetchPerHost(context.Background(), http.DefaultClient,
		[]string{"known.example.com", "missing.example.com"})
	_, st := Summarize(res)
	if st.Failed != 1 {
		t.Errorf("查不到的主机应记成失败, 实际失败 %d 个", st.Failed)
	}
	if st.Complete != 1 {
		t.Errorf("正常的那个应记成完整, 实际 %d", st.Complete)
	}
}
