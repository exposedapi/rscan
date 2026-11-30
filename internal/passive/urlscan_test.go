package passive

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 游标要原样传回去。sort 是混合类型的数组 (时间戳 + uuid),
// 字符串那一项带着 JSON 的引号, 不剥掉就会连引号一起发出去, 服务端认不了。
func TestSearchAfterCursorFormatting(t *testing.T) {
	raw := []json.RawMessage{
		json.RawMessage(`1789883229022`),
		json.RawMessage(`"01a0bd5a-2ec0-75aa-9ea1-0ed38c74cd7a"`),
	}
	got := searchAfter(raw)
	want := "1789883229022,01a0bd5a-2ec0-75aa-9ea1-0ed38c74cd7a"
	if got != want {
		t.Errorf("游标拼成 %q, 期望 %q", got, want)
	}
}

// 拿不到游标时必须停下。硬翻会一直拿回同一页, 请求白发, 结果还不增加。
func TestEmptyCursorStopsPaging(t *testing.T) {
	if got := searchAfter(nil); got != "" {
		t.Errorf("空 sort 应返回空串, 实际 %q", got)
	}
	if got := searchAfter([]json.RawMessage{json.RawMessage(`""`)}); got != "" {
		t.Errorf("空字符串项应返回空串, 实际 %q", got)
	}
}

// 用假服务器验完整的翻页流程。
//
// 这条要守住的是: 一百条不是天花板。真实接口对 size=10000 照样只回一百条,
// 回包里却写着 total 10000、has_more true —— 九成九的数据就摆在那里,
// 原来的代码从没去拿。example.com 上实测 100 条变 1358 条,
// 而找回来的地址里就有旧扫描出过三条反射型的那个搜索端点。
func TestURLScanPagesThroughResults(t *testing.T) {
	const perPage = 3
	pages := 4
	hits := 0

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		after := r.URL.Query().Get("search_after")
		idx := 0
		if after != "" {
			// 游标形如 "<页号>,tok"
			fmt.Sscanf(after, "%d,", &idx)
		}
		hits++
		if idx >= pages {
			w.Write([]byte(`{"results":[],"has_more":false}`))
			return
		}
		var b strings.Builder
		b.WriteString(`{"results":[`)
		for i := 0; i < perPage; i++ {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `{"page":{"url":"https://a.example.com/p%d-%d","domain":"a.example.com"},"sort":[%d,"tok"]}`,
				idx, i, idx+1)
		}
		fmt.Fprintf(&b, `],"has_more":%v}`, idx+1 < pages)
		w.Write([]byte(b.String()))
	}))
	defer srv.Close()

	got, err := fetchURLScanFrom(context.Background(), srv.Client(), "example.com", srv.URL+"/?")
	if err != nil {
		t.Fatalf("失败: %v", err)
	}
	want := pages * perPage
	if len(got) != want {
		t.Errorf("翻了 %d 页应拿到 %d 条, 实际 %d 条 (请求了 %d 次)", pages, want, len(got), hits)
	}
	if hits < pages {
		t.Errorf("只请求了 %d 次, 说明没有真的翻页", hits)
	}
}

// 不属于目标域名的结果必须丢掉 —— 否则扫描器会拿着别人的资产当目标。
func TestURLScanRejectsForeignHosts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"results":[
			{"page":{"url":"https://a.example.com/ok"},"sort":[1,"t"]},
			{"page":{"url":"https://evil.com/bad"},"sort":[1,"t"]},
			{"page":{"url":"https://notexample.com/bad"},"sort":[1,"t"]}
		],"has_more":false}`))
	}))
	defer srv.Close()

	got, err := fetchURLScanFrom(context.Background(), srv.Client(), "example.com", srv.URL+"/?")
	if err != nil {
		t.Fatalf("失败: %v", err)
	}
	if len(got) != 1 || !strings.Contains(got[0], "a.example.com") {
		t.Errorf("只该留下目标域名下的那条, 实际 %v", got)
	}
}

// 翻到一半失败要保住已经拿到的, 不能整个源归零。
func TestURLScanKeepsPartialOnMidwayFailure(t *testing.T) {
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		if n > 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Write([]byte(`{"results":[{"page":{"url":"https://a.example.com/x"},"sort":[1,"t"]}],"has_more":true}`))
	}))
	defer srv.Close()

	got, err := fetchURLScanFrom(context.Background(), srv.Client(), "example.com", srv.URL+"/?")
	if err != nil {
		t.Fatalf("中途失败不该让整个源报错: %v", err)
	}
	if len(got) != 1 {
		t.Errorf("应保住第一页的 1 条, 实际 %d 条", len(got))
	}
}

// 第一页就失败, 这个源等于没查到, 必须报错而不是静悄悄返回空。
//
// 静悄悄返回空的后果在别处吃过亏: 调用方会把它当成"这个站没有记录",
// 而真相是"我们没连上"。
func TestURLScanFirstPageFailureIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	if _, err := fetchURLScanFrom(context.Background(), srv.Client(), "example.com", srv.URL+"/?"); err == nil {
		t.Error("第一页就失败却没有报错")
	}
}
