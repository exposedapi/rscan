package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
)

// 被截断的回显不能当成"防护有效"。
//
// 这条守的是一次真实失败: 五个赏金目标一共 684 处回显, 100% 被判成
// "已正确转义", 报告给出 0 条发现。查下来根因是判定把两件事混成了一件 ——
// "探针没完整回来"(我们没看清) 和"字符被转义了"(防护做对了)。
// 真实站点上参数有长度限制太常见, 两百多字符的全量探针经常回不全。
func TestTruncatedReflectionStillReported(t *testing.T) {
	truncate := func(n int) func(string) string {
		return func(q string) string {
			if len(q) > n {
				q = q[:n]
			}
			return q
		}
	}
	entity := func(q string) string {
		out := ""
		for i := 0; i < len(q); i++ {
			switch q[i] {
			case '<':
				out += "&lt;"
			case '>':
				out += "&gt;"
			case '"':
				out += "&quot;"
			case '\'':
				out += "&#39;"
			default:
				out += string(q[i])
			}
		}
		return out
	}

	cases := []struct {
		name         string
		transform    func(string) string
		wantFeasible bool
		wantPartial  bool
	}{
		{"原样回显", func(q string) string { return q }, true, false},
		{"截断到 40 字符", truncate(40), true, false},
		{"截断到 100 字符", truncate(100), true, false},
		{"全部实体编码", entity, false, false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				fmt.Fprintf(w, "<html><body><div>%s</div></body></html>",
					c.transform(r.URL.Query().Get("q")))
			}))
			defer srv.Close()

			cfg := config.Default()
			cfg.Targets = []string{srv.URL + "/"}
			cfg.RateLimit = 0
			if err := cfg.Compile(); err != nil {
				t.Fatal(err)
			}
			sc := New(cfg, httpx.New(cfg), nil)
			p := &model.InjectionPoint{
				Base: &model.Request{Method: "GET", URL: srv.URL + "/",
					Params: map[string][]string{"q": {"x"}}},
				Location: model.LocQuery, Name: "q",
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			res := sc.probePoint(ctx, p)
			if res.reflected == 0 {
				t.Fatal("应当检测到回显")
			}
			if res.feasible != c.wantFeasible {
				t.Errorf("可利用判定 = %v, 期望 %v (判词: %s)",
					res.feasible, c.wantFeasible, describeRecon(res))
			}
			if res.partial != c.wantPartial {
				t.Errorf("未完整回显判定 = %v, 期望 %v", res.partial, c.wantPartial)
			}
			t.Logf("%s -> %s", c.name, describeRecon(res))
		})
	}
}
