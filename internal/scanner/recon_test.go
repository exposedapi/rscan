package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/testapp"
)

// countingApp 包一层靶场, 统计有多少请求带着攻击特征。
type countingApp struct {
	*testapp.App
	attacks atomic.Int64
}

// attackMarkers 是真实攻击载荷才会出现的特征。
// 无害探针里不应该出现它们中的任何一个。
var attackMarkers = []string{
	"alert(", "onerror=", "onload=", "onfocus=", "onmouseover=",
	"<script", "javascript:", "import(", "eval(",
}

func reconSetup(t *testing.T) (*Scanner, []*model.InjectionPoint, *countingApp) {
	t.Helper()
	app := &countingApp{App: testapp.New()}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.URL.RawQuery + " " + r.URL.Path
		if r.Method == "POST" {
			_ = r.ParseForm()
			raw += " " + r.PostForm.Encode()
		}
		low := strings.ToLower(decodeAll(raw))
		for _, m := range attackMarkers {
			if strings.Contains(low, m) {
				app.attacks.Add(1)
				break
			}
		}
		app.App.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.RateLimit = 0
	cfg.Concurrency = 6
	cfg.MaxDepth = 3
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)

	cli := httpx.New(cfg)
	cw := crawler.New(cfg, cli)
	if err := cw.Run(ctx); err != nil {
		t.Fatalf("抓取失败: %v", err)
	}
	sc := New(cfg, cli, nil)
	sc.ScanRecon(ctx, cw.Points())
	return sc, cw.Points(), app
}

func decodeAll(s string) string {
	r := strings.NewReplacer("%3C", "<", "%3E", ">", "%22", "\"", "%27", "'",
		"%28", "(", "%29", ")", "%3D", "=", "%3A", ":", "+", " ")
	return r.Replace(s)
}

// TestReconSendsNoAttackPayload 是这一模式的根本约束。
//
// 侦察模式的全部意义就在于不把攻击特征暴露给防护设备。
// 一旦有任何一个请求带上 alert 或 onerror, WAF 立刻能识别,
// 轻则这次被拦, 重则整个来源 IP 被收紧策略, 之后连侦察都做不了。
func TestReconSendsNoAttackPayload(t *testing.T) {
	_, _, app := reconSetup(t)
	if n := app.attacks.Load(); n != 0 {
		t.Fatalf("侦察模式下有 %d 个请求带着攻击特征, 必须为 0", n)
	}
}

// TestReconStillFindsInjectionPoints 验证不打载荷也能把注入点找全。
func TestReconStillFindsInjectionPoints(t *testing.T) {
	sc, _, _ := reconSetup(t)
	fs := sc.Findings()
	if len(fs) == 0 {
		t.Fatal("应当报出注入点")
	}

	for _, want := range testapp.Expected() {
		if want.Kind != "reflected" {
			continue
		}
		hit := false
		for _, f := range fs {
			if strings.Contains(f.URL, want.Path) && f.Param == want.Param {
				hit = true
			}
		}
		if !hit {
			t.Errorf("漏报: %s 参数 %s (%s)", want.Path, want.Param, want.Comment)
		}
	}
}

// TestReconNoFalsePositives 验证正确转义的页面仍然不报。
func TestReconNoFalsePositives(t *testing.T) {
	sc, _, _ := reconSetup(t)
	for _, safe := range testapp.SafePaths() {
		for _, f := range sc.Findings() {
			if strings.Contains(f.URL, safe) {
				t.Errorf("误报: %s 防护正确却被报出, 存活字符=%q", safe, f.Kept)
			}
		}
	}
}

// TestReconFindingsCarryHandoffInfo 验证每条结果都带着人工接手所需的信息。
func TestReconFindingsCarryHandoffInfo(t *testing.T) {
	sc, _, _ := reconSetup(t)
	for _, f := range sc.Findings() {
		if f.Confidence != model.ConfInjectable {
			t.Errorf("侦察模式下置信度应为 injectable, 实际 %s", f.Confidence)
		}
		if f.Payload != "" {
			t.Errorf("侦察模式不应记录已发送的载荷, 实际 %q", f.Payload)
		}
		if f.Kept == "" {
			t.Errorf("%s 参数 %s 缺少存活字符信息", f.URL, f.Param)
		}
		if len(f.Suggested) == 0 {
			t.Errorf("%s 参数 %s 缺少建议载荷", f.URL, f.Param)
		}
		if f.ProbeURL == "" {
			t.Errorf("%s 参数 %s 缺少探针地址", f.URL, f.Param)
		}
		if f.Context == model.CtxUnknown {
			t.Errorf("%s 参数 %s 未能识别上下文", f.URL, f.Param)
		}
		// 建议载荷只是文本, 不应带随机令牌, 方便人直接改写
		for _, sg := range f.Suggested {
			if strings.Contains(sg, "alert(1)") || strings.Contains(sg, "base64,") {
				continue
			}
			t.Errorf("建议载荷格式异常: %q", sg)
		}
	}
}

// TestReconProgressReportsEveryPoint 验证进度回调覆盖全部注入点。
func TestReconProgressReportsEveryPoint(t *testing.T) {
	sc, points, _ := reconSetup(t)
	_ = sc

	var got atomic.Int64
	sc2 := New(sc.cfg, sc.cli, nil)
	sc2.Progress = func(ev Event) {
		if ev.Total != len(points) {
			t.Errorf("进度总数应为 %d, 实际 %d", len(points), ev.Total)
		}
		if ev.URL == "" || ev.Result == "" {
			t.Errorf("进度事件缺少内容: %+v", ev)
		}
		got.Add(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	sc2.ScanRecon(ctx, points)

	if int(got.Load()) != len(points) {
		t.Errorf("应当为每个注入点回调一次, 期望 %d 次, 实际 %d 次", len(points), got.Load())
	}
}

// TestContextRankPrefersExecutable 验证上下文排序把最好利用的排在前面。
func TestContextRankPrefersExecutable(t *testing.T) {
	order := []model.Context{
		model.CtxScriptBlock, model.CtxScriptString, model.CtxHTMLText,
		model.CtxAttrDouble, model.CtxRCDATA, model.CtxURLAttr,
	}
	for i := 1; i < len(order); i++ {
		if contextRank(order[i-1]) >= contextRank(order[i]) {
			t.Errorf("%s 应当比 %s 更容易利用", order[i-1], order[i])
		}
	}
}

// TestOnFindingFiresOncePerResult 验证即时回调对每条结果只触发一次。
//
// 回调背后是落档写文件。触发多次会让同一条结果在文件里重复出现,
// 事后核对时分不清是两个不同的点还是同一个点被记了两遍。
func TestOnFindingFiresOncePerResult(t *testing.T) {
	sc, _, _ := reconSetup(t)
	total := len(sc.Findings())
	if total == 0 {
		t.Fatal("应当有结果")
	}

	var fired atomic.Int64
	seen := map[string]bool{}
	var mu sync.Mutex

	sc2 := New(sc.cfg, sc.cli, nil)
	sc2.OnFinding = func(f *model.Finding, index int) {
		fired.Add(1)
		mu.Lock()
		defer mu.Unlock()
		if seen[f.FindingKey()] {
			t.Errorf("同一条结果回调了两次: %s", f.FindingKey())
		}
		seen[f.FindingKey()] = true
		if f.ID == "" {
			t.Error("回调时结果应当已经分配好编号")
		}
		if f.DetectedAt.IsZero() {
			t.Error("回调时结果应当已经打好时间戳")
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, points, _ := reconSetup(t)
	sc2.ScanRecon(ctx, points)

	if int(fired.Load()) != len(sc2.Findings()) {
		t.Errorf("回调次数 %d 应当等于结果条数 %d", fired.Load(), len(sc2.Findings()))
	}
}

// TestOnFindingCalledOutsideLock 验证回调不持有扫描器的锁。
//
// 落档要写文件并 fsync。如果回调是在锁里执行的, 所有并发的检测协程
// 都会排队等这次磁盘写入, 扫描会被落档拖慢。
func TestOnFindingCalledOutsideLock(t *testing.T) {
	_, points, _ := reconSetup(t)

	cfg := config.Default()
	cfg.Targets = []string{"https://unused.example.com/"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	sc := New(cfg, nil, nil)

	done := make(chan bool, 1)
	sc.OnFinding = func(f *model.Finding, index int) {
		// 回调里再访问扫描器状态。持锁的话这里会死锁。
		_ = sc.Findings()
		done <- true
	}
	_ = points

	sc.record(&model.Finding{
		Kind: model.KindReflected, Method: "GET",
		URL: "https://unused.example.com/a", Param: "q",
		Location: model.LocQuery, Context: model.CtxHTMLText,
	})

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("回调中访问扫描器状态发生了死锁, 说明回调是在锁内执行的")
	}
}
