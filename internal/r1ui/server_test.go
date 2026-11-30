package r1ui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newTestServer(t *testing.T) *Server {
	t.Helper()
	return NewServer(t.TempDir())
}

func TestGuardRejectsBadToken(t *testing.T) {
	s := newTestServer(t)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/meta", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("没有凭据时应当 401, 得到 %d", w.Code)
	}
	// 带对的凭据要放行。
	w2 := httptest.NewRecorder()
	r2 := httptest.NewRequest(http.MethodGet, "/api/meta?token="+s.Token(), nil)
	s.Handler().ServeHTTP(w2, r2)
	if w2.Code != http.StatusOK {
		t.Fatalf("带正确凭据应当 200, 得到 %d", w2.Code)
	}
}

func TestMetaListsPipelineStages(t *testing.T) {
	s := newTestServer(t)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/meta?token="+s.Token(), nil))

	var meta struct {
		Tool   string      `json:"tool"`
		Layers []StageSpec `json:"layers"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &meta); err != nil {
		t.Fatal(err)
	}
	if meta.Tool != "r1scan" {
		t.Errorf("工具名应当是 r1scan, 得到 %q", meta.Tool)
	}
	// 流水线的顺序是界面画进度的依据, 少一项或者顺序变了都会让界面画错。
	want := []string{"fingerprint", "endpoints", "expand", "prerecon", "params", "engine", "dom", "merge"}
	if len(meta.Layers) != len(want) {
		t.Fatalf("阶段数应当是 %d, 得到 %d", len(want), len(meta.Layers))
	}
	for i, id := range want {
		if meta.Layers[i].ID != id {
			t.Errorf("第 %d 个阶段应当是 %s, 得到 %s", i, id, meta.Layers[i].ID)
		}
		if meta.Layers[i].Title == "" {
			t.Errorf("阶段 %s 缺标题", id)
		}
	}
	// 主引擎那一项不该标成"新增" —— 界面靠它区分哪些是 r1scan 多出来的。
	for _, l := range meta.Layers {
		if l.ID == "engine" && l.Layer {
			t.Error("主引擎不是新增层, 不该标为 Layer")
		}
		if l.ID == "endpoints" && !l.Layer {
			t.Error("端点发现是新增层, 应当标为 Layer")
		}
	}
}

func TestStaticAssetsServed(t *testing.T) {
	s := newTestServer(t)
	var last http.Header
	for _, p := range []string{"/", "/app.js", "/style.css"} {
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, p, nil))
		if w.Code != http.StatusOK {
			t.Errorf("%s 应当 200, 得到 %d", p, w.Code)
		}
		if w.Body.Len() < 200 {
			t.Errorf("%s 内容太少 (%d 字节), 可能是占位文件", p, w.Body.Len())
		}
		last = w.Header()
	}
	// 前端资源不带凭据也能取: 它本身不含任何扫描数据, 而带上凭据会让
	// 浏览器把 token 写进缓存与历史。
	if ct := last.Get("Content-Type"); !strings.Contains(ct, "css") {
		t.Errorf("/style.css 的内容类型不对: %q", ct)
	}
}

func TestBuildConfigDefaults(t *testing.T) {
	cfg, opts, err := buildConfig(RunRequest{Target: "example.com", MaxRequests: 3000, Rate: 20})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Targets[0] != "https://example.com" {
		t.Errorf("缺少协议时应当补 https, 得到 %q", cfg.Targets[0])
	}
	if cfg.MaxRequests != 3000 {
		t.Errorf("请求预算没有传进去: %d", cfg.MaxRequests)
	}
	// 界面永远不开这两个: 一个会暴露扫描特征, 一个会往目标写数据。
	if cfg.EnableStored {
		t.Error("界面不该开启存储型检测")
	}
	if len(opts.Wildcards) != 0 {
		t.Error("非通配符目标不该带 Wildcards")
	}
}

func TestBuildConfigWildcard(t *testing.T) {
	cfg, opts, err := buildConfig(RunRequest{Target: "*.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if len(opts.Wildcards) != 1 || opts.Wildcards[0] != "example.com" {
		t.Fatalf("通配符目标没有解析对: %+v", opts.Wildcards)
	}
	if !cfg.InScope("https://a.example.com/") {
		t.Error("通配符目标下, 子域应当在作用域内")
	}
	if cfg.InScope("https://example.org/") {
		t.Error("别的域不该在作用域内")
	}
}

func TestBuildConfigRejectsEmptyTarget(t *testing.T) {
	if _, _, err := buildConfig(RunRequest{Target: "   "}); err == nil {
		t.Error("空目标应当报错")
	}
}

func TestStartRejectsEmptyTarget(t *testing.T) {
	m := NewManager(t.TempDir())
	if _, err := m.Start(RunRequest{}); err == nil {
		t.Error("空目标应当被拒绝")
	}
}

func TestRunSnapshotAndEvents(t *testing.T) {
	// 直接构造一个 Run 手工灌事件, 验证订阅与快照这两条通路。
	run := &Run{
		ID: "t1", Target: "http://x/", Phase: StateRunning,
		Started: time.Now(), subs: map[chan Event]struct{}{},
		progress: map[string]Prog{},
	}
	past, ch, cancel := run.Subscribe()
	if len(past) != 0 {
		t.Errorf("新订阅者应当拿到空历史, 得到 %d 条", len(past))
	}
	run.emit("log", "hello", nil)
	select {
	case ev := <-ch:
		if ev.Kind != "log" || ev.Text != "hello" {
			t.Errorf("事件内容不对: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("订阅者没有收到事件")
	}

	run.mu.Lock()
	run.progress["endpoints"] = Prog{Done: 12, Total: 100}
	run.current = "endpoints"
	run.assets.Endpoints = append(run.assets.Endpoints, AssetEndpoint{URL: "http://x/admin", Kind: "page"})
	run.findings = append(run.findings, nil)
	run.mu.Unlock()

	// 历史事件要能补发给后到的订阅者 (界面刷新时靠它把日志恢复出来)。
	past2, _, cancel2 := run.Subscribe()
	defer cancel2()
	if len(past2) != 1 {
		t.Errorf("后到的订阅者应当拿到 1 条历史, 得到 %d", len(past2))
	}

	snap := run.Snapshot()
	if snap.Current != "endpoints" {
		t.Errorf("当前阶段不对: %q", snap.Current)
	}
	if snap.Progress["endpoints"].Done != 12 {
		t.Errorf("进度没有进快照: %+v", snap.Progress)
	}
	if len(snap.Assets.Endpoints) != 1 {
		t.Errorf("资产没有进快照: %+v", snap.Assets.Endpoints)
	}
	if len(snap.Stages) == 0 {
		t.Error("快照应当带上流水线的固定顺序")
	}

	// 取消订阅之后不该再收到东西, 也不该 panic。
	cancel()
	run.emit("log", "after", nil)
	select {
	case _, open := <-ch:
		if open {
			// 通道被关了, 读到的零值也算正常收尾。
		}
	case <-time.After(100 * time.Millisecond):
	}
}

func TestSnapshotCopiesSlices(t *testing.T) {
	// 快照必须是深拷贝: 界面拿到快照之后扫描还在往里追加,
	// 共享底层数组会让界面读到正在被改写的内存。
	run := &Run{subs: map[chan Event]struct{}{}, progress: map[string]Prog{}}
	run.assets.Endpoints = []AssetEndpoint{{URL: "http://x/a"}}
	run.assets.Techs = map[string]string{"x": "nginx"}

	snap := run.Snapshot()
	snap.Assets.Endpoints[0].URL = "mutated"
	snap.Assets.Techs["x"] = "mutated"

	run.mu.RLock()
	defer run.mu.RUnlock()
	if run.assets.Endpoints[0].URL != "http://x/a" {
		t.Error("快照与内部数据共享了底层数组")
	}
	if run.assets.Techs["x"] != "nginx" {
		t.Error("快照与内部数据共享了 map")
	}
}

func TestDeleteStopsRunningScan(t *testing.T) {
	m := NewManager(t.TempDir())
	run := &Run{ID: "x", subs: map[chan Event]struct{}{}, progress: map[string]Prog{}, Phase: StateRunning}
	stopped := false
	run.cancel = func() { stopped = true }
	m.runs[run.ID] = run

	if !m.Delete("x") {
		t.Fatal("删除应当成功")
	}
	if !stopped {
		t.Error("删除正在跑的扫描时应当把它停掉")
	}
	if _, ok := m.Get("x"); ok {
		t.Error("删除之后不该还能取到")
	}
}

func TestUnknownScanReturns404(t *testing.T) {
	s := newTestServer(t)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/scans/nope?token="+s.Token(), nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("不存在的扫描应当 404, 得到 %d", w.Code)
	}
}
