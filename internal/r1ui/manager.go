package r1ui

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/engine"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/r1scan"
	"github.com/r1s1226/rscan/internal/report"
	"github.com/r1s1226/rscan/internal/scanner"
)

// Version 是界面版本。
const Version = "1.0.0"

// EngineVersion 是它依赖的 rscan 引擎版本。
var EngineVersion = report.Version

// State 是一次扫描的状态。
type State string

const (
	StateRunning State = "running"
	StateDone    State = "done"
	StateFailed  State = "failed"
	StateStopped State = "stopped"
)

// StageSpec 描述流水线上的一个阶段。
type StageSpec struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	// Layer 为真表示这是 r1scan 新增的层 (rscan 原本没有这一步)。
	Layer bool `json:"layer"`
	// Note 是一句解释, 界面悬浮时显示。
	Note string `json:"note"`
}

// layerCatalog 返回流水线的固定顺序。
//
// 前端的进度条按这个列表画, 所以顺序和命名只能在这里定义一次。
func layerCatalog() []StageSpec {
	return []StageSpec{
		{ID: "fingerprint", Title: "技术指纹", Layer: true,
			Note: "认出门后面的产品, 决定后面优先试哪些专属路径"},
		{ID: "endpoints", Title: "端点发现", Layer: true,
			Note: "词表爆破 + 软 404 标定 + 递归展开, 找没有任何链接指向的路径"},
		{ID: "expand", Title: "深度扩张", Layer: true,
			Note: "翻页 / 前端路由 / 路由表 / JSON 接口 —— HTML 里没有的地址"},
		{ID: "prerecon", Title: "预侦察", Layer: true,
			Note: "把新地址跑一遍 rscan 的抓取器, 登记成注入点"},
		{ID: "params", Title: "参数挖掘", Layer: true,
			Note: "挖隐藏参数名, 再发出去确认服务端认不认"},
		{ID: "engine", Title: "主引擎", Layer: false,
			Note: "rscan 原本的完整流程: 抓取 / 反射型 / 存储型 / DOM"},
		{ID: "dom", Title: "DOM 专项", Layer: true,
			Note: "扩展钩子 + 静态数据流 + 浏览器污点验证"},
		{ID: "merge", Title: "汇总结论", Layer: true,
			Note: "把新增发现并进同一份报告, 按 rscan 的口径去重"},
	}
}

// RunRequest 是界面发来的一次扫描请求。
type RunRequest struct {
	Target      string  `json:"target"`
	Depth       int     `json:"depth"`
	MaxPages    int     `json:"maxPages"`
	MaxRequests int     `json:"maxRequests"`
	Concurrency int     `json:"concurrency"`
	Rate        float64 `json:"rate"`
	Cookie      string  `json:"cookie"`
	NoBrowser   bool    `json:"noBrowser"`
	NoPassive   bool    `json:"noPassive"`
	ParallelDOM bool    `json:"parallelDom"`

	// ---- 增强层的开关与额度 ----
	Endpoints     bool `json:"endpoints"`
	ExtProbe      bool `json:"extProbe"`
	DirDepth      int  `json:"dirDepth"`
	EndpointShare int  `json:"endpointShare"`
	Expand        bool `json:"expand"`
	ExpandShare   int  `json:"expandShare"`
	Params        bool `json:"params"`
	ParamShare    int  `json:"paramShare"`
	ParamBatch    int  `json:"paramBatch"`
	DeepDOM       bool `json:"deepDom"`
	DOMShare      int  `json:"domShare"`
	DOMMaxPages   int  `json:"domMaxPages"`
	DOMNoBrowser  bool `json:"domNoBrowser"`
	// DOMPageCap 限制**主引擎**那一轮 DOM 检测最多测多少个页面, 0 表示不限。
	//
	// 与上面增强层的"DOM 专项"是两回事: 那是 r1scan 自己加的检测,
	// 这是 rscan 引擎自带的。大站点上引擎那一轮的目标数按"页面 + 带参端点"
	// 算, 实测能到三千六百多个, 每个都要用浏览器打开并跑完污点追踪,
	// 是整轮扫描里最耗时的一步 —— 界面上必须能压住它。
	DOMPageCap int `json:"domPageCap"`
}

// Event 是推给界面的一条实时消息。
type Event struct {
	Seq  int       `json:"seq"`
	Kind string    `json:"kind"` // log | stage | progress | finding | state | stats
	At   time.Time `json:"at"`
	Text string    `json:"text,omitempty"`
	Data any       `json:"data,omitempty"`
}

// Assets 是一次扫描挖出来的**资产** (区别于漏洞结论)。
//
// 单独成一块是有意的: 这些东西的价值不只在"这次扫到了什么",
// 还在于"下次扫同一个目标时可以直接当种子喂进去"。
type Assets struct {
	Endpoints  []AssetEndpoint   `json:"endpoints"`
	Outlinks   []string          `json:"outlinks"`
	HashRoutes []string          `json:"hashRoutes"`
	APIs       []string          `json:"apis"`
	Pages      []string          `json:"pages"`
	Params     []AssetParam      `json:"params"`
	DOMLeads   []AssetDOMLead    `json:"domLeads"`
	Techs      map[string]string `json:"techs"`
}

// AssetEndpoint 是端点发现的一条命中。
type AssetEndpoint struct {
	URL    string `json:"url"`
	Status int    `json:"status"`
	Kind   string `json:"kind"`
	Title  string `json:"title"`
	Size   int    `json:"size"`
	Note   string `json:"note"`
}

// AssetParam 是某个接口上确认可用的参数。
type AssetParam struct {
	Endpoint  string   `json:"endpoint"`
	Reflected []string `json:"reflected"`
	Changed   []string `json:"changed"`
}

// AssetDOMLead 是一条 DOM 静态数据流线索。
type AssetDOMLead struct {
	Page    string `json:"page"`
	Source  string `json:"source"`
	Sink    string `json:"sink"`
	Kind    string `json:"kind"`
	Snippet string `json:"snippet"`
}

// Stats 是一次扫描的汇总数字。
type Stats struct {
	Requests        int64 `json:"requests"`
	Pages           int   `json:"pages"`
	Endpoints       int   `json:"endpoints"`
	InjectionPoints int   `json:"injectionPoints"`
	Findings        int   `json:"findings"`

	// 增强层的账: 这些数字是"新增层到底多找到了什么"的直接答案。
	ExtraRequests int64    `json:"extraRequests"`
	Soft404       int64    `json:"soft404"`
	Discovered    int      `json:"discovered"`
	NewURLs       int      `json:"newUrls"`
	HashRoutes    int      `json:"hashRoutes"`
	APIs          int      `json:"apis"`
	ConfirmedPar  int      `json:"confirmedParams"`
	DOMLeads      int      `json:"domLeads"`
	DOMVisits     int      `json:"domVisits"`
	DOMExec       int      `json:"domExecuted"`
	BudgetHit     []string `json:"budgetHit"`
}

// Snapshot 是界面一次取回的全部状态。
type Snapshot struct {
	ID       string      `json:"id"`
	Target   string      `json:"target"`
	State    State       `json:"state"`
	Started  time.Time   `json:"started"`
	Finished time.Time   `json:"finished,omitempty"`
	Error    string      `json:"error,omitempty"`
	Stages   []StageSpec `json:"stages"`
	Current  string      `json:"currentStage"`
	// SubStage 是当前这一层内部正在做什么 (例如 "DOM 检测 3685 个页面")。
	//
	// 主引擎内部包含抓取、逐参数侦察、DOM 检测三大块, 最后那块在大站点上
	// 要跑几千个页面、占掉整轮扫描的大半时间。没有它的话, 界面上那一条
	// 进度会连着几十分钟一动不动, 看着和卡死没区别。
	SubStage  string           `json:"subStage"`
	SubNote   string           `json:"subNote"`
	LastEvent time.Time        `json:"lastEvent"`
	Progress  map[string]Prog  `json:"progress"`
	Stats     Stats            `json:"stats"`
	Assets    Assets           `json:"assets"`
	Findings  []*model.Finding `json:"findings"`
	Req       RunRequest       `json:"req"`
}

// Prog 是一个阶段的进度。
type Prog struct {
	Done  int `json:"done"`
	Total int `json:"total"`
	// DoneAt 记录这个阶段是什么时候跑完的, 零值表示还在跑或没开始。
	DoneAt time.Time `json:"doneAt,omitempty"`
}

// Run 是一次扫描的全部记录。
type Run struct {
	ID       string     `json:"id"`
	Target   string     `json:"target"`
	Phase    State      `json:"state"`
	Started  time.Time  `json:"started"`
	Finished time.Time  `json:"finished,omitempty"`
	Error    string     `json:"error,omitempty"`
	Req      RunRequest `json:"req"`

	mu       sync.RWMutex
	events   []Event
	seq      int
	subs     map[chan Event]struct{}
	cancel   context.CancelFunc
	current  string
	subStage string
	subNote  string
	lastBeat time.Time
	progress map[string]Prog
	stats    Stats
	assets   Assets
	findings []*model.Finding
}

// Running 报告扫描是否还在进行。
func (r *Run) Running() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.Phase == StateRunning
}

// State 返回当前状态。
func (r *Run) State() State {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.Phase
}

// Snapshot 返回一份可安全并发读的快照。
func (r *Run) Snapshot() *Snapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	prog := make(map[string]Prog, len(r.progress))
	for k, v := range r.progress {
		prog[k] = v
	}
	// 资产切片也复制一份: 界面读快照时扫描可能正在往里追加。
	assets := r.assets
	assets.Endpoints = append([]AssetEndpoint(nil), r.assets.Endpoints...)
	assets.Outlinks = append([]string(nil), r.assets.Outlinks...)
	assets.HashRoutes = append([]string(nil), r.assets.HashRoutes...)
	assets.APIs = append([]string(nil), r.assets.APIs...)
	assets.Pages = append([]string(nil), r.assets.Pages...)
	assets.Params = append([]AssetParam(nil), r.assets.Params...)
	assets.DOMLeads = append([]AssetDOMLead(nil), r.assets.DOMLeads...)
	techs := make(map[string]string, len(r.assets.Techs))
	for k, v := range r.assets.Techs {
		techs[k] = v
	}
	assets.Techs = techs

	return &Snapshot{
		ID: r.ID, Target: r.Target, State: r.Phase, Started: r.Started,
		Finished: r.Finished, Error: r.Error,
		Stages: layerCatalog(), Current: r.current, Progress: prog,
		SubStage: r.subStage, SubNote: r.subNote, LastEvent: r.lastBeat,
		Stats:    r.stats,
		Assets:   assets,
		Findings: append([]*model.Finding(nil), r.findings...),
		Req:      r.Req,
	}
}

// Events 返回已有的全部事件。
func (r *Run) Events() []Event {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]Event(nil), r.events...)
}

// Subscribe 返回历史事件与后续事件的通道。
func (r *Run) Subscribe() ([]Event, chan Event, func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ch := make(chan Event, 512)
	r.subs[ch] = struct{}{}
	past := append([]Event(nil), r.events...)
	cancel := func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if _, ok := r.subs[ch]; ok {
			delete(r.subs, ch)
			close(ch)
		}
	}
	return past, ch, cancel
}

// emit 记录并广播一条事件。
func (r *Run) emit(kind, text string, data any) {
	r.mu.Lock()
	r.seq++
	r.lastBeat = time.Now()
	ev := Event{Seq: r.seq, Kind: kind, At: r.lastBeat, Text: text, Data: data}
	r.events = append(r.events, ev)
	if len(r.events) > maxEvents {
		// 只留尾部: 长扫描的事件量能到几万条, 全留着只会拖慢界面。
		r.events = append([]Event(nil), r.events[len(r.events)-maxEvents/2:]...)
	}
	for ch := range r.subs {
		select {
		case ch <- ev:
		default:
			// 订阅者落后太多就丢这一条 —— 界面靠快照补齐, 不能因为它卡住扫描。
		}
	}
	r.mu.Unlock()
}

const maxEvents = 4000

// sink 把 r1scan 的回调转成界面事件。
//
// 这里刻意不复用 rscan 的 scanSink: 那一份是给"一张结果表"设计的,
// 而这个界面要额外展出一条流水线和一份资产清单。
type sink struct {
	run *Run
}

func (s *sink) Log(format string, args ...any) {
	txt := fmt.Sprintf(format, args...)
	if strings.TrimSpace(txt) == "" {
		return
	}
	s.run.emit("log", txt, nil)
}

func (s *sink) Verbose(string, ...any) {}

func (s *sink) CrawlProgress(done, queued int, url, note string) {
	s.run.emit("crawl", "", map[string]any{
		"done": done, "queued": queued, "url": url, "note": note,
	})
}

func (s *sink) ScanProgress(ev scanner.Event) {
	s.run.emit("probe", "", map[string]any{
		"done": ev.Done, "total": ev.Total, "method": ev.Method,
		"url": ev.URL, "param": ev.Param, "result": ev.Result,
	})
}

func (s *sink) Finding(f *model.Finding, seq int) {
	s.run.mu.Lock()
	s.run.findings = append(s.run.findings, f)
	s.run.stats.Findings = len(s.run.findings)
	s.run.mu.Unlock()
	s.run.emit("finding", "", map[string]any{"seq": seq, "finding": f})
}

// ---- 管理器 ----

// Manager 管理本进程内的全部扫描。
type Manager struct {
	mu   sync.Mutex
	runs map[string]*Run
	dir  string
}

// NewManager 构造管理器。dir 用来落档结果。
func NewManager(dir string) *Manager {
	return &Manager{runs: map[string]*Run{}, dir: dir}
}

// List 返回全部扫描, 最近开始的排在前面。
func (m *Manager) List() []*Snapshot {
	m.mu.Lock()
	runs := make([]*Run, 0, len(m.runs))
	for _, r := range m.runs {
		runs = append(runs, r)
	}
	m.mu.Unlock()

	out := make([]*Snapshot, 0, len(runs))
	for _, r := range runs {
		out = append(out, r.Snapshot())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Started.After(out[j].Started) })
	return out
}

// Get 取一次扫描。
func (m *Manager) Get(id string) (*Run, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.runs[id]
	return r, ok
}

// Stop 停止一次扫描。
func (m *Manager) Stop(id string) bool {
	m.mu.Lock()
	r, ok := m.runs[id]
	m.mu.Unlock()
	if !ok || r.cancel == nil {
		return false
	}
	r.cancel()
	return true
}

// Delete 从列表里移除一次扫描, 并停掉还在跑的。
func (m *Manager) Delete(id string) bool {
	m.mu.Lock()
	r, ok := m.runs[id]
	delete(m.runs, id)
	m.mu.Unlock()
	if ok && r.cancel != nil {
		r.cancel()
	}
	return ok
}

// Start 开始一次扫描。
func (m *Manager) Start(req RunRequest) (*Run, error) {
	target := strings.TrimSpace(req.Target)
	if target == "" {
		return nil, errors.New("请填写扫描目标")
	}
	cfg, opts, err := buildConfig(req)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	run := &Run{
		ID:       newID(),
		Target:   cfg.Targets[0],
		Phase:    StateRunning,
		Started:  time.Now(),
		Req:      req,
		subs:     map[chan Event]struct{}{},
		progress: map[string]Prog{},
		cancel:   cancel,
	}

	m.mu.Lock()
	m.runs[run.ID] = run
	m.mu.Unlock()

	go m.execute(ctx, run, cfg, opts)
	return run, nil
}

// execute 跑完一次扫描并把结果写进 Run。
func (m *Manager) execute(ctx context.Context, run *Run, cfg *config.Config, opts engine.Options) {
	sk := &sink{run: run}
	hooks := &r1scan.Additions{
		OnStage: func(stage, title string) {
			run.mu.Lock()
			prev := run.current
			run.current = stage
			// 换了一层, 上一层的子阶段说明就过期了。
			run.subStage, run.subNote = "", ""
			if prev != "" && prev != stage {
				// 上一个阶段到此结束: 把它标上完成时间, 界面据此把它画成绿的。
				p := run.progress[prev]
				if p.DoneAt.IsZero() {
					p.DoneAt = time.Now()
					run.progress[prev] = p
				}
			}
			run.mu.Unlock()
			run.emit("stage", title, map[string]any{"id": stage, "title": title})
		},
		OnSubStage: func(stage, text, note string) {
			run.mu.Lock()
			run.subStage, run.subNote = text, note
			run.mu.Unlock()
			run.emit("substage", text, map[string]any{"id": stage, "text": text, "note": note})
		},
		OnProgress: func(stage string, done, total int) {
			run.mu.Lock()
			p := run.progress[stage]
			p.Done, p.Total = done, total
			run.progress[stage] = p
			run.mu.Unlock()
			run.emit("progress", "", map[string]any{"id": stage, "done": done, "total": total})
		},
	}

	res, addRet, err := r1scan.Run(ctx, cfg, opts, r1scan.Options{
		Endpoints:     run.Req.Endpoints,
		DirDepth:      run.Req.DirDepth,
		EndpointShare: run.Req.EndpointShare,
		ExtProbe:      run.Req.ExtProbe,
		Expand:        run.Req.Expand,
		ExpandShare:   run.Req.ExpandShare,
		Params:        run.Req.Params,
		ParamShare:    run.Req.ParamShare,
		ParamBatch:    run.Req.ParamBatch,
		DeepDOM:       run.Req.DeepDOM,
		DOMShare:      run.Req.DOMShare,
		DOMMaxPages:   run.Req.DOMMaxPages,
		DOMNoBrowser:  run.Req.DOMNoBrowser,
	}, hooks, sk)

	if addRet != nil {
		collectAssets(run, addRet)
	}

	run.mu.Lock()
	if err != nil && ctx.Err() == nil {
		run.Phase = StateFailed
		run.Error = err.Error()
	} else if ctx.Err() != nil {
		run.Phase = StateStopped
	} else {
		run.Phase = StateDone
	}
	run.Finished = time.Now()
	if res != nil && res.Report != nil {
		// 引擎报的表可能比这里记的更全 (它自己也登记过发现), 用它覆盖一次。
		run.findings = append([]*model.Finding(nil), res.Report.Findings...)
		run.stats.Findings = len(run.findings)
		run.stats.Requests = res.Report.Summary.Requests
		run.stats.Pages = res.Report.Summary.Pages
		run.stats.Endpoints = res.Report.Summary.Endpoints
		run.stats.InjectionPoints = res.Report.Summary.InjectionPoints
	}
	state := run.Phase
	run.mu.Unlock()

	run.emit("state", string(state), nil)
	if state == StateFailed {
		run.emit("log", "扫描失败: "+run.Error, nil)
	}
}

// collectAssets 把增强层的产出搬进界面用的资产模型。
func collectAssets(run *Run, add *r1scan.Additions) {
	var a Assets
	a.Techs = map[string]string{}
	for k, v := range add.Techs {
		a.Techs[k] = v
	}

	run.mu.Lock()
	defer run.mu.Unlock()

	if dr := add.Endpoints; dr != nil {
		for _, h := range dr.Hits {
			if h.Kind == "blocked" {
				continue
			}
			a.Endpoints = append(a.Endpoints, AssetEndpoint{
				URL: h.URL, Status: h.Status, Kind: h.Kind,
				Title: h.Title, Size: h.Size, Note: h.Note,
			})
		}
		a.Outlinks = dr.Outlinks
		run.stats.Soft404 = dr.Soft404
		run.stats.Discovered = len(dr.Hits)
		if dr.BudgetHit {
			run.stats.BudgetHit = append(run.stats.BudgetHit, "端点发现")
		}
	}

	if ex := add.Expand; ex != nil {
		a.HashRoutes = ex.HashRoutes
		a.APIs = ex.APIs
		a.Pages = ex.Pages
		run.stats.NewURLs = ex.Stats.Found
		run.stats.HashRoutes = len(ex.HashRoutes)
		run.stats.APIs = len(ex.APIs)
		if ex.Stats.BudgetHit {
			run.stats.BudgetHit = append(run.stats.BudgetHit, "深度扩张")
		}
	}

	if pr := add.Params; pr != nil {
		for _, d := range pr.Discoveries {
			if len(d.Reflected) == 0 && len(d.Changed) == 0 {
				continue
			}
			a.Params = append(a.Params, AssetParam{
				Endpoint: d.Endpoint, Reflected: d.Reflected, Changed: d.Changed,
			})
		}
		run.stats.ConfirmedPar = len(pr.AllParams())
		if pr.BudgetHit {
			run.stats.BudgetHit = append(run.stats.BudgetHit, "参数挖掘")
		}
	}

	if dd := add.DOM; dd != nil {
		for _, l := range dd.Leads {
			a.DOMLeads = append(a.DOMLeads, AssetDOMLead{
				Page: l.Page, Source: l.Source, Sink: l.Sink,
				Kind: l.Kind, Snippet: l.Snippet,
			})
		}
		run.stats.DOMLeads = len(dd.Leads)
		run.stats.DOMVisits = dd.Visits
		run.stats.DOMExec = dd.Executed
		if dd.BudgetHit {
			run.stats.BudgetHit = append(run.stats.BudgetHit, "DOM 专项")
		}
	}

	run.stats.ExtraRequests = add.ExtraRequests
	run.assets = a
}

// ---- 配置转换 ----

// buildConfig 把界面发来的参数变成扫描配置。
func buildConfig(req RunRequest) (*config.Config, engine.Options, error) {
	var opts engine.Options
	target := strings.TrimSpace(req.Target)
	if target == "" {
		return nil, opts, errors.New("请填写扫描目标")
	}

	cfg := config.Default()
	if strings.HasPrefix(target, "*.") {
		domain := strings.TrimPrefix(target, "*.")
		opts.Wildcards = []string{domain}
		cfg.AllowHosts = append(cfg.AllowHosts, "*."+domain, domain)
		target = "https://" + domain + "/"
	} else if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	cfg.Targets = []string{target}

	if req.Depth > 0 {
		cfg.MaxDepth = req.Depth
	}
	if req.MaxPages > 0 {
		cfg.MaxPages = req.MaxPages
	}
	if req.MaxRequests > 0 {
		cfg.MaxRequests = req.MaxRequests
	}
	if req.Rate >= 0 {
		cfg.RateLimit = req.Rate
	}
	if req.Concurrency > 0 {
		cfg.Concurrency = req.Concurrency
	}
	cfg.Cookies = strings.TrimSpace(req.Cookie)

	// 界面不提供"发送攻击载荷"与"存储型"两个开关: 前者会把扫描特征暴露给
	// 防护设备, 后者会往目标写数据。两件事都该在命令行上显式要求
	// (--confirm / --stored), 不该是界面上一个容易误点的勾。
	cfg.EnableStored = false
	cfg.VerifyExec = !req.NoBrowser
	cfg.EnableDOM = !req.NoBrowser

	opts.NoPassive = req.NoPassive
	opts.ParallelDOM = req.ParallelDOM
	opts.DOMPageCap = req.DOMPageCap
	opts.PagesPerHost = 40
	opts.MaxHosts = 40

	if err := cfg.Compile(); err != nil {
		return nil, opts, err
	}
	return cfg, opts, nil
}
