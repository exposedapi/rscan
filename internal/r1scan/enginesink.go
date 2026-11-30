package r1scan

import (
	"regexp"
	"strconv"
	"sync"

	"github.com/r1s1226/rscan/internal/engine"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/scanner"
)

// 主引擎内部有好几块工作, 其中 DOM 检测在大站点上要跑几千个页面,
// 占掉整轮扫描的大半时间。引擎把每一步都写在日志里了, 这里把那些日志
// 翻译成"当前在做什么"的实时提示 —— 一行引擎代码都不用改。
//
// 做法: 包一层 Sink, 原样转发给真正的输出端, 同时识别几条关键日志。
// 识别是纯字符串匹配, 认不出来就什么都不报, 不会干扰原有输出。
type engineSink struct {
	next engine.Sink
	add  *Additions
	last string
	mu   sync.Mutex
}

// engineStageProbe 把一个 Sink 包起来, 顺带报告引擎内部的子阶段。
// 没有子阶段回调时原样返回, 连包装都不做 —— 命令行模式下一切照旧。
func engineStageProbe(next engine.Sink, add *Additions) engine.Sink {
	if next == nil || add == nil || add.OnSubStage == nil {
		return next
	}
	return &engineSink{next: next, add: add}
}

// emit 只在提示真的变了时才报一次, 免得同样的文字刷满事件流。
func (s *engineSink) emit(text, note string) {
	s.mu.Lock()
	if text == s.last {
		s.mu.Unlock()
		return
	}
	s.last = text
	s.mu.Unlock()
	s.add.subStage("engine", text, note)
}

func (s *engineSink) Log(format string, args ...any) {
	s.next.Log(format, args...)
	s.classify(format)
}

func (s *engineSink) Verbose(format string, args ...any) { s.next.Verbose(format, args...) }

func (s *engineSink) CrawlProgress(done, queued int, url, note string) {
	s.next.CrawlProgress(done, queued, url, note)
	s.emit("抓取页面 "+strconv.Itoa(done)+" / "+strconv.Itoa(queued), "")
	// 抓取这一块没有总数可言 (队列是边走边长的), 所以只报计数不报百分比。
	s.add.progress("engine", done, 0)
}

func (s *engineSink) ScanProgress(ev scanner.Event) {
	s.next.ScanProgress(ev)
	total := "?"
	if ev.Total > 0 {
		total = strconv.Itoa(ev.Total)
	}
	s.emit("检测注入点 "+strconv.Itoa(ev.Done)+" / "+total, "")
	s.add.progress("engine", ev.Done, ev.Total)
}

func (s *engineSink) Finding(f *model.Finding, seq int) { s.next.Finding(f, seq) }

// 从引擎的日志行里认出"现在进入哪一块"。
var (
	reSession  = regexp.MustCompile(`登录凭据`)
	reBrowser  = regexp.MustCompile(`正在启动无头浏览器`)
	reCrawling = regexp.MustCompile(`正在抓取站点`)
	reProbe    = regexp.MustCompile(`正在侦察注入点|正在验证反射型|正在侦察参数试探`)
	reStored   = regexp.MustCompile(`正在检测存储型`)
	reCombo    = regexp.MustCompile(`正在检测多参数组合`)
	reDOMCount = regexp.MustCompile(`正在检测 DOM 型 XSS, 共 (\d+) 个页面`)
	reWaiting  = regexp.MustCompile(`正在查询被动情报源`)
)

// classify 把一行日志翻译成子阶段提示。
func (s *engineSink) classify(format string) {
	switch {
	case reSession.MatchString(format):
		s.emit("校验登录凭据", "")
	case reBrowser.MatchString(format):
		s.emit("启动无头浏览器", "首次启动要几秒; 起不来会自动降级, 不会卡住扫描")
	case reWaiting.MatchString(format):
		s.emit("查询历史归档", "这一步不碰目标, 数据来自公开归档")
	case reCrawling.MatchString(format):
		s.emit("抓取站点", "")
	case reProbe.MatchString(format):
		s.emit("检测注入点", "")
	case reStored.MatchString(format):
		s.emit("检测存储型", "")
	case reCombo.MatchString(format):
		s.emit("检测多参数组合", "")
	case reDOMCount.MatchString(format):
		cnt := "?"
		if m := reDOMCount.FindStringSubmatch(format); len(m) > 1 {
			cnt = m[1]
		}
		s.emit("DOM 检测 "+cnt+" 个页面",
			"大站点上这一步最慢: 它会逐个页面地用浏览器打开。"+
				"想快就调小「最多页面」或关掉浏览器渲染")
	}
}
