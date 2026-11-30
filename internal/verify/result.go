package verify

import "github.com/r1s1226/rscan/internal/block"

// VisitResult 是一次页面访问的完整结果。
type VisitResult struct {
	Hits    []Hit
	Title   string
	BodyLen int
	URL     string
	// Blocked 表示这个页面看起来是防护设备返回的拦截页, 而不是目标应用本身。
	Blocked bool
	// Framework 是页面使用的前端模板框架, 为空表示没有检测到。
	Framework string
	// Polluted 表示页面的 Object.prototype 上出现了我们的标记,
	// 也就是原型链污染成立。
	Polluted bool
	// PollutedBy 是实际写入 Object.prototype 的脚本地址, 取不到时为空。
	PollutedBy string
	// Libs 是页面加载的前端库及其版本。
	//
	// 版本是判断"有没有已知可利用构造"的前提: 同一个 jQuery,
	// 3.2.1 和 3.5.0 的可利用性完全不同。
	Libs []LibVersion
	// TemplateEval 表示页面里出现了模板表达式被求值的结果,
	// 也就是客户端模板注入成立的证据。
	TemplateEval bool
}

// Sinks 返回污点到达的 sink 事件。
func (r VisitResult) Sinks() []Hit { return Sinks(r.Hits) }

// LooksBlocked 判断一次响应是否来自防护设备而非目标应用。
func LooksBlocked(title, body string, bodyLen int) bool {
	return block.Looks(title, body, bodyLen)
}
