package deepdom

import (
	"regexp"
	"sort"
	"strings"
)

// Source 是一处浏览器端输入源。
type Source struct {
	// Name 是源的短名, 报告里显示用。
	Name string
	// Re 匹配"读取了这个源"的写法。
	Re *regexp.Regexp
	// Sink 是它天然落入的接收点类别 (html/js/url)。
	Kind string
}

// Sink 是一处危险接收点。
type Sink struct {
	// Name 是接收点短名, 与运行时钩子里记的名字保持一致。
	Name string
	// Re 匹配"把某个值交给这个接收点"的写法, 第 1 个捕获组是那个值。
	Re *regexp.Regexp
	// Kind 决定这一条能不能直接执行:
	//   html —— 接收 HTML 片段, 需要能闭合标签的载荷
	//   js   —— 接收代码, 任何 JS 都能执行
	//   url  —— 接收 URL, 只有 javascript: 伪协议且占满整个 URL 才执行
	Kind string
}

// 输入源。顺序即报告里的优先级顺序。
var sources = []Source{
	{"location.hash", regexp.MustCompile(`(?i)\b(?:location|document\.location|window\.location|self\.location|top\.location)\s*\.\s*hash\b`), "html"},
	{"location.search", regexp.MustCompile(`(?i)\b(?:location|document\.location|window\.location)\s*\.\s*search\b`), "html"},
	{"location.href", regexp.MustCompile(`(?i)\b(?:location|document\.location|window\.location)\s*\.\s*href\b`), "html"},
	{"location.pathname", regexp.MustCompile(`(?i)\b(?:location|document\.location|window\.location)\s*\.\s*pathname\b`), "html"},
	{"URLSearchParams", regexp.MustCompile(`(?i)new\s+URLSearchParams\s*\(|\.searchParams\b`), "html"},
	{"document.URL", regexp.MustCompile(`(?i)\bdocument\s*\.\s*(?:URL|documentURI|baseURI)\b`), "html"},
	{"document.referrer", regexp.MustCompile(`(?i)\bdocument\s*\.\s*referrer\b`), "html"},
	{"window.name", regexp.MustCompile(`(?i)\bwindow\s*\.\s*name\b`), "js"},
	{"postMessage", regexp.MustCompile(`(?i)\b(?:onmessage\s*=|\baddEventListener\s*\(\s*["']message["']|\.on\s*\(\s*["']message["'])`), "html"},
	{"localStorage", regexp.MustCompile(`(?i)\blocalStorage\s*\.\s*(?:getItem|key|\[)`), "html"},
	{"sessionStorage", regexp.MustCompile(`(?i)\bsessionStorage\s*\.\s*(?:getItem|key|\[)`), "html"},
	{"document.cookie", regexp.MustCompile(`(?i)\bdocument\s*\.\s*cookie\b`), "html"},
	{"history.state", regexp.MustCompile(`(?i)\bhistory\s*\.\s*state\b`), "html"},
	{"jQuery.parseHTML", regexp.MustCompile(`(?i)\$\.parseHTML|\bjQuery\s*\.\s*parseHTML`), "html"},
}

// 危险接收点。
var sinks = []Sink{
	// ---- HTML 片段 ----
	{"innerHTML", regexp.MustCompile(`\.\s*innerHTML\s*=`), "html"},
	{"outerHTML", regexp.MustCompile(`\.\s*outerHTML\s*=`), "html"},
	{"insertAdjacentHTML", regexp.MustCompile(`\.\s*insertAdjacentHTML\s*\(\s*[^,]{1,40},`), "html"},
	{"document.write", regexp.MustCompile(`\bdocument\s*\.\s*write(?:ln)?\s*\(`), "html"},
	{"createContextualFragment", regexp.MustCompile(`\.\s*createContextualFragment\s*\(`), "html"},
	{"parseFromString", regexp.MustCompile(`\.\s*parseFromString\s*\(`), "html"},
	{"srcdoc", regexp.MustCompile(`\.\s*srcdoc\s*=`), "html"},
	{"setAttribute", regexp.MustCompile(`\.\s*setAttribute\s*\(\s*["'](on\w+|href|src|srcdoc|action|formaction|data|xlink:href|style|background|poster)["']\s*,`), "html"},
	{"script.text", regexp.MustCompile(`\.\s*text(?:Content)?\s*=`), "html"},
	{"cssText", regexp.MustCompile(`\.\s*cssText\s*=`), "html"},
	{"jQuery.html", regexp.MustCompile(`\.\s*(?:html|append|prepend|before|after|replaceWith|wrap|appendTo|prependTo)\s*\(`), "html"},
	{"jQuery.load", regexp.MustCompile(`\.\s*load\s*\(`), "html"},
	{"v-html", regexp.MustCompile(`\bv-html\s*=|innerHTML\s*:\s*`), "html"},

	// ---- 代码执行 ----
	{"eval", regexp.MustCompile(`\beval\s*\(`), "js"},
	{"Function", regexp.MustCompile(`new\s+Function\s*\(`), "js"},
	{"setTimeout", regexp.MustCompile(`\bset(?:Timeout|Interval)\s*\(\s*["'` + "`" + `]`), "js"},
	{"globalEval", regexp.MustCompile(`\.\s*globalEval\s*\(`), "js"},

	// ---- URL 类 (只有 javascript: 占满整个取值才执行) ----
	{"location.href", regexp.MustCompile(`\b(?:location|document\.location|window\.location)\s*\.\s*href\s*=`), "url"},
	{"location.assign", regexp.MustCompile(`\blocation\s*\.\s*(?:assign|replace)\s*\(`), "url"},
	{"window.open", regexp.MustCompile(`\bwindow\s*\.\s*open\s*\(`), "url"},
	{"a.href", regexp.MustCompile(`\.\s*href\s*=`), "url"},
	{"script.src", regexp.MustCompile(`\.\s*src\s*=`), "url"},
	{"iframe.src", regexp.MustCompile(`\.\s*src\s*=`), "url"},
	{"form.action", regexp.MustCompile(`\.\s*action\s*=`), "url"},
	{"jQuery.get", regexp.MustCompile(`\$\.\s*(?:get|post|ajax)\s*\(`), "url"},
}

// Finding 是一条静态数据流线索。
type Finding struct {
	// Page 是这条线索所在的页面。
	Page string
	// ScriptURL 是这段代码所在的脚本文件, 内联脚本为空。
	ScriptURL string
	// Source 是输入源的名字。
	Source string
	// Sink 是接收点的名字。
	Sink string
	// Kind 是 sink 的类别: html / js / url。
	Kind string
	// Direct 为真表示源的值直接落进 sink, 中间没有变量中转。
	Direct bool
	// Hops 是中间经过的变量个数 (0 表示直接落)。
	Hops int
	// Snippet 是取证片段。
	Snippet string
	// Offset 是片段在脚本里的字节偏移, 便于人工定位。
	Offset int
}

// Key 是去重键: 同一页面上的同一条源到 sink 只报一次。
func (f Finding) Key() string {
	return f.Page + "|" + f.Source + "|" + f.Sink
}

// Severity 给这条线索定级。
//
// 判据只有一条: 这个 sink 收到污点之后, **能不能直接执行**。
// html 类需要能闭合标签的载荷, js 类任何代码都执行, url 类要伪协议占满整个取值。
// 三者都是 high; 剩下的 (ajax 地址之类) 只能算 medium —— 数据流是真的,
// 但要打通还得有二次跳转。
func (f Finding) Severity() string {
	if f.Kind == "html" || f.Kind == "js" || f.Kind == "url" {
		return "high"
	}
	return "medium"
}

// StaticResult 是一次静态分析的产出。
type StaticResult struct {
	Findings []Finding
	// ScriptsScanned 是被读过的脚本数。
	ScriptsScanned int
	// Bytes 是被读过的脚本总字节数。
	Bytes int
}

// 单条数据流最多往前看多少个字符。压缩产物是一整行, 不限窗口会把
// 相隔几十万字符的源和 sink 凑成一条"发现"。
const flowWindow = 400

// 变量链表的最大长度。只跟两步: x = a; y = x; sink(y)。
// 再往下跟, 命中率掉得很快, 而误报涨得很快。
const maxTaintHops = 3

// Analyze 对一批脚本做静态数据流分析。
//
// 判据刻意做得很直接: 找出每个 sink 的位置, 在它前面 flowWindow 个字符里
// 找源; 找不到就再看这段窗口里有没有"来源于源的变量", 最多跟 maxTaintHops 步。
// 这不是完整的污点分析, 但它抓到的是同一类东西 —— 而误报的代价已经被
// 定级和浏览器验证两层压住了 (静态线索一律标 probable 或有嫌疑, 只有
// 浏览器里真的执行过才算 confirmed)。
func Analyze(page, scriptURL, code string) []Finding {
	if code == "" || len(code) > 12<<20 {
		return nil
	}
	var out []Finding
	seen := map[string]bool{}

	// 先找出全部源的位置, 供后面的窗口查询用。
	type srcHit struct {
		off  int
		name string
		kind string
	}
	var hits []srcHit
	for _, s := range sources {
		for _, m := range s.Re.FindAllStringIndex(code, 200) {
			hits = append(hits, srcHit{off: m[0], name: s.Name, kind: s.Kind})
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].off < hits[j].off })

	for _, sk := range sinks {
		for _, m := range sk.Re.FindAllStringSubmatchIndex(code, 400) {
			off := m[0]
			// 取证片段: 前面 60 字符 + 匹配本身 + 后面 90 字符。
			from := off - 60
			if from < 0 {
				from = 0
			}
			to := off + 90
			if to > len(code) {
				to = len(code)
			}
			// 判定区间必须同时覆盖"接收点之前"和"接收点本身"。
			//
			// 只往前看是不够的: 真实写法里源就在接收点的参数上 ——
			// el.setAttribute("onerror", location.hash)、s.text = location.hash。
			// 只看前缀的话这些一行式赋值全部漏掉, 而它们恰恰是最常见的形态。
			winStart := off - flowWindow
			if winStart < 0 {
				winStart = 0
			}
			winEnd := m[1] + flowWindow
			if winEnd > len(code) {
				winEnd = len(code)
			}
			// 判定区间的两端; 下面按每个源的实际位置逐一核对。

			// 1. 判定区间里直接有源。
			//
			// 逐一核对每个源而不是只取最后一个: 区间里可能同时有
			// 接收点自己写的属性和真正的数据源, 取最后一个可能会
			// 把 setAttribute("onclick", x) 里的 onclick 当成源。
			best := srcHit{}
			found := false
			for i := len(hits) - 1; i >= 0; i-- {
				h := hits[i]
				if h.off < winStart || h.off >= winEnd {
					continue
				}
				// 落在接收点代码块内部的源不算: 那是属性名或参数名。
				// 例: location.href = x 里, 等号左边的 location.href 是接收点,
				// 不能因为它自己就叫 location.href 就报一条数据流。
				if h.off >= off && h.off < m[1] {
					continue
				}
				best = h
				found = true
				// 从后往前找, 第一个命中的就是离接收点最近的那个源。
				break
			}
			if !found {
				// 2. 区间里有没有来源于源的变量, 再跟到接收点。
				//    变量链只在接收点之前的部分里找 —— 赋值一定发生在使用之前。
				head := code[winStart:off]
				if name, ok := taintVariable(head); ok {
					best = srcHit{off: off, name: name, kind: sk.Kind}
				} else {
					continue
				}
			}
			f := Finding{
				Page:      page,
				ScriptURL: scriptURL,
				Source:    best.name,
				Sink:      sk.Name,
				Kind:      sk.Kind,
				Direct:    true,
				Snippet:   strings.TrimSpace(code[from:to]),
			}
			if k := f.Key(); !seen[k] {
				seen[k] = true
				out = append(out, f)
			}
			_ = m
		}
	}
	return out
}

// assignRe 匹配 "变量 = <表达式>", 取出变量名和表达式。
var assignRe = regexp.MustCompile(`(?:^|[;{}\n])\s*(?:var|let|const)?\s*([A-Za-z_$][\w$]{0,40})\s*=\s*([^;\n{}]{1,300})`)

// taintVariable 在窗口里找"被源污染的变量", 返回源的名字。
//
// 跟法是逐层展开: 先找出所有直接来自源的变量, 再把"由已污染变量派生"的
// 变量也算进来, 最多 maxTaintHops 步。
func taintVariable(window string) (string, bool) {
	assigns := assignRe.FindAllStringSubmatch(window, 120)
	if len(assigns) == 0 {
		return "", false
	}
	// tainted: 变量名 -> 源头名字
	tainted := map[string]string{}
	for hop := 0; hop < maxTaintHops; hop++ {
		changed := false
		for _, m := range assigns {
			name, expr := m[1], m[2]
			if _, ok := tainted[name]; ok {
				continue
			}
			if src := sourceInExpr(expr); src != "" {
				tainted[name] = src
				changed = true
				continue
			}
			for v, src := range tainted {
				if containsIdent(expr, v) {
					tainted[name] = src
					changed = true
					break
				}
			}
		}
		if !changed {
			break
		}
	}
	// sink 那一段里出现了哪个被污染的变量 (取最后赋值的那个, 离 sink 最近)。
	best, bestOff := "", -1
	for v, src := range tainted {
		if i := strings.LastIndex(window, v); i > bestOff && containsIdent(window[i:], v) {
			best, bestOff = src, i
		}
	}
	if best == "" {
		return "", false
	}
	return best, true
}

// sourceInExpr 判断一个表达式里有没有读输入源。
func sourceInExpr(expr string) string {
	for _, s := range sources {
		if s.Re.MatchString(expr) {
			return s.Name
		}
	}
	return ""
}

// containsIdent 判断一段文本里有没有把这个标识符当作一个独立的词用。
// 直接 strings.Contains 会把 x 匹配到 max、prefix 这类名字里。
func containsIdent(s, ident string) bool {
	idx := 0
	for {
		i := strings.Index(s[idx:], ident)
		if i < 0 {
			return false
		}
		i += idx
		before := byte(' ')
		if i > 0 {
			before = s[i-1]
		}
		after := byte(' ')
		if i+len(ident) < len(s) {
			after = s[i+len(ident)]
		}
		if !identByte(before) && !identByte(after) {
			return true
		}
		idx = i + len(ident)
		if idx >= len(s) {
			return false
		}
	}
}

func identByte(c byte) bool {
	return c == '_' || c == '$' ||
		c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}
