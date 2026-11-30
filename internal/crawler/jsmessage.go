package crawler

import (
	"regexp"
	"sort"
	"strings"
)

// MessageHandler 是脚本里一个 message 事件处理器的概况。
//
// 挖它是为了回答一个字符探针和污点追踪都答不上来的问题: 这个页面有没有
// 跨窗口通信的入口, 以及那个入口检不检查来源。
//
// 检查来源的处理器, 外站发不进去, 再危险也打不通 —— 实测 bns.example.com 的
// milo.js 里就是 eval("eData=" + e.data), 但前面有一道 *.example.com 白名单。
// 不检查来源的, 任何网页都能往里投数据, 那才是真入口。
type MessageHandler struct {
	// ChecksOrigin 表示处理器体内引用了事件的 origin。
	//
	// 只看"有没有引用", 不判断判得对不对: 静态看代码没法确定一个
	// indexOf("example.com") 到底拦不拦得住。引用了就交给跨源探针去实测,
	// 没引用则基本可以断定谁都能发进去。
	ChecksOrigin bool
	// Sinks 是处理器体内出现的危险接收点。
	Sinks []string
	// Fields 是处理器读取的 e.data 字段名。
	//
	// 真实处理器常常要求特定的消息结构 (data.action == "done" 这类),
	// 通用探针发一个字符串过去根本进不了那条分支, 数据流就测不出来。
	// 知道它读哪些字段, 才谈得上构造出能被接住的消息。
	Fields []string
	// Guards 是进入处理器主体所需的字段取值, 键是字段名。
	//
	// 挖它是因为光有字段名还不够。真实处理器普遍写成
	// if (e.data.action !== "save") return; —— 通用探针发个字符串过去,
	// 连那条分支都进不了, 后面的数据流自然一点都测不出来。
	// 知道要求 action 等于 "save", 才谈得上构造一条能被接住的消息。
	Guards map[string]string
	// Snippet 是处理器开头的一小段原文, 供人核对。
	Snippet string
}

// Risky 判断这个处理器值不值得单独提出来。
//
// 判据是"不检查来源, 而且体内有危险接收点"。两条缺一不可:
// 检查了来源的打不通, 没有接收点的打通了也没用。
func (h MessageHandler) Risky() bool {
	return !h.ChecksOrigin && len(h.Sinks) > 0
}

// messageEntry 匹配装处理器的几种写法。
var messageEntry = regexp.MustCompile(
	`(?i)(addEventListener\s*\(\s*["']message["']|\bonmessage\s*=|attachEvent\s*\(\s*["']onmessage["'])`)

// originRef 匹配对事件来源的引用。
//
// 写法很多 (e.origin、event.origin、evt.origin、解构出来的 origin),
// 所以只认 origin 这个词本身, 宁可把"检查了"判宽一点 ——
// 判宽的后果是少报一条线索, 判窄的后果是把一堆打不通的入口报成机会。
var originRef = regexp.MustCompile(`(?i)\borigin\b`)

// dataField 匹配处理器读取的 e.data 字段。
var dataField = regexp.MustCompile(`(?i)\b(?:e|ev|evt|event|msg|message)\.data\s*(?:\.\s*([A-Za-z_$][\w$]*)|\[\s*["']([^"']{1,40})["']\s*\])`)

// guardPattern 匹配"字段和字符串字面量比较"的两种写法。
//
// 正反都要认: e.data.action === "save" 和 "save" == e.data.action
// 在压缩代码里都很常见, 后者尤其多 (所谓 Yoda 写法)。
var guardPattern = regexp.MustCompile(
	`(?:([A-Za-z_$][\w$]*)\s*[!=]==?\s*["']([^"']{1,40})["']|["']([^"']{1,40})["']\s*[!=]==?\s*(?:[A-Za-z_$][\w$]*\.)*([A-Za-z_$][\w$]*))`)

// msgSinks 是 message 处理器里值得警惕的接收点。
var msgSinks = []string{
	"eval(", "Function(", "setTimeout(", "setInterval(",
	"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
	"srcdoc", "location.href", "location.replace", "location.assign",
	"execScript(",
}

// handlerBodyLimit 是从入口往后看多少字符。
//
// 不做完整的花括号配平: 压缩脚本里一个处理器可以嵌很多层, 配平容易被
// 字符串和正则里的花括号带偏, 反而不如截一段固定长度稳。
// 两千字符足够覆盖绝大多数处理器的主体。
const handlerBodyLimit = 2000

// MineMessageHandlers 从一段 JS 里挖出 message 事件处理器。
func MineMessageHandlers(js string) []MessageHandler {
	locs := messageEntry.FindAllStringIndex(js, 40)
	if len(locs) == 0 {
		return nil
	}
	var out []MessageHandler
	for _, loc := range locs {
		end := loc[1] + handlerBodyLimit
		if end > len(js) {
			end = len(js)
		}
		body := js[loc[1]:end]

		var sinks []string
		for _, s := range msgSinks {
			if strings.Contains(body, s) {
				sinks = append(sinks, strings.TrimSuffix(s, "("))
			}
		}

		seen := map[string]bool{}
		var fields []string
		for _, m := range dataField.FindAllStringSubmatch(body, 20) {
			name := m[1]
			if name == "" {
				name = m[2]
			}
			if name == "" || seen[name] {
				continue
			}
			seen[name] = true
			fields = append(fields, name)
		}
		sort.Strings(fields)

		// 把"字段必须等于什么"也读出来。
		//
		// 只认已经确认是消息字段的那些名字 —— 处理器体内随便一个
		// 局部变量和字符串比较, 和消息结构没关系, 收进来只会让
		// 构造出的消息多带一堆无关的键。
		guards := map[string]string{}
		for _, m := range guardPattern.FindAllStringSubmatch(body, 30) {
			name, val := m[1], m[2]
			if name == "" {
				name, val = m[4], m[3]
			}
			if name == "" || val == "" || !seen[name] {
				continue
			}
			if _, dup := guards[name]; !dup {
				guards[name] = val
			}
		}

		snip := strings.TrimSpace(body)
		if len(snip) > 160 {
			snip = snip[:160]
		}
		out = append(out, MessageHandler{
			ChecksOrigin: originRef.MatchString(body),
			Sinks:        sinks,
			Fields:       fields,
			Guards:       guards,
			Snippet:      strings.Join(strings.Fields(snip), " "),
		})
	}
	return out
}

// dedupeHandlers 按"来源检查 + 接收点 + 字段"归并。
//
// 同一份脚本会被多个页面引用, 不归并的话报告里会出现几十条一模一样的线索。
func dedupeHandlers(in []MessageHandler) []MessageHandler {
	seen := map[string]bool{}
	out := make([]MessageHandler, 0, len(in))
	for _, h := range in {
		key := strings.Join(h.Sinks, ",") + "|" + strings.Join(h.Fields, ",")
		if h.ChecksOrigin {
			key = "checked|" + key
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, h)
	}
	return out
}
