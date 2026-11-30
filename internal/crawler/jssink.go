package crawler

import (
	"regexp"
	"strings"
)

// 从已经下载回来的脚本里挖危险数据流。
//
// 这一块补的是一个结构性的洞: 脚本挖掘原本只挖"更多地址"——参数名、路径、
// 端点、前端路由、惰性分包——把几百个脚本读完, 却对代码里明晃晃的
// 危险接收点视而不见。字节已经在手里了, 不用多发一个请求。
//
// 洞有多大是实测出来的。2026-09-27 手工挖 post.ch 的原型链污染时,
// 从原语走到真正的代码执行, 靠的全是读扫描器**已经下载过**的脚本:
//
//	underscore 的  new Function(settings.variable || 'obj', ...)
//	商城的         $where.empty().html(what)
//	框架的         $('#' + url.fparam('flyout')).html()
//
// 三处都在下载回来的 JS 里躺着, 而扫描器只从那些文件里抽了地址。
//
// 这里只挖一类, 但是最值钱的一类: **读了一个从没被赋值的可选参数,
// 而这个值又流向危险接收点**。这正是原型链污染从"原语"变成"任意代码执行"
// 的那一环 —— 库本身没有漏洞, 是"读了一个没有默认值的键"在原型被污染之后
// 变成了入口。
//
// 为什么只挖这一类: 别的模式噪声太大。任何一个打包产物里都有成千上万个
// .html() 调用, 全报出来比不报还糟。而"从没被赋值的键"是个很强的过滤器 ——
// 正常代码读自己设过的选项, 读一个哪儿都没设过的键本身就不寻常。

// gadgetSinks 是值得追的接收点。
//
// 前两个是代码执行, 后面几个是 HTML 注入。都要求参数是"读某个对象的属性",
// 字面量和局部变量不算 —— 那些不受原型链影响。
//
// Need 是这条规则必需的那个字面量。整段脚本里连这个词都没有,
// 正则就绝不可能命中, 不必让 NFA 走完几兆字节。这是一道只会否定、
// 不会肯定的检查, 判据一个字都没改。
var gadgetSinks = []struct {
	Name string
	Need string
	Re   *regexp.Regexp
}{
	{"new Function", "Function", regexp.MustCompile(`new\s+Function\s*\(\s*([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|\[\s*["'][^"']{1,40}["']\s*\])+)`)},
	{"eval", "eval", regexp.MustCompile(`\beval\s*\(\s*([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|\[\s*["'][^"']{1,40}["']\s*\])+)`)},
	{"setTimeout", "setTimeout", regexp.MustCompile(`\bsetTimeout\s*\(\s*([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|\[\s*["'][^"']{1,40}["']\s*\])+)\s*,`)},
	{"innerHTML", "innerHTML", regexp.MustCompile(`\.innerHTML\s*=\s*([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|\[\s*["'][^"']{1,40}["']\s*\])+)`)},
	{"jQuery.html", ".html", regexp.MustCompile(`\.html\s*\(\s*([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|\[\s*["'][^"']{1,40}["']\s*\])+)\s*\)`)},
	{"document.write", "document.write", regexp.MustCompile(`document\.write(?:ln)?\s*\(\s*([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|\[\s*["'][^"']{1,40}["']\s*\])+)`)},
	{"insertAdjacentHTML", "insertAdjacentHTML", regexp.MustCompile(`\.insertAdjacentHTML\s*\([^,]{1,30},\s*([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|\[\s*["'][^"']{1,40}["']\s*\])+)`)},
}

// tailKeyRe 从 a.b.c 或 a["b"] 里取出最后一段键名。
var tailKeyRe = regexp.MustCompile(`(?:\.([A-Za-z_$][\w$]*)|\[\s*["']([^"']{1,40})["']\s*\])\s*$`)

// builtinProps 是不值得报的属性名。
//
// 这些要么是宿主环境自带的 (原型污染盖不住), 要么是任何代码里都遍地都是的。
// 不排掉的话, 每个打包产物都会吐出几百条噪声, 而噪声会把真的那条埋掉 ——
// 这比不报还糟。
var builtinProps = map[string]bool{
	"length": true, "value": true, "name": true, "type": true, "id": true,
	"src": true, "href": true, "text": true, "html": true, "data": true,
	"style": true, "class": true, "className": true, "title": true,
	"innerHTML": true, "outerHTML": true, "textContent": true,
	"nodeType": true, "nodeName": true, "parentNode": true, "childNodes": true,
	"prototype": true, "constructor": true, "__proto__": true,
	"result": true, "response": true, "responseText": true, "status": true,
	"message": true, "target": true, "currentTarget": true, "detail": true,
	"prop": true, "props": true, "state": true, "ref": true, "key": true,
	"url": true, "path": true, "body": true, "head": true, "content": true,
}

// nonPollutableBases 是"读它的属性不受原型链污染影响"的宿主对象。
//
// 这些对象的属性要么是引擎自带的 (arguments.callee、this.constructor),
// 要么是宿主环境提供的 (window、document、location)。原型污染盖不住它们,
// 报出来只是噪声 —— 实测 post.ch 的 main.js 上, 不排掉的话
// setTimeout(arguments.callee, 10) 会被误判成 gadget。
var nonPollutableBases = map[string]bool{
	"arguments": true, "this": true, "window": true, "document": true,
	"location": true, "navigator": true, "console": true, "Math": true,
	"JSON": true, "Object": true, "Array": true, "String": true,
	"self": true, "top": true, "parent": true, "globalThis": true,
}

// baseOf 取出读取表达式的根对象名, 例如 settings.variable -> settings。
func baseOf(expr string) string {
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		if c == '.' || c == '[' {
			return expr[:i]
		}
	}
	return expr
}

// GadgetRead 是一处"读了从没被赋值的属性, 而它流向危险接收点"的位置。
type GadgetRead struct {
	// Sink 是接收点名字, 例如 new Function。
	Sink string
	// Expr 是读取表达式原文, 例如 settings.variable。
	Expr string
	// Key 是被读的那个属性名, 例如 variable。原型链污染要污染的就是它。
	Key string
	// Snippet 是出现位置的上下文, 报告里要给人看。
	Snippet string
}

// assignedKeys 收集脚本里所有"被赋过值"的属性名。
//
// 三种写法都算: 对象字面量的 key:、点号赋值 .key =、方括号赋值 ["key"] =。
// 宁可多收也不要少收 —— 少收会把正常代码误报成 gadget,
// 而误报在这个项目里是要命的。
func assignedKeys(js string) map[string]bool {
	out := map[string]bool{}
	for _, re := range []*regexp.Regexp{
		regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*:`),                  // {key: value}
		regexp.MustCompile(`\.([A-Za-z_$][\w$]*)\s*=[^=]`),            // obj.key = v
		regexp.MustCompile(`\[\s*["']([^"']{1,40})["']\s*\]\s*=[^=]`), // obj["key"] = v
		regexp.MustCompile(`["']([^"']{1,40})["']\s*:`),               // {"key": value}
		regexp.MustCompile(`\bvar\s+([A-Za-z_$][\w$]*)`),              // var key
		regexp.MustCompile(`\bfunction\s+([A-Za-z_$][\w$]*)`),         // function key
	} {
		for _, m := range re.FindAllStringSubmatch(js, -1) {
			if m[1] != "" {
				out[m[1]] = true
			}
		}
	}
	return out
}

// maxGadgetReadsPerScript 限制单个脚本最多报几条。
//
// 八条。这一类命中本来就应该很稀少 —— 一个脚本吐出几十条, 说明判据出问题了,
// 这时候截断比放任更好: 噪声会把真的那条埋掉。
const maxGadgetReadsPerScript = 8

// MineGadgetReads 挖出"读了从没被赋值的属性, 而它流向危险接收点"的位置。
//
// 判据两条, 缺一不可:
//
//	一, 值流向危险接收点 (代码执行或 HTML 注入);
//	二, 这个属性名在整个脚本里从没被赋过值。
//
// 第二条是关键的降噪器。正常代码读的是自己设过的选项; 读一个哪儿都没设过的键,
// 意味着"没设就是 undefined, 走默认分支"—— 而原型被污染之后,
// 那个位置读到的就是攻击者的值。
//
// 实测 underscore 1.4.4: 命中 new Function(settings.variable...),
// 而 variable 这个键在整个 underscore 里确实一次都没被赋值 —— 正是
// 2026-09-27 在 post.ch 上从污染原语走到任意代码执行的那一环。
func MineGadgetReads(js string) []GadgetRead {
	if len(js) == 0 {
		return nil
	}

	// assignedKeys 要在整段脚本上跑六条正则, 是这里最贵的一笔。
	//
	// 原先它无条件先跑, 哪怕这个脚本里一个危险接收点都没有 —— 而绝大多数
	// 脚本正是这种。实测真实语料: 整个挖掘 218 ms/MB, 是所有挖掘里最贵的一项。
	//
	// 改成用到才算。结果一个字都不会变: assigned 只用来过滤命中,
	// 没有命中就没有东西要过滤。
	var assigned map[string]bool
	assignedFor := func() map[string]bool {
		if assigned == nil {
			assigned = assignedKeys(js)
		}
		return assigned
	}

	seen := map[string]bool{}
	var out []GadgetRead
	for _, s := range gadgetSinks {
		// 连必需的那个词都没有, 正则不可能命中
		if !strings.Contains(js, s.Need) {
			continue
		}
		for _, m := range s.Re.FindAllStringSubmatchIndex(js, -1) {
			if len(out) >= maxGadgetReadsPerScript {
				return out
			}
			expr := js[m[2]:m[3]]
			km := tailKeyRe.FindStringSubmatch(expr)
			if km == nil {
				continue
			}
			key := km[1]
			if key == "" {
				key = km[2]
			}
			if key == "" || builtinProps[key] {
				continue
			}
			if assignedFor()[key] {
				continue
			}
			if nonPollutableBases[baseOf(expr)] {
				continue // 宿主对象的属性污染不了
			}
			sig := s.Name + "|" + expr
			if seen[sig] {
				continue
			}
			seen[sig] = true
			out = append(out, GadgetRead{
				Sink:    s.Name,
				Expr:    expr,
				Key:     key,
				Snippet: snippetAround(js, m[0], m[1]),
			})
		}
	}
	return out
}

// snippetAround 取出命中位置前后的一小段原文。
func snippetAround(js string, from, to int) string {
	lo := from - 60
	if lo < 0 {
		lo = 0
	}
	hi := to + 60
	if hi > len(js) {
		hi = len(js)
	}
	s := strings.Join(strings.Fields(js[lo:hi]), " ")
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// dedupeGadgetReads 按 接收点+读取表达式 归并。
//
// 一份打包产物会被几十个页面引用, 不归并的话同一处会报几十遍。
func dedupeGadgetReads(in []GadgetRead) []GadgetRead {
	seen := map[string]bool{}
	out := make([]GadgetRead, 0, len(in))
	for _, g := range in {
		k := g.Sink + "|" + g.Expr
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, g)
	}
	return out
}
