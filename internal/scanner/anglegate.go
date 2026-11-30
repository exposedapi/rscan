package scanner

import "strings"

// angleProbe 跟在污点后面一起送出去的无害字符。
//
// 只有三个字符, 不含任何标签名、事件处理器或协议前缀 —— 防护设备不会把它
// 当成攻击特征, 但足以回答唯一要紧的那个问题: 尖括号到底活不活得下来。
//
// 这和反射型那条线用的是同一套思路 (无害字符探测), 只是 DOM 这边一直漏了。
const angleProbe = "<x>"

// htmlSinks 是必须靠尖括号才能利用的接收点。
//
// 只有这些才受尖括号存活的约束。eval、setTimeout 这类收的是 JS 代码,
// 靠的是闭合引号; location.href 这类收的是地址, 靠的是伪协议 ——
// 拿尖括号去卡它们会把真漏洞误杀掉。
var htmlSinks = map[string]bool{
	"innerHTML": true, "outerHTML": true, "insertAdjacentHTML": true,
	"document.write": true, "document.writeln": true,
	"DOMParser.parseFromString": true, "Range.createContextualFragment": true,
	"iframe.srcdoc": true, "setAttribute:srcdoc": true, "setHTML": true,
	"shadowRoot.innerHTML": true,
	"jQuery.html":          true, "jQuery.append": true, "jQuery.prepend": true,
	"jQuery.before": true, "jQuery.after": true, "jQuery.replaceWith": true,
	"jQuery.wrap": true, "jQuery.parseHTML": true,
}

// angleSurvived 判断污点后面那个左尖括号有没有原样到达接收点。
//
// 判据是"紧跟在污点后面"而不是"取值里含有尖括号": 接收 innerHTML 的那段
// HTML 本身就满是尖括号, 只看有没有会永远为真。
//
// 这条判据针对的是一类实测过的误报: 应用把搜索词渲染进页面 (数据流确实成立),
// 但渲染前把标签整段剥掉了。实测 rossmann.de 送 rsA<rsB>rsC 进去,
// 八处落点出来全是 rsArsC —— 尖括号连同中间内容一起没了, 根本打不通。
func angleSurvived(sinkValue, taint string) bool {
	if taint == "" {
		return true // 没有污点可比对时不做判断, 交给后面的确认环节
	}
	i := strings.Index(sinkValue, taint)
	if i < 0 {
		return true
	}
	// 要认出"这是我们送进去的那个尖括号", 所以连同后面那个标记一起比对。
	// 只看紧跟的第一个字符是不是尖括号是不够的 —— 页面自己的标签也可能
	// 正好跟在后面 (比如 <b>污点</b> 里紧跟的就是 </b>), 那样会把被剥干净的
	// 情况误判成存活。单测里有这一条。
	//
	// 只比到左尖括号加标记为止, 不要求闭合的右尖括号: 有些应用只吃右尖括号,
	// 那种情况下左边这半截仍然可能有利用价值。
	return strings.HasPrefix(sinkValue[i+len(taint):], angleProbe[:2])
}

// needsAngle 判断这个接收点是不是非尖括号不可。
func needsAngle(sink string) bool { return htmlSinks[sink] }
