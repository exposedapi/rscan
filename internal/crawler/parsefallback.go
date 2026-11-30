package crawler

import (
	"bytes"
	"strings"

	"golang.org/x/net/html"
)

// 这个文件收的是"解析器罢工时的后备":页面字节明明下载回来了, 却一条链接都读不出来。
//
// golang.org/x/net/html 的 Parse 在"同时打开的元素超过 512 层"时直接报错放弃整页
// ("html: open stack of elements exceeds 512 nodes"), Extract 原来对这个错误的处理是返回空结果 ——
// 整页的链接、表单、脚本全部静默归零, 报告里看不出任何异常, 读起来就是"这页没东西"。
// 论坛的帖子列表、老 CMS 的循环模板里漏掉一个 </div> / </font> / </center> 就能触发
// (实测 600 个没闭合的 div、700 个没闭合的 font、700 层 li>ul 嵌套都会)。
//
// 后备只在 Parse 报错时才走, 能正常解析的页面一个字节的行为都不变。

const (
	// maxFallbackDepth 是后备树的嵌套深度上限。超过它的元素不再往下嵌, 当作叶子挂在上限那一层 ——
	// 属性、文字一个都不丢, 只是不再有层级。取 400: 比 x/net/html 的 512 低, 留出余量,
	// 而且后面所有递归 (walk / textOf / findBase / newFormOwn) 的栈深也因此有了硬上限。
	maxFallbackDepth = 400

	// fallbackDepthReserve 是留给"必须带着子节点"的元素的额外层数: 表单和它的下拉框 / 文本域 / 按钮,
	// 以及脚本 / 样式 / 标题这类原始文本元素 (文字是它们的子节点, 不带着就读不到内联脚本, 也读不到 select 的选项)。
	// 它们超过 maxFallbackDepth 之后最多再多嵌这么多层, 所以总深度仍有硬上限 (400+32)。
	fallbackDepthReserve = 32

	// maxFallbackNodes 是后备树的节点总数上限, 用来封顶内存。
	// 8 MB 的页面 (httpx 的体积上限) 里最坏有上百万个标签: 实测 100 万层 div 的 10.7 MB 页面,
	// 不设上限要 132 MB 瞬时内存。30 万个节点放得下真实的巨型列表页, 超出的字节直接忽略 (见 FallbackTruncated)。
	maxFallbackNodes = 300000
)

// voidElems 是没有结束标签的元素, 开始标签之后不入栈。
var voidElems = map[string]bool{
	"area": true, "base": true, "br": true, "col": true, "embed": true, "hr": true, "img": true,
	"input": true, "keygen": true, "link": true, "meta": true, "param": true, "source": true,
	"track": true, "wbr": true,
}

// textContainerElems 是内容被词法分析器当原始文本交出来的元素: 文字紧跟在开始标签后面, 要挂在它们自己下面。
var textContainerElems = map[string]bool{
	"script": true, "style": true, "textarea": true, "title": true, "noscript": true,
	"noframes": true, "noembed": true, "iframe": true, "xmp": true, "plaintext": true,
}

// formPartElems 是表单及其"带内容的控件": 它们的子节点 (控件、选项、按钮文字) 决定表单读出什么。
var formPartElems = map[string]bool{
	"form": true, "select": true, "optgroup": true, "option": true, "textarea": true, "button": true,
}

// fallbackResult 是后备解析的附带信息。
type fallbackResult struct {
	truncated bool // 节点数到了 maxFallbackNodes, 后面的字节被忽略
}

// parseBounded 用词法分析器自己搭一棵深度和节点数都有上限的树。只在 html.Parse 报错时用。
//
// 和标准解析器不一样的地方 (都是为了不再触发深度上限):
//   - 不补 html/head/body, 所有顶层元素直接挂在文档节点下;
//   - 不做 "隐含结束标签" (<p> 遇到 <p> 自动闭合) 之类的纠错, 只处理 <option> (不然一个没闭合的
//     选项列表能一层层嵌下去) 和嵌套的 <form> (按规范直接忽略, 和标准解析器一致);
//   - 孤立的结束标签忽略; 结束标签往上找最近的同名元素, 找到就把中间没闭合的一并弹出;
//   - 自闭合写法 (<div/>) 当叶子, 不入栈 (标准解析器会当开始标签, 这里宁可少嵌一层)。
func parseBounded(body []byte) (*html.Node, fallbackResult) {
	var res fallbackResult
	z := html.NewTokenizer(bytes.NewReader(body))
	doc := &html.Node{Type: html.DocumentNode}
	stack := []*html.Node{doc}
	formAt := 0 // 当前打开的 <form> 在栈里的位置, 0 表示没有
	nodes := 0
	// 因为太深而被当成叶子的元素, 按标签名记着个数: 它们的结束标签要成对吃掉,
	// 不然一个多余的 </div> 会把栈里真正的某一层 (甚至包着表单的那层) 提前弹掉。
	leaves := map[string]int{}
	// 栈里每个标签名当前打开了几个。结束标签先查它: 名字根本没打开过的孤立结束标签 O(1) 忽略,
	// 不然每个都要把整个栈 (最多 432 层) 从头扫到尾 —— 恶意页面 200 万个 </x> 能拖 1.7 秒。
	open := map[string]int{}

	push := func(n *html.Node) {
		stack = append(stack, n)
		open[n.Data]++
	}
	pop := func(to int) { // 栈截到 to 层 (保留 stack[:to])
		for _, n := range stack[to:] {
			// 计数归零就删键: 恶意页面里成千上万个互不相同的标签名 (<t1></t1><t2></t2> ……) 开了又关,
			// 不删的话 map 只增不减, 一路涨到节点数上限 (实测多 14 MB)。读不到的键和 0 等价 (open[nm] <= 0 判断不变)。
			if open[n.Data]--; open[n.Data] <= 0 {
				delete(open, n.Data)
			}
		}
		stack = stack[:to]
		if formAt >= to {
			formAt = 0
		}
	}
	for {
		tt := z.Next()
		cur := stack[len(stack)-1]
		if tt == html.ErrorToken {
			return doc, res
		}
		if nodes >= maxFallbackNodes {
			res.truncated = true
			return doc, res
		}
		switch tt {
		case html.TextToken:
			t := z.Text()
			if len(bytes.TrimSpace(t)) == 0 {
				continue // 纯空白不留: 省节点名额, 提取逻辑不看它
			}
			cur.AppendChild(&html.Node{Type: html.TextNode, Data: string(t)})
			nodes++
		case html.CommentToken:
			cur.AppendChild(&html.Node{Type: html.CommentNode, Data: string(z.Text())})
			nodes++
		case html.StartTagToken, html.SelfClosingTagToken:
			t := z.Token()
			if t.Data == "form" && formAt != 0 {
				continue // 嵌套的 <form>: 规范里忽略
			}
			if t.Data == "option" || t.Data == "optgroup" {
				// 选项的结束标签可以省略: 新选项出现就意味着上一个已经结束
				if top := stack[len(stack)-1]; top.Data == "option" && len(stack) > 1 {
					pop(len(stack) - 1)
					cur = stack[len(stack)-1]
				}
			}
			n := &html.Node{Type: html.ElementNode, Data: t.Data, DataAtom: t.DataAtom, Attr: t.Attr}
			cur.AppendChild(n)
			nodes++
			if voidElems[t.Data] {
				continue
			}
			if tt == html.SelfClosingTagToken && !textContainerElems[t.Data] {
				continue
			}
			// 原始文本元素即使写成自闭合, 词法分析器接下来也会把它的内容当原始文本交出来, 所以照样入栈。
			depth := len(stack)
			if depth < maxFallbackDepth ||
				(depth < maxFallbackDepth+fallbackDepthReserve && (textContainerElems[t.Data] || formPartElems[t.Data])) {
				push(n)
				if t.Data == "form" {
					formAt = len(stack) - 1
				}
			} else {
				leaves[t.Data]++
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			nm := strings.ToLower(string(name))
			if leaves[nm] > 0 {
				leaves[nm]--
				if leaves[nm] == 0 {
					delete(leaves, nm) // 键不留: 敌意页面用几十万个不同标签名撑大这张表
				}
				continue
			}
			if open[nm] <= 0 {
				continue
			}
			for i := len(stack) - 1; i >= 1; i-- {
				if stack[i].Data == nm {
					pop(i)
					break
				}
			}
		}
	}
}

// parseDoc 解析一个页面: 标准解析器优先, 它报错 (嵌套超过 512 层) 才退到 parseBounded。
// fallback 说明走了后备; truncated 说明后备树撞到了节点数上限、后面的字节被忽略。
func parseDoc(body []byte) (doc *html.Node, fallback, truncated bool) {
	doc, err := html.Parse(bytes.NewReader(body))
	if err == nil {
		return doc, false, false
	}
	doc, res := parseBounded(body)
	return doc, true, res.truncated
}
