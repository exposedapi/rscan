// Package detect 负责反射定位与上下文识别。
//
// 设计要点: 判断一个反射点能否被利用, 关键不是"响应里有没有出现我的字符串",
// 而是"这个字符串落在了 HTML 的哪个语法位置, 以及哪些特殊字符原样活了下来"。
// 这两件事决定了需要什么逃逸序列, 也决定了这条记录是真漏洞还是噪声。
package detect

import (
	"strings"

	"github.com/r1s1226/rscan/internal/model"
)

// htmlState 是 HTML 词法扫描的主状态。
type htmlState int

const (
	stText htmlState = iota
	stTagOpen
	stTagName
	stEndTagName
	stBeforeAttrName
	stAttrName
	stAfterAttrName
	stBeforeAttrValue
	stAttrDouble
	stAttrSingle
	stAttrUnquoted
	stComment
	stRawText // script / style / textarea / title 的内容区
)

// jsState 是 <script> 内部的子状态。
type jsState int

const (
	jsNormal jsState = iota
	jsSingleStr
	jsDoubleStr
	jsTemplate
	jsLineComment
	jsBlockComment
	// jsRegex 是正则字面量, jsRegexClass 是它内部的 [...] 字符组。
	//
	// 必须单独认出来: 正则里的引号和斜杠是普通字符, 当成字符串定界符或注释起头
	// 会让之后整段脚本的状态全错。字符组要再分一层, 因为 [/] 里的斜杠不结束正则。
	jsRegex
	jsRegexClass
)

// regexPrevOK 判断在这个字符之后出现的 / 是正则的开头而不是除号。
//
// JS 在这一点上是出了名的不好切分: 同一个斜杠既可能是除法也可能开启正则,
// 只能看前一个有意义的 token 来定。这些字符后面不可能跟着除法 ——
// 除号左边总得有个值, 而它们都不是值的结尾。
var regexPrevOK = [256]bool{
	'(': true, ',': true, '=': true, ':': true, '[': true, '!': true,
	'&': true, '|': true, '?': true, '{': true, '}': true, ';': true,
	'+': true, '-': true, '~': true, '^': true, '%': true, '<': true,
	'>': true, '*': true,
}

// regexPrevWords 是同样能让 / 成为正则开头的关键字。
// 漏了它们的话 return /re/ 这种写法会被当成除法。
var regexPrevWords = map[string]bool{
	"return": true, "typeof": true, "instanceof": true, "in": true,
	"of": true, "new": true, "delete": true, "void": true, "do": true,
	"else": true, "case": true, "yield": true, "await": true,
}

// isIdentChar 判断是不是标识符里能出现的字符。
func isIdentChar(c byte) bool {
	return isAlpha(c) || (c >= '0' && c <= '9') || c == '_' || c == '$'
}

// regexAllowed 判断当前位置的 / 是否该按正则字面量处理。
func (s *scanner) regexAllowed() bool {
	if s.jsLast == 0 {
		return true // 脚本开头
	}
	if regexPrevOK[s.jsLast] {
		return true
	}
	if isIdentChar(s.jsLast) {
		return regexPrevWords[s.jsWordTail()]
	}
	return false
}

// rawTextTags 是内容不按普通 HTML 解析的标签。
// 落在这些标签里的反射, 必须先闭合标签才谈得上执行。
var rawTextTags = map[string]bool{
	"script":    true,
	"style":     true,
	"textarea":  true,
	"title":     true,
	"xmp":       true,
	"iframe":    true,
	"noscript":  true,
	"plaintext": true,
}

// urlAttrExec 是"往里塞 javascript: 真的会执行"的 元素+属性 组合。
//
// 光看属性名是不够的 —— 这一条是拿一次误报换来的。
//
// 原来的判断只问"这个属性名是不是装 URL 的", 于是 img[src] 也被算进来,
// 报出一条"可用 javascript: 伪协议"的高危。实测 api-se2.editor.example.com
// 上的 thumb 参数正是落在 <img src="..."> 里, javascript: 在那儿
// 任何现代浏览器都不执行。同一个端点上的 url 参数落在 <a href> 里,
// 那条才是真的 —— 两者属性名不同、元素不同, 只看属性名就分不开。
//
// 名单是实测出来的 (拿 http 服务下的真实页面测, 不是 srcdoc):
//
//	执行:   a[href] 点击、form[action] 提交、iframe[src] 载入
//	不执行: img[src]、object[data]、embed[src]、input[type=image][src]、
//	        video[poster]、link[href]、script[src]、body[background]、a[ping]
//
// area[href] 跟 a[href] 同源, button/input 的 formaction 跟 form[action] 同源,
// 按同类推入。srcdoc 不在名单里: 它装的是 HTML 不是 URL,
// 那是另一条 (同样真实的) 注入路径, 不该混进伪协议这一类。
//
// 不在名单里的一律降级成普通属性上下文 —— 那里唯一的出路是引号逃逸,
// 而引号在这个端点上是被实体编码的, 所以降级之后不会再报。
var urlAttrExec = map[string]bool{
	"a|href":            true,
	"area|href":         true,
	"form|action":       true,
	"button|formaction": true,
	"input|formaction":  true,
	"iframe|src":        true,
	"a|xlink:href":      true, // SVG 里的 <a xlink:href>
	"svg:a|xlink:href":  true,
}

// urlAttrs 是取值会被当作 URL 的属性。
//
// 它只回答"这个值是不是被当地址用", 不回答"伪协议能不能执行" ——
// 后者要看元素, 见 urlAttrExec。
var urlAttrs = map[string]bool{
	"href":       true,
	"src":        true,
	"action":     true,
	"formaction": true,
	"data":       true,
	"poster":     true,
	"xlink:href": true,
	"srcdoc":     true,
	"background": true,
	"ping":       true,
}

// jsScriptTypes 是浏览器会当作脚本执行的 type 取值。
//
// 取自 HTML 标准的 JavaScript MIME type 清单。空值等同于 text/javascript,
// module 是模块脚本, 两者都执行; 清单之外的一律是数据块, 不执行。
var jsScriptTypes = map[string]bool{
	"":                         true,
	"module":                   true,
	"text/javascript":          true,
	"application/javascript":   true,
	"application/ecmascript":   true,
	"application/x-ecmascript": true,
	"application/x-javascript": true,
	"text/ecmascript":          true,
	"text/javascript1.0":       true,
	"text/javascript1.1":       true,
	"text/javascript1.2":       true,
	"text/javascript1.3":       true,
	"text/javascript1.4":       true,
	"text/javascript1.5":       true,
	"text/jscript":             true,
	"text/livescript":          true,
	"text/x-ecmascript":        true,
	"text/x-javascript":        true,
}

// isJSScriptType 判断 script 标签的 type 取值是否会被当作脚本执行。
func isJSScriptType(t string) bool {
	// 只比对 MIME 的主体部分: text/javascript; charset=utf-8 照样是脚本。
	if k := strings.IndexByte(t, ';'); k >= 0 {
		t = t[:k]
	}
	return jsScriptTypes[strings.TrimSpace(t)]
}

// scanner 保存逐字符扫描过程中的完整上下文。
type scanner struct {
	state    htmlState
	js       jsState
	tagName  string // 当前正在解析的标签名
	attrName string // 当前正在解析的属性名
	rawTag   string // 当前所处 raw text 标签名
	// scriptType 是正在解析的 <script> 标签上 type 属性的取值, 已转小写。
	// scriptTypeSet 记录这个标签上是否已经出现过 type —— 空串本身也是合法取值, 区分不开。
	scriptType    string
	scriptTypeSet bool
	// scriptData 为真时, 当前脚本块装的不是 JavaScript, 浏览器不会执行它。
	// 这时 JS 子状态机整个停掉 —— 拿 JS 的规则去读 JSON 只会读出假的注释和假的字符串。
	scriptData bool
	// isEndTag 标记当前解析的是闭合标签。没有它, </script> 会被误判成再次进入脚本区。
	isEndTag bool
	// inRealComment 区分 <!-- --> 与 <!DOCTYPE>, 两者的结束条件不同。
	inRealComment bool
	// 暂存用的构造缓冲
	tagBuf  strings.Builder
	attrBuf strings.Builder
	// 属性值起始偏移, 用于判断反射是否从值的开头开始
	attrValStart int

	// jsLast 是脚本里最近一个非空白字符, jsWord 是最近那个标识符的末尾。
	// 两者合起来用于判断斜杠是除号还是正则开头。
	jsLast  byte
	jsWord  [12]byte
	jsWordN int
}

// jsWordTail 返回最近记下的标识符尾巴。
//
// 只留末尾十二个字符: 需要认出来的关键字最长是 instanceof, 十个字符,
// 而压缩脚本里的标识符可以任意长, 全存下来没有意义。
func (s *scanner) jsWordTail() string {
	return string(s.jsWord[:s.jsWordN])
}

// noteJSChar 记下这个字符, 供后面判断斜杠用。
func (s *scanner) noteJSChar(c byte) {
	if isSpace(c) {
		return // 空白不改变"前一个 token 是什么"
	}
	s.jsLast = c
	if !isIdentChar(c) {
		s.jsWordN = 0
		return
	}
	if s.jsWordN == len(s.jsWord) {
		copy(s.jsWord[:], s.jsWord[1:])
		s.jsWordN--
	}
	s.jsWord[s.jsWordN] = c
	s.jsWordN++
}

// contextAt 返回扫描器当前所处的上下文类型。
// contextAt 返回扫描器当前所处的上下文类型。
//
// offset 是落点在响应体中的偏移, 用来判断它是否正好处在属性值的开头。
// 这一点对 URL 属性是决定性的: javascript: 伪协议必须占据整个 URL 才生效,
// 落在路径中间就只是一段普通文本。
func (s *scanner) contextAt(offset int) model.Context {
	switch s.state {
	case stComment:
		return model.CtxHTMLComment
	case stRawText:
		switch s.rawTag {
		case "script":
			if s.scriptData {
				return model.CtxScriptData
			}
			switch s.js {
			case jsSingleStr, jsDoubleStr:
				return model.CtxScriptString
			case jsTemplate:
				return model.CtxScriptTmpl
			case jsLineComment, jsBlockComment:
				return model.CtxScriptComment
			case jsRegex, jsRegexClass:
				return model.CtxScriptRegex
			default:
				return model.CtxScriptBlock
			}
		case "style":
			return model.CtxStyleBlock
		default:
			// textarea / title / xmp / iframe / noscript
			return model.CtxRCDATA
		}
	case stTagName, stEndTagName, stTagOpen:
		// 刚消费掉 < 或 </, 紧随其后的内容就是标签名
		return model.CtxTagName
	case stAttrName, stAfterAttrName, stBeforeAttrName:
		return model.CtxAttrName
	case stAttrDouble, stAttrSingle, stAttrUnquoted, stBeforeAttrValue:
		// stBeforeAttrValue 表示刚消费掉 =, 紧随其后若无引号则值从这里开始
		low := strings.ToLower(s.attrName)
		if strings.HasPrefix(low, "on") && len(low) > 2 {
			// onclick / onerror 等, 属性值本身就是 JS 代码, 无需逃逸即可执行
			return model.CtxEventHandler
		}
		// stBeforeAttrValue 表示刚消费掉等号, 值就从当前位置开始 ——
		// 无引号属性走的是这条路, 此时 attrValStart 还没来得及更新。
		atValueStart := offset == s.attrValStart || s.state == stBeforeAttrValue
		if urlAttrs[low] && atValueStart && urlAttrExec[strings.ToLower(s.tagName)+"|"+low] {
			// 两个条件缺一不可。
			//
			// 一是反射值要从属性值的第一个字符开始, 才谈得上用 javascript: 伪协议。
			//
			// 真实案例: href="/assets/doc/merkblatt_<反射点>.pdf"。
			// 这里同样是 href 属性, 但注入 javascript:alert(1) 只会得到
			// "/assets/doc/merkblatt_javascript:alert(1).pdf" —— 一个坏掉的相对路径,
			// 不会执行任何东西。不做这个判断就会报出一片打不通的 URL 属性漏洞。
			//
			// 落在值中间时按普通属性处理: 唯一的出路是用引号逃逸出去。
			//
			// 二是 元素+属性 要真的能执行伪协议。实测 <img src="javascript:...">
			// 在任何现代浏览器里都不执行, 而 <a href="javascript:..."> 点一下就执行。
			// 只看属性名会把前者也报成高危 —— 详见 urlAttrExec。
			return model.CtxURLAttr
		}
		switch s.state {
		case stAttrDouble:
			return model.CtxAttrDouble
		case stAttrSingle:
			return model.CtxAttrSingle
		default:
			return model.CtxAttrUnquoted
		}
	case stText:
		return model.CtxHTMLText
	}
	return model.CtxUnknown
}

func isAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f'
}

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 32
	}
	return c
}

// hasFoldPrefix 做不区分大小写的前缀匹配, 避免为此分配新字符串。
func hasFoldPrefix(s string, i int, prefix string) bool {
	if i+len(prefix) > len(s) {
		return false
	}
	for k := 0; k < len(prefix); k++ {
		if lower(s[i+k]) != prefix[k] {
			return false
		}
	}
	return true
}

// noteAttrValue 在一个属性值结束时记下 <script type=...> 的取值。
//
// 属性值平时不留存 —— 状态机只关心落点在哪, 不关心值是什么。script 的 type 是例外:
// 它决定块里的内容到底按 JavaScript 读还是按数据读, 必须在进入内容区之前就拿到。
func (s *scanner) noteAttrValue(body string, end int) {
	if s.isEndTag || s.tagName != "script" || s.attrName != "type" {
		return
	}
	// 重复的属性以第一个为准, 和浏览器一致 (HTML 的词法分析会把后面那个直接丢掉)。
	// 取最后一个的话, <script type="application/json" type="text/javascript">
	// 会被判成可执行脚本, 又绕回这次要修的那类误报。
	if s.scriptTypeSet {
		return
	}
	if s.attrValStart < 0 || s.attrValStart > end || end > len(body) {
		return
	}
	s.scriptType = strings.ToLower(strings.TrimSpace(body[s.attrValStart:end]))
	s.scriptTypeSet = true
}

// step 推进一个字节的词法状态, 返回本次消耗的字节数(通常为 1)。
func (s *scanner) step(body string, i int) int {
	c := body[i]

	switch s.state {
	case stText:
		if c == '<' {
			if hasFoldPrefix(body, i, "<!--") {
				s.state = stComment
				s.inRealComment = true
				return 4
			}
			s.state = stTagOpen
		}

	case stTagOpen:
		switch {
		case c == '/':
			s.state = stEndTagName
			s.isEndTag = true
			s.tagBuf.Reset()
		case isAlpha(c):
			s.state = stTagName
			s.isEndTag = false
			s.tagBuf.Reset()
			s.tagBuf.WriteByte(lower(c))
			// 新标签开始, 上一个 script 的 type 不能带过来:
			// 不清掉的话 <script type=application/json>...</script><script>
			// 里的第二个块会被当成数据块, 真正的裸 JS 反射就漏掉了。
			s.scriptType, s.scriptTypeSet = "", false
		case c == '!':
			// <!DOCTYPE 之类, 消费到 > 为止
			s.state = stComment
			s.inRealComment = false
		default:
			s.state = stText
		}

	case stTagName, stEndTagName:
		switch {
		case isSpace(c):
			s.tagName = s.tagBuf.String()
			s.state = stBeforeAttrName
		case c == '>':
			s.tagName = s.tagBuf.String()
			s.closeTag()
		case c == '/':
			s.tagName = s.tagBuf.String()
			s.state = stBeforeAttrName
		default:
			s.tagBuf.WriteByte(lower(c))
		}

	case stBeforeAttrName:
		switch {
		case isSpace(c) || c == '/':
			// 停留
		case c == '>':
			s.closeTag()
		default:
			s.state = stAttrName
			s.attrBuf.Reset()
			s.attrBuf.WriteByte(lower(c))
		}

	case stAttrName:
		switch {
		case isSpace(c):
			s.attrName = s.attrBuf.String()
			s.state = stAfterAttrName
		case c == '=':
			s.attrName = s.attrBuf.String()
			s.state = stBeforeAttrValue
		case c == '>':
			s.attrName = s.attrBuf.String()
			s.closeTag()
		default:
			s.attrBuf.WriteByte(lower(c))
		}

	case stAfterAttrName:
		switch {
		case isSpace(c):
			// 停留
		case c == '=':
			s.state = stBeforeAttrValue
		case c == '>':
			s.closeTag()
		default:
			s.state = stAttrName
			s.attrBuf.Reset()
			s.attrBuf.WriteByte(lower(c))
		}

	case stBeforeAttrValue:
		switch {
		case isSpace(c):
			// 停留
		case c == '"':
			s.state = stAttrDouble
			s.attrValStart = i + 1
		case c == '\'':
			s.state = stAttrSingle
			s.attrValStart = i + 1
		case c == '>':
			s.closeTag()
		default:
			s.state = stAttrUnquoted
			s.attrValStart = i
		}

	case stAttrDouble:
		if c == '"' {
			s.noteAttrValue(body, i)
			s.state = stBeforeAttrName
		}

	case stAttrSingle:
		if c == '\'' {
			s.noteAttrValue(body, i)
			s.state = stBeforeAttrName
		}

	case stAttrUnquoted:
		switch {
		case isSpace(c):
			s.noteAttrValue(body, i)
			s.state = stBeforeAttrName
		case c == '>':
			s.noteAttrValue(body, i)
			s.closeTag()
		}

	case stComment:
		if s.inRealComment {
			// 真注释只能被 --> 关闭
			if c == '-' && hasFoldPrefix(body, i, "-->") {
				s.state = stText
				s.inRealComment = false
				return 3
			}
		} else if c == '>' {
			// <!DOCTYPE ...> 这类以单个 > 结束
			s.state = stText
		}

	case stRawText:
		return s.stepRawText(body, i)
	}
	return 1
}

// closeTag 处理 > 之后的状态迁移: 普通标签回到文本, raw text 标签进入内容区。
func (s *scanner) closeTag() {
	s.attrName = ""
	defer func() { s.isEndTag = false }()
	if !s.isEndTag && rawTextTags[s.tagName] {
		s.state = stRawText
		s.rawTag = s.tagName
		s.js = jsNormal
		s.scriptData = s.tagName == "script" && !isJSScriptType(s.scriptType)
	} else {
		s.state = stText
	}
}

// stepRawText 处理 script/style/textarea 等原文内容区。
func (s *scanner) stepRawText(body string, i int) int {
	c := body[i]

	// 闭合标签的优先级最高: 即使身处 JS 字符串内部, </script> 依然会结束脚本块。
	// 这正是 var a = "</script><img src=x onerror=alert(1)>" 能打成功的原因,
	// 只做 JS 字符串转义而不过滤 </script 的后端会在这里翻车。
	if c == '<' && i+1 < len(body) && body[i+1] == '/' && hasFoldPrefix(body, i+2, s.rawTag) {
		n := i + 2 + len(s.rawTag)
		if n >= len(body) || isSpace(body[n]) || body[n] == '>' || body[n] == '/' {
			consumed := 2 + len(s.rawTag)
			s.isEndTag = true
			s.tagName = s.rawTag
			s.rawTag = ""
			s.js = jsNormal
			s.scriptData = false
			s.state = stBeforeAttrName
			return consumed
		}
	}

	// 数据块里的内容不是 JavaScript, JS 状态机一步都不能走:
	// JSON 里的 // 不是注释, 引号的奇偶性也说明不了任何事。
	if s.rawTag != "script" || s.scriptData {
		return 1
	}

	switch s.js {
	case jsNormal:
		switch {
		case c == '/' && i+1 < len(body) && body[i+1] == '/':
			s.js = jsLineComment
			return 2
		case c == '/' && i+1 < len(body) && body[i+1] == '*':
			s.js = jsBlockComment
			return 2
		case c == '/' && s.regexAllowed():
			// 正则字面量。不认它的代价很实在: 实测 open.weixin.example.com 的压缩脚本里
			// 有 /['"<>`]|script:/gi 这样一条正则, 里面三种引号齐全 ——
			// 把它们当成字符串定界符之后, 整段脚本的引号奇偶性就反了,
			// 后面 "https://..." 里的 // 又被当成行注释, 于是落在 JS 字符串里的
			// 反射被判成 script_comment, 报出一条打不通的高危。
			s.js = jsRegex
			s.noteJSChar(c)
			return 1
		case c == '\'':
			s.js = jsSingleStr
		case c == '"':
			s.js = jsDoubleStr
		case c == '`':
			s.js = jsTemplate
		}
		s.noteJSChar(c)
	case jsSingleStr:
		switch c {
		case 0x5c: // 反斜杠, 转义下一个字符
			return 2 // 跳过被转义的下一个字符
		case '\'':
			s.js = jsNormal
		case '\n':
			s.js = jsNormal // 未闭合字符串遇到换行, 按解析恢复处理
		}
	case jsDoubleStr:
		switch c {
		case 0x5c: // 反斜杠, 转义下一个字符
			return 2
		case '"':
			s.js = jsNormal
		case '\n':
			s.js = jsNormal
		}
	case jsTemplate:
		switch c {
		case 0x5c: // 反斜杠, 转义下一个字符
			return 2
		case '`':
			s.js = jsNormal
		}
	case jsRegex:
		switch c {
		case 0x5c: // 反斜杠转义下一个字符, /\//g 里的斜杠不结束正则
			return 2
		case '[':
			s.js = jsRegexClass
		case '/':
			s.js = jsNormal
			// 正则结束后紧跟的是 g/i/m 这类标志, 它们是值的一部分,
			// 所以后面的斜杠应当按除号处理。
			s.jsLast = 'x'
			s.jsWordN = 0
		case '\n':
			// 正则不能跨行。走到这里说明前面判错了, 就地恢复, 别把错误拖下去。
			s.js = jsNormal
		}
	case jsRegexClass:
		switch c {
		case 0x5c:
			return 2
		case ']':
			s.js = jsRegex
		case '\n':
			s.js = jsNormal
		}
	case jsLineComment:
		if c == '\n' {
			s.js = jsNormal
		}
	case jsBlockComment:
		if c == '*' && i+1 < len(body) && body[i+1] == '/' {
			s.js = jsNormal
			return 2
		}
	}
	return 1
}

// ctxSnap 是状态机在某一字节位置的轻量快照。
type ctxSnap struct {
	state        htmlState
	js           jsState
	tagName      string
	attrName     string
	rawTag       string
	attrValStart int
	scriptData   bool
}

// quote 返回当前属性值的引号类型。CtxURLAttr 和 CtxEventHandler 会丢失引号信息,
// 而逃逸序列必须知道该用哪种引号闭合, 所以单独保留这一项。
func (c ctxSnap) quote() byte {
	// script 内部的字符串同样需要知道用哪种引号闭合。
	// 上下文类型把单引号串和双引号串都归为 CtxScriptString, 引号信息只能由这里补上。
	if c.state == stRawText && c.rawTag == "script" && !c.scriptData {
		switch c.js {
		case jsSingleStr:
			return 0x27
		case jsDoubleStr:
			return 0x22
		case jsTemplate:
			return 0x60
		}
	}
	switch c.state {
	case stAttrDouble:
		return 0x22 // 双引号
	case stAttrSingle:
		return 0x27 // 单引号
	}
	return 0
}

func (s *scanner) snap() ctxSnap {
	return ctxSnap{
		state: s.state, js: s.js, tagName: s.tagName,
		attrName: s.attrName, rawTag: s.rawTag, attrValStart: s.attrValStart,
		scriptData: s.scriptData,
	}
}

func (c ctxSnap) kind(offset int) model.Context {
	s := &scanner{
		state: c.state, js: c.js, tagName: c.tagName,
		attrName: c.attrName, rawTag: c.rawTag, attrValStart: c.attrValStart,
		scriptData: c.scriptData,
	}
	return s.contextAt(offset)
}

// atValueStart 判断给定偏移是否正好是属性值的第一个字符。
func (c ctxSnap) atValueStart(offset int) bool {
	switch c.state {
	case stAttrDouble, stAttrSingle, stAttrUnquoted, stBeforeAttrValue:
		return offset == c.attrValStart
	}
	return false
}

const snippetRadius = 70

// snippet 截取落点周围的原文, 用于报告取证。
func snippet(body string, off int) string {
	lo := off - snippetRadius
	if lo < 0 {
		lo = 0
	}
	hi := off + snippetRadius
	if hi > len(body) {
		hi = len(body)
	}
	s := body[lo:hi]
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\t", " ")
	return strings.TrimSpace(s)
}

// Analyze 一次遍历响应体, 给出每个指定偏移处的语法上下文。
// offsets 无需预先排序。
func Analyze(body string, offsets []int) []model.Reflection {
	if len(offsets) == 0 {
		return nil
	}
	sorted := append([]int(nil), offsets...)
	sortInts(sorted)

	out := make([]model.Reflection, 0, len(sorted))
	s := &scanner{state: stText}
	next := 0

	for i := 0; i < len(body) && next < len(sorted); {
		before := s.snap()
		n := s.step(body, i)
		if n < 1 {
			n = 1
		}
		for next < len(sorted) && sorted[next] < i+n {
			if sorted[next] >= i {
				out = append(out, model.Reflection{
					Context:  before.kind(sorted[next]),
					Offset:   sorted[next],
					TagName:  before.tagName,
					AttrName: before.attrName,
					Quote:    before.quote(),
					Snippet:  snippet(body, sorted[next]),
				})
			}
			next++
		}
		i += n
	}
	return out
}

func sortInts(a []int) {
	for i := 1; i < len(a); i++ {
		for j := i; j > 0 && a[j] < a[j-1]; j-- {
			a[j], a[j-1] = a[j-1], a[j]
		}
	}
}

// FindAll 返回 needle 在 body 中所有出现位置的字节偏移。
func FindAll(body, needle string) []int {
	if needle == "" {
		return nil
	}
	var out []int
	for i := 0; ; {
		k := strings.Index(body[i:], needle)
		if k < 0 {
			break
		}
		out = append(out, i+k)
		i += k + len(needle)
	}
	return out
}
