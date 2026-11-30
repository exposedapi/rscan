package crawler

import (
	"bytes"
	"strings"

	"golang.org/x/net/html"
)

// 这个文件收的是"表单控件的归属":哪些控件属于哪个表单。
//
// parseForm 原来只往下走后代。但 HTML 规范里控件的所有者不止"祖先"这一种:
//
//	① form=ID —— 控件写在任何位置, 用 form 属性指向表单的 id (提交按钮、工具条上的输入框常这么写);
//	② 解析器的 form element pointer —— <table><form><tr><td><input> 这类 Dreamweaver 时代的表格布局里,
//	  解析器把 <form> 放在表格外面、立刻弹出, 控件落在单元格里, 不是 form 的后代, 但浏览器照样把它们算进这个表单。
//
// 后果是这类表单解析出来一个字段都没有 (POST 表单没有字段就一个注入点也登记不了), 或者只剩第一个单元格的字段。
// 企业内网老页面恰好是这种写法最集中的地方。
// 这里全部只做"补": 不删掉任何原来就有的字段, 补进来的字段数也有上限。

const (
	// maxFormsPerPage 是所有权补全最多服务页面上的前几个表单。超出的表单照常解析, 只是不再补字段。
	// 页面上几十个表单已经是商品列表 / 工具条这类模板重复, 补全的收益在前几个表单上。
	maxFormsPerPage = 60

	// formIndexCap 是 id 索引最多登记多少个表单; 超过它 (一页上百个表单) 就不再做指针补全 ——
	// 表单序号对不上的风险随数量涨, 而这种页面本来也不是老式表格布局。
	formIndexCap = 256

	// maxFieldsPerForm 是补进来的字段最多把一个表单填到多少个。只限制"补"的部分, 表单自己的后代字段一个不砍。
	maxFieldsPerForm = 64

	// maxOwnPassBytes 是指针补全那一遍词法扫描最多处理多大的页面。超过就不扫 (而不是只扫前半截 ——
	// 截断会让表单序号对不上, 对不上本来就是"不补"); 页面再大也只是少了这一项补全。
	maxOwnPassBytes = 2 << 20

	// maxFormAttrControls 是整页最多记多少个带 form= 的控件, 只为封顶内存。
	maxFormAttrControls = 512

	// maxPointerControls / maxPointerPerForm 是指针扫描最多留多少个控件 (整页 / 单个表单)。
	// 扫描期间表单自己的后代控件也会经过, 它们补不出新东西, 但占名额, 所以单表单上限给宽一些。
	maxPointerControls = 1024
	maxPointerPerForm  = 256

	// maxPointerText 是指针扫描里单个按钮 / 文本域 / 选项最多留多少字节的文字。
	maxPointerText = 1024
)

// formOwn 是一个文档里的表单归属索引。只在页面上出现第一个 <form> 时才建 (见 Extract),
// 没有表单的页面一分钱不花。
type formOwn struct {
	body    []byte
	nForms  int                         // 文档里 <form> 元素的总数
	forms   []*html.Node                // 前 formIndexCap 个, 文档序
	ord     map[*html.Node]int          // 表单节点 -> 序号
	byID    map[string]*html.Node       // id -> 表单 (同 id 取第一个, 和浏览器一致)
	attach  map[*html.Node][]*html.Node // 表单 -> 写在它外面、用 form=ID 指向它的控件
	moved   map[*html.Node]*html.Node   // 真被挪走的控件 -> 它被挪去的表单 (只含真的登记进 attach 的; 见 foreign)
	fps     []string                    // DOM 文档序里每个表单的身份指纹 (formFingerprint), 和词法扫描那边逐个对
	orphans bool                        // 有没有"不在任何表单里、也没写 form=" 的具名控件

	ptrDone bool
	ptr     map[int][]*html.Node // 表单序号 -> 解析器指针归给它的控件
}

// 指纹最多看一个表单的前多少个属性、每个取值最多看多少字节: 只为封顶内存 (两边用同一口径, 截断不会造成误判)。
const (
	fingerprintMaxAttrs = 16
	fingerprintValCap   = 128
)

// formFingerprint 取一个 <form> 的身份: 它的属性 (名和取值, 按出现顺序)。
//
// 词法扫描按"第 k 个被接受的 <form> 标签"给表单编号, DOM 里按文档序编号, 两者默认对得上。
// 但表格里的 <form> 加上被寄养 (foster parent) 出去的 <ul><form> 这类标记, 解析器会把后一个表单挪到表格前面:
// 表单数量照样相等, 序号却互换 —— 每个表单会拿到对方的控件, 良性表单继承 _method=delete 被丢掉,
// 删除表单反倒继承良性的 Search 按钮被放行。数量相等挡不住这个, 所以按序号逐个比属性, 有一对对不上就一个都不补。
// 两边的属性是同一份标记经过同一个解析器, 正常情况下逐字相同。
func formFingerprint(attrs []html.Attribute) string {
	var b strings.Builder
	for i, a := range attrs {
		if i >= fingerprintMaxAttrs {
			break
		}
		v := a.Val
		if len(v) > fingerprintValCap {
			v = v[:fingerprintValCap]
		}
		b.WriteString(a.Key)
		b.WriteByte(0)
		b.WriteString(v)
		b.WriteByte(1)
	}
	return b.String()
}

// isControlTag 判断是不是会被提交的控件标签。
func isControlTag(tag string) bool {
	switch tag {
	case "input", "select", "textarea", "button":
		return true
	}
	return false
}

// formAttr 读控件的 form= 属性 (去空白), 没写或为空返回空串。
func formAttr(x *html.Node) string {
	v, _ := attr(x, "form")
	return strings.TrimSpace(v)
}

// newFormOwn 走一遍文档建索引。
func newFormOwn(doc *html.Node, body []byte) *formOwn {
	o := &formOwn{body: body, ord: map[*html.Node]int{}, byID: map[string]*html.Node{}}
	type pending struct{ ctl, in *html.Node }
	var refs []pending // 带 form= 的控件, 等整页走完再按 id 解析 (form= 可以写在表单前面)

	var walk func(n, cur *html.Node)
	walk = func(n, cur *html.Node) {
		if n.Type == html.ElementNode {
			switch {
			case n.Data == "form":
				o.nForms++
				if len(o.forms) < formIndexCap {
					o.ord[n] = len(o.forms)
					o.forms = append(o.forms, n)
					o.fps = append(o.fps, formFingerprint(n.Attr))
					if id, ok := attr(n, "id"); ok && id != "" {
						if _, dup := o.byID[id]; !dup {
							o.byID[id] = n
						}
					}
				}
				cur = n
			case isControlTag(n.Data):
				if formAttr(n) != "" {
					if len(refs) < maxFormAttrControls {
						refs = append(refs, pending{n, cur})
					}
				} else if cur == nil {
					if name, _ := attr(n, "name"); name != "" {
						o.orphans = true
					}
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c, cur)
		}
	}
	walk(doc, nil)

	ownCount := map[*html.Node]int{} // 目标表单 -> 自己后代里不同的具名控件数 (最多数到 maxFieldsPerForm), 见 ownNamedCount
	for _, p := range refs {
		owner := o.byID[formAttr(p.ctl)]
		// 找不到这个 id 的控件, 或本来就是这个表单的后代 (parseForm 已经走过它), 都不用补。
		if owner == nil || owner == p.in || o.ord[owner] >= maxFormsPerPage {
			continue
		}
		if len(o.attach[owner]) < maxFieldsPerForm {
			// 后代控件被挪走之前先确认目标装得下: 目标自己的字段加上已经挂上来的, 到了 maxFieldsPerForm 就补不进去了
			// (parseForm 的"补"受 full 限制), 这时挪走等于两边都没有 —— 改动前它留在原表单, 现在也留着。
			// 不属于任何表单的控件 (p.in == nil) 没有"原表单"可留, 照旧只挂不挪。
			if p.in != nil {
				n, ok := ownCount[owner]
				if !ok {
					n = ownNamedCount(owner)
					ownCount[owner] = n
				}
				if n+len(o.attach[owner]) >= maxFieldsPerForm {
					continue
				}
			}
			if o.attach == nil {
				o.attach = map[*html.Node][]*html.Node{}
				o.moved = map[*html.Node]*html.Node{}
			}
			o.attach[owner] = append(o.attach[owner], p.ctl)
			o.moved[p.ctl] = owner
		}
	}
	return o
}

// ownNamedCount 数一个表单自己后代里"不同的具名控件"有多少个, 数到 maxFieldsPerForm 就停。
//
// 用来判断 form= 的目标装不装得下 (见 newFormOwn): 只数名字不同的 (同名的单选 / 复选组只占一个名额, 和 Form.Fields 的口径一致),
// 不分类型、不扣掉自己又指向别处的 —— 宁可多算: 多算只会让一个后代控件留在原表单 (改动前的行为), 少算才会把它弄丢。
func ownNamedCount(form *html.Node) int {
	names := map[string]struct{}{}
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if len(names) >= maxFieldsPerForm {
			return
		}
		if n.Type == html.ElementNode && isControlTag(n.Data) {
			if name, _ := attr(n, "name"); name != "" {
				names[name] = struct{}{}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(form)
	return len(names)
}

// foreign 判断 x 是不是通过 form= 指给了另一个表单、并且真的挪过去了。是的话它不属于 form, 即使它是 form 的后代。
//
// "真的挪过去"是关键: 目标表单超出 maxFormsPerPage、整页 form= 控件超过 maxFormAttrControls、
// 或目标已经挂满 maxFieldsPerForm 个时, newFormOwn 不会把它挂到目标上 —— 这时它必须留在原来的表单里,
// 否则两边都没有它, 后代字段就被悄悄砍掉了。指向页面上不存在的 id 同理 (保持原来的行为: 仍归外层表单)。
func (o *formOwn) foreign(x, form *html.Node) bool {
	if o == nil {
		return false
	}
	owner, ok := o.moved[x]
	return ok && owner != form
}

// attached 返回写在 form 外面、用 form=ID 指向它的控件。
func (o *formOwn) attached(form *html.Node) []*html.Node {
	if o == nil {
		return nil
	}
	return o.attach[form]
}

// fingerprintsMatch 判断词法扫描的表单指纹序列和 DOM 的是否逐个相同 (见 formFingerprint)。
func fingerprintsMatch(tok, dom []string) bool {
	if len(tok) != len(dom) {
		return false
	}
	for i := range tok {
		if tok[i] != dom[i] {
			return false
		}
	}
	return true
}

// pointerControls 返回解析器的 form 指针归给 form 的控件。
//
// 只有页面上同时有"不属于任何表单的具名控件"和至少一个表单才会扫 (绝大多数页面一遍都不扫),
// 并且扫出来的表单必须和文档里的表单逐个对得上 (数量相等, 且按序号逐个比属性指纹也相同), 对不上就一个都不补。
func (o *formOwn) pointerControls(form *html.Node) []*html.Node {
	if o == nil || !o.orphans || o.nForms == 0 || o.nForms > formIndexCap || len(o.body) > maxOwnPassBytes {
		return nil
	}
	i, ok := o.ord[form]
	if !ok || i >= maxFormsPerPage {
		return nil
	}
	if !o.ptrDone {
		o.ptrDone = true
		got, fps := formPointerOwned(o.body)
		if len(fps) == o.nForms && fingerprintsMatch(fps, o.fps) {
			o.ptr = got
		}
	}
	return o.ptr[i]
}

// formPointerOwned 按 HTML 规范的 "form element pointer" 走一遍词法:
// 指针为空时遇到 <form> 开始标签就设上 (被忽略的嵌套 <form> 不算), 遇到 </form> 清空;
// 指针非空期间出现的、没写 form= 的具名控件归指针指向的表单。
// 返回: 表单序号 (按被接受的 <form> 标签的先后) -> 控件, 以及每个被接受的 <form> 标签的指纹 (长度就是被接受的表单总数)。
//
// 控件用合成的 html.Node 表示 (只带属性和文字), 这样 parseForm 用同一套逻辑处理, 不另写一份。
func formPointerOwned(body []byte) (map[int][]*html.Node, []string) {
	z := html.NewTokenizer(bytes.NewReader(body))
	out := map[int][]*html.Node{}
	forms, ptr, total := 0, -1, 0
	var fps []string
	var sel, text *html.Node // sel: 正在读的 select; text: 正在收文字的 button / textarea / option
	textLen := 0
	for {
		switch z.Next() {
		case html.ErrorToken:
			return out, fps
		case html.TextToken:
			if text != nil && textLen < maxPointerText {
				s := string(z.Text())
				if len(s) > maxPointerText-textLen {
					s = s[:maxPointerText-textLen]
				}
				textLen += len(s)
				text.AppendChild(&html.Node{Type: html.TextNode, Data: s})
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			t := z.Token()
			switch t.Data {
			case "form":
				if ptr < 0 {
					ptr = forms
					forms++
					fps = append(fps, formFingerprint(t.Attr))
				}
			case "option":
				if sel != nil {
					opt := &html.Node{Type: html.ElementNode, Data: "option", Attr: t.Attr}
					sel.AppendChild(opt)
					text, textLen = opt, 0
				}
			case "input", "select", "textarea", "button":
				text, textLen = nil, 0
				if t.Data == "select" {
					sel = nil
				}
				if ptr < 0 || total >= maxPointerControls || len(out[ptr]) >= maxPointerPerForm {
					continue
				}
				ctl := &html.Node{Type: html.ElementNode, Data: t.Data, Attr: t.Attr}
				if formAttr(ctl) != "" {
					continue // 写了 form= 的另有归属 (见 newFormOwn)
				}
				out[ptr] = append(out[ptr], ctl)
				total++
				switch t.Data {
				case "select":
					sel = ctl
				case "textarea", "button":
					text = ctl
				}
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			switch string(name) {
			case "form":
				ptr = -1
			case "option", "textarea", "button":
				text = nil
			case "select":
				sel, text = nil, nil
			}
		}
	}
}
