package crawler

import (
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/html"
)

// 这个文件收的是"表单自己说它是删除类操作"这一面。
//
// 破坏性端点的禁令原来只看 action 的地址 (config.IsDangerous)。但 Rails/Laravel 的删除按钮
// 是 <form method=post action=/posts/5> + 隐藏字段 _method=delete + 一个有效的 CSRF 令牌,
// 地址里一个危险词都没有; 后台的批量操作则常常是隐藏字段 action=remove_all。
// 侦察阶段把这种表单变成注入点, 发出去的请求带着字段原有的默认值 —— 登录态扫描 (--cookie) 下,
// 那就是一个带着合法令牌的真实删除。这里只做收紧: 认出来的表单不再登记, 不放松 IsDangerous 的任何一条。

// skipMethodOverrideWrites 控制 _method=put / patch 要不要也算"写入类"而被丢掉。
// 默认 false: 更新 (PUT/PATCH) 是改数据而不是毁数据, 丢掉会让整类编辑表单失去探测; 这是产品取舍, 留给负责人决定,
// 想收紧时把它改成 true 即可 (一行)。_method=delete 不受它影响, 永远算破坏性。
const skipMethodOverrideWrites = false

// maxSubmitLabel 是判断按钮语义时最多看按钮标签的前多少字节。
// 标签只用来认删除类词, 前几十个字节足够; 封顶是为了让一个塞满文字的按钮不拖慢解析。
const maxSubmitLabel = 256

// verbFieldNames 是"取值决定要做什么"的字段名 (小写)。
// 只放这些名字: 普通字段 (评论正文里写了 delete) 不能因为取值里有个词就被当成删除表单。
var verbFieldNames = map[string]bool{
	"_method": true, "action": true, "act": true, "do": true, "op": true, "cmd": true,
	"command": true, "task": true, "mode": true, "func": true, "operation": true,
}

// deleteVerbs 是删除类动词的原形 (祈使句, 按钮上写的就是这个形式)。匹配按"整词"做 (见 destructiveText), 所以 dropdown、banner 不会误中。
// cancel / clear 也算: 点下去是取消订单、清空购物车 / 缓存, 都是改数据的操作。
// drop 不在这里: 它有 "Drop us a line" / "Price drops" 这类正常用法, 单独判断 (见 dropObjects)。
//
// 只收原形, 不收过去式 / 进行式 (deleted / cancelled / removing ……): 按钮是祈使句,
// "Search deleted items"、"Show cancelled orders"、hide_cancelled 说的是"看已删除的东西", 是正常的搜索 / 筛选表单,
// 丢掉它们等于白白少探测最值得测的 GET 搜索表单。
var deleteVerbs = []string{
	"delete", "remove", "destroy", "purge", "wipe", "erase", "truncate", "terminate",
	"uninstall", "deactivate", "unsubscribe", "logout", "logoff", "signout", "signoff", "revoke",
	"cancel", "clear",
	// 其它语种的整词 (小写; 德语 ö 的 ASCII 写法 loeschen 在字段名里常见)。
	// 这张词表只是"最便宜的几个", 需要负责人按目标站点的语种复核增删。
	"löschen", "loeschen", "supprimer",
}

// pluralVerbs 是会展开第三人称 (+s) 的动词: 只收"几乎不会当名词用"的。
// wipe / clear / purge 的复数是名词 ("Baby wipes"、"Shop wipes" 是良性的商品按钮), 不在其内 ——
// 它们的祈使原形 (Wipe / Clear / Purge) 仍在 deleteVerbs 里照旧算删除类。
// 带够长词干的动词 (delete / remove / destroy ……) 本来就由 deleteStems 认出 Deletes / Removes, 这里再登记一份只是明确契约。
var pluralVerbs = []string{
	"delete", "remove", "destroy", "erase", "truncate", "terminate", "uninstall", "deactivate", "unsubscribe", "revoke", "cancel",
}

// deleteNouns 是上面动词的名词写法, 用词形表展开不到。
var deleteNouns = []string{
	"deletion", "removal", "cancellation", "deactivation", "termination", "revocation",
}

// dropObjects 是 drop 后面跟着什么才算删除: Drop table / Drop database 是, "Drop us a line"、"Drop down" 不是。
// drop 单独成词 (整段文字只有它) 也算。
var dropObjects = map[string]bool{
	"table": true, "tables": true, "database": true, "databases": true, "db": true, "schema": true,
	"collection": true, "collections": true, "index": true, "indexes": true, "indices": true,
	"column": true, "columns": true, "view": true, "views": true, "user": true, "users": true,
	"all": true, "everything": true, "data": true, "cache": true, "account": true, "record": true, "records": true,
}

// deleteStems 是够长、不会和别的词撞车的前缀: removeall、deleteall、purgecache 这种
// 全小写连写 (没有分隔符也没有驼峰边界) 靠它认出来。短词 (drop / clear / wipe / cancel) 不做前缀匹配:
// dropdown、clearance、clearfix 是正常的页面词。
var deleteStems = []string{
	"delete", "remove", "destroy", "purge", "terminate", "truncate", "uninstall", "deactivate",
	"unsubscribe", "revoke", "logout", "logoff", "signout", "signoff",
}

// pastTails 是动词词干后面接上去就成了过去式 / 进行式的尾巴: deleted、removed、destroyed、destroying ……
// 带这种尾巴的词是描述 ("已删除的"), 不是祈使句, 不按词干前缀判成删除类 (和 deleteVerbs 不收过去式一致)。
var pastTails = map[string]bool{"d": true, "ed": true, "ing": true}

// deleteCJK 是不分词、直接按子串找的中日韩写法 (含繁体 / 日文 / 韩文的删除、登出、注销、取消)。
// 同样需要负责人复核。
var deleteCJK = []string{
	"删除", "移除", "清空", "注销", "退出登录", "取消", "卸载", "停用", "销毁", "清除", "作废", "삭제",
	"刪除", "登出", "註銷", "削除", "ログアウト", "로그아웃", "취소",
}

// cjkBenignPhrases 是"含有删除类词的子串、说的却是别的事"的日常词组。CJK 没有空格分词, deleteCJK 只能按子串找,
// 短词 (登出 / 取消 / 停用 / 注销 / 作废) 会在日常词里误中: 刊登出租 (发布房源)、获取消息、领取消费券、备注销售价、
// 暂停用餐、制作废料 ……。一个良性的发布 / 获取表单被当成登出或取消丢掉, 是比改动前更差的漏扫。
// 判断前先把这些词组整段抹掉 (换成空格), 剩下的再按 deleteCJK 找 —— 紧挨着的真删除词 ("刊登出租 登出") 仍然认得出。
//
// 逐个复核过 deleteCJK 的结果 (2026-10-01):
//   - 登出: 刊登出租 / 刊登出售 / 刊登出來, 以及 登 + 出租 / 出售 / 出讓 / 出賣 / 出來 / 出生 的连写; 不抹 "登出現有裝置" (那是真登出);
//   - 取消: 获取消息 / 领取消费券 / 采取消极 / 吸取消化 / 提取消耗 / 获取消毒液 / 争取消防;
//   - 注销: 备注销售 / 备注销量; 停用: 停用词 / 暂停用餐; 作废: 制作废 / 工作废 / 操作废 / 创作废 / 著作废 / 耕作废 / 动作废;
//   - 删除 / 移除 / 清空 / 清除 / 卸载 / 销毁 / 退出登录 / 日韩写法: 没找到日常词里的子串用法, 不动。
//
// 只抹得准的词组, 不扩大成"前后字符"的泛规则: 抹多了会让真正的登出 / 取消漏过去 (登出帳號、取消订单必须仍然丢)。
var cjkBenignPhrases = []string{
	"刊登出", "登出租", "登出售", "登出讓", "登出让", "登出賣", "登出卖", "登出來", "登出来", "登出生",
	"取消息", "取消费", "取消費", "取消化", "取消极", "取消極", "取消耗", "取消毒", "取消防",
	"注销售", "注销量", "停用词", "停用詞", "停用餐",
	"制作废", "工作废", "操作废", "创作废", "著作废", "耕作废", "动作废", "動作废",
}

// cjkStateMarks 是放在动词前面表示"已经发生 / 被怎样"的字: 已取消订单、被删除的评论、未注销。
// 这是描述, 不是祈使句, 与英文只收原形、不收 deleted / cancelled 一致 (见 deleteVerbs)。
var cjkStateMarks = []string{"已", "被", "未"}

// cjkStateSuffixes 是日韩文里"……済み / ……된"这类已完成的写法。
var cjkStateSuffixes = []string{"削除済", "삭제된", "삭제됨", "취소된", "취소됨", "ログアウト済"}

// cjkBenign 把上面三张表合成一个替换器 (strings.Replacer 同一位置按参数先后取第一个命中的, 各词组之间不会互相吞掉对方)。
var cjkBenign = buildCJKBenign()

func buildCJKBenign() *strings.Replacer {
	var pairs []string
	for _, w := range cjkBenignPhrases {
		pairs = append(pairs, w, " ")
	}
	for _, m := range cjkStateMarks {
		for _, w := range deleteCJK {
			pairs = append(pairs, m+w, " ")
		}
	}
	for _, w := range cjkStateSuffixes {
		pairs = append(pairs, w, " ")
	}
	return strings.NewReplacer(pairs...)
}

// deleteWordSet 是动词原形及 pluralVerbs 的第三人称 (+s) 展开出来的整词表, 外加名词写法。
// 没有 +es: 这些动词没有一个以 s / x / ch / sh 结尾, es 形式 (deletees ……) 不是任何真实的词。
var deleteWordSet = buildDeleteWordSet()

func buildDeleteWordSet() map[string]bool {
	m := make(map[string]bool, len(deleteVerbs)+len(pluralVerbs)+len(deleteNouns))
	for _, v := range deleteVerbs {
		m[v] = true
	}
	for _, v := range pluralVerbs {
		m[v+"s"] = true
	}
	for _, w := range deleteNouns {
		m[w] = true
	}
	return m
}

// splitWords 把一段文字拆成小写的词: 非字母 (空格、下划线、横线、点、数字) 是分隔,
// 小写接大写的位置 (btnDelete) 也切开。
func splitWords(s string) []string {
	var out []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	var prev rune
	for _, r := range s {
		if !unicode.IsLetter(r) {
			flush()
			prev = 0
			continue
		}
		if unicode.IsLower(prev) && unicode.IsUpper(r) {
			flush()
		}
		cur = append(cur, r)
		prev = r
	}
	flush()
	return out
}

// deleteWord 判断一个词是不是删除类动词: 整词命中, 或以够长的动词词干开头 (过去式 / 进行式的尾巴除外)。
func deleteWord(w string) bool {
	if deleteWordSet[w] {
		return true
	}
	for _, st := range deleteStems {
		if strings.HasPrefix(w, st) {
			return !pastTails[w[len(st):]]
		}
	}
	return false
}

// destructiveText 判断一段名字 / 取值 / 按钮文字是不是在说删除类操作。
// 按词判断, 不做子串匹配: dropdown、banner、clearance 都不算。
func destructiveText(s string) bool {
	if s == "" {
		return false
	}
	cjk := cjkBenign.Replace(s)
	for _, w := range deleteCJK {
		if strings.Contains(cjk, w) {
			return true
		}
	}
	toks := splitWords(s)
	for i, t := range toks {
		next := ""
		if i+1 < len(toks) {
			next = toks[i+1]
		}
		if t == "drop" { // drop 要看它丢的是什么: Drop table 是, Drop down / "Drop us a line" 不是
			if dropObjects[next] || (next == "" && len(toks) == 1) {
				return true
			}
			continue
		}
		if deleteWord(t) {
			return true
		}
		// "sign out" / "log out" / "log off" 拆成了两个词, 并回去再看一次
		if next != "" && deleteWordSet[t+next] {
			return true
		}
	}
	return false
}

// hasVisibleLabel 判断一段文字是不是"看得见的标签": 去空白后多于一个字符。
// 单个字符 (x / × / ✕ / 🗑) 是图标按钮的字形, 不说明按钮是干什么的, 这时还要看 title / aria-label。
func hasVisibleLabel(s string) bool {
	return utf8.RuneCountInString(strings.TrimSpace(s)) > 1
}

// submitLabel 把一个提交控件的名字、取值和可见文字 (按钮内文字、图片按钮的 alt) 拼成一段话。
// title / aria-label 只在控件没有可见文字时才看: 它们常是一句话的提示 ("Search or clear filters"),
// 夹带一个删除类词不说明按钮会删东西; 图标按钮 (没有文字) 才靠它们认出是 Delete。
func submitLabel(x *html.Node, name string) string {
	var b strings.Builder
	b.WriteString(name)
	visible := false
	for _, k := range []string{"value", "alt"} {
		if v, ok := attr(x, k); ok && v != "" {
			b.WriteByte(' ')
			b.WriteString(v)
			if !strings.EqualFold(x.Data, "button") && hasVisibleLabel(v) { // button 的 value 不显示在界面上
				visible = true
			}
		}
	}
	if strings.EqualFold(x.Data, "button") {
		t := textOf(x)
		b.WriteByte(' ')
		b.WriteString(t)
		visible = hasVisibleLabel(t)
	}
	if !visible {
		for _, k := range []string{"title", "aria-label"} {
			if v, ok := attr(x, k); ok && v != "" {
				b.WriteByte(' ')
				b.WriteString(v)
			}
		}
	}
	s := b.String()
	if len(s) > maxSubmitLabel {
		s = s[:maxSubmitLabel]
	}
	return s
}

// formIsDestructive 判断一个表单按默认值提交会不会是一次删除类操作。
//
//	a. 动作字段 (_method / action / op / cmd ……) 的取值里有删除类词 —— 这是字段自己说的;
//	b. 表单有可点的提交按钮, 而且每一个的名字 + 取值 + 文字都是删除类 —— 用户唯一能做的就是删。
//
// 有一个正常的提交按钮 (保存、搜索、发表) 就不算: 表单照常探测, 删除按钮的名字不并进默认字段 (见 parseForm),
// 所以 Save + Delete 两个具名按钮的表单发出去的是 action=save, 不是最后一个按钮的 delete。
// 没有任何提交控件的表单 (靠脚本提交) 只看 a。
func formIsDestructive(f *Form) bool {
	if f == nil {
		return false
	}
	for _, name := range f.Order {
		low := strings.ToLower(strings.TrimSpace(name))
		if !verbFieldNames[low] {
			continue
		}
		v := f.Fields[name]
		if destructiveText(v) {
			return true
		}
		if skipMethodOverrideWrites && low == "_method" {
			switch strings.ToLower(strings.TrimSpace(v)) {
			case "put", "patch":
				return true
			}
		}
	}
	// 一个"能点的提交控件"都没有的表单, 只可能由 JS 提交。
	// 这时上面那条计数判据恒不成立 (submitTotal == 0), 于是在加这一条之前,
	// 批量删除表单只要把按钮写成 disabled / type=button / 干脆用 <a>, 就会被当成良性表单登记,
	// 探测阶段真的往它发 POST, 报文体还带着表单自己那个有效的 CSRF 令牌。
	// 2026-10-09 实测四种形状全部漏过 (见 formguard_deadbtn_test.go)。
	//
	// 两道收口, 为的是只盖住真正有危害的那一类, 不动既有行为:
	//
	// 1. 只看非 GET 的表单。GET 表单按默认值提交删不掉东西 (整个爬虫也只跟进 GET),
	//    而"按钮文字里带 remove/clear"在搜索表单上极常见 —— `<button type=button>Remove filter</button>`
	//    删的是一个筛选条件, 不是数据。不收这一道会丢掉一片正常的搜索框 (既有守门
	//    TestBenignFormsKept 的 only-type-button-remove 就是这个形状, 实测会被误丢)。
	// 2. 只在 submitTotal == 0 时才看这条证据。带着能点提交按钮的表单 (包括
	//    "Save + 灰着的 Delete"、"Save + type=button 的 Delete") 行为与加这一条之前逐字一致 ——
	//    那类表单按默认值提交走的是 Save, 已经由 submit() 不并入删除类按钮的名字保证了。
	if f.Method != "GET" && f.submitTotal == 0 && f.deadDestructive {
		return true
	}
	return f.submitTotal > 0 && f.submitBenign == 0
}

// deadClickLabel 取一个"看着能点、但不是提交控件"的元素的文字 (<a>、role=button 的 div/span)。
// 不是这两类就返回空串。
//
// title / aria-label 只在没有可见文字时才看, 口径同 submitLabel: 它们常是一句话的提示,
// 夹带一个删除类词不说明这个东西会删数据; 图标按钮 (没有文字) 才靠它们认出来。
func deadClickLabel(x *html.Node) string {
	tag := strings.ToLower(x.Data)
	if tag != "a" {
		r, ok := attr(x, "role")
		if !ok || !strings.EqualFold(strings.TrimSpace(r), "button") {
			return ""
		}
	}
	if t := textOf(x); hasVisibleLabel(t) {
		return t
	}
	for _, k := range []string{"title", "aria-label"} {
		if v, ok := attr(x, k); ok && v != "" {
			return v
		}
	}
	return ""
}

// formIsDialog 判断表单是不是 method=dialog: 它只是关弹窗, 浏览器不会发任何请求。
func formIsDialog(n *html.Node) bool {
	v, ok := attr(n, "method")
	return ok && strings.EqualFold(strings.TrimSpace(v), "dialog")
}

// extractForm 把一个 <form> 节点登记进页面信息: 弹窗表单不登记, 破坏性表单丢掉并计数,
// 其余的连同 formaction 变体一起登记。
//
// 丢弃发生在这里, 不在抓取器后面: 变体也一并不生成, pointsFromForm 照旧原样。
func extractForm(info *PageInfo, docURL, base *url.URL, n *html.Node, own *formOwn) {
	if formIsDialog(n) {
		return
	}
	f := parseForm(docURL, base, n, own)
	if formIsDestructive(f) {
		info.DroppedForms++
		return
	}
	info.Forms = append(info.Forms, f)
	// 带 formaction 的提交按钮会顶掉表单自己的 action。
	// 同一组字段能打到好几个接口, 只认 form.action 就只看到其中一个。
	for _, ov := range formOverrides(base, n, own) {
		info.Forms = append(info.Forms, applyOverride(f, ov))
	}
}
