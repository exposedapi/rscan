package crawler

import (
	"fmt"
	"strings"
	"testing"
)

// 这组测试守的是 H1F 复审 (REVIEW #2) 之后补上的五处:
//  1. 短的 CJK 删除类词按子串找, 会在日常词里误中 (刊登出租 里的 登出、获取消息 里的 取消 ……) ——
//     一个良性的"发布出租"表单被当成登出丢掉, 是比改动前更差的漏扫, 必须逐个挡住, 同时真正的登出 / 取消仍然要丢;
//  2. form= 把后代控件挪去的目标表单已经被自己的字段占满时, 控件不能两边都没有 (改动前它留在原表单);
//  3. 复数 (s) 只给不会有歧义的动词展开: "Shop wipes" 的 wipes 是名词, 不是 "擦除";
//  4. 变异审查找出的 7 处断言缺口;
//  5. 单选组没人选中时取最后一个 (改动前的口径), 钉死, 不改。

// ---------- 1. CJK 词的日常用法 ----------

// 标签里带着删除类词的子串, 但整句说的是别的 (发布 / 获取 / 备注 / 暂停用餐 / 制作 ……) 或是在描述已经发生的事 (已取消)。
// 这些表单的唯一提交按钮就是这个标签, 误判会让整个表单被丢。
func TestCJKBenignLabelsKept(t *testing.T) {
	benign := []string{
		// 登出: 刊登出租 / 刊登出售 / 刊登出來 (发布房源 / 商品) 是分类信息站最常见的提交按钮
		"刊登出租", "刊登出售", "刊登出來", "刊登出来", "刊登出版廣告", "刊登出去", "免費登出租屋資訊", "登出售二手", "登出讓", "登出让", "登出賣", "登出卖",
		// 取消: 获取消息 / 领取消费券 / 采取消极态度 / 吸取消化 / 提取消耗 都含有"取消"二字
		"获取消息", "領取消費券", "采取消极", "吸取消化", "提取消耗", "获取消毒液", "争取消防",
		// 注销: 备注销售 / 备注销量; 停用: 停用词 / 暂停用餐; 作废: 制作废料 / 工作废水
		"备注销售价", "备注销量", "停用词表", "暂停用餐", "制作废料", "工作废水", "创作废稿",
		// 描述性的状态 (已 / 被 / 未 + 动词) 不是祈使句, 与英文 "Search deleted items" 同理
		"已取消订单", "查看已删除的帖子", "已注销账号", "被删除的评论", "未取消", "已停用", "削除済み", "삭제된 글", "취소된 주문",
	}
	for _, l := range benign {
		if destructiveText(l) {
			t.Errorf("%q 不是删除类, destructiveText 误判", l)
		}
		info := guardForms(t, `<form action=/s method=post><input name=title><button type=submit>`+l+`</button></form>`)
		if len(info.Forms) != 1 {
			t.Errorf("良性 CJK 标签 %q 的表单必须保留, 实际 %v dropped=%d", l, formActions(info), info.DroppedForms)
		}
	}
	// 同一批词放进动作字段的取值里也一样 (verbFieldNames 走同一个 destructiveText)
	info := guardForms(t, `<form action=/s method=post><input type=hidden name=mode value="已取消订单"><input name=q><button>Go</button></form>`)
	if len(info.Forms) != 1 {
		t.Errorf("mode=已取消订单 是描述性的, 表单必须保留, 实际 %v", formActions(info))
	}
}

// 对照: 真正的登出 / 取消 / 删除写法一个都不能漏 (包括紧挨着良性词的组合: 删除已取消的订单仍是删除)。
func TestCJKDestructiveLabelsStillDropped(t *testing.T) {
	destructive := []string{
		"登出", "登出帳號", "登出系統", "登出账号", "请登出", "登出現有裝置", "确认登出", "退出登录", "安全退出登录",
		"取消", "取消订单", "取消订阅", "取消自动续费", "取消预约", "取消关注", "撤销并取消",
		"删除", "删除已取消的订单", "刪除已選取的項目", "移除", "清空", "清空购物车", "清除", "注销", "注销账号", "卸载", "停用", "停用账号", "销毁", "作废", "单据作废", "操作作废",
		"削除", "ログアウト", "삭제", "로그아웃", "취소", "註銷", "刪除",
		// 良性词和真删除并排: 良性部分被剥掉之后, 剩下的删除类词仍要认出
		"刊登出租 登出", "获取消息 取消", "已取消 删除",
	}
	for _, l := range destructive {
		if !destructiveText(l) {
			t.Errorf("%q 是删除类, destructiveText 漏判", l)
		}
		info := guardForms(t, `<form action=/s method=post><input name=title><button type=submit>`+l+`</button></form>`)
		if len(info.Forms) != 0 {
			t.Errorf("删除类 CJK 标签 %q 的唯一提交按钮, 表单应丢弃, 实际 %v", l, formActions(info))
		}
	}
}

// ---------- 2. form= 目标已被自己的字段占满 ----------

// 复现 (审查者): 目标 B 有 64 个自己的字段, 外层表单 A 里的 special 写了 form=B。
// 改前: special 被从 A 里挪走, 补进 B 时又因为 B 已满被跳过 —— 两边都没有。改动前 (BASE) 它留在 A。
func TestFormAttrDescendantStaysWhenTargetAlreadyFull(t *testing.T) {
	build := func(nOwn int) string {
		var b strings.Builder
		b.WriteString(`<form id=A action="/a" method=post><input name=keep><input name=special form=B></form>`)
		b.WriteString(`<form id=B action="/b" method=post>`)
		for i := 0; i < nOwn; i++ {
			fmt.Fprintf(&b, `<input name=own%d>`, i)
		}
		b.WriteString(`</form>`)
		return b.String()
	}
	// 目标恰好 maxFieldsPerForm 个自己的字段: 装不下, special 留在 A
	info := guardForms(t, build(maxFieldsPerForm))
	a, bb := fieldsOf(info, "https://ex.com/a"), fieldsOf(info, "https://ex.com/b")
	if _, has := a["special"]; !has {
		t.Errorf("B 已满装不下, special 必须留在 A (BASE 的行为): A=%v", a)
	}
	if len(bb) != maxFieldsPerForm {
		t.Errorf("B 自己的 %d 个后代字段一个不砍, 实际 %d", maxFieldsPerForm, len(bb))
	}
	if _, has := bb["special"]; has {
		t.Errorf("B 已满, special 不该出现在 B")
	}
	// 对照: 少一个自己的字段, 装得下 —— 照常挪走 (H1F 的 form= 支持不能被这条挡掉)
	info = guardForms(t, build(maxFieldsPerForm-1))
	a, bb = fieldsOf(info, "https://ex.com/a"), fieldsOf(info, "https://ex.com/b")
	if _, has := bb["special"]; !has {
		t.Errorf("B 还有一个名额, special 应挪到 B: B 有 %d 个字段", len(bb))
	}
	if _, has := a["special"]; has {
		t.Errorf("special 已挪到 B, 不该还在 A: %v", a)
	}
	if _, has := a["keep"]; !has {
		t.Errorf("A 自己的 keep 不能丢: %v", a)
	}
}

// 边界: 目标有 62 个自己的字段, 外层有三个写了 form=B 的后代 —— 前两个挪得进 (62+0, 62+1 < 64), 第三个 (62+2) 装不下, 留在 A。
// 每个控件必须恰好出现在一个表单里 (不能两边都没有, 也不能两边都有)。
func TestFormAttrDescendantsFillTargetThenStay(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<form id=A action="/a" method=post><input name=keep><input name=m1 form=B><input name=m2 form=B><input name=m3 form=B></form>`)
	b.WriteString(`<form id=B action="/b" method=post>`)
	for i := 0; i < maxFieldsPerForm-2; i++ {
		fmt.Fprintf(&b, `<input name=own%d>`, i)
	}
	b.WriteString(`</form>`)
	info := guardForms(t, b.String())
	a, bb := fieldsOf(info, "https://ex.com/a"), fieldsOf(info, "https://ex.com/b")
	for _, n := range []string{"m1", "m2", "m3"} {
		_, inA := a[n]
		_, inB := bb[n]
		if inA == inB {
			t.Errorf("%s 必须恰好在一个表单里 (A=%v B=%v)", n, inA, inB)
		}
	}
	if _, has := bb["m1"]; !has {
		t.Errorf("m1 装得进 B")
	}
	if _, has := bb["m2"]; !has {
		t.Errorf("m2 装得进 B")
	}
	if _, has := a["m3"]; !has {
		t.Errorf("m3 装不下, 应留在 A: A=%v", a)
	}
	if len(bb) != maxFieldsPerForm {
		t.Errorf("B 应恰好 %d 个字段, 实际 %d", maxFieldsPerForm, len(bb))
	}
}

// 目标表单自己的"字段数"按不同的名字算 (同名的单选 / 复选组只占一个名额): 70 个同名单选 + 1 个别的, 远没到上限, special 照常挪走。
func TestFormAttrTargetOwnCountIsDistinctNames(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<form id=A action="/a" method=post><input name=keep><input name=special form=B></form>`)
	b.WriteString(`<form id=B action="/b" method=post><input name=other>`)
	for i := 0; i < maxFieldsPerForm+6; i++ {
		fmt.Fprintf(&b, `<input type=radio name=grp value=v%d>`, i)
	}
	b.WriteString(`</form>`)
	info := guardForms(t, b.String())
	if _, has := fieldsOf(info, "https://ex.com/b")["special"]; !has {
		t.Errorf("同名单选组只占一个名额, special 应挪到 B: %v", fieldsOf(info, "https://ex.com/b"))
	}
	if _, has := fieldsOf(info, "https://ex.com/a")["special"]; has {
		t.Errorf("special 已挪到 B, 不该还在 A")
	}
}

// 不属于任何表单的控件 (orphan) 写了 form=B: 目标满了就补不进去 —— 和改动前一样没有它 (改动前根本不认 form=), 但 B 自己的字段一个不动。
func TestFormAttrOrphanIntoFullTargetChangesNothing(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<input name=orph form=B><form id=B action="/b" method=post>`)
	for i := 0; i < maxFieldsPerForm; i++ {
		fmt.Fprintf(&b, `<input name=own%d>`, i)
	}
	b.WriteString(`</form>`)
	bb := fieldsOf(guardForms(t, b.String()), "https://ex.com/b")
	if len(bb) != maxFieldsPerForm {
		t.Errorf("B 应恰好 %d 个自己的字段, 实际 %d", maxFieldsPerForm, len(bb))
	}
	if _, has := bb["orph"]; has {
		t.Errorf("B 已满, orph 补不进去")
	}
}

// ---------- 3. 复数只给不会有歧义的动词 ----------

// wipes / baby wipes 是名词 (湿巾), "Shop wipes" 是良性的商品搜索按钮; 祈使的 Wipe 仍是删除类。
func TestPluralOnlyForUnambiguousVerbs(t *testing.T) {
	benign := []string{"Shop wipes", "Baby wipes", "Wipes", "wipes_category", "Clearing house", "Buy wipes online"}
	for _, l := range benign {
		if destructiveText(l) {
			t.Errorf("%q 里的 wipes 是名词, 不该判为删除类", l)
		}
		info := guardForms(t, `<form action=/shop method=get><input name=q><button type=submit>`+l+`</button></form>`)
		if len(info.Forms) != 1 {
			t.Errorf("良性标签 %q 的表单必须保留, 实际 %v", l, formActions(info))
		}
	}
	destructive := []string{
		"Wipe", "Wipe data", "Wipe all", "Clear", "Clear cache", "Purge", "Purge cache",
		// 第三人称 (无歧义的动词) 仍然是删除类
		"Deletes", "Removes", "Destroys", "Erases", "Cancels", "Revokes", "Terminates", "Uninstalls", "Deactivates", "Unsubscribes",
	}
	for _, l := range destructive {
		if !destructiveText(l) {
			t.Errorf("%q 应判为删除类", l)
		}
		info := guardForms(t, `<form action=/s method=post><input name=q><button type=submit>`+l+`</button></form>`)
		if len(info.Forms) != 0 {
			t.Errorf("删除类标签 %q 的唯一提交按钮, 表单应丢弃, 实际 %v", l, formActions(info))
		}
	}
}

// ---------- 4. 变异审查找出的断言缺口 ----------

// (1) selected 的选项 value 是删除类、文字却是良性的 ("Archive"): 不能被选作默认值 (只看文字的话会漏掉)。
func TestSelectSelectedDeleteValueWithBenignTextIgnored(t *testing.T) {
	cases := []struct{ name, opts, want string }{
		{"value-delete-text-benign", `<option value=keep>Keep</option><option value=delete selected>Archive</option>`, "keep"},
		{"value-remove_all-text-benign", `<option value=a>Alpha</option><option value=remove_all selected>Archive</option>`, "a"},
		{"text-delete-value-benign", `<option value=keep>Keep</option><option value=arch selected>Delete all</option>`, "keep"},
		{"control-benign-selected-wins", `<option value=keep>Keep</option><option value=arch selected>Archive</option>`, "arch"},
	}
	for _, c := range cases {
		info := guardForms(t, `<form action="/f" method=post><select name=pick>`+c.opts+`</select><input name=q></form>`)
		if len(info.Forms) != 1 || info.Forms[0].Fields["pick"] != c.want {
			t.Errorf("%s: 默认应为 %q, 实际 %v", c.name, c.want, info.Forms)
		}
	}
}

// (2) 进行式 / 过去式 (Destroying / Uninstalling ……) 是描述, 不是祈使句。
func TestParticipleLabelsAreBenign(t *testing.T) {
	for _, l := range []string{"Destroying", "Uninstalling", "Destroyed", "Uninstalled", "Deactivating", "Revoked", "Terminating", "Purging", "Erased"} {
		if destructiveText(l) {
			t.Errorf("%q 是描述性的, 不该判为删除类", l)
		}
		info := guardForms(t, `<form action=/s method=get><input name=q><button type=submit>`+l+`</button></form>`)
		if len(info.Forms) != 1 {
			t.Errorf("%q 的表单必须保留, 实际 %v", l, formActions(info))
		}
	}
	for _, l := range []string{"Destroy", "Uninstall", "Deactivate"} {
		if !destructiveText(l) {
			t.Errorf("对照: %q 是祈使句, 应判为删除类", l)
		}
	}
}

// (3) 可见文字的长度边界: 两个字符 (OK / Go) 已经算"看得见的标签", 这时 title / aria-label 里的 Delete 不再被看。
// 一个字符 (× / x) 才是图标字形, 要靠 title / aria-label。
func TestTwoCharVisibleLabelBeatsDestructiveTitle(t *testing.T) {
	kept := []string{
		`<button title="Delete">OK</button>`,
		`<button aria-label="Remove">Go</button>`,
		`<input type=submit value="OK" title="Delete">`,
		`<input type=image src=/i.png alt="Go" title="Sign out">`,
		`<button title="Delete">好的</button>`,
	}
	for _, b := range kept {
		info := guardForms(t, `<form action=/s method=post><input name=q>`+b+`</form>`)
		if len(info.Forms) != 1 {
			t.Errorf("%s: 两个字符已是可见标签, title / aria 不该丢表单, 实际 %v", b, formActions(info))
		}
	}
	dropped := []string{
		`<button title="Delete">x</button>`,
		`<button aria-label="Remove">×</button>`,
		`<button title="Delete"> </button>`,
		`<button title="Delete">删</button>`,
	}
	for _, b := range dropped {
		info := guardForms(t, `<form action=/s method=post><input name=q>`+b+`</form>`)
		if len(info.Forms) != 0 {
			t.Errorf("%s: 单字符 / 空标签是图标按钮, 靠 title 认出删除, 应丢弃, 实际 %v", b, formActions(info))
		}
	}
}

// (5) Drop 后面跟的是被删的对象才算: Drop all / Drop everything / Drop data ……
func TestDropObjectsAreDestructive(t *testing.T) {
	for _, l := range []string{"Drop all", "Drop everything", "Drop data", "Drop cache", "Drop account", "Drop users", "Drop records", "Drop index", "Drop schema"} {
		if !destructiveText(l) {
			t.Errorf("%q 应判为删除类", l)
		}
		info := guardForms(t, `<form action=/s method=post><input name=q><button type=submit>`+l+`</button></form>`)
		if len(info.Forms) != 0 {
			t.Errorf("%q 的唯一提交按钮, 表单应丢弃, 实际 %v", l, formActions(info))
		}
	}
	for _, l := range []string{"Drop us a line", "Drop down", "Drop it", "Drop by", "Price drops"} {
		if destructiveText(l) {
			t.Errorf("对照: %q 不是删除类", l)
		}
	}
}

// (6) 按钮标签只看前 maxSubmitLabel 字节: 之后的 Delete 不看 (一个塞满文字的按钮不拖慢解析、也不因深处的词被丢);
// 之内的照常认。
func TestSubmitLabelTruncatedAtMax(t *testing.T) {
	filler := strings.Repeat("a ", maxSubmitLabel) // 远超上限的良性文字
	far := guardForms(t, `<form action=/s method=post><input name=q><button>`+filler+` Delete</button></form>`)
	if len(far.Forms) != 1 {
		t.Errorf("Delete 在标签的 %d 字节之后, 不该被看到, 实际 %v", maxSubmitLabel, formActions(far))
	}
	near := guardForms(t, `<form action=/s method=post><input name=q><button>Delete `+filler+`</button></form>`)
	if len(near.Forms) != 0 {
		t.Errorf("Delete 在标签开头, 应丢弃, 实际 %v", formActions(near))
	}
	// 边界: 词刚好落在上限以内 (标签 = 名字 "" + 空格 + 文字, 所以文字从第 2 个字节起)
	edge := strings.Repeat("a ", (maxSubmitLabel-8)/2) + "Delete"
	in := guardForms(t, `<form action=/s method=post><input name=q><button>`+edge+`</button></form>`)
	if len(in.Forms) != 0 {
		t.Errorf("Delete 完整落在上限以内, 应丢弃, 实际 %v", formActions(in))
	}
	// 直接验长度: 标签最多 maxSubmitLabel 字节
	doc := mustParseHTML(t, `<button>`+filler+`</button>`)
	if got := submitLabel(findFirst(doc, "button"), ""); len(got) != maxSubmitLabel {
		t.Errorf("submitLabel 应截到 %d 字节, 实际 %d", maxSubmitLabel, len(got))
	}
}

// (7) 指纹只看前 fingerprintMaxAttrs 个属性: 用行为验边界 (foster parent 互换的两个表单, 只在某一个序号的属性上不同)。
// 第 fingerprintMaxAttrs 个 (最后一个被看的) 属性不同 -> 指纹不同 -> 一个都不补, 安全;
// 第 fingerprintMaxAttrs+1 个起不看 -> 指纹相同 -> 补全照常进行 (封顶内存的有意取舍, 这里钉死边界, 不是赞同互换)。
func TestFingerprintAttrBoundaryByBehaviour(t *testing.T) {
	swapped := func(commonBefore int) string {
		var pre strings.Builder
		for i := 0; i < commonBefore; i++ {
			fmt.Fprintf(&pre, ` data-c%d=%d`, i, i)
		}
		// 两个表单前 commonBefore 个属性相同, 之后 action 不同; 第一个表单在表格里, 第二个被寄养到表格前面 (DOM 序互换)
		return `<table><form` + pre.String() + ` action="/del" method=post><input name=x></form><input name=hdr><ul><form` +
			pre.String() + ` action="/search" method=get><input name=q></form></ul></table>`
	}
	searchHasX := func(body string) bool {
		_, has := fieldsOf(guardForms(t, body), "https://ex.com/search")["x"]
		return has
	}
	// action 恰好是第 fingerprintMaxAttrs 个属性: 被看到, 指纹不同, 不补
	if searchHasX(swapped(fingerprintMaxAttrs - 1)) {
		t.Error("action 是第 fingerprintMaxAttrs 个属性, 指纹应能区分两个表单, /search 不该拿到 /del 的字段 x")
	}
	// action 是第 fingerprintMaxAttrs+1 个属性: 不被看到, 指纹相同, 补全照旧 (边界钉死)
	if !searchHasX(swapped(fingerprintMaxAttrs)) {
		t.Error("action 是第 fingerprintMaxAttrs+1 个属性, 指纹不看它, 补全应照旧进行 (边界被改动了)")
	}
	// 对照: 靠前就不同的 (action 是第 1 个属性) 一定被挡住
	if searchHasX(swapped(0)) {
		t.Error("action 是第 1 个属性, 指纹应能区分两个表单, /search 不该拿到字段 x")
	}
}

// ---------- 5. 单选组没人选中: 钉死改动前的口径 ----------

// 改动前: 没有 checked 的单选组, 同名的后一个覆盖前一个, 取最后一个。[keep, delete] 的顺序因此默认是 delete —— 这是改动前就有的口径,
// 不是新引入的 (见 choice 的注释), 这里把它精确钉住, 免得有人"顺手修"成另一种不同于改动前的行为。
// 组名不在动词字段表里, 所以不会因"字段说删除"而丢表单; 这个已知口径下的 delete 默认值不由本补丁变化。
func TestRadioUncheckedLastWinsPinnedToBase(t *testing.T) {
	cases := []struct{ order, want string }{
		{`<input type=radio name=z value=keep><input type=radio name=z value=delete>`, "delete"},
		{`<input type=radio name=z value=delete><input type=radio name=z value=keep>`, "keep"},
		{`<input type=radio name=z value=a><input type=radio name=z value=b><input type=radio name=z value=c>`, "c"},
	}
	for _, c := range cases {
		info := guardForms(t, `<form action=/a method=post>`+c.order+`<button>Go</button></form>`)
		if len(info.Forms) != 1 || info.Forms[0].Fields["z"] != c.want {
			t.Errorf("%s: 无 checked 时应取最后一个 %q (改动前的口径), 实际 %v", c.order, c.want, info.Forms)
		}
	}
	// 有 checked 的优先, 但带 checked 的 delete 不算数 (按没选处理, 退回最后一个)
	info := guardForms(t, `<form action=/a method=post><input type=radio name=z value=keep checked><input type=radio name=z value=delete><button>Go</button></form>`)
	if len(info.Forms) != 1 || info.Forms[0].Fields["z"] != "keep" {
		t.Errorf("checked 的 keep 应优先, 实际 %v", info.Forms)
	}
}
