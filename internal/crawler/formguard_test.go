package crawler

import (
	"net/url"
	"strings"
	"testing"
)

// 这组测试守的是"表单按默认值提交就是删除类操作 → 不登记"。
//
// 破坏性端点的禁令原来只看 action 的地址; 表单自己的默认字段 (_method=delete、action=remove_all)
// 和唯一的提交按钮 (Sign out / 删除) 不在其内, 登录态扫描下会发出带合法令牌的真实删除。
// 失败的方向写在用例名里: Dropped 是有意不再探测的 (损失只限于"唯一能点的就是删除"的表单),
// Kept 是必须原样保留的 (覆盖面一个都不能少)。

func guardForms(t *testing.T, body string) *PageInfo {
	t.Helper()
	base, err := url.Parse("https://ex.com/dir/page.html")
	if err != nil {
		t.Fatal(err)
	}
	return Extract(base, []byte(body))
}

func TestDestructiveFormsDropped(t *testing.T) {
	cases := map[string]string{
		"rails-button_to-delete":     `<form method=post action="/posts/5"><input type=hidden name=_method value=delete><input type=hidden name=authenticity_token value=tok123><input type=submit value=Destroy></form>`,
		"laravel-DELETE-uppercase":   `<form method=post action="/posts/5"><input type=hidden name=_method value="DELETE"><button>Remove</button></form>`,
		"hidden-action-remove_all":   `<form method=post action="/admin/items"><input type=hidden name=action value=remove_all><input name=note></form>`,
		"hidden-op-delete":           `<form method=post action="/x"><input type=hidden name=op value="delete"><input name=note></form>`,
		"hidden-cmd-purge-cache":     `<form method=post action="/x"><input type=hidden name=cmd value="purgeCache"><input name=note></form>`,
		"hidden-do-clear":            `<form method=post action="/x"><input type=hidden name=do value="clear"><input name=n></form>`,
		"only-signout-button":        `<form method=post action="/session"><button>Sign out</button></form>`,
		"only-logout-two-words":      `<form method=post action="/session"><input type=submit value="Log Out"></form>`,
		"only-logoff-word":           `<form method=post action="/session"><input type=submit value="logoff"></form>`,
		"cjk-delete-button":          `<form method=post action="/x"><input type=submit value="删除"></form>`,
		"cjk-logout-button":          `<form method=post action="/x"><button>退出登录</button></form>`,
		"korean-delete-button":       `<form method=post action="/x"><button>삭제</button></form>`,
		"only-cancel-button":         `<form method=post action="/orders/3"><button type=submit>Cancel order</button></form>`,
		"icon-button-aria-delete":    `<form method=post action="/x"><button aria-label="Delete item"><svg></svg></button></form>`,
		"named-delete-button":        `<form method=post action="/x"><button name=btnDelete value=1>OK</button></form>`,
		"image-submit-alt-delete":    `<form method=post action="/x"><input type=image src=/i.png alt="Delete"></form>`,
		"all-submits-destructive":    `<form method=post action="/x"><input type=submit value="Delete"><input type=submit value="Clear all"></form>`,
		"select-default-is-delete":   `<form method=post action="/x"><select name=action><option value=delete>Delete</option><option value=archive>Archive</option></select></form>`,
		"disabled-benign-submit":     `<form method=post action="/x"><button disabled>Save</button><button>Delete</button></form>`,
		"get-form-with-clear-action": `<form method=get action="/list"><input type=hidden name=action value=clear><input name=q></form>`,
	}
	for name, body := range cases {
		info := guardForms(t, body)
		if len(info.Forms) != 0 {
			t.Errorf("%s: 按默认值提交就是删除类操作, 不该登记, 实际 %v", name, formActions(info))
		}
	}
}

// 对照: 这些必须原样保留。尤其是"词只是子串"的 (dropdown / banner) 和"不提交"的 (type=button / reset)。
func TestBenignFormsKept(t *testing.T) {
	cases := map[string]string{
		"search":                    `<form action="/search"><input name=q><button>Search</button></form>`,
		"comment":                   `<form method=post action="/c"><input name=body><input type=submit value=Post></form>`,
		"put-update":                `<form method=post action="/p/1"><input type=hidden name=_method value=put><input name=t><input type=submit value=Update></form>`,
		"patch-update":              `<form method=post action="/p/1"><input type=hidden name=_method value=PATCH><input name=t></form>`,
		"reset-button":              `<form action="/s"><input name=q><input type=reset value=Reset><input type=submit value=Go></form>`,
		"remove-filter-type-btn":    `<form action="/s"><input name=q><button type=button>Remove filter</button><button>Apply</button></form>`,
		"only-type-button-remove":   `<form action="/s"><input name=q><button type=button>Remove filter</button></form>`,
		"no-submit-js-form":         `<form method=post action="/s"><input name=q></form>`,
		"unnamed-save-and-delete":   `<form method=post action="/e"><input name=title><button>Save</button><button>Delete</button></form>`,
		"action-dropdown-value":     `<form method=post action="/s"><input type=hidden name=action value=dropdown><input name=q></form>`,
		"mode-banner-value":         `<form method=post action="/s"><input type=hidden name=mode value=banner><input name=q></form>`,
		"drop-down-two-words":       `<form method=post action="/s"><input type=hidden name=op value="drop-down"><input name=q></form>`,
		"clearance-word":            `<form method=post action="/s"><input type=hidden name=task value="clearance"><input name=q></form>`,
		"free-text-mentions-delete": `<form method=post action="/s"><textarea name=body>please delete my account</textarea><input name=title value="remove me"><button>Send</button></form>`,
		"non-verb-field-delete":     `<form method=post action="/s"><input type=hidden name=label value=delete><input name=q><button>Go</button></form>`,
		"disabled-delete-and-save":  `<form method=post action="/x"><button disabled>Delete</button><button>Save</button></form>`,
		"plain-submit-no-label":     `<form method=post action="/x"><input name=q><input type=submit></form>`,
	}
	for name, body := range cases {
		info := guardForms(t, body)
		if len(info.Forms) != 1 {
			t.Errorf("%s: 正常表单必须保留, 实际 %v", name, formActions(info))
		}
	}
}

// Save + Delete 两个具名按钮: 浏览器只带被点的那个。以前同名字段取最后一个, 发出去的是 delete。
func TestSaveDeleteSameNamedButtonsKeepSave(t *testing.T) {
	info := guardForms(t, `<form method=post action="/e"><input name=title value=t>
		<button name=action value=save>Save</button><button name=action value=delete>Delete</button></form>`)
	if len(info.Forms) != 1 {
		t.Fatalf("应保留这个表单, 实际 %v", formActions(info))
	}
	f := info.Forms[0]
	if f.Fields["action"] != "save" {
		t.Errorf("同名按钮应取正常的 save, 实际 %q", f.Fields["action"])
	}
	n := 0
	for _, name := range f.Order {
		if name == "action" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("提交按钮只该留一个字段, 实际顺序 %v", f.Order)
	}
}

// 名字不同的 Save / Delete: 删除按钮的名字绝不能并进默认字段 (以前两个都带上, 请求里同时有 delete=Delete)。
func TestDeleteNamedButtonNotMergedIntoDefaults(t *testing.T) {
	info := guardForms(t, `<form method=post action="/e"><input name=title value=t>
		<button name=save value=Save>Save</button><button name=delete value=Delete>Delete</button>
		<input type=submit name=btnRemove value="Remove"></form>`)
	if len(info.Forms) != 1 {
		t.Fatalf("应保留这个表单, 实际 %v", formActions(info))
	}
	f := info.Forms[0]
	for _, bad := range []string{"delete", "btnRemove"} {
		if _, has := f.Fields[bad]; has {
			t.Errorf("删除类按钮 %s 的名字不该进默认字段: %v", bad, f.Order)
		}
	}
	if f.Fields["save"] != "Save" || f.Fields["title"] != "t" {
		t.Errorf("正常字段丢了: %v", f.Fields)
	}
}

// 对照: 两个名字不同的正常按钮, 名字都留着 (每个都是服务端会读的参数名, 不能让探测面变小)。
func TestDistinctBenignNamedSubmitsBothKept(t *testing.T) {
	info := guardForms(t, `<form action="/s"><input name=q>
		<button name=search value=1>Search</button><button name=export value=1>Export</button></form>`)
	if len(info.Forms) != 1 {
		t.Fatalf("实际 %v", formActions(info))
	}
	f := info.Forms[0]
	if _, a := f.Fields["search"]; !a {
		t.Errorf("search 丢了: %v", f.Order)
	}
	if _, a := f.Fields["export"]; !a {
		t.Errorf("export 丢了: %v", f.Order)
	}
}

// 同名的两个正常按钮: 取第一个 (以前取最后一个)。只是对齐浏览器"一次只带一个", 不影响登记的名字。
func TestSameNamedBenignSubmitsFirstWins(t *testing.T) {
	info := guardForms(t, `<form method=post action="/e"><input name=t>
		<button name=do value=preview>Preview</button><button name=do value=publish>Publish</button></form>`)
	if len(info.Forms) != 1 || info.Forms[0].Fields["do"] != "preview" {
		t.Errorf("同名正常按钮应取第一个, 实际 %v", info.Forms)
	}
}

// formaction 变体: 按钮标签是删除类的, 它打的是删除接口 (地址里碰巧没有危险词), 不产生变体;
// 正常按钮的 formaction 变体照旧。
func TestDestructiveLabelFormactionVariantSkipped(t *testing.T) {
	info := guardForms(t, `<form method=post action="/posts/5">
		<input name=title value=t>
		<button>Save</button>
		<button formaction="/posts/5/x1">Delete post</button>
		<button formaction="/posts/5/x2" aria-label="Remove">x</button>
		<button formaction="/posts/5/preview">Preview</button>
	</form>`)
	got := strings.Join(formActions(info), " | ")
	if !hasForm(info, "POST https://ex.com/posts/5") || !hasForm(info, "GET https://ex.com/posts/5/preview") && !hasForm(info, "POST https://ex.com/posts/5/preview") {
		t.Errorf("正常表单和正常变体必须保留, 实际 %s", got)
	}
	if strings.Contains(got, "/x1") || strings.Contains(got, "/x2") {
		t.Errorf("删除类按钮的 formaction 不该产生变体, 实际 %s", got)
	}
}

// 整个表单被丢弃时, 它的 formaction 变体也不生成。
func TestDroppedFormHasNoVariants(t *testing.T) {
	info := guardForms(t, `<form method=post action="/posts/5">
		<input type=hidden name=_method value=delete>
		<button formaction="/posts/5/other">Go</button>
	</form>`)
	if len(info.Forms) != 0 {
		t.Errorf("被丢弃的表单不该留下任何变体, 实际 %v", formActions(info))
	}
}

// 单选组取 checked 的那个; 没人选中和改动前一样取最后一个 (见 formfix_test.go);
// 复选框未选中的也照旧登记名字 (探测面不缩小)。
func TestChoiceDefaults(t *testing.T) {
	info := guardForms(t, `<form action="/s">
		<input type=radio name=sort value=a><input type=radio name=sort value=b checked><input type=radio name=sort value=c>
		<input type=radio name=size value=s><input type=radio name=size value=m>
		<input type=checkbox name=opt value=1>
		<input type=hidden name=flag value=0><input type=checkbox name=flag value=1>
	</form>`)
	f := info.Forms[0]
	want := map[string]string{"sort": "b", "size": "m", "opt": "1", "flag": "1"}
	for k, v := range want {
		if f.Fields[k] != v {
			t.Errorf("%s 应为 %q, 实际 %q (字段 %v)", k, v, f.Fields[k], f.Fields)
		}
	}
}

// type=button / reset / file 不提交, 名字不登记; disabled 的普通字段照旧登记 (页面脚本常在提交前启用它们)。
func TestNonSubmittedControlsSkippedDisabledFieldsKept(t *testing.T) {
	info := guardForms(t, `<form method=post action="/s">
		<input type=button name=b1 value=x><input type=reset name=r1><input type=file name=up>
		<button type=button name=b2>x</button>
		<input name=ro readonly value=r><input name=dis disabled value=d>
		<input name=q></form>`)
	f := info.Forms[0]
	for _, bad := range []string{"b1", "r1", "up", "b2"} {
		if _, has := f.Fields[bad]; has {
			t.Errorf("%s 不提交, 不该登记: %v", bad, f.Order)
		}
	}
	for _, good := range []string{"ro", "dis", "q"} {
		if _, has := f.Fields[good]; !has {
			t.Errorf("%s 应登记 (只读 / 禁用的字段名仍是服务端参数): %v", good, f.Order)
		}
	}
}
