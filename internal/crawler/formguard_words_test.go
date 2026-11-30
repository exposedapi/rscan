package crawler

import "testing"

// 删除类词的判定是"按词", 不是子串: 这几个表是判定口径的全部契约。

func TestDestructiveTextWholeWords(t *testing.T) {
	yes := []string{
		"delete", "Delete", "DELETE", "Delete post", "deletion", "btnDelete", "btn_delete", "delete-all",
		"remove", "remove_all", "removeAll", "removeall", "removal", "destroy", "Destroy", "purge", "purgeCache",
		"drop", "Drop table", "wipe", "erase", "truncate", "terminate", "uninstall", "deactivate", "unsubscribe",
		"logout", "log out", "Log Out", "log-off", "sign out", "Sign Out", "sign_out", "signout", "revoke", "cancel", "Cancel order",
		"clear", "clear all", "Clear cache", "Drop", "Drop database", "löschen", "Supprimer",
		"删除", "移除", "清空购物车", "注销", "退出登录", "取消订单", "卸载", "停用", "삭제",
		"刪除", "登出", "註銷", "削除", "ログアウト", "로그아웃", "취소",
	}
	for _, s := range yes {
		if !destructiveText(s) {
			t.Errorf("%q 应判为删除类", s)
		}
	}
	no := []string{
		"", "save", "Save", "search", "post", "update", "dropdown", "drop-down", "Drop Down", "banner", "clearance", "clearfix",
		"signal", "sign in", "log in", "login", "logo", "submit", "OK", "go", "preview", "publish", "archive", "export",
		"vodka", "wiper", "removable", "ban",
		// 描述性的过去式 / 进行式不是祈使句 (见 deleteVerbs): "Search deleted items"、hide_cancelled
		"deleted", "deleting", "Removing", "canceled", "cancelled", "Show cancelled orders", "Search deleted items", "hide_cancelled",
		"destroyed", "purged", "Drop us a line", "Price drops", "Dropped",
	}
	for _, s := range no {
		if destructiveText(s) {
			t.Errorf("%q 不该判为删除类", s)
		}
	}
}

// formIsDestructive 的接口契约: 直接给 Form 判 (供运行期其它调用方使用), 动作字段名不区分大小写。
func TestFormIsDestructiveOnFields(t *testing.T) {
	mk := func(pairs ...string) *Form {
		f := &Form{Fields: map[string]string{}}
		for i := 0; i+1 < len(pairs); i += 2 {
			f.add(pairs[i], pairs[i+1])
		}
		return f
	}
	if !formIsDestructive(mk("_METHOD", "Delete")) {
		t.Error("_METHOD=Delete 应判为破坏性 (字段名不分大小写)")
	}
	if !formIsDestructive(mk("q", "x", "Action", "remove_all")) {
		t.Error("Action=remove_all 应判为破坏性")
	}
	for _, f := range []*Form{
		mk("_method", "put"), mk("_method", "patch"), mk("q", "delete"), mk("action", "save"), mk("note", "remove_all"), nil,
	} {
		if formIsDestructive(f) {
			t.Errorf("不该判为破坏性: %+v", f)
		}
	}
	// 产品取舍的开关默认关: _method=put / patch 不丢
	if skipMethodOverrideWrites {
		t.Error("skipMethodOverrideWrites 默认应为 false")
	}
}

// 被丢弃的表单要计数 (覆盖报告 / 诊断读它); 保留的不计。
func TestDroppedFormsCounted(t *testing.T) {
	info := guardForms(t, `
		<form method=post action="/a"><input type=hidden name=_method value=delete></form>
		<form method=post action="/b"><button>Sign out</button></form>
		<form method=post action="/c"><input name=body><button>Post</button></form>`)
	if info.DroppedForms != 2 {
		t.Errorf("DroppedForms 应为 2, 实际 %d", info.DroppedForms)
	}
	if len(info.Forms) != 1 || info.Forms[0].Action != "https://ex.com/c" {
		t.Errorf("只该留下 /c, 实际 %v", formActions(info))
	}
}
