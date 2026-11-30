package crawler

import "testing"

// The destructive-word verdict is "by word", not by substring: these tables are the whole contract of
// that rule.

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
			t.Errorf("%q should be classed destructive", s)
		}
	}
	no := []string{
		"", "save", "Save", "search", "post", "update", "dropdown", "drop-down", "Drop Down", "banner", "clearance", "clearfix",
		"signal", "sign in", "log in", "login", "logo", "submit", "OK", "go", "preview", "publish", "archive", "export",
		"vodka", "wiper", "removable", "ban",
		// A descriptive past or progressive form is not an imperative (see deleteVerbs): "Search deleted items", hide_cancelled
		"deleted", "deleting", "Removing", "canceled", "cancelled", "Show cancelled orders", "Search deleted items", "hide_cancelled",
		"destroyed", "purged", "Drop us a line", "Price drops", "Dropped",
	}
	for _, s := range no {
		if destructiveText(s) {
			t.Errorf("%q should not be classed destructive", s)
		}
	}
}

// formIsDestructive's interface contract: judging a Form directly (for other callers at run time), with
// the action field name matched case-insensitively.
func TestFormIsDestructiveOnFields(t *testing.T) {
	mk := func(pairs ...string) *Form {
		f := &Form{Fields: map[string]string{}}
		for i := 0; i+1 < len(pairs); i += 2 {
			f.add(pairs[i], pairs[i+1])
		}
		return f
	}
	if !formIsDestructive(mk("_METHOD", "Delete")) {
		t.Error("_METHOD=Delete should be classed destructive (the field name is case-insensitive)")
	}
	if !formIsDestructive(mk("q", "x", "Action", "remove_all")) {
		t.Error("Action=remove_all should be classed destructive")
	}
	for _, f := range []*Form{
		mk("_method", "put"), mk("_method", "patch"), mk("q", "delete"), mk("action", "save"), mk("note", "remove_all"), nil,
	} {
		if formIsDestructive(f) {
			t.Errorf("should not be classed destructive: %+v", f)
		}
	}
	// The product trade-off switch is off by default: _method=put / patch is not dropped
	if skipMethodOverrideWrites {
		t.Error("skipMethodOverrideWrites should be false by default")
	}
}

// A dropped form must be counted (the coverage report / the diagnostics read it); a kept one is not.
func TestDroppedFormsCounted(t *testing.T) {
	info := guardForms(t, `
		<form method=post action="/a"><input type=hidden name=_method value=delete></form>
		<form method=post action="/b"><button>Sign out</button></form>
		<form method=post action="/c"><input name=body><button>Post</button></form>`)
	if info.DroppedForms != 2 {
		t.Errorf("DroppedForms should be 2, got %d", info.DroppedForms)
	}
	if len(info.Forms) != 1 || info.Forms[0].Action != "https://ex.com/c" {
		t.Errorf("only /c should be left, got %v", formActions(info))
	}
}
