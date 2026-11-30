package scanner

import (
	"testing"

	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/model"
)

// mkSurvival 造一处落点: keep 里的字符原样活着, 其余按 enc 给出的样子被转义。
func mkSurvival(ctx model.Context, quote byte, keep string, enc string) *detect.Survival {
	sv := &detect.Survival{
		Context: ctx, Quote: quote, Complete: true,
		Kept: map[byte]bool{}, Raw: map[byte]string{},
	}
	for _, c := range detect.SpecialChars() {
		alive := false
		for i := 0; i < len(keep); i++ {
			if keep[i] == c {
				alive = true
				break
			}
		}
		sv.Kept[c] = alive
		if alive {
			sv.Raw[c] = string(c)
		} else {
			sv.Raw[c] = enc
		}
	}
	return sv
}

func addRecon(s *Scanner, url, param string, sv *detect.Survival, feasible bool) *model.InjectionPoint {
	p := &model.InjectionPoint{
		Base:     &model.Request{Method: "GET", URL: url},
		Location: model.LocQuery, Name: param,
	}
	s.keepRecon(p, sv, feasible)
	return p
}

// 全站统一转义时, 一处异常都不该报。
//
// 这条对应实测数据: toom.de 上 126 处回显全部被百分号编码, 转义指纹只有两种,
// 关键字符一个都没活下来 —— 那里确实没有可利用的东西, 报出来就是噪声。
func TestNoOutliersWhenSiteEscapesUniformly(t *testing.T) {
	s := New(nil, nil, nil)
	for i := 0; i < 50; i++ {
		// 脚本字符串上下文, 引号和反斜杠全被百分号编码
		sv := mkSurvival(model.CtxScriptString, 0x22, ";=:-+$,", "%22")
		addRecon(s, "https://a.com/p"+string(rune('a'+i%26)), "q", sv, false)
	}
	if got := s.EscapeOutliers(); len(got) != 0 {
		t.Errorf("全站统一转义时应当一处都不报, 实际报了 %d 处", len(got))
	}
}

// 少数派必须被挑出来, 而且要排在最前面。
func TestOutlierWithSurvivingQuoteIsSurfaced(t *testing.T) {
	s := New(nil, nil, nil)
	// 多数派: 脚本字符串里引号被编码
	for i := 0; i < 40; i++ {
		sv := mkSurvival(model.CtxScriptString, 0x22, ";=:-+$,", "%22")
		addRecon(s, "https://a.com/normal"+string(rune('a'+i%26)), "q", sv, false)
	}
	// 少数派: 同样是脚本字符串, 但双引号活了下来
	odd := mkSurvival(model.CtxScriptString, 0x22, "\";=:-+$,", "%22")
	oddPoint := addRecon(s, "https://a.com/legacy", "kw", odd, false)

	got := s.EscapeOutliers()
	if len(got) != 1 {
		t.Fatalf("应当只挑出 1 处异常, 实际 %d 处", len(got))
	}
	if got[0].Point.ID() != oddPoint.ID() {
		t.Errorf("挑出的不是那处少数派: %s", got[0].Point.ID())
	}
	if got[0].Survived != "\"" {
		t.Errorf("活下来的关键字符应当是双引号, 得到 %q", got[0].Survived)
	}
	if got[0].SameShape != 1 {
		t.Errorf("这个转义指纹全站只有一处, SameShape 应当是 1, 得到 %d", got[0].SameShape)
	}
}

// 已经判定可利用的不该再出现在异常列表里 —— 它们已经报成漏洞了。
func TestFeasiblePointsAreNotOutliers(t *testing.T) {
	s := New(nil, nil, nil)
	sv := mkSurvival(model.CtxHTMLText, 0, "<>\"'", "")
	addRecon(s, "https://a.com/x", "q", sv, true)
	if got := s.EscapeOutliers(); len(got) != 0 {
		t.Errorf("可利用的点已经报过漏洞了, 不该再列进异常, 实际 %d 处", len(got))
	}
}

// 关键字符必须按上下文来取, 不能一套字符量到底。
//
// 脚本字符串里尖括号毫无意义 —— 闭合引号才是出路; 拿尖括号去衡量它,
// 会把一批真正的线索判成"没问题"。反过来在 HTML 文本里, 引号又无关紧要。
func TestCriticalCharsAreContextSpecific(t *testing.T) {
	cases := []struct {
		ctx   model.Context
		quote byte
		want  string
	}{
		{model.CtxHTMLText, 0, "<"},
		{model.CtxAttrDouble, 0, "\""},
		{model.CtxAttrSingle, 0, "'"},
		{model.CtxScriptString, 0x27, "'" + string(rune(0x5c))},
		{model.CtxURLAttr, 0, ":"},
		// 正则字面量唯一的出路是用斜杠闭掉它 —— 引号和尖括号在这里都没用
		{model.CtxScriptRegex, 0, "/"},
	}
	for _, c := range cases {
		got := string(criticalChars(c.ctx, c.quote))
		if got != c.want {
			t.Errorf("%s 的关键字符是 %q, 期望 %q", c.ctx, got, c.want)
		}
	}
	// 脚本字符串里尖括号不该被当成突破口
	for _, c := range criticalChars(model.CtxScriptString, 0x22) {
		if c == '<' || c == '>' {
			t.Error("脚本字符串里尖括号不是突破口, 不该算进关键字符")
		}
	}
}

// 越落单的排越前 —— 排序决定了人先看到哪一条。
func TestOutliersSortedByRarity(t *testing.T) {
	s := New(nil, nil, nil)
	// 三处共用一种指纹
	for i := 0; i < 3; i++ {
		sv := mkSurvival(model.CtxAttrDouble, 0, "\"'`", "&lt;")
		addRecon(s, "https://a.com/common"+string(rune('a'+i)), "q", sv, false)
	}
	// 一处独有另一种指纹
	lone := mkSurvival(model.CtxAttrDouble, 0, "\"'`/", "&#60;")
	lonePoint := addRecon(s, "https://a.com/lone", "q", lone, false)

	got := s.EscapeOutliers()
	if len(got) != 4 {
		t.Fatalf("四处关键字符都活着, 应当全报, 实际 %d 处", len(got))
	}
	if got[0].Point.ID() != lonePoint.ID() {
		t.Errorf("最落单的那处应当排第一, 实际第一是 %s (同款 %d 处)",
			got[0].Point.ID(), got[0].SameShape)
	}
}
