package scanner

import (
	"sort"
	"strings"

	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/model"
)

// criticalChars 返回某个上下文里"决定能不能打穿"的字符。
//
// 每种上下文的突破口不同, 拿同一套字符去衡量所有上下文会既漏又吵:
// HTML 文本里没有左尖括号就什么都做不了, 而脚本字符串里根本不需要尖括号 ——
// 闭合掉所在的引号就够了。
func criticalChars(ctx model.Context, quote byte) []byte {
	switch ctx {
	case model.CtxHTMLText, model.CtxRCDATA, model.CtxHTMLComment, model.CtxScriptData:
		return []byte{'<'}
	case model.CtxAttrDouble:
		return []byte{0x22}
	case model.CtxAttrSingle:
		return []byte{0x27}
	case model.CtxAttrUnquoted:
		// 无引号属性里空格就能另起一个属性, 尖括号能直接闭合标签
		return []byte{' ', '>'}
	case model.CtxScriptString:
		// 闭合所在引号是主路; 反斜杠能破坏应用自己的转义, 同样算突破口
		if quote != 0 {
			return []byte{quote, 0x5c}
		}
		return []byte{0x22, 0x27, 0x5c}
	case model.CtxURLAttr:
		// 伪协议要一个冒号
		return []byte{':'}
	case model.CtxScriptBlock, model.CtxEventHandler:
		// 本身就在代码里, 有括号就能调用
		return []byte{'(', ')'}
	case model.CtxScriptRegex:
		// 正则里唯一的出路是用斜杠把它闭合掉
		return []byte{'/'}
	}
	return nil
}

// escapeSignature 把一处回显的转义方式压成一个可比较的指纹。
//
// 同一个框架对全站统一转义, 指纹就会高度重复。落单的那些才值得人看。
func escapeSignature(sv *detect.Survival) string {
	var b strings.Builder
	for _, c := range detect.SpecialChars() {
		if raw, ok := sv.Raw[c]; ok {
			b.WriteByte(c)
			b.WriteByte('>')
			b.WriteString(raw)
			b.WriteByte('|')
		}
	}
	return b.String()
}

// EscapeOutlier 是一处"没打通, 但关键字符活下来了"的回显。
type EscapeOutlier struct {
	Point *model.InjectionPoint
	Info  *reconInfo
	// Survived 是该上下文的关键字符里活下来的那些。
	Survived string
	// SameShape 是全站有多少处回显共用同一个转义指纹。
	//
	// 这个数越小越值得看: 框架统一转义出来的指纹会重复几百次,
	// 只出现一两次的那种, 多半是某段代码走了不同的路径。
	SameShape int
}

// EscapeOutliers 找出转义方式异常、值得人工过一眼的回显。
//
// 解决的是这样一个困境: 一次真实扫描能有几百处"有回显但打不通"的点,
// 全报出来是噪声, 全不报又会把唯一那个漏网的端点一起埋掉。
//
// 判据是"该上下文的关键字符里有任何一个活下来"。框架统一转义的站点上
// 这个条件一个都满足不了 (实测 toom.de 上 126 处回显全部被百分号编码,
// 一处都不会报), 而只要有一段代码漏了引号, 它就会单独跳出来。
func (s *Scanner) EscapeOutliers() []EscapeOutlier {
	s.mu.Lock()
	snapshot := make(map[string]*reconInfo, len(s.recon))
	for k, v := range s.recon {
		snapshot[k] = v
	}
	points := make(map[string]*model.InjectionPoint, len(s.reconPoints))
	for k, v := range s.reconPoints {
		points[k] = v
	}
	s.mu.Unlock()

	// 先统计每种转义指纹出现了多少次, 用来衡量"有多落单"。
	shape := map[string]int{}
	for _, info := range snapshot {
		if info == nil || info.sv == nil || info.feasible {
			continue
		}
		shape[escapeSignature(info.sv)]++
	}

	var out []EscapeOutlier
	for id, info := range snapshot {
		if info == nil || info.sv == nil || info.feasible {
			continue
		}
		sv := info.sv
		var lived []byte
		for _, c := range criticalChars(sv.Context, sv.Quote) {
			if sv.Kept[c] {
				lived = append(lived, c)
			}
		}
		if len(lived) == 0 {
			continue // 关键字符一个都没活, 这就是防护做对了
		}
		p := points[id]
		if p == nil {
			continue
		}
		out = append(out, EscapeOutlier{
			Point: p, Info: info,
			Survived:  string(lived),
			SameShape: shape[escapeSignature(sv)],
		})
	}

	// 越落单、活下来的关键字符越多, 越该排在前面。
	sort.Slice(out, func(i, j int) bool {
		if out[i].SameShape != out[j].SameShape {
			return out[i].SameShape < out[j].SameShape
		}
		if len(out[i].Survived) != len(out[j].Survived) {
			return len(out[i].Survived) > len(out[j].Survived)
		}
		return out[i].Point.ID() < out[j].Point.ID()
	})
	return out
}
