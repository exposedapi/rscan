package scanner

import (
	"context"

	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/model"
)

// probeGroups 是短探针的分组。
//
// 全量探针两百多个字符, 真实站点上参数常有长度限制, 一截断后半截就问不出结论。
// 分组之后每支只有六十来个字符, 能在同样的限制下把关键字符问清楚。
//
// 分组顺序按"对判定可利用性的价值"排: 第一组四个字符就决定了大多数上下文
// 到底能不能打穿, 所以它最短 (三十多个字符), 截断再狠也大概率能整支回来。
var probeGroups = [][]byte{
	{'<', '>', 0x22, 0x27},                                   // 尖括号与两种引号: 决定绝大多数上下文
	{'(', ')', '=', ' ', 0x60, ';'},                          // 构造事件处理器和调用所需
	{'/', 0x5c, ':', '{', '}', '&', '$', '*', '-', '+', ','}, // 其余
}

// resolved 判断某个字符在这处落点上有没有得出结论。
//
// Raw 只在成功定位到该字符的分段时才写入, 所以"键存在"就等于"问出了结论"。
// 没问出结论和"被过滤"是两回事 —— 前者不该被当成防护有效。
func resolved(sv *detect.Survival, c byte) bool {
	if sv == nil {
		return false
	}
	_, ok := sv.Raw[c]
	return ok
}

// unresolvedChars 返回这处落点上还没问出结论的字符。
func unresolvedChars(sv *detect.Survival) []byte {
	var out []byte
	for _, c := range detect.SpecialChars() {
		if !resolved(sv, c) {
			out = append(out, c)
		}
	}
	return out
}

// fillWithShortProbes 用分组短探针补全一处落点的字符存活情况。
//
// 只在全量探针没回全的时候才调用, 而且只补还缺的那些字符 —— 缺得越少,
// 需要补发的请求就越少。返回是否补到了新结论。
func (s *Scanner) fillWithShortProbes(ctx context.Context, p *model.InjectionPoint, sv *detect.Survival) bool {
	missing := map[byte]bool{}
	for _, c := range unresolvedChars(sv) {
		missing[c] = true
	}
	if len(missing) == 0 {
		return false
	}

	gained := false
	for _, group := range probeGroups {
		if ctx.Err() != nil {
			return gained
		}
		// 只发还缺字符的那些组
		var need []byte
		for _, c := range group {
			if missing[c] {
				need = append(need, c)
			}
		}
		if len(need) == 0 {
			continue
		}

		pr := detect.NewProbeFor(need)
		resp, err := s.cli.Do(ctx, inject(p, pr.Value))
		if err == nil {
			markRL(ctx, resp) // 限速: 这一组没问出结论, 汇进这个注入点的"无法判断"
		}
		if err != nil || resp.Blocked || !resp.IsHTML() {
			continue
		}
		survs := pr.Inspect(resp.Text())
		best := pickMatching(survs, sv.Context)
		if best == nil {
			continue
		}
		for _, c := range need {
			if raw, ok := best.Raw[c]; ok {
				sv.Raw[c] = raw
				sv.Kept[c] = best.Kept[c]
				delete(missing, c)
				gained = true
			}
		}
	}
	return gained
}

// pickMatching 从一组落点里挑出上下文相同的那个。
//
// 同一个参数可能回显在好几处。补测时要挑回同一个语法位置, 否则会把
// 另一处的转义规则错安到这一处头上。找不到同上下文的就退回第一处完整的。
func pickMatching(survs []detect.Survival, want model.Context) *detect.Survival {
	for i := range survs {
		if survs[i].Context == want {
			return &survs[i]
		}
	}
	for i := range survs {
		if survs[i].Complete {
			return &survs[i]
		}
	}
	if len(survs) > 0 {
		return &survs[0]
	}
	return nil
}

// mostPromising 在一组落点里挑出最值得补测的那个。
//
// 挑的依据是上下文的可利用难度, 和 bestSurvival 一致 —— 同一个值可能
// 既落在链接属性里又落在脚本字符串里, 后者离代码执行更近, 补测该优先花在它身上。
func mostPromising(survs []detect.Survival) *detect.Survival {
	var best *detect.Survival
	rank := 1 << 30
	for i := range survs {
		sv := &survs[i]
		if r := contextRank(sv.Context); r < rank {
			rank, best = r, sv
		}
	}
	return best
}
