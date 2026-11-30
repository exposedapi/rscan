package scanner

import (
	"context"
	"strings"

	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/payload"
)

// seqTail 接在被测序列后面, 让整支探针变成惰性的。
//
// 三个字母, 只含小写字母, 任何编码器都不会改它。
const seqTail = "zzq"

// inertForm 把一个结构片段改写成"问得出结论、但什么都不会发生"的写法。
//
// 两种改写方向, 取决于这个片段靠什么生效:
//
// 靠自身内容生效的 (标签名、事件属性名), 在后面接字母就够了 ——
// <imgzzq 是个未知标签, 不渲染不执行; onloadzzq 不是合法事件名, 永远不会触发。
// 而防护多半按前缀或子串匹配, 照样会被撞上: 实测 cafe.example.com 对 <imgzzq
// 一样把 < 转成了 &lt;。
//
// 靠位置生效的 (javascript: 这类伪协议必须占住 URL 开头), 反过来在前面加字母 ——
// zzqjavascript: 不是任何协议, 但字节序列原样保留, 按子串匹配的防护依然会命中。
//
// 这一条是用户那条产品标准的直接落实: 默认不打有害载荷, 免得被 WAF 记上一笔、
// 连找绕过的机会都没了。惰性探针既守住了这条, 又问清了该问的。
func inertForm(seq string) string {
	switch seq {
	case payload.SeqJavaScript:
		// 伪协议只在值的开头才有意义, 前面垫一段就彻底失效了
		return seqTail + seq
	case payload.SeqTmplSubst:
		// 补上右花括号, 免得留下一个未闭合的插值把页面脚本弄成语法错误。
		// ${zzq} 求值一个不存在的标识符, 不执行任何我们提供的代码。
		return seq + seqTail + "}"
	default:
		return seq + seqTail
	}
}

// seqDenied 包一层 Survival, 假装某些序列被拦下, 用来试探判定会不会翻转。
type seqDenied struct {
	*detect.Survival
	denied map[string]bool
}

func (d *seqDenied) AllowsSeq(seq string) bool {
	if d.denied[seq] {
		return false
	}
	return d.Survival.AllowsSeq(seq)
}

// needsSeqChecks 返回这处落点还需要确认哪些序列。
//
// 判据是"全都当成被拦, 结论会不会翻转"。不翻转就说明还有别的路可走,
// 犯不着多发这个请求 —— 引号没被转义时闭合引号就够了, 不必去动 </script。
// 只有当可利用性整个架在这些串上时, 才值得再问一次。
func needsSeqChecks(sv *detect.Survival) []string {
	if sv == nil || !payload.Feasible(sv.Context, sv.Quote, sv) {
		return nil
	}
	var pending []string
	denied := map[string]bool{}
	for _, q := range payload.SeqsFor(sv.Context) {
		if _, asked := sv.Seqs[q]; asked {
			continue
		}
		pending = append(pending, q)
		denied[q] = true
	}
	if len(pending) == 0 {
		return nil
	}
	if payload.Feasible(sv.Context, sv.Quote, &seqDenied{Survival: sv, denied: denied}) {
		return nil // 还有别的出路, 不依赖这些序列
	}
	return pending
}

// confirmSeqs 用一支惰性探针一次问清多个序列能否原样穿过。
//
// 一个请求问全部, 而不是每个序列各发一次: 序列之间用随机定界符隔开,
// 回来按定界符切片, 逐段判断。这和字符探针是同一套思路,
// 区别只在于这里每一段是一整串而不是单个字符。
//
// 结论直接写回 sv。问不到 (请求失败、被拦、没有回显) 时什么都不写,
// 判定就维持原样 —— 问不出来不该连坐掉一个本来成立的结论。
func (s *Scanner) confirmSeqs(ctx context.Context, p *model.InjectionPoint, sv *detect.Survival, seqs []string) {
	if len(seqs) == 0 {
		return
	}
	if s.guard != nil && s.guard.isDown(p.Base.URL) {
		return
	}

	base := detect.RandToken(6)
	marks := make([]string, len(seqs)+1)
	var b strings.Builder
	for i := range marks {
		marks[i] = base + string(rune('a'+i))
		b.WriteString(marks[i])
		if i < len(seqs) {
			b.WriteString(inertForm(seqs[i]))
		}
	}

	resp, err := s.cli.Do(ctx, inject(p, b.String()))
	if err == nil {
		markRL(ctx, resp) // 限速: 序列没问成, 汇进这个注入点的记号
	}
	if err != nil || resp == nil || resp.Blocked || !resp.IsHTML() {
		return
	}
	body := resp.Text()

	start := strings.Index(body, marks[0])
	if start < 0 {
		return // 这一支没回显, 一个结论也问不出来
	}
	cur := start + len(marks[0])
	for i, q := range seqs {
		next := marks[i+1]
		rel := strings.Index(body[cur:], next)
		if rel < 0 {
			return // 后面的段对不上了, 已经问出来的仍然作数, 剩下的不猜
		}
		// 原样出现才算穿过。被实体编码、被插了反斜杠、被删掉, 都不算。
		//
		// 不光记"活没活", 还把实际回显的样子留下来: 手工找绕过的人需要知道
		// 对方到底怎么处理的 —— &lt;/script、\x3c/script、<\/script
		// 是三套完全不同的逻辑, 绕法也不一样。
		got := body[cur : cur+rel]
		sv.NoteSeq(q, strings.Contains(got, q), got)
		cur = cur + rel + len(next)
	}
	s.Stats.SeqProbes.Add(1)
}
