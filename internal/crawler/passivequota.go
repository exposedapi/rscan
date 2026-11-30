package crawler

// 归档端点配额在打分档位之间怎么分。
//
// 这个文件是拿一次实打实的漏报换来的。
//
// 原来的做法是: 全部端点按分数从高到低排成一列, 取前 N 个。看着合理,
// 实际上有个要命的后果 —— 高分端点只要超过配额, 低分那一档就一个都进不去。
// 实测 example.com: 归并出 25927 个不同端点, 配额 914, 于是"认不出名字"
// 那一档拿到零个名额。
//
// 而真实出货恰恰在那一档。把手头全部真实站点的报告统计了一遍,
// 12 条反射型发现里:
//
//	scoreEcho     6 分   1 条 ( 8%)   q
//	scoreURL      5 分   1 条 ( 8%)   openerurl
//	scoreTemplate 4 分   0 条 ( 0%)
//	scoreWeak     1 分  10 条 (83%)   centerLatitude, dtm_source, idx, sm ...
//
// 八成三的发现来自被排在最后、而且会被整档饿死的那一层。
//
// 这不是偶然。q、search、page 这些名字开发者天天看见, 也天天在防;
// centerLatitude、dtm_source 这种站点自造的名字没人记得, 也就没人转义。
// 赏金就在没人记得的地方 —— 按"名字眼熟程度"排序, 等于专挑防得最好的打。
//
// 所以改成: 给低分档留一块保底名额, 谁也饿不死谁。
// 打分没有废弃 —— 它仍然决定各档内部的先后, 也仍然让高分端点在自己那块
// 名额里优先。变的只是"高分档可以把配额吃光"这一条。
const (
	// weakReservePercent 是留给 scoreWeak 那一档的保底名额比例。
	//
	// 五成。证据支持的数字是八成三, 这里刻意取得更保守:
	// 样本只有 12 条, 来自少数几个目标, 不该照着它一把梭。
	// 五成已经足够让那一档拿到有意义的覆盖, 同时高分档还留着一半,
	// 万一以后的证据翻过来, 损失也有限。
	weakReservePercent = 50
)

// splitQuota 把配额分成"高分档"和"低分保底档"两份。
//
// 任何一份用不完, 剩下的都归另一份 —— 名额不能浪费。
// 比如某个站点压根没有低分端点, 那五成保底就该全部还给高分档。
func splitQuota(limit, scoredCount, weakCount int) (scored, weak int) {
	if limit <= 0 {
		return 0, 0
	}
	weak = limit * weakReservePercent / 100
	scored = limit - weak

	// 一方要不了那么多, 剩额还给另一方。
	if weakCount < weak {
		scored += weak - weakCount
		weak = weakCount
	}
	if scoredCount < scored {
		weak += scored - scoredCount
		scored = scoredCount
	}
	// 还回来之后可能又超了对方的存量, 再夹一次。
	if weak > weakCount {
		weak = weakCount
	}
	if scored > scoredCount {
		scored = scoredCount
	}
	return scored, weak
}

// takeByTier 按档位取够配额, 保持各档内部原有的先后。
//
// sigs 必须是已经排好序的全量列表 (带参数的在前, 然后按分数、参数个数、字典序),
// isWeak 判断一个端点属不属于低分保底档。
//
// 返回的结果保持原列表的相对顺序, 这样同样的输入永远得到同样的输出 ——
// 扫描结果可复现这一条不能因为换了取法就丢掉。
func takeByTier(sigs []string, limit int, isWeak func(string) bool) []string {
	if limit <= 0 || len(sigs) <= limit {
		return sigs
	}
	weakCount := 0
	for _, s := range sigs {
		if isWeak(s) {
			weakCount++
		}
	}
	scoredQuota, weakQuota := splitQuota(limit, len(sigs)-weakCount, weakCount)

	keep := make(map[string]bool, limit)
	for _, s := range sigs {
		if isWeak(s) {
			if weakQuota > 0 {
				keep[s] = true
				weakQuota--
			}
			continue
		}
		if scoredQuota > 0 {
			keep[s] = true
			scoredQuota--
		}
	}

	out := make([]string, 0, len(keep))
	for _, s := range sigs {
		if keep[s] {
			out = append(out, s)
		}
	}
	return out
}
