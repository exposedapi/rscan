package crawler

import (
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// 归并参数。
const (
	// 同一个端点最多保留几个实例作为抓取种子。
	maxPassivePerEndpoint = 2
)

// PassiveStats 描述一次被动数据吸收的结果。
type PassiveStats struct {
	Raw        int // 原始条数
	OutOfScope int // 因超出授权范围被丢弃
	Static     int // 静态资源
	Dangerous  int // 指向破坏性操作
	Distinct   int // 归并出的不同端点总数
	Endpoints  int // 实际采纳的端点数
	Seeds      int // 实际加入抓取队列的地址数
	Points     int // 新增的注入点数
}

// AbsorbPassive 把被动情报源拿到的地址归并成少量有代表性的端点。
//
// 归并是这一步的关键。大站点在归档里能有几万条记录, 但它们绝大多数是
// 同一段模板代码的不同实例: /article/1 一直到 /article/50000 走的是同一个处理器,
// 扫第一条和扫第五万条结论完全一样。不归并的话, 请求预算会在几十分钟里
// 全部消耗在重复劳动上, 而站点上真正不同的入口一个都轮不到。
//
// 归并依据是端点签名: 方法 + 路径(数字、UUID、随机段都归一) + 排序后的参数名。
// 参数名参与签名而取值不参与 —— 取值不同不代表代码路径不同, 参数不同才是。
func (c *Crawler) AbsorbPassive(raw []string) ([]string, PassiveStats) {
	st := PassiveStats{Raw: len(raw)}

	// 第一轮: 清洗并按端点签名分组。这一轮不设上限, 先把全貌摸清楚。
	groups := map[string][]string{}
	withParams := map[string]bool{}
	// score 记录每个端点参数名的 XSS 相关度, paramCount 记录参数个数。
	// 两者只影响截断时的取舍顺序, 不影响任何一条地址的去留判断。
	score := map[string]int{}
	paramCount := map[string]int{}

	for _, item := range raw {
		u := normalizePassive(item)
		if u == "" {
			continue
		}
		if hasStaticSuffix(u) {
			st.Static++
			continue
		}
		if !c.cfg.InScope(u) {
			st.OutOfScope++
			continue
		}
		if c.cfg.IsDangerous(u) {
			st.Dangerous++
			continue
		}

		names := queryNamesOf(u)
		sig := endpointSignature(http.MethodGet, u, names)
		if len(names) > 0 {
			withParams[sig] = true
			if sc := endpointScore(names); sc > score[sig] {
				score[sig] = sc
			}
			if len(names) > paramCount[sig] {
				paramCount[sig] = len(names)
			}
		}
		if len(groups[sig]) < maxPassivePerEndpoint {
			groups[sig] = append(groups[sig], u)
		} else if _, ok := groups[sig]; !ok {
			groups[sig] = nil
		}
	}
	st.Distinct = len(groups)

	// 第二轮: 排序后再截断。
	//
	// 顺序在这里很要紧。归档条数远超预算时必然要丢掉一大部分, 按遇到的先后丢
	// 等于随机取样。实测 某科研站 归并出 2159 个不同端点, 800 的配额只能留三分之一。
	//
	// 三层排序, 从强到弱:
	//   1. 带参数的优先 —— 没有参数就没有注入点;
	//   2. 参数名和 XSS 的相关度 —— 带 q/search/url/redirect 的端点回显概率
	//      远高于带 sessionId/timestamp 的, 同样的配额花在它们身上更值;
	//   3. 参数个数, 最后才是字典序。字典序只用来保证结果可复现,
	//      不该承担"选哪个"的职责 —— 那等于按首字母抽签。
	sigs := make([]string, 0, len(groups))
	for sig := range groups {
		sigs = append(sigs, sig)
	}
	sort.Slice(sigs, func(i, j int) bool {
		a, b := sigs[i], sigs[j]
		if withParams[a] != withParams[b] {
			return withParams[a]
		}
		if score[a] != score[b] {
			return score[a] > score[b]
		}
		if paramCount[a] != paramCount[b] {
			return paramCount[a] > paramCount[b]
		}
		return a < b // 同分按字典序, 保证结果可复现
	})
	// 配额: 显式指定的优先, 否则按请求预算推导。
	//
	// 原来这里回落到写死的 800, 而那个数的理由是"防止超大站点把预算吃光" ——
	// 一道保护预算的闸门自己不看预算, 结果是预算调大了覆盖面也不涨,
	// 预算调小了又照样被吃穿。
	limit := c.MaxPassiveEndpoints
	if limit <= 0 {
		limit = passiveEndpointBudget(c.cfg.MaxRequests)
	}
	if len(sigs) > limit {
		// 记下丢了多少。这道上限是实测里覆盖面损失最大的一处 ——
		// 某科研站 归并出 2159 个不同端点, 800 的配额只留了三分之一。
		// 数字只在中途一闪而过是不够的, 结尾的截断汇总里必须也有,
		// 否则"未发现漏洞"会被当成"这个站点干净"。
		c.mu.Lock()
		c.passiveDropped = len(sigs) - limit
		c.passiveLimit = limit
		c.mu.Unlock()
		// 按档位取, 不是直接砍前 N 个。
		//
		// 直接砍的后果是: 高分端点只要超过配额, 低分那一档一个都进不去。
		// 而实测 12 条真实发现里有 10 条正出自低分档 —— 详见 passivequota.go。
		sigs = takeByTier(sigs, limit, func(sig string) bool {
			return withParams[sig] && score[sig] <= scoreWeak
		})
	}
	st.Endpoints = len(sigs)

	var seeds []string
	before := len(c.Points())
	for _, sig := range sigs {
		for _, u := range groups[sig] {
			seeds = append(seeds, u)
			// 归档地址上的查询参数是真实用过的参数名, 直接登记成注入点。
			// 这是被动情报最有价值的产出 —— 主动爬虫很难拿全参数名。
			c.pointsFromURL(u)
		}
	}
	st.Seeds = len(seeds)
	st.Points = len(c.Points()) - before
	return seeds, st
}

// normalizePassive 清洗一条归档地址。
func normalizePassive(raw string) string {
	// 会话令牌先去掉: 归档里同一个页面会以各种会话 ID 存上几十份,
	// 不去掉的话每一份都算一个新端点。归档里的令牌早就过期, 留着也接不上任何会话,
	// 所以这里整个剥掉; 现场抓取到的地址不一样 —— 令牌是活的, 只参与去重键 (见 sessionKey)。
	raw = stripSessionTokens(strings.TrimSpace(raw))
	if raw == "" {
		return ""
	}
	// 归档里存的是抓取时的原始协议, 端口也常常显式写着
	if strings.HasPrefix(raw, "//") {
		raw = "https:" + raw
	}
	if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	// 归档里大量记录是 http 且带默认端口, 统一成 https 便于归并,
	// 目标若只支持 http, 重定向会把我们带回去。
	//
	// 只对默认端口 (或没写端口) 这样改。http://a.com:8080/ 是一个明确跑在
	// 非标端口上的明文服务, 改成 https 就是对着明文端口说 TLS —— 握手必败,
	// 这条地址连同它的参数等于白白丢了, 还白花一个请求。
	port := u.Port()
	if port == "80" || port == "443" {
		u.Host = u.Hostname()
	}
	if u.Scheme == "http" && (port == "" || port == "80" || port == "443") {
		u.Scheme = "https"
	}
	u.Fragment = ""
	if u.Path == "" {
		u.Path = "/"
	}
	// 归档里存在大量被转义坏掉的地址, 明显异常的直接丢掉
	if strings.ContainsAny(u.Path, " \"<>{}|^") {
		return ""
	}
	return u.String()
}

// PassiveSubdomains 把被动情报源发现的子域转成可抓取的起始地址。
//
// 超出授权范围的会被丢弃并单独计数。这一点不能含糊:
// 证书透明度里查出来的域名不等于你有权扫描它, 范围必须由使用者显式给出。
func (c *Crawler) PassiveSubdomains(hosts []string) ([]string, int) {
	var out []string
	dropped := 0
	seen := map[string]bool{}

	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		u := "https://" + h + "/"
		if !c.cfg.InScope(u) {
			dropped++
			continue
		}
		out = append(out, u)
	}
	return out, dropped
}

// PassiveParamNames 收集归档地址里出现过的参数名。
func PassiveParamNames(raw []string, limit int) []string {
	seen := map[string]bool{}
	var out []string
	for _, item := range raw {
		u, err := url.Parse(item)
		if err != nil {
			continue
		}
		for k := range u.Query() {
			k = strings.TrimSpace(k)
			if k == "" || seen[k] || len(out) >= limit {
				continue
			}
			seen[k] = true
			out = append(out, k)
		}
		if len(out) >= limit {
			break
		}
	}
	sort.Strings(out)
	return out
}
