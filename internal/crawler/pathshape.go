package crawler

import (
	"net/url"
	"strconv"
	"strings"

	"github.com/r1s1226/rscan/internal/model"
)

// varSlotThreshold 是判定一个路径位置为"可变段"所需的不同取值数。
//
// 同一个位置上见过这么多种不同的值, 基本就可以断定它是路由里的占位参数
// 而不是写死的目录名。定成 4 是个折中: 太小会把 /api、/v1、/v2 这种
// 少量枚举值的真实目录误判成可变段; 太大则要等很久才开始折叠,
// 博客这类站点前面几十篇文章的探测就白花了。
const varSlotThreshold = 4

// learnPathSlots 记录一条路径在各个位置上出现过的取值。
//
// 这是折叠模板化路径的依据: /blog/文章A 和 /blog/文章B 背后是同一个处理器,
// 对它们分别测一遍路径注入是在重复做同一件事。真实站点上这个重复非常可观 ——
// 一个有 589 篇文章的博客会撑出一千七百多个路径注入点, 全部指向同一段代码,
// 而它们和真正值得测的查询参数端点抢的是同一份请求预算。
func (c *Crawler) learnPathSlots(host string, segs []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.slotValues == nil {
		c.slotValues = map[string]map[string]bool{}
	}
	for i := 1; i < len(segs); i++ { // 位置 0 不参与, 见 foldSegment 的说明
		k := slotKey(host, segs, i)
		vs := c.slotValues[k]
		if vs == nil {
			vs = map[string]bool{}
			c.slotValues[k] = vs
		}
		if len(vs) < varSlotThreshold {
			vs[segs[i]] = true
		}
	}
}

// slotKey 标识"某个父路径下的第 i 段"这个位置。
func slotKey(host string, segs []string, i int) string {
	var b strings.Builder
	b.WriteString(host)
	b.WriteByte('|')
	for j := 0; j < i && j < len(segs); j++ {
		b.WriteString(digitsToPlaceholder("/" + segs[j]))
	}
	b.WriteByte('|')
	b.WriteString(strconv.Itoa(i))
	return b.String()
}

// isVarSlot 判断某个位置是否已经被认定为可变段。调用方须持有锁。
func (c *Crawler) isVarSlot(host string, segs []string, i int) bool {
	if i == 0 {
		return false
	}
	return len(c.slotValues[slotKey(host, segs, i)]) >= varSlotThreshold
}

// foldSegment 返回某一段在去重键里的写法。
//
// 位置 0 不折叠。顶层段区分的往往是彼此独立的应用或子系统
// (/blog、/admin、/api), 把它们混成一个会让整站只剩一个路径注入点。
// 它的取值本来也是有限的几十个, 不折叠也不会爆炸。
func (c *Crawler) foldSegment(host string, segs []string, i int) string {
	if c.isVarSlot(host, segs, i) {
		return "{var}"
	}
	n := strings.TrimPrefix(digitsToPlaceholder("/"+segs[i]), "/")
	// 归一化直接认出来是 ID 的 ({n}、{uuid}、{hash}), 和"取值太多被判成可变段"
	// 说的是同一件事, 必须落到同一个记号上。否则同一个位置会先后产出
	// 两种键 —— 前几条用 {n}, 取值攒够以后改用 {var} —— 折叠就漏掉一半。
	if strings.HasPrefix(n, "{") {
		return "{var}"
	}
	return n
}

// pathSuffixSamples 是同一个"前缀 + 位置 + 剩余段数"最多测几条。
//
// 定成 2 是量出来的。实测 某科研站 的四千条归档地址:
// 现行去重产出 7334 个路径注入点, 只留 1 条降到 3703 (省 50%),
// 留 2 条 3820 (省 48%), 留 3 条 3899 (省 47%)。
// 也就是说第二条样本几乎不要钱, 而它把"兄弟页面其实路由到不同处理器"
// 这个风险砍掉一半。第三条开始就只是在花钱了。
const pathSuffixSamples = 2

// pathPointKey 给一个路径注入点算出去重键。
//
// 键的构成是"被测段之前的路径 + 被测位置 + 后面还剩几段"。
// 注意后缀不进键 —— 这是和早先写法最大的区别, 也是省掉一半请求的地方。
//
// 道理在于: 往第 i 段注入时, 决定走到哪个处理器的是它前面那截路径,
// 后面剩下什么并不改变这一次在测什么。实测里满屏都是这种重复:
//
//	/about/visiting-iter/group-visits       第 0 段  <- 注入 about
//	/about/visiting-iter/individual-visits  第 0 段  <- 还是注入 about
//
// 两条的注入位置和前缀完全一样, 发两次请求问的是同一件事。
//
// 剩余段数仍然进键: /a/b 和 /a/b/c 的路由元数不同, 那是真的两件事。
func (c *Crawler) pathPointKey(host string, segs []string, name string) string {
	c.mu.Lock()
	defer c.mu.Unlock()

	idx := len(segs) // 追加段落在末尾之后
	if name != model.PathAppendName {
		n, err := strconv.Atoi(strings.TrimPrefix(name, model.PathSegPrefix))
		if err != nil {
			return host + "|" + name
		}
		idx = n
	}

	var b strings.Builder
	b.WriteString(host)
	b.WriteByte('|')
	for j := 0; j < idx && j < len(segs); j++ {
		b.WriteByte('/')
		b.WriteString(c.foldSegment(host, segs, j))
	}
	b.WriteString("|*|")
	rest := len(segs) - idx
	if rest < 0 {
		rest = 0
	}
	b.WriteString(strconv.Itoa(rest))
	return b.String()
}

// takePathShape 判断这个形状是否还没测过, 是则占位。
// takePathShape 判断这个形状还能不能再测一条, 是则占位。
//
// 不是"见过就不测": 同一个形状留 pathSuffixSamples 条, 留一点余量
// 应付"兄弟页面其实路由到不同处理器"的情况。
func (c *Crawler) takePathShape(key, suffix string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pathShapeSeen == nil {
		c.pathShapeSeen = map[string]map[string]bool{}
	}
	seen := c.pathShapeSeen[key]
	if seen == nil {
		seen = map[string]bool{}
		c.pathShapeSeen[key] = seen
	}
	// 同一个后缀只占一个名额。
	//
	// 按出现次数计是错的: 同一条地址被抓到两次会白占两个名额,
	// 而两次问的是同一件事。名额要花在"确实不一样的后缀"上。
	if seen[suffix] {
		return false
	}
	if len(seen) >= pathSuffixSamples {
		return false
	}
	seen[suffix] = true
	return true
}

// pathSuffix 返回被测段之后那截路径, 折叠之后的样子。
//
// 它不进去重键 (键只到被测位置为止), 但用来数"到底见过几种不同的后缀" ——
// 同一个前缀下有五十个兄弟页面时, 只测其中两个就够了。
func (c *Crawler) pathSuffix(host string, segs []string, idx int) string {
	if idx >= len(segs) {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var b strings.Builder
	for j := idx + 1; j < len(segs); j++ {
		b.WriteByte('/')
		b.WriteString(c.foldSegment(host, segs, j))
	}
	return b.String()
}

// pathPointsFor 为一个请求生成去重后的路径注入点。
func (c *Crawler) pathPointsFor(r *model.Request) []*model.InjectionPoint {
	u, err := url.Parse(r.URL)
	if err != nil {
		return nil
	}
	// [fixC2 hook] 键里用的路径段把会话令牌的取值抹掉 (sessionKey: 段数不变, 下标仍和
	// model.PathPoints 给的名字对得上)。跳转落点 /login;jsessionid=<每页一个新令牌> 因此
	// 只登记一次; 登记的点仍是 r 里原样的、带令牌的地址。
	segs := model.SplitPathSegments(sessionKey(u.Path))
	c.learnPathSlots(u.Hostname(), segs)

	var out []*model.InjectionPoint
	for _, p := range model.PathPoints(r) {
		key := "PATH " + c.pathPointKey(u.Hostname(), segs, p.Name)
		idx := len(segs)
		if p.Name != model.PathAppendName {
			if n, err := strconv.Atoi(strings.TrimPrefix(p.Name, model.PathSegPrefix)); err == nil {
				idx = n
			}
		}
		if !c.takePathShape(key, c.pathSuffix(u.Hostname(), segs, idx)) {
			continue
		}
		out = append(out, p)
	}
	return out
}
