package scanner

import (
	"net/url"
	"sync"
)

// blockTripThreshold 是判定"这个主机已经把我们整体拦下"所需的连续被拦次数。
//
// 用连续次数而不是总数: 防护设备一旦认定来源可疑, 是整体拦截而不是偶尔漏网,
// 所以连续计数能干净地区分"被盯上了"和"个别请求撞上规则"。
// 中间只要有一个请求正常返回, 计数就归零。
//
// 定在二十五是个折中: 小了会被几条偶发拦截误伤, 大了则白白多打几百个请求。
const blockTripThreshold = 25

// blockGuard 在目标持续拦截时止损。
//
// 不止损的后果实测过: 扫 franceinfo 时被拦六千七百多次, 扫描器一直在对着
// 防火墙空转, 最后给出"未发现漏洞"。那句话在这种情况下毫无意义 ——
// 既浪费了几十分钟, 又可能让来源 IP 被对方收紧策略, 连手工测的机会都搭进去。
//
// 按主机分别计数。通配符扫描下几十个主机共用一个扫描器, 其中一个被拦
// 不该连累其余的。
type blockGuard struct {
	mu     sync.Mutex
	streak map[string]int
	down   map[string]bool
}

func newBlockGuard() *blockGuard {
	return &blockGuard{streak: map[string]int{}, down: map[string]bool{}}
}

// hostOf 取出用于计数的主机名, 取不到时返回空串 (空串不参与止损)。
func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// blocked 记一次被拦, 返回这台主机是否刚刚触发止损。
func (g *blockGuard) blocked(rawURL string) (justTripped bool) {
	h := hostOf(rawURL)
	if h == "" {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.down[h] {
		return false
	}
	g.streak[h]++
	if g.streak[h] >= blockTripThreshold {
		g.down[h] = true
		return true
	}
	return false
}

// ok 记一次正常返回, 把连续计数清零。
func (g *blockGuard) ok(rawURL string) {
	h := hostOf(rawURL)
	if h == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.streak[h] != 0 {
		g.streak[h] = 0
	}
}

// isDown 判断这台主机是否已经放弃。
func (g *blockGuard) isDown(rawURL string) bool {
	h := hostOf(rawURL)
	if h == "" {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.down[h]
}

// downHosts 返回已放弃的主机, 供报告交代清楚。
func (g *blockGuard) downHosts() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]string, 0, len(g.down))
	for h := range g.down {
		out = append(out, h)
	}
	return out
}

// BlockedHosts 返回因持续拦截被放弃的主机。
func (s *Scanner) BlockedHosts() []string {
	if s.guard == nil {
		return nil
	}
	return s.guard.downHosts()
}
