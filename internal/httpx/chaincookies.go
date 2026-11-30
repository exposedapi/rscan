package httpx

import (
	"net/http"
	"net/http/cookiejar"
	"strings"
)

// 一条跳转链内, 收留服务端下发的 cookie 的上限。
//
// 正常站点一次响应下发个位数 cookie, 这里只是给恶意或失控的服务端设一道底:
// 不设的话单个响应头最多能带 MaxResponseHeaderBytes (默认 10MB) 的 Set-Cookie,
// 再乘上 8 跳和并发数, 又是一条无界增长的内存路径。
//
// maxChainCookies / maxChainCookieBytes: 50 个 / 4096 字节是 RFC 6265 要求实现至少支持的量
// (每域 50 个, 单个 4096 字节), 浏览器也是在这个量级上丢弃超限的 cookie,
// 超出的部分本来就带不出去。RFC 6.1 节对"单个 cookie"的口径是名字、值、属性之和,
// 所以这里数的是 Name+Value+Path+Domain: 罐子会把 Path 和 Domain 连同名字再拼成一份索引键,
// 只数 Name+Value 的话, 几 MB 的 Path 就能溜进来, 一条链上比不设罐子多留一倍的内存
// (评审复现: 7 跳 x 3 个 x 3MB Path, 堆 66MB -> 129MB)。
//
// 真实的上界: 罐子额外留的只有索引键那一份拷贝, 每个 cookie 不超过 maxChainCookieBytes,
// 50 个合计约 200KB; 罐里条目的名字、值、路径与响应头里的字符串共用同一块内存,
// 而各跳响应头本来就被重定向链持有到这次请求结束, 不算额外增长。
//
// maxChainCookieHeaderBytes: 后续每一跳请求上整个 Cookie 头 (显式头加追加项) 的总长上限。
// 只有个数和单个上限时, 50 x 4096 允许约 200KB 的 Cookie 头, 而改动前这些 cookie 一个都不发;
// 多数服务端拒绝过大的请求头 (Apache 单个头字段默认 8190 字节, nginx 单行默认 8KB),
// 原本能抓到的页面反而抓不到了。取 8000 是给"Cookie: "前缀和换行留出余量。
// 显式头 (cfg.Cookies、注入点) 我们不动, 也算在总长里: 它已经很长时只是少追加或不追加,
// 所以追加之后的头不会比改动前更容易被拒。
//
// chainCookieItemOverhead: 每一项追加到 Cookie 头里的固定开销, 按偏大估算:
// "=" 1 字节, "; " 分隔 2 字节, 值里含空格或逗号时标准库会给值加一对引号 2 字节。
const (
	maxChainCookies           = 50
	maxChainCookieBytes       = 4096
	maxChainCookieHeaderBytes = 8000
	chainCookieItemOverhead   = 5
)

// withChainCookies 包装 CheckRedirect, 让一条跳转链里后面的请求带上服务端沿途下发的 cookie。
//
// 为什么需要: "先种 cookie 再 302 回同一个地址, 带上 cookie 才放行" 是很常见的会话初始化
// 写法。客户端没有 cookie 罐时这类站点永远收不到 cookie, 8 跳上限一到整体失败 ——
// 一次抓取白白打出 8 个真实请求 (预算里只记 1 个), Retries=2 时是 24 个, 页面数却是 0。
//
// 为什么不直接给 http.Client 挂 Jar: 实测标准库挂了 Jar 之后, 只要服务端在跳转里重设了
// "请求头里已有的某个 cookie", 就会用解析成功的 cookie 表重建 Cookie 头 ——
// 值里带引号的 (注入点 cookie 的载荷很常见) 解析不过, 直接被丢掉, 同名的还被服务端的值顶替。
// 等于让 cookie 注入点在跳转链后半段悄悄失效, 是负优化。所以这里不挂 Jar:
// 标准库对显式 Cookie 头照原样复制 (与改动前逐字节一致), 我们只在 CheckRedirect 里
// 追加"这条链上服务端下发的、且这个请求上还没有同名项"的 cookie。
//
// 罐子是临时的, 每次 once() 一个, 跳转链一结束就丢, 任何状态都不会跨请求:
// 共享罐会让并发的检测请求互相带上对方的 cookie, 改变反射行为,
// 还会和 cookie 注入点、cfg.Cookies 打架。
//
// next 是原来的 CheckRedirect (8 跳上限、作用域检查), 先跑它, 它拒绝就原样返回,
// 越出作用域的跳转因此照旧被拦下, cookie 也不会跟着出去。
func withChainCookies(next func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	var jar *cookiejar.Jar // 第一次收到 Set-Cookie 时才建, 不跳转或不下发 cookie 的请求不付这笔分配
	stored := 0            // 已收留的个数, 整条链共用一个上限
	return func(req *http.Request, via []*http.Request) error {
		if err := next(req, via); err != nil {
			return err
		}
		if req.Response == nil || len(via) == 0 {
			return nil
		}
		if rc := saneCookies(req.Response.Cookies(), maxChainCookies-stored, len(via[len(via)-1].URL.Path)); len(rc) > 0 {
			stored += len(rc)
			if jar == nil {
				j, err := cookiejar.New(nil)
				if err != nil {
					return nil
				}
				jar = j
			}
			// 记在发出这次响应的那个请求的地址上, 域与路径的匹配才对
			jar.SetCookies(via[len(via)-1].URL, rc)
		}
		if jar == nil {
			return nil
		}
		cks := jar.Cookies(req.URL)
		if len(cks) == 0 {
			return nil
		}
		// 这个请求上已经有的名字不动: 显式 Cookie 头 (cfg.Cookies、cookie 注入点)
		// 优先于服务端下发的同名项, 既不重复也不被顶替, 与改动前一致
		existing := req.Header.Get("Cookie")
		have := cookieNames(existing)
		// 整个 Cookie 头的剩余额度; 显式头已经超限时 room 为负, 一个都不追加
		room := maxChainCookieHeaderBytes - len(existing)
		// cks 的顺序由罐子确定 (路径长的在前, 同长度按下发先后), 所以"放不下就丢"丢的是哪些也是确定的:
		// 先下发的先留。放不下的只跳过它自己, 后面放得下的小 cookie (会话门控用的通常就是小 cookie) 照样带上。
		for _, ck := range cks {
			if have[ck.Name] {
				continue
			}
			cost := len(ck.Name) + len(ck.Value) + chainCookieItemOverhead
			if cost > room {
				continue
			}
			room -= cost
			req.AddCookie(ck)
		}
		return nil
	}
}

// saneCookies 筛掉超大的 cookie (Name+Value+Path+Domain 合计超过 maxChainCookieBytes),
// 并把收留的个数截断在 room 以内。
//
// 没写 Path 的 cookie (或 Path 不以 / 开头) 罐子会用"发出这次响应的请求所在的目录"做默认路径,
// 而且把它拷进自己的键里 —— 请求路径长到几 MB 的话, 这份拷贝照样能撑大内存。
// 所以这种 cookie 的路径长度按 reqPathLen 算 (那是默认路径的上界)。
func saneCookies(in []*http.Cookie, room int, reqPathLen int) []*http.Cookie {
	if len(in) == 0 || room <= 0 {
		return nil
	}
	out := make([]*http.Cookie, 0, min(len(in), room))
	for _, ck := range in {
		if len(out) >= room {
			break
		}
		pathLen := len(ck.Path)
		if ck.Path == "" || ck.Path[0] != '/' {
			pathLen = reqPathLen
		}
		if len(ck.Name)+len(ck.Value)+pathLen+len(ck.Domain) > maxChainCookieBytes {
			continue
		}
		out = append(out, ck)
	}
	return out
}

// cookieNames 宽松地取出 Cookie 头里出现的名字。
// 注入载荷里可能带分号或引号, 拆得再碎也只会多出几个"名字",
// 后果是少追加几个服务端 cookie —— 偏向与改动前一致的一侧。
func cookieNames(hdr string) map[string]bool {
	if hdr == "" {
		return nil
	}
	names := map[string]bool{}
	for _, part := range strings.Split(hdr, ";") {
		name, _, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && name != "" {
			names[name] = true
		}
	}
	return names
}
