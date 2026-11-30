package crawler

import "strings"

// dropPlainFragment 去掉"普通锚点"片段, 路由风格的片段原样保留。
//
// 片段从不发给服务器, 所以 /p、/p#、/p#content 对服务器是同一个 GET。
// 渲染器返回的链接不经过 normalizeURL, 实测真实站点的渲染结果里
// 约 2% 的待抓地址只是锚点写法不同 (#content、#header ...), 白白占页数名额和请求。
//
// 保留规则: 片段以 '/'、'!'、'?' 开头 (#/route、#!/x、#?q=1) 的一律不动,
// 这些是前端路由, 不同取值可能是不同页面, 与"哈希路由不展开"的既有决定无关。
func dropPlainFragment(u string) string {
	i := strings.IndexByte(u, '#')
	if i < 0 {
		return u
	}
	frag := u[i+1:]
	if frag != "" && (frag[0] == '/' || frag[0] == '!' || frag[0] == '?') {
		return u
	}
	return u[:i]
}
