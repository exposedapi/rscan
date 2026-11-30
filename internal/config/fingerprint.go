package config

import "net/http"

// DefaultUserAgent 是扫描器默认使用的 User-Agent。
//
// 这里必须伪装成真实浏览器。实测 Akamai 这类 CDN 会直接按 User-Agent 拒绝:
// 带 "scanner" 字样的会被 403, 无头 Chrome 自报的 "HeadlessChrome" 同样被 403。
// 一旦被拒, 爬虫连首页都拿不到, 整轮扫描会以"未发现漏洞"收场,
// 而这个结论是假的 —— 比报错更危险, 因为它让人误以为目标是安全的。
const DefaultUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) " +
	"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"

// browserFingerprint 是现代 Chrome 发起文档导航时会带的完整请求头。
//
// 只改 User-Agent 是不够的。实测同一个目标: 只换 UA 仍然 403,
// 补齐 Sec-Fetch-* 与 Sec-Ch-Ua-* 之后才放行。
// CDN 校验的是整套请求头的自洽性, 缺项本身就是机器人特征。
var browserFingerprint = map[string]string{
	"Accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
	"Accept-Language":           "en-US,en;q=0.9",
	"Sec-Ch-Ua":                 `"Chromium";v="140", "Not=A?Brand";v="24", "Google Chrome";v="140"`,
	"Sec-Ch-Ua-Mobile":          "?0",
	"Sec-Ch-Ua-Platform":        `"Windows"`,
	"Sec-Fetch-Dest":            "document",
	"Sec-Fetch-Mode":            "navigate",
	"Sec-Fetch-Site":            "none",
	"Sec-Fetch-User":            "?1",
	"Upgrade-Insecure-Requests": "1",
}

// ApplyFingerprint 给请求补齐浏览器特征头。
// 已经存在的头不动, 这样请求头注入测试和用户自定义的头都不会被覆盖。
func ApplyFingerprint(h http.Header) {
	if h == nil {
		return
	}
	for k, v := range browserFingerprint {
		if h.Get(k) == "" {
			h.Set(k, v)
		}
	}
}

// FingerprintHeaders 返回特征头的副本, 供无头浏览器同步使用。
func FingerprintHeaders() map[string]string {
	out := make(map[string]string, len(browserFingerprint))
	for k, v := range browserFingerprint {
		out[k] = v
	}
	return out
}
