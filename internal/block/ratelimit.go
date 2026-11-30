package block

import (
	"net/http"
	"strings"
	"time"
)

// 限速 (rate limiting) 和"被防护设备拦截"是两回事, 但这一层只负责认出它, 不做任何决定:
// 调用方拿到的只是一个额外的标记, 原有的 Blocked 判定、重试、止损阈值全都不受影响。
//
// 认出它很重要: 被限速的响应是目标在说"现在不行", 里面没有应用自己的输出。
// 把它当成"没有回显 / 防护有效"记账, 就是给出一个虚假的"干净"结论
// (2026-10-01 某物流站 通配符扫描: 400 个抓取是 429, 2342 个探测被记成了「无回显」)。

// MaxRetryAfter 是 Retry-After 的上限。目标要求等多久都只是信息 (扫描器不会因此等待),
// 夹在十分钟以内是为了让报告里的数字不被一个离谱的头弄得没法读。
const MaxRetryAfter = 10 * time.Minute

// RateLimited 判断一个响应是不是目标在限速: HTTP 429, 或者带着 Retry-After 头的 503。
//
// 不带 Retry-After 的 503 是普通的服务故障, 不算; 其它状态码上的 Retry-After
// (例如 200、301 上的) 也不算限速。503 上的 Retry-After 只要非空就算, 不管取值写得对不对:
// 头本身就是"稍后再来"的信号, 取值写坏了只影响 RetryAfter 解析成 0。
func RateLimited(status int, h http.Header) bool {
	switch status {
	case http.StatusTooManyRequests:
		return true
	case http.StatusServiceUnavailable:
		return strings.TrimSpace(h.Get("Retry-After")) != ""
	}
	return false
}

// RetryAfter 解析 Retry-After 头: 秒数 (纯数字) 或 HTTP 日期。
//
// 缺失、写坏 (非数字、负数、过期日期) 一律返回 0; 过大的数字和过远的日期夹在 MaxRetryAfter。
// 只是信息, 调用方不会用它来等待。now 由调用方给 (测试里可以固定时间)。
func RetryAfter(h http.Header, now time.Time) time.Duration {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0
	}
	if isDigits(v) {
		// 十位以上必然超过十分钟; 先判长度, 免得 ParseInt 之类在巨大数字上溢出。
		if len(v) > 9 {
			return MaxRetryAfter
		}
		var secs int64
		for i := 0; i < len(v); i++ {
			secs = secs*10 + int64(v[i]-'0')
		}
		return clampRetry(time.Duration(secs) * time.Second)
	}
	t, err := http.ParseTime(v)
	if err != nil {
		return 0
	}
	return clampRetry(t.Sub(now))
}

func clampRetry(d time.Duration) time.Duration {
	switch {
	case d < 0:
		return 0
	case d > MaxRetryAfter:
		return MaxRetryAfter
	}
	return d
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}
