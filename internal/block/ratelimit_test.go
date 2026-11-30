package block

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// 限速的判定表 (RL1L): 429, 或带非空 Retry-After 的 503。别的状态码上的 Retry-After 不算。
func TestRateLimitedClassificationTable(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	date := func(d time.Duration) string { return now.Add(d).UTC().Format(http.TimeFormat) }
	cases := []struct {
		name   string
		status int
		ra     string // 空串 = 不带头
		limit  bool
		wait   time.Duration
	}{
		{"429 无头", 429, "", true, 0},
		{"429 秒数", 429, "30", true, 30 * time.Second},
		{"429 零", 429, "0", true, 0},
		{"429 带空白", 429, "  7 ", true, 7 * time.Second},
		{"429 超大秒数夹到十分钟", 429, "999999", true, MaxRetryAfter},
		{"429 溢出级数字", 429, "99999999999999999999999999", true, MaxRetryAfter},
		{"429 负数", 429, "-5", true, 0},
		{"429 小数", 429, "1.5", true, 0},
		{"429 乱码", 429, "soon", true, 0},
		{"429 将来的日期", 429, date(90 * time.Second), true, 90 * time.Second},
		{"429 过期的日期", 429, date(-time.Hour), true, 0},
		{"429 很远的日期夹到十分钟", 429, date(48 * time.Hour), true, MaxRetryAfter},
		{"503 无头 = 普通故障", 503, "", false, 0},
		{"503 空值头 = 普通故障", 503, " ", false, 0},
		{"503 秒数", 503, "120", true, 2 * time.Minute},
		{"503 日期", 503, date(45 * time.Second), true, 45 * time.Second},
		{"503 乱码也算限速 (头本身就是稍后再来)", 503, "later", true, 0},
		{"200 带 Retry-After 不算", 200, "30", false, 30 * time.Second},
		{"301 带 Retry-After 不算", 301, "30", false, 30 * time.Second},
		{"500 带 Retry-After 不算", 500, "30", false, 30 * time.Second},
		{"403 不算", 403, "", false, 0},
		{"502 带 Retry-After 不算", 502, "30", false, 30 * time.Second},
	}
	for _, c := range cases {
		h := http.Header{}
		if c.ra != "" {
			h.Set("Retry-After", c.ra)
		}
		if got := RateLimited(c.status, h); got != c.limit {
			t.Errorf("%s: RateLimited = %v, 应为 %v", c.name, got, c.limit)
		}
		// RetryAfter 只解析头, 与是否判成限速无关 (调用方只在限速时才读它)。
		if got := RetryAfter(h, now); got != c.wait {
			t.Errorf("%s: RetryAfter = %v, 应为 %v", c.name, got, c.wait)
		}
	}
	// 没有头表 (nil) 也不崩。
	if RateLimited(200, nil) || !RateLimited(429, nil) || RateLimited(503, nil) || RetryAfter(nil, now) != 0 {
		t.Error("nil 头表的判定不对")
	}
}

// 解析永远落在 0..十分钟之内, 不管头里写的是什么 (含非 ASCII、超长串)。
func TestRetryAfterAlwaysClamped(t *testing.T) {
	now := time.Now()
	for _, v := range []string{"", "0", "1", "600", "601", strings.Repeat("9", 400), "-1", "٣٠", "1e9", "0x10",
		"Mon, 02 Jan 2006 15:04:05 GMT", "Fri, 31 Dec 9999 23:59:59 GMT", "\x00", strings.Repeat("a", 10000)} {
		h := http.Header{}
		h.Set("Retry-After", v)
		if d := RetryAfter(h, now); d < 0 || d > MaxRetryAfter {
			t.Errorf("%q: RetryAfter = %v, 越界", v[:min(len(v), 20)], d)
		}
	}
}
