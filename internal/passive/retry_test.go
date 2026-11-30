package passive

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// 限流类状态码要重试, 其余的不要。
//
// 分清这两类很要紧: 归档服务被问急了会回 503, 那是"现在太挤", 等一下就好;
// 而 404、403 说的是这个请求本身有问题, 重试只是白白再敲人家一次。
func TestTransientOnlyCoversThrottling(t *testing.T) {
	retry := []int{429, 502, 503, 504}
	give := []int{400, 401, 403, 404, 410, 500}

	for _, c := range retry {
		if !(statusError{Code: c}).Transient() {
			t.Errorf("状态码 %d 是限流类, 应当重试", c)
		}
	}
	for _, c := range give {
		if (statusError{Code: c}).Transient() {
			t.Errorf("状态码 %d 不是限流类, 不该重试", c)
		}
	}
}

// 被限流之后要能自己缓过来, 而不是让整个源归零。
//
// 这条守的是一次实测事故: 把取页并发从四提到八, Wayback 直接回 503,
// 那一次扫描的历史地址源一条都没拿到。源没了, 扫描还是照常跑完,
// 最后给出"未发现漏洞" —— 结论是假的, 而且看不出哪里不对。
func TestRetryRecoversFromThrottle(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&hits, 1) <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("https://a.example.com/x?q=1"))
	}))
	defer srv.Close()

	// 真实退避要等二十多秒, 测试里换成很短的间隔
	restore := retryDelays
	retryDelays = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	defer func() { retryDelays = restore }()

	body, err := getTextRetry(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatalf("两次 503 之后应当重试成功, 实际失败: %v", err)
	}
	if body != "https://a.example.com/x?q=1" {
		t.Errorf("取回的内容不对: %q", body)
	}
	if got := atomic.LoadInt32(&hits); got != 3 {
		t.Errorf("应当共请求 3 次 (2 次被限流 + 1 次成功), 实际 %d 次", got)
	}
}

// 不是限流的错误要立刻放弃, 不能对着人家的 404 反复敲。
func TestRetryGivesUpOnPermanentError(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	restore := retryDelays
	retryDelays = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	defer func() { retryDelays = restore }()

	if _, err := getTextRetry(context.Background(), srv.Client(), srv.URL); err == nil {
		t.Fatal("404 应当直接失败")
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Errorf("404 只该请求 1 次, 实际 %d 次", got)
	}
}

// 重试次数必须有上限, 一直被限流也得停下来。
func TestRetryStopsAfterMaxAttempts(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	restore := retryDelays
	retryDelays = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	defer func() { retryDelays = restore }()

	if _, err := getTextRetry(context.Background(), srv.Client(), srv.URL); err == nil {
		t.Fatal("一直被限流时最终应当失败")
	}
	want := int32(len(retryDelays) + 1)
	if got := atomic.LoadInt32(&hits); got != want {
		t.Errorf("应当共请求 %d 次, 实际 %d 次", want, got)
	}
}

// 上层取消时要立刻收手, 不能还在退避里干等。
func TestRetryHonoursContextCancel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	restore := retryDelays
	retryDelays = []time.Duration{time.Hour, time.Hour, time.Hour}
	defer func() { retryDelays = restore }()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		getTextRetry(ctx, srv.Client(), srv.URL)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("上下文取消后仍卡在退避里")
	}
}
