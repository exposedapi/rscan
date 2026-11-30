package scanner

import (
	"context"
	"fmt"
	"runtime"
	"testing"

	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/verify"
)

// quietVer 什么都不记, 只返回一个正常的页面状态: 量内存时不能让假浏览器的访问日志混进来。
type quietVer struct{}

func (quietVer) ConfirmRequest(context.Context, *model.Request, string) (bool, error) {
	return false, nil
}
func (quietVer) ConfirmURL(context.Context, string, string) (bool, error) { return false, nil }
func (quietVer) Visit(_ context.Context, u, _ string) (verify.VisitResult, error) {
	return verify.VisitResult{URL: u}, nil
}
func (quietVer) VisitWithSources(_ context.Context, u, _ string, _ verify.SourceTaints) (verify.VisitResult, error) {
	return verify.VisitResult{URL: u}, nil
}

// 每个页面的账平均不超过 2 KB: 账数量封顶 8192 条, 加起来在十几 MB 以内。
// (账里只存名字的切片头 -- 字符串本身与爬虫的名单共用; 不为任何目标复制全站名字清单。)
func TestRecordsAverageUnder2KB(t *testing.T) {
	s := newTestScanner(quietVer{})
	const n = 6000
	shared := make([]string, 40)
	for i := range shared {
		shared[i] = fmt.Sprintf("name_%02d", i)
	}
	targets := make([]DOMTarget, n)
	for i := range targets {
		targets[i] = DOMTarget{URL: fmt.Sprintf("http://mem.test/p/%05d", i), Params: shared[:12+(i%20)]}
	}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	recs := make([]*domRecord, n)
	for i, tg := range targets {
		rec := &domRecord{dep: i%3 == 0, mined: shared[:5], handlers: nil}
		rec.mu.Lock()
		s.scanDOMIncremental(context.Background(), tg, rec, domPhase{early: true})
		rec.mu.Unlock()
		recs[i] = rec
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	per := (int64(after.HeapAlloc) - int64(before.HeapAlloc)) / n
	t.Logf("每条账平均 %d 字节", per)
	if per > 2048 {
		t.Fatalf("每条账平均 %d 字节, 超过 2 KB", per)
	}
	runtime.KeepAlive(recs)
	runtime.KeepAlive(targets)
}
