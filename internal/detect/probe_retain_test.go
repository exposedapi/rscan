package detect

import (
	"runtime"
	"strings"
	"testing"
)

// heapInUse 先强制回收两次再读堆占用, 数字才稳定。
func heapInUse() uint64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// 侦察结论 (Survival) 会一直留到后面的阶段。它里面存的回显片段、上下文片段如果是响应正文的子串,
// 就会把整页响应 (最大 8 MB) 一起钉在内存里 —— 生产环境实测: 通配符扫描时服务进程的堆里
// 94% 是这些响应正文, 2 GB 以上。这条测试把"留下侦察结论"和"留下整页响应"分开:
// 响应正文用完扔掉之后, 堆里只应剩下几十字节的片段。
func TestInspectResultsDoNotPinTheResponseBody(t *testing.T) {
	const bodySize = 6 << 20
	const rounds = 8

	base := heapInUse()
	var kept [][]Survival
	for i := 0; i < rounds; i++ {
		pr := NewProbe()
		var b strings.Builder
		b.Grow(bodySize + 1024)
		b.WriteString("<html><body>")
		b.WriteString(strings.Repeat("filler-text ", bodySize/24))
		b.WriteString(`<p title="` + pr.Value + `">` + pr.Value + `</p>`)
		b.WriteString(strings.Repeat("more-filler ", bodySize/24))
		b.WriteString("</body></html>")
		body := b.String()

		survs := pr.Inspect(body)
		if len(survs) == 0 {
			t.Fatal("探针值回显在页面里, 应当能找到落点")
		}
		// 补测序列这一路也会存一段回显 (一般是正文的子串)。
		survs[0].NoteSeq("</script", false, body[len(body)/2:len(body)/2+40])
		kept = append(kept, survs)
		body = "" // 响应正文用完扔掉, 只留侦察结论
		_ = body
	}

	after := heapInUse()
	runtime.KeepAlive(kept)

	var growth uint64
	if after > base {
		growth = after - base
	}
	// 八份各 6 MB 的响应: 钉住的话会涨 48 MB 以上; 只留片段则不到 1 MB。给 4 MB 的余量。
	if growth > 4<<20 {
		t.Errorf("留下 %d 份侦察结论后堆涨了 %.1f MB, 说明它们还钉着整页响应正文 (想要 < 4 MB)",
			rounds, float64(growth)/(1<<20))
	}

	// 片段的内容没有因复制而变: 回显和上下文照常可用。
	s := kept[0][0]
	if s.Snippet == "" || !strings.Contains(s.Snippet, "p") {
		t.Errorf("复制不能改变片段内容: Snippet=%q", s.Snippet)
	}
	if got := s.SeqRaw["</script"]; len(got) != 40 {
		t.Errorf("SeqRaw 内容应保持 40 字节, 实际 %d", len(got))
	}
	if len(s.Raw) == 0 {
		t.Error("每个字符的回显记录不能丢")
	}
}
