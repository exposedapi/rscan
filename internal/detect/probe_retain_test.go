package detect

import (
	"runtime"
	"strings"
	"testing"
)

// heapInUse forces two collections first and only then reads the heap usage, so that the number
// is stable.
func heapInUse() uint64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// The reconnaissance conclusion (Survival) stays around all the way into the later stages. If
// the reflection fragments and context fragments stored inside it are substrings of the response
// body, they pin the whole page of the response (8 MB at most) in memory along with them -- as
// measured in production: during a wildcard scan 94% of the service process's heap was those
// response bodies, more than 2 GB. This test separates "keeping the reconnaissance conclusion"
// from "keeping the whole page of the response":
// once the response body has been used and thrown away, only fragments of a few dozen bytes
// should be left on the heap.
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
			t.Fatal("the probe value is reflected in the page, so a reflection site should be findable")
		}
		// The supplementary sequence probe path also stores a stretch of reflection (usually a
		// substring of the body).
		survs[0].NoteSeq("</script", false, body[len(body)/2:len(body)/2+40])
		kept = append(kept, survs)
		body = "" // the response body has been used, throw it away and keep only the reconnaissance conclusion
		_ = body
	}

	after := heapInUse()
	runtime.KeepAlive(kept)

	var growth uint64
	if after > base {
		growth = after - base
	}
	// Eight responses of 6 MB each: if they are pinned the heap grows by more than 48 MB; keeping
	// only the fragments comes to less than 1 MB. Allow 4 MB of headroom.
	if growth > 4<<20 {
		t.Errorf("after keeping %d reconnaissance conclusions the heap grew by %.1f MB, which means they are still pinning whole pages of the response body (want < 4 MB)",
			rounds, float64(growth)/(1<<20))
	}

	// The content of the fragments did not change because of the copying: the reflection and the
	// context are usable as before.
	s := kept[0][0]
	if s.Snippet == "" || !strings.Contains(s.Snippet, "p") {
		t.Errorf("copying must not change the content of a fragment: Snippet=%q", s.Snippet)
	}
	if got := s.SeqRaw["</script"]; len(got) != 40 {
		t.Errorf("the SeqRaw content should stay 40 bytes, got %d", len(got))
	}
	if len(s.Raw) == 0 {
		t.Error("the reflection record for each character must not be lost")
	}
}
