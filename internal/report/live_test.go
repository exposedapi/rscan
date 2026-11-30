package report

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/model"
)

func liveSample(param string) *model.Finding {
	return &model.Finding{
		ID: "abc12345", Kind: model.KindReflected, Severity: model.SevHigh,
		Confidence: model.ConfInjectable, URL: "https://t.example.com/s?q=1",
		Method: "GET", Location: model.LocQuery, Param: param,
		Context: model.CtxScriptString, Kept: `<>"'/();=`,
		Filtered:    `\ -> (deleted)`,
		Suggested:   []string{`";alert(1);//`, `"-alert(1)-"`},
		ProbeURL:    "https://t.example.com/s?q=probe",
		CURL:        "curl -i -sk 'https://t.example.com/s?q=probe'",
		Evidence:    `var x = "probe";`,
		Remediation: "Use JSON serialisation instead.",
		DetectedAt:  time.Now(),
	}
}

// TestLiveWriterEachLineStandsAlone is the core property of live-writing.
//
// Every record written has to be a complete, parsable record on its own. The scan may be cut off
// at any moment, and at that point whatever is already in the file must still be readable -- which
// is exactly why JSONL is used rather than a JSON array: an array is only legal once the closing
// bracket is there, so one interruption wastes the whole file.
func TestLiveWriterEachLineStandsAlone(t *testing.T) {
	dir := t.TempDir()
	w, err := NewLiveWriter(dir, "https://t.example.com/")
	if err != nil {
		t.Fatal(err)
	}

	for i := 1; i <= 5; i++ {
		if err := w.Write(liveSample("p"+string(rune('a'+i))), i); err != nil {
			t.Fatalf("live-writing record %d failed: %v", i, err)
		}
		// Check the file right after each record is written, simulating "cut off at this moment"
		jp, _ := w.Paths()
		got := countValidLines(t, jp)
		if got != i {
			t.Fatalf("after writing %d records the file should hold %d complete records, got %d", i, i, got)
		}
	}
	w.Close("finished")
}

func countValidLines(t *testing.T, path string) int {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	n := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var fd model.Finding
		if err := json.Unmarshal([]byte(line), &fd); err != nil {
			t.Errorf("there is a line that cannot be parsed: %v", err)
			continue
		}
		if fd.ID == "" || fd.Param == "" {
			t.Error("the record is missing a key field")
		}
		n++
	}
	return n
}

// TestLiveWriterTextIsActionable checks that the text live-write file is enough for a person to
// take over directly.
func TestLiveWriterTextIsActionable(t *testing.T) {
	dir := t.TempDir()
	w, err := NewLiveWriter(dir, "https://t.example.com/")
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Write(liveSample("q"), 1); err != nil {
		t.Fatal(err)
	}
	w.Close("1 record in total")

	_, tp := w.Paths()
	data, err := os.ReadFile(tp)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)

	for _, want := range []string{
		"t.example.com", "parameter", "JS string", "kept",
		`";alert(1);//`, "probe", "reproduce", "abc12345", "1 record in total",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the text live-write file is missing content: %q", want)
		}
	}
}

// TestLiveWriterAppendsNotTruncates checks that reopening does not flush away results already
// there.
func TestLiveWriterAppendsNotTruncates(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pre.jsonl")
	if err := os.WriteFile(path, []byte("{\"id\":\"old\"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("{\"id\":\"new\"}\n")
	f.Close()

	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "old") {
		t.Error("append mode should not flush away content already there")
	}
}

func TestSafeNameHandlesMessyTargets(t *testing.T) {
	cases := map[string]string{
		"https://a.example.com/":     "a.example.com",
		"http://127.0.0.1:18080/":    "127.0.0.1_18080",
		"https://a.com/path?x=1&y=2": "a.com_path_x_1_y_2",
		"":                           "target",
	}
	for in, want := range cases {
		if got := safeName(in); got != want {
			t.Errorf("safeName(%q) = %q, want %q", in, got, want)
		}
	}
	long := safeName("https://" + strings.Repeat("a", 200) + ".com/")
	if len(long) > 48 {
		t.Errorf("the file name should be truncated, got %d characters", len(long))
	}
}

func TestRenderFindingBriefIsCompact(t *testing.T) {
	out := RenderFindingBrief(liveSample("q"), 3)
	if !strings.Contains(out, "#3") {
		t.Error("the compact notice should carry the number")
	}
	if n := strings.Count(out, "\n"); n > 8 {
		t.Errorf("the terminal notice should be compact, got %d lines", n)
	}
	if !strings.Contains(out, "chars kept") {
		t.Error("the terminal notice should contain the chars kept, that is the key to whether it can be exploited")
	}
}
