package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/r1s1226/rscan/internal/model"
)

// LiveWriter live-writes every result as it arrives.
//
// Why it does not wait for the scan to end and write everything in one go: a full scan easily runs
// for tens of minutes, and if it is Ctrl+C'd half way, banned by the target, or the machine loses
// power, everything already found would be gone.
// Besides, people often want to verify while the scan is still running -- an injection point found
// early can be taken to a manual session at once, with no idle waiting.
//
// Every record is fsynced as soon as it is written. A little slower, but what it buys is "whatever
// is in the file is certainly still there".
type LiveWriter struct {
	mu       sync.Mutex
	jsonl    *os.File
	text     *os.File
	jsonPath string
	textPath string
	count    int
	closed   bool
}

// NewLiveWriter creates the live-write files under the given directory, named by target and time.
func NewLiveWriter(dir, target string) (*LiveWriter, error) {
	if dir == "" {
		dir = "."
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("creating the output directory failed: %w", err)
	}

	base := fmt.Sprintf("rscan-%s-%s", safeName(target), time.Now().Format("20060102-150405"))
	jp := filepath.Join(dir, base+".jsonl")
	tp := filepath.Join(dir, base+".txt")

	// Opened in append mode. Even if a file of the same name already exists it is only written
	// further along, never flushing away results already there.
	jf, err := os.OpenFile(jp, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, fmt.Errorf("creating the live-write file failed: %w", err)
	}
	tf, err := os.OpenFile(tp, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		jf.Close()
		return nil, fmt.Errorf("creating the live-write file failed: %w", err)
	}

	w := &LiveWriter{jsonl: jf, text: tf, jsonPath: jp, textPath: tp}
	fmt.Fprintf(tf, "rscan v%s  scan target %s  started at %s\n",
		Version, target, time.Now().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(tf, "%s\n", strings.Repeat("=", 78))
	_ = tf.Sync()
	return w, nil
}

// Write live-writes one result.
func (w *LiveWriter) Write(f *model.Finding, index int) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.count = index

	// JSONL: one record per line, appended.
	// This format is the friendliest to being cut off half way -- the earlier lines are always
	// complete and parsable, unlike a JSON array, which is only legal once the closing bracket
	// is there.
	enc := json.NewEncoder(w.jsonl)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(f); err != nil {
		return err
	}
	if err := w.jsonl.Sync(); err != nil {
		return err
	}

	fmt.Fprint(w.text, renderFindingText(f, index))
	return w.text.Sync()
}

// Close wraps up and writes the statistics.
func (w *LiveWriter) Close(summary string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return
	}
	w.closed = true
	fmt.Fprintf(w.text, "\n%s\n%s\n", strings.Repeat("=", 78), summary)
	_ = w.text.Sync()
	_ = w.text.Close()
	_ = w.jsonl.Close()
}

// Paths returns the paths of the two live-write files.
func (w *LiveWriter) Paths() (string, string) { return w.jsonPath, w.textPath }

// Count returns how many records have been live-written.
func (w *LiveWriter) Count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.count
}

// safeName turns the target into a form usable as a file name.
func safeName(target string) string {
	s := strings.TrimPrefix(strings.TrimPrefix(target, "https://"), "http://")
	s = strings.TrimSuffix(s, "/")
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 48; i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '.', c == '-', c == '_':
			b.WriteByte(c)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "target"
	}
	return b.String()
}

// renderFindingText renders the full text of one result, to be written into the live-write file.
//
// The content has to be enough for a person to take over: the URL to reproduce it, the context,
// which characters are kept, and how to attack it.
// This one passage is enough to start verifying by hand, with no going back to the JSON and no
// rescanning.
func renderFindingText(f *model.Finding, index int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n[%d] %s / %s / %s\n", index,
		severityLabel(f.Severity), kindLabel(f.Kind), confidenceLabel(f.Confidence))
	fmt.Fprintf(&b, "    time         %s\n", f.DetectedAt.Format("15:04:05"))
	fmt.Fprintf(&b, "    URL          %s %s\n", f.Method, f.URL)
	fmt.Fprintf(&b, "    parameter    %s (%s)\n", f.Param, locationLabel(f.Location))

	if f.DOMSink != "" {
		fmt.Fprintf(&b, "    data flow    %s -> %s\n", f.DOMSource, f.DOMSink)
	} else {
		fmt.Fprintf(&b, "    context      %s\n", contextLabel(f.Context))
	}
	if f.TriggerURL != "" && f.TriggerURL != f.URL {
		fmt.Fprintf(&b, "    trigger page %s\n", f.TriggerURL)
	}
	if f.Kept != "" {
		fmt.Fprintf(&b, "    kept         %s\n", f.Kept)
	}
	if f.Filtered != "" {
		fmt.Fprintf(&b, "    filtered     %s\n", f.Filtered)
	}
	if f.Payload != "" {
		fmt.Fprintf(&b, "    verified     %s\n", f.Payload)
	}
	if len(f.Suggested) > 0 {
		b.WriteString("    suggested    (the scanner did not send these)\n")
		for _, s := range f.Suggested {
			fmt.Fprintf(&b, "                 %s\n", s)
		}
	}
	if f.ProbeURL != "" {
		fmt.Fprintf(&b, "    probe        %s\n", f.ProbeURL)
	}
	if f.CURL != "" {
		fmt.Fprintf(&b, "    reproduce    %s\n", f.CURL)
	}
	if f.Evidence != "" {
		fmt.Fprintf(&b, "    evidence     %s\n", truncate(f.Evidence, 200))
	}
	fmt.Fprintf(&b, "    id           %s\n", f.ID)
	return b.String()
}

// RenderFindingBrief renders the compact notice for one result, for live terminal output.
//
// During the scan every injection point flushes one line of progress, and the moment a result is
// found it must stand out from those lines, otherwise you can dig through the log for ages and
// still not find it. So this is an independent multi-line block rather than yet another progress
// line.
func RenderFindingBrief(f *model.Finding, index int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n  >>> finding #%d  [%s / %s]\n", index, severityLabel(f.Severity), kindLabel(f.Kind))
	fmt.Fprintf(&b, "      %s %s\n", f.Method, truncate(f.URL, 110))
	if f.DOMSink != "" {
		fmt.Fprintf(&b, "      parameter %s   data flow %s -> %s\n", f.Param, f.DOMSource, f.DOMSink)
	} else {
		fmt.Fprintf(&b, "      parameter %s   context %s\n", f.Param, contextLabel(f.Context))
	}
	if f.Kept != "" {
		fmt.Fprintf(&b, "      chars kept %s\n", f.Kept)
	}
	if len(f.Suggested) > 0 {
		fmt.Fprintf(&b, "      suggested %s\n", truncate(f.Suggested[0], 100))
	}
	if f.Payload != "" {
		fmt.Fprintf(&b, "      verified %s\n", truncate(f.Payload, 100))
	}
	return b.String()
}

// WriteNote appends a passage of explanation to the text live-write file.
//
// The blind-XSS lookup table goes through here. It is not a vulnerability record, but it must live
// in the same file as the results -- the callback may only arrive days later, and by then this file
// is all that is at hand.
func (w *LiveWriter) WriteNote(note string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	if _, err := fmt.Fprintf(w.text, "\n%s\n%s\n", strings.Repeat("-", 78), note); err != nil {
		return err
	}
	return w.text.Sync()
}
