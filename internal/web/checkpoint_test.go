package web

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/model"
)

func newRunningScan(id string) *Scan {
	return &Scan{
		ID: id, Target: "a.com", State: StateRunning, Started: time.Now().Add(-time.Minute),
		subs: map[chan Event]struct{}{}, maxKeep: 100,
	}
}

// A checkpoint saved while the scan was running, reloaded after the service process is gone: the
// record is still there, the state is "Stopped", the findings already saved are still there, and
// it says the service exited rather than that the user clicked stop.
func TestInterruptedScanSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(dir)
	s := newRunningScan("aaaa00000001")
	s.Findings = []*model.Finding{{URL: "https://a.com/x", Param: "q"}}
	m.persist(s) // the process disappears after this, with no finish

	m2 := NewManager(dir)
	got, ok := m2.Get("aaaa00000001")
	if !ok {
		t.Fatal("a checkpoint saved mid-scan should still be in the history after a restart")
	}
	if got.State != StateStopped {
		t.Errorf("a record that never finished should be Stopped, got %s", got.State)
	}
	if len(got.Findings) != 1 || got.Findings[0].Param != "q" {
		t.Errorf("findings already checkpointed must not be lost: %+v", got.Findings)
	}
	if got.Error == "" {
		t.Error("should say the service exiting caused the interruption")
	}
	if got.Finished.IsZero() || got.Finished.Before(got.Started) {
		t.Errorf("the finish time should be the moment of the checkpoint, the UI needs it to work out how long it took: started=%v finished=%v", got.Started, got.Finished)
	}
}

// A checkpoint is written to a temporary file and then renamed: no .tmp is left behind, and a .tmp
// must not be read back in as history either.
func TestPersistIsAtomicAndLeavesNoTemp(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(dir)
	s := newRunningScan("aaaa00000002")
	for i := 0; i < 3; i++ {
		m.persist(s)
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("no temporary file should be left behind: %s", e.Name())
		}
	}
	// A half-written temporary file (the process died exactly mid-write) must not affect loading.
	if err := os.WriteFile(filepath.Join(dir, "bbbb.json.tmp"), []byte(`{"id":"bbbb","sta`), 0o600); err != nil {
		t.Fatal(err)
	}
	m2 := NewManager(dir)
	if _, ok := m2.Get("aaaa00000002"); !ok || len(m2.List()) != 1 {
		t.Errorf("only the complete one should be read, got %d records", len(m2.List()))
	}
}

// A scan the user has already deleted must not write itself back to disk when it finishes
// (otherwise it "comes back to life" after a restart).
func TestDeletedScanIsNotResurrectedByLatePersist(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(dir)
	s := newRunningScan("aaaa00000003")
	m.mu.Lock()
	m.scans[s.ID] = s
	m.order = append(m.order, s.ID)
	m.mu.Unlock()
	m.persist(s)

	if !m.Delete(s.ID) {
		t.Fatal("delete failed")
	}
	m.persist(s) // simulates a cancelled scan going on to write itself out at finish
	if _, err := os.Stat(filepath.Join(dir, s.ID+".json")); err == nil {
		t.Error("the finish write brought the deleted record back")
	}
	if m2 := NewManager(dir); len(m2.List()) != 0 {
		t.Errorf("this record should not be there after a restart, got %d records", len(m2.List()))
	}
}

// Periodic checkpoints: write when the findings changed, do not write when they did not; stop once
// the scan is finished.
func TestCheckpointLoopWritesOnlyOnChange(t *testing.T) {
	old := checkpointEvery
	checkpointEvery = 15 * time.Millisecond
	t.Cleanup(func() { checkpointEvery = old })

	dir := t.TempDir()
	m := NewManager(dir)
	s := newRunningScan("aaaa00000004")
	path := filepath.Join(dir, s.ID+".json")
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() { m.checkpointLoop(s, done); close(finished) }()

	// The first (finding count, caps-reached count) it sees differs from the initial (-1,-1), so it
	// writes once; after that, with nothing changed, it should not write again.
	time.Sleep(80 * time.Millisecond)
	first, _ := os.Stat(path)
	time.Sleep(80 * time.Millisecond)
	second, _ := os.Stat(path)
	if first != nil && second != nil && !first.ModTime().Equal(second.ModTime()) {
		t.Error("it should not write to disk again when the findings have not changed")
	}

	// A new finding appears: write it.
	s.mu.Lock()
	s.Findings = append(s.Findings, &model.Finding{URL: "https://a.com/y", Param: "zz"})
	s.mu.Unlock()
	deadline := time.Now().Add(2 * time.Second)
	for {
		b, _ := os.ReadFile(path)
		if strings.Contains(string(b), `"zz"`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the new finding was not checkpointed")
		}
		time.Sleep(10 * time.Millisecond)
	}

	close(done)
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("the checkpoint loop did not exit after the scan finished")
	}
}

// When the checkpoint file happens to be open in another process (antivirus software, an indexing
// service; simulated here with a read handle that does not grant delete permission), the checkpoint
// must not fail because of it: renaming over the top is refused on Windows, so it has to fall back
// to overwriting in place, and the contents are updated all the same.
func TestPersistSucceedsWhileFileIsOpenElsewhere(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(dir)
	s := newRunningScan("aaaa00000005")
	if !m.persist(s) {
		t.Fatal("the first checkpoint failed")
	}
	f, err := os.Open(filepath.Join(dir, s.ID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	s.mu.Lock()
	s.Findings = append(s.Findings, &model.Finding{URL: "https://a.com/z", Param: "held"})
	s.mu.Unlock()
	if !m.persist(s) {
		t.Fatal("with the file open elsewhere the checkpoint should fall back to writing in place and succeed")
	}
	b, _ := os.ReadFile(filepath.Join(dir, s.ID+".json"))
	if !strings.Contains(string(b), `"held"`) {
		t.Errorf("the contents were not updated: %s", b)
	}
	if _, err := os.Stat(filepath.Join(dir, s.ID+".json.tmp")); err == nil {
		t.Error("a temporary file was left behind")
	}
}
