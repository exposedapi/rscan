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

// 扫描进行中存下的档, 服务进程没了之后重新加载: 记录还在, 状态是"已停止", 已存的发现还在,
// 并且说明了是服务退出而不是使用者点的停止。
func TestInterruptedScanSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(dir)
	s := newRunningScan("aaaa00000001")
	s.Findings = []*model.Finding{{URL: "https://a.com/x", Param: "q"}}
	m.persist(s) // 进程在这之后消失, 没有收尾

	m2 := NewManager(dir)
	got, ok := m2.Get("aaaa00000001")
	if !ok {
		t.Fatal("扫描中途存的档重启后应当还在历史里")
	}
	if got.State != StateStopped {
		t.Errorf("没收尾的记录应当是已停止, 实际 %s", got.State)
	}
	if len(got.Findings) != 1 || got.Findings[0].Param != "q" {
		t.Errorf("已存档的发现不该丢: %+v", got.Findings)
	}
	if got.Error == "" {
		t.Error("应当说明是服务退出导致中断")
	}
	if got.Finished.IsZero() || got.Finished.Before(got.Started) {
		t.Errorf("结束时间应取存档时刻, 界面算耗时要用: started=%v finished=%v", got.Started, got.Finished)
	}
}

// 存档是先写临时文件再改名: 不留 .tmp, 也不能被当成历史读进来。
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
			t.Errorf("不该残留临时文件: %s", e.Name())
		}
	}
	// 一个写了一半的临时文件 (进程恰好死在写入中途) 不能影响加载。
	if err := os.WriteFile(filepath.Join(dir, "bbbb.json.tmp"), []byte(`{"id":"bbbb","sta`), 0o600); err != nil {
		t.Fatal(err)
	}
	m2 := NewManager(dir)
	if _, ok := m2.Get("aaaa00000002"); !ok || len(m2.List()) != 1 {
		t.Errorf("应当只读到完整的那一份, 实际 %d 条", len(m2.List()))
	}
}

// 已经被使用者删掉的扫描, 收尾时不能再把自己写回磁盘 (否则重启后"复活")。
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
		t.Fatal("删除失败")
	}
	m.persist(s) // 模拟被取消的扫描随后走到收尾落盘
	if _, err := os.Stat(filepath.Join(dir, s.ID+".json")); err == nil {
		t.Error("删掉的记录被收尾落盘写回来了")
	}
	if m2 := NewManager(dir); len(m2.List()) != 0 {
		t.Errorf("重启后不该有这条记录, 实际 %d 条", len(m2.List()))
	}
}

// 定期存档: 发现变了就写, 没变就不写; 扫描结束就停。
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

	// 第一次看到的 (发现数, 撞顶数) 与初值 (-1,-1) 不同, 会写一次; 之后没变化就不该再写。
	time.Sleep(80 * time.Millisecond)
	first, _ := os.Stat(path)
	time.Sleep(80 * time.Millisecond)
	second, _ := os.Stat(path)
	if first != nil && second != nil && !first.ModTime().Equal(second.ModTime()) {
		t.Error("发现没变化时不该重复写盘")
	}

	// 出现新发现: 写进去。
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
			t.Fatal("新发现没有被存档")
		}
		time.Sleep(10 * time.Millisecond)
	}

	close(done)
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("扫描结束后存档循环没有退出")
	}
}

// 存档文件恰好被别的进程打开着 (杀毒软件、索引服务; 这里用一个没放开删除权限的读句柄模拟)
// 时, 存档不能就此失败: 改名覆盖在 Windows 上会被拒, 要退回到直接覆盖写, 内容照样更新。
func TestPersistSucceedsWhileFileIsOpenElsewhere(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(dir)
	s := newRunningScan("aaaa00000005")
	if !m.persist(s) {
		t.Fatal("首次存档失败")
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
		t.Fatal("文件被别处打开着时存档应当退回到直接写并成功")
	}
	b, _ := os.ReadFile(filepath.Join(dir, s.ID+".json"))
	if !strings.Contains(string(b), `"held"`) {
		t.Errorf("内容没有更新: %s", b)
	}
	if _, err := os.Stat(filepath.Join(dir, s.ID+".json.tmp")); err == nil {
		t.Error("残留了临时文件")
	}
}
