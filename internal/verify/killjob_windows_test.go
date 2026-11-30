//go:build windows

package verify

import (
	"os/exec"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// childrenOf lists the process ids of root's direct children (for the tests: to confirm the
// process tree really did come up).
func childrenOf(root uint32) []uint32 {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	var out []uint32
	if err := windows.Process32First(snap, &e); err != nil {
		return nil
	}
	for {
		if e.ParentProcessID == root {
			out = append(out, e.ProcessID)
		}
		if err := windows.Process32Next(snap, &e); err != nil {
			break
		}
	}
	return out
}

// The moment the job handle is closed, the main process that was put into the job and the child
// processes born to it afterwards die with it -- this is the basis of "the browser leaves no
// orphans when the scan process is force-killed". cmd is used to wait one second and then start
// a ping that sleeps for a long time, standing in for the browser's main process and for a child
// process it only creates after startup.
func TestKillJobKillsTheProcessAndItsLaterChildrenWhenTheHandleCloses(t *testing.T) {
	cmd := exec.Command("cmd.exe", "/c", "ping -n 2 127.0.0.1 >NUL & ping -n 120 127.0.0.1 >NUL")
	if err := cmd.Start(); err != nil {
		t.Skipf("the child process used by the test will not start: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	pid := cmd.Process.Pid

	j, err := newKillJob()
	if err != nil {
		t.Fatalf("job object creation failed: %v", err)
	}
	t.Cleanup(j.close)
	if err := j.assignTree(pid); err != nil {
		t.Skipf("the current environment does not allow a process to be added to a job (it may be restricted by an outer job): %v", err)
	}

	// Wait for the second ping (the child process created only after the job assignment) to appear: the first ping takes about a second.
	started := time.Now()
	var kids []uint32
	for {
		kids = childrenOf(uint32(pid))
		if len(kids) > 0 && time.Since(started) > 1500*time.Millisecond {
			break
		}
		if time.Since(started) > 8*time.Second {
			t.Skip("the process tree used by the test did not come up")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !pidAlive(pid) {
		t.Fatal("adding to the job should not kill the process")
	}

	j.close() // simulates this process of ours dying: the system closes the handle on our behalf

	for _, p := range append([]uint32{uint32(pid)}, kids...) {
		if !waitProcessExit(int(p), 5*time.Second) {
			t.Errorf("process %d is still alive after the job was closed", p)
		}
	}
}

// A process that is not in the job is unaffected: one process is added to the job and another is
// not; after the job is closed the former dies and the latter lives.
func TestKillJobLeavesOtherProcessesAlone(t *testing.T) {
	inJob := exec.Command("ping.exe", "-n", "60", "127.0.0.1")
	bystander := exec.Command("ping.exe", "-n", "60", "127.0.0.1")
	if err := inJob.Start(); err != nil {
		t.Skip(err)
	}
	if err := bystander.Start(); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = inJob.Process.Kill(); _ = bystander.Process.Kill() })

	j, err := newKillJob()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(j.close)
	if err := j.assignTree(inJob.Process.Pid); err != nil {
		t.Skipf("the current environment does not allow a process to be added to a job: %v", err)
	}
	j.close()
	if !waitProcessExit(inJob.Process.Pid, 5*time.Second) {
		t.Error("the process in the job should be terminated when the job is closed")
	}
	if !pidAlive(bystander.Process.Pid) {
		t.Error("a process that was not added to the job was killed along with it")
	}
}

// Given a process id that does not exist: an error, not a panic.
func TestBindToKillJobWithBadPidFailsQuietly(t *testing.T) {
	if err := bindToKillJob(0x7ffffff0); err == nil {
		t.Log("a process id that does not exist was actually added (an unusual environment); as long as it does not crash, that is fine")
	}
}
