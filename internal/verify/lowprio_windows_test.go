//go:build windows

package verify

import (
	"os/exec"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func classOfPID(t *testing.T, pid uint32) uint32 {
	t.Helper()
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		t.Fatalf("cannot open process %d: %v", pid, err)
	}
	defer windows.CloseHandle(h)
	c, err := windows.GetPriorityClass(h)
	if err != nil {
		t.Fatalf("getting the priority failed: %v", err)
	}
	return c
}

func setClassPID(t *testing.T, pid, cls uint32) {
	t.Helper()
	if err := trySetClassPID(pid, cls); err != nil {
		t.Fatalf("setting the priority failed: %v", err)
	}
}

// trySetClassPID sets the priority and hands the error back when it cannot be set, instead of
// failing the test outright.
// It is what probes the environment when a child process is started: at that point "cannot be set"
// says something about the environment, not about the code under test.
func trySetClassPID(pid, cls uint32) error {
	h, err := windows.OpenProcess(windows.PROCESS_SET_INFORMATION|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return windows.SetPriorityClass(h, cls)
}

func startPing(t *testing.T) uint32 {
	t.Helper()
	cmd := exec.Command("ping.exe", "-n", "120", "127.0.0.1")
	if err := cmd.Start(); err != nil {
		t.Skipf("the child process for the test would not start: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	pid := uint32(cmd.Process.Pid)

	// This group of tests relies entirely on "a process that was not touched should still be
	// NORMAL" to tell "was lowered" apart from "was not touched".
	// Some environments make the whole process tree inherit a non-NORMAL priority class -- GitHub's
	// Windows runner is one of them, where a child process is BELOW_NORMAL the moment it is born.
	// Then "was lowered" and "was never touched" look exactly alike and the assertion does not hold
	// (measured in practice as the first assertion dying on the spot, in 0.07 seconds).
	//
	// So the starting point is calibrated back to NORMAL first, and it is skipped only when the
	// calibration will not take. Skipping outright would turn CI green too, but that would throw
	// the coverage away for nothing: these few paths can only be tested by really starting a
	// process and really changing a priority.
	if classOfPID(t, pid) != windows.NORMAL_PRIORITY_CLASS {
		if err := trySetClassPID(pid, windows.NORMAL_PRIORITY_CLASS); err != nil {
			t.Skipf("the child process's initial priority is not NORMAL and will not calibrate back (%v): this environment cannot distinguish lowered from not lowered", err)
		}
		// A job object can pin the priority: SetPriorityClass then reports no error, but has no effect either.
		if c := classOfPID(t, pid); c != windows.NORMAL_PRIORITY_CLASS {
			t.Skipf("the child process's initial priority is 0x%x and is still not NORMAL after calibration: this environment cannot distinguish lowered from not lowered", c)
		}
	}
	return pid
}

// fakeTree makes prioCtl treat a set of genuinely existing processes as root's descendants (without
// depending on a browser, or on when the child processes start and stop).
// All of these processes are created after root, so the creation-time check lets them through.
type fakeTree struct {
	mu   sync.Mutex
	kids map[uint32]uint32 // child -> parent
}

func (f *fakeTree) add(child, parent uint32) {
	f.mu.Lock()
	if f.kids == nil {
		f.kids = map[uint32]uint32{}
	}
	f.kids[child] = parent
	f.mu.Unlock()
}

func (f *fakeTree) list() map[uint32]uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[uint32]uint32{}
	for k, v := range f.kids {
		out[k] = v
	}
	return out
}

func useFastPoll(t *testing.T) {
	old := prioPollEvery
	prioPollEvery = 80 * time.Millisecond
	t.Cleanup(func() { prioPollEvery = old })
}

func waitClass(t *testing.T, pid, want uint32, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if classOfPID(t, pid) == want {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("process %d priority should be 0x%x, got 0x%x", pid, want, classOfPID(t, pid))
}

// Pure lowering: anything above "below normal" is brought down, the IDLE ones are left exactly as
// they are, anything outside the tree is left alone;
// processes born during the overlap are lowered too (by the polling); on restore every one is set
// back to its original class, and a NORMAL that only appeared later is restored to NORMAL as well,
// while anything the browser itself changed along the way (simulated here as a change to IDLE) stays
// unchanged.
func TestOverlapLowPriorityIsPureLoweringAndRestoresExactly(t *testing.T) {
	useFastPoll(t)
	root := startPing(t) // stands in for the browser main process
	normalKid := startPing(t)
	idleKid := startPing(t)
	aboveKid := startPing(t)
	stranger := startPing(t) // not part of this tree
	setClassPID(t, idleKid, windows.IDLE_PRIORITY_CLASS)
	setClassPID(t, aboveKid, windows.ABOVE_NORMAL_PRIORITY_CLASS)

	var tree fakeTree
	for _, k := range []uint32{normalKid, idleKid, aboveKid} {
		tree.add(k, root)
	}
	var c prioCtl
	c.listProcs = tree.list
	c.set(int(root), true, nil)

	if got := classOfPID(t, root); got != windows.BELOW_NORMAL_PRIORITY_CLASS {
		t.Fatalf("the main process should be below normal, got 0x%x", got)
	}
	if got := classOfPID(t, normalKid); got != windows.BELOW_NORMAL_PRIORITY_CLASS {
		t.Fatalf("a NORMAL descendant should be lowered, got 0x%x", got)
	}
	if got := classOfPID(t, aboveKid); got != windows.BELOW_NORMAL_PRIORITY_CLASS {
		t.Fatalf("an ABOVE_NORMAL descendant should be lowered, got 0x%x", got)
	}
	if got := classOfPID(t, idleKid); got != windows.IDLE_PRIORITY_CLASS {
		t.Fatalf("an IDLE descendant must never be raised, got 0x%x", got)
	}
	if got := classOfPID(t, stranger); got != windows.NORMAL_PRIORITY_CLASS {
		t.Fatalf("a process outside the tree should not be touched, got 0x%x", got)
	}

	// A process born during the overlap (created as NORMAL): the polling brings it down
	late := startPing(t)
	tree.add(late, root)
	waitClass(t, late, windows.BELOW_NORMAL_PRIORITY_CLASS, 3*time.Second)

	// The browser itself moves a process to IDLE during the overlap: we must not change it back on restore
	setClassPID(t, normalKid, windows.IDLE_PRIORITY_CLASS)

	c.set(int(root), true, nil) // switching on again is a no-op
	c.set(int(root), false, nil)

	want := map[uint32]uint32{
		root:      windows.NORMAL_PRIORITY_CLASS,
		aboveKid:  windows.ABOVE_NORMAL_PRIORITY_CLASS,
		idleKid:   windows.IDLE_PRIORITY_CLASS,
		late:      windows.NORMAL_PRIORITY_CLASS,
		normalKid: windows.IDLE_PRIORITY_CLASS, // changed by the browser itself, kept
		stranger:  windows.NORMAL_PRIORITY_CLASS,
	}
	for pid, w := range want {
		if got := classOfPID(t, pid); got != w {
			t.Errorf("process %d should be 0x%x after restore, got 0x%x", pid, w, got)
		}
	}
	c.set(int(root), false, nil) // switching off again is a no-op too

	// No more polling after the switch-off: a new process is not lowered
	after := startPing(t)
	tree.add(after, root)
	time.Sleep(4 * prioPollEvery)
	if got := classOfPID(t, after); got != windows.NORMAL_PRIORITY_CLASS {
		t.Fatalf("no priority should be lowered after the switch-off, got 0x%x", got)
	}
}

// Process id reuse guard: a "descendant" created earlier than the root process does not count as a
// descendant; once the root process's creation time does not match, it is no longer handled.
func TestOverlapLowPriorityIgnoresPidReuseLookalikes(t *testing.T) {
	old := startPing(t) // created earlier than the root process
	time.Sleep(50 * time.Millisecond)
	root := startPing(t)
	var tree fakeTree
	tree.add(old, root) // pretend it is a child of the root: but it was created even earlier than the root
	var c prioCtl
	c.listProcs = tree.list
	c.set(int(root), true, nil)
	if got := classOfPID(t, old); got != windows.NORMAL_PRIORITY_CLASS {
		t.Fatalf("a process created earlier than the root should not be touched: 0x%x", got)
	}
	if got := classOfPID(t, root); got != windows.BELOW_NORMAL_PRIORITY_CLASS {
		t.Fatalf("the root should be lowered: 0x%x", got)
	}
	// The root is replaced by a different process (process id reuse simulated): the creation time in the record does not match, so it is no longer handled
	c.mu.Lock()
	r := c.roots[root]
	r.created++
	c.roots[root] = r
	c.mu.Unlock()
	late := startPing(t)
	tree.add(late, root)
	time.Sleep(3 * prioPollEvery)
	c.mu.Lock()
	c.scanLocked()
	n := len(c.roots)
	c.mu.Unlock()
	if n != 0 {
		t.Fatalf("a root whose creation time does not match should be dropped, %d left", n)
	}
	if got := classOfPID(t, late); got != windows.NORMAL_PRIORITY_CLASS {
		t.Fatalf("a descendant appearing after the root was dropped should not be touched: 0x%x", got)
	}
	c.set(0, false, nil)
	if got := classOfPID(t, root); got != windows.NORMAL_PRIORITY_CLASS {
		t.Fatalf("a root that was lowered should be restored on switch-off: 0x%x", got)
	}
}

// When the browser recycles into a new generation, the new main process is taken in as well;
// everything is restored on switch-off.
func TestOverlapLowPriorityFollowsNewGeneration(t *testing.T) {
	useFastPoll(t)
	root1 := startPing(t)
	root2 := startPing(t)
	var c prioCtl
	c.listProcs = func() map[uint32]uint32 { return nil }
	c.onNewGen(int(root2)) // does nothing while it is not switched on
	if classOfPID(t, root2) != windows.NORMAL_PRIORITY_CLASS {
		t.Fatal("nothing should be lowered while it is not switched on")
	}
	c.listProcs = (&fakeTree{kids: map[uint32]uint32{}}).list
	c.set(int(root1), true, nil)
	c.onNewGen(int(root2))
	if got := classOfPID(t, root2); got != windows.BELOW_NORMAL_PRIORITY_CLASS {
		t.Fatalf("the new generation's main process should be lowered: 0x%x", got)
	}
	c.set(0, false, nil)
	for _, pid := range []uint32{root1, root2} {
		if got := classOfPID(t, pid); got != windows.NORMAL_PRIORITY_CLASS {
			t.Errorf("process %d should be restored: 0x%x", pid, got)
		}
	}
}

// Smoke test: a non-existent pid and a pid of 0 both avoid a crash, and repeated switching plus
// close leaves no restriction behind; it also works through with the real process table.
func TestOverlapLowPrioritySmokeWithBadPIDs(t *testing.T) {
	var c prioCtl
	c.set(0, true, nil)
	c.onNewGen(0)
	c.onNewGen(0x7ffffff0) // a non-existent process id
	c.set(0x7ffffff0, false, nil)
	c.close()

	// The real process table (without a fake listProcs): run one scan with ourselves as the root
	// and then restore, which should not go wrong
	// (the test process itself is lowered to below normal, and restored afterwards).
	var d prioCtl
	self := uint32(windows.GetCurrentProcessId())
	before := classOfPID(t, self)
	d.set(int(self), true, nil)
	d.set(int(self), false, nil)
	if got := classOfPID(t, self); got != before {
		t.Fatalf("our own priority should be restored exactly: before=0x%x after=0x%x", before, got)
	}
}
