//go:build windows

package verify

import (
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Lowering the browser priority during the parallel DOM overlap (Windows).
//
// It does nothing but "pure lowering": SetPriorityClass is called process by process, and only
// processes whose current priority is above "below normal" are touched.
// Chrome itself puts about half of its processes (the background renderer processes) at IDLE, and
// those processes are lower than what we want, so they must never be raised to "below normal" --
// which is why the priority class cap of a job object is not used (it applies to every member alike
// and would raise the IDLE ones; that is exactly what the previous implementation did, measured in
// practice).
//
// How it works:
//   - Starting from the browser main process, its descendants are enumerated by "parent process id"
//     (one root per browser generation); to guard against process id reuse, the root process records
//     its creation time and it is checked every time; a child process's creation time cannot be
//     earlier than its parent's.
//   - Re-checked once a second, so the renderer processes born during the overlap are lowered too
//     (they are created on demand).
//   - Every lowered process records (process id, creation time, original priority class). On restore
//     the recorded original value is only set back once the creation time is confirmed unchanged and
//     the current class is still the "below normal" we set (if someone else changed it, it is left
//     alone) -- whatever it was is restored to exactly that, and the same goes for the processes born
//     later (whatever they were created with is what gets recorded, they are not all set to NORMAL).
//   - Failures are silent throughout (only one line of progress information is logged): priority is
//     just a nice-to-have.
//
// No job object is used any more: the "collective punishment" job used as a backstop
// (killjob_windows.go) has nothing to do with this file.

// prioPollEvery is the interval at which newly born processes are re-checked during the overlap
// (a variable: the tests shrink it).
var prioPollEvery = time.Second

// prioMaxTree is the maximum number of descendant processes enumerated in one pass (a browser
// process tree is usually a dozen or so; this keeps it bounded in abnormal situations).
const prioMaxTree = 512

type prioRec struct {
	created uint64 // process creation time (FILETIME), used to spot a reused process id
	orig    uint32 // the priority class before we touched it
}

type prioRoot struct {
	created uint64
}

type prioCtl struct {
	mu    sync.Mutex
	on    bool
	gen   int // incremented on every switch-on; the polling goroutine uses it to tell whether it is stale
	roots map[uint32]prioRoot
	recs  map[uint32]prioRec
	logf  func(string, ...any)
	stop  chan struct{}

	// Replaceable in tests.
	listProcs func() map[uint32]uint32 // process id -> parent process id
}

func (c *prioCtl) vlog(format string, args ...any) {
	if c.logf != nil {
		c.logf(format, args...)
	}
}

// prioRank puts the priority classes in order (the Windows constant values are not ordered
// themselves).
func prioRank(cls uint32) int {
	switch cls {
	case windows.IDLE_PRIORITY_CLASS:
		return 0
	case windows.BELOW_NORMAL_PRIORITY_CLASS:
		return 1
	case windows.NORMAL_PRIORITY_CLASS:
		return 2
	case windows.ABOVE_NORMAL_PRIORITY_CLASS:
		return 3
	case windows.HIGH_PRIORITY_CLASS:
		return 4
	case windows.REALTIME_PRIORITY_CLASS:
		return 5
	}
	return 2 // unrecognised: treat it as normal
}

// processTable fetches the system-wide (process id -> parent process id).
func processTable() map[uint32]uint32 {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	if err := windows.Process32First(snap, &e); err != nil {
		return nil
	}
	out := make(map[uint32]uint32, 512)
	for {
		out[e.ProcessID] = e.ParentProcessID
		if err := windows.Process32Next(snap, &e); err != nil {
			break
		}
	}
	return out
}

func (c *prioCtl) table() map[uint32]uint32 {
	if c.listProcs != nil {
		return c.listProcs()
	}
	return processTable()
}

func createdOf(h windows.Handle) (uint64, bool) {
	var cr, ex, kr, us windows.Filetime
	if err := windows.GetProcessTimes(h, &cr, &ex, &kr, &us); err != nil {
		return 0, false
	}
	return uint64(cr.HighDateTime)<<32 | uint64(cr.LowDateTime), true
}

// set switches the priority lowering on or off. pid is the main process id of the current browser
// generation (0 means unknown, in which case only the state is recorded).
func (c *prioCtl) set(pid int, on bool, logf func(string, ...any)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if logf != nil {
		c.logf = logf
	}
	if on == c.on {
		return
	}
	if !on {
		c.restoreLocked()
		return
	}
	c.on = true
	c.gen++
	c.roots = map[uint32]prioRoot{}
	c.recs = map[uint32]prioRec{}
	c.stop = make(chan struct{})
	if pid > 0 {
		c.addRootLocked(uint32(pid))
	}
	c.scanLocked()
	go c.poll(c.gen, c.stop)
}

// onNewGen takes the new main process in as well after the browser has recycled into a new
// generation.
func (c *prioCtl) onNewGen(pid int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.on || pid <= 0 {
		return
	}
	c.addRootLocked(uint32(pid))
	c.scanLocked()
}

func (c *prioCtl) addRootLocked(pid uint32) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		c.vlog("parallel DOM: cannot open browser process %d, priority not lowered: %v", pid, err)
		return
	}
	defer windows.CloseHandle(h)
	cr, ok := createdOf(h)
	if !ok {
		return
	}
	c.roots[pid] = prioRoot{created: cr}
}

func (c *prioCtl) poll(gen int, stop <-chan struct{}) {
	t := time.NewTicker(prioPollEvery)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		c.mu.Lock()
		if !c.on || c.gen != gen {
			c.mu.Unlock()
			return
		}
		c.scanLocked()
		c.mu.Unlock()
	}
}

// scanLocked enumerates the descendants of every root and lowers anything above "below normal" to
// "below normal"; it never raises any process.
func (c *prioCtl) scanLocked() {
	if len(c.roots) == 0 {
		return
	}
	table := c.table()
	if table == nil {
		return
	}
	children := make(map[uint32][]uint32, len(table))
	for pid, ppid := range table {
		children[ppid] = append(children[ppid], pid)
	}
	for rpid, root := range c.roots {
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, rpid)
		if err != nil {
			delete(c.roots, rpid) // the root process is gone
			continue
		}
		cr, ok := createdOf(h)
		windows.CloseHandle(h)
		if !ok || cr != root.created {
			delete(c.roots, rpid) // the process id has been taken over by another process
			continue
		}
		// Breadth-first walk of the descendants; a child process's creation time must not be
		// earlier than its parent's.
		type node struct {
			pid     uint32
			created uint64
		}
		queue := []node{{rpid, root.created}}
		seen := map[uint32]bool{rpid: true}
		c.lowerOneLocked(rpid, root.created)
		for len(queue) > 0 && len(seen) < prioMaxTree {
			cur := queue[0]
			queue = queue[1:]
			for _, kid := range children[cur.pid] {
				if seen[kid] {
					continue
				}
				seen[kid] = true
				kc, ok := c.createdOfPID(kid)
				if !ok || kc < cur.created {
					continue
				}
				c.lowerOneLocked(kid, kc)
				queue = append(queue, node{kid, kc})
			}
		}
	}
}

func (c *prioCtl) createdOfPID(pid uint32) (uint64, bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0, false
	}
	defer windows.CloseHandle(h)
	return createdOf(h)
}

// lowerOneLocked lowers one process to "below normal" (only when it is currently higher) and
// records the original priority class.
func (c *prioCtl) lowerOneLocked(pid uint32, created uint64) {
	h, err := windows.OpenProcess(windows.PROCESS_SET_INFORMATION|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	if cr, ok := createdOf(h); !ok || cr != created {
		return
	}
	cls, err := windows.GetPriorityClass(h)
	if err != nil || prioRank(cls) <= prioRank(windows.BELOW_NORMAL_PRIORITY_CLASS) {
		return // already not above "below normal" (including the ones Chrome itself put at IDLE): left alone
	}
	if err := windows.SetPriorityClass(h, windows.BELOW_NORMAL_PRIORITY_CLASS); err != nil {
		c.vlog("parallel DOM: adjusting the priority of process %d failed: %v", pid, err)
		return
	}
	if old, ok := c.recs[pid]; ok && old.created == created {
		return // the same process was set back by the browser itself and lowered by us again: the first original value is kept
	}
	c.recs[pid] = prioRec{created: created, orig: cls}
}

// restoreLocked stops the polling and sets the processes we lowered back to the recorded original
// priority class.
// It only changes one when it is "still the same process (creation time unchanged)" and "still the
// below normal we set";
// anything the browser itself has since adjusted (put at IDLE, say) keeps the browser's choice.
func (c *prioCtl) restoreLocked() {
	c.on = false
	if c.stop != nil {
		close(c.stop)
		c.stop = nil
	}
	recs := c.recs
	c.recs, c.roots = nil, nil
	for pid, r := range recs {
		h, err := windows.OpenProcess(windows.PROCESS_SET_INFORMATION|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
		if err != nil {
			continue
		}
		if cr, ok := createdOf(h); ok && cr == r.created {
			if cls, err := windows.GetPriorityClass(h); err == nil && cls == windows.BELOW_NORMAL_PRIORITY_CLASS {
				_ = windows.SetPriorityClass(h, r.orig)
			}
		}
		windows.CloseHandle(h)
	}
}

// close stops the polling when the browser shuts down (it does not change any process's priority,
// since the processes are going to be terminated anyway).
func (c *prioCtl) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stop != nil {
		close(c.stop)
		c.stop = nil
	}
	c.on = false
	c.recs, c.roots = nil, nil
}
