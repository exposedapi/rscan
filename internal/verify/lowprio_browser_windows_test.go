//go:build windows

package verify

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// The priority probe with a real browser (skipped in short mode, it only runs in a locked
// separate run): the priority class of every process in the browser process tree is taken once
// before it is switched on, once during the overlap and once after the restore. Requirements:
// during the overlap no process is above "below normal"; a process that was already at IDLE
// before it was switched on is never raised; after the restore the IDLE ones are still IDLE, and
// the main process is back at the class it had before it was switched on.

func classTable(root int) map[uint32]uint32 {
	table := processTable()
	kids := map[uint32][]uint32{}
	for pid, ppid := range table {
		kids[ppid] = append(kids[ppid], pid)
	}
	out := map[uint32]uint32{}
	var walk func(p uint32)
	walk = func(p uint32) {
		if _, seen := out[p]; seen {
			return
		}
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, p)
		if err != nil {
			return
		}
		c, err := windows.GetPriorityClass(h)
		windows.CloseHandle(h)
		if err != nil {
			return
		}
		out[p] = c
		for _, k := range kids[p] {
			walk(k)
		}
	}
	walk(uint32(root))
	return out
}

func className(c uint32) string {
	switch c {
	case windows.IDLE_PRIORITY_CLASS:
		return "Idle"
	case windows.BELOW_NORMAL_PRIORITY_CLASS:
		return "BelowNormal"
	case windows.NORMAL_PRIORITY_CLASS:
		return "Normal"
	case windows.ABOVE_NORMAL_PRIORITY_CLASS:
		return "AboveNormal"
	case windows.HIGH_PRIORITY_CLASS:
		return "High"
	}
	return fmt.Sprintf("0x%x", c)
}

func summarize(m map[uint32]uint32) string {
	cnt := map[string]int{}
	for _, c := range m {
		cnt[className(c)]++
	}
	var parts []string
	for k, v := range cnt {
		parts = append(parts, fmt.Sprintf("%s=%d", k, v))
	}
	sort.Strings(parts)
	return strings.Join(parts, " ")
}

func TestOverlapLowPriorityRealBrowserNeverRaises(t *testing.T) {
	if testing.Short() {
		t.Skip("needs to launch Chrome, skipped in short mode")
	}
	b, base, _ := newBrowser(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	root := b.pool.currentPID()
	if root == 0 {
		t.Skip("the browser's main process id cannot be had")
	}
	visit := func(n int) {
		for i := 0; i < n; i++ {
			if _, err := b.Visit(ctx, fmt.Sprintf("%s/reflect/text?q=a%d", base, i), ""); err != nil {
				t.Fatal(err)
			}
		}
	}
	visit(3)
	time.Sleep(500 * time.Millisecond)
	before := classTable(root)
	t.Logf("before switching on: %s (%d processes in all)", summarize(before), len(before))

	b.SetOverlapLowPriority(true)
	visit(4)
	time.Sleep(2*prioPollEvery + 500*time.Millisecond) // let the polling bring the newly born renderer processes down too
	during := classTable(root)
	t.Logf("during the overlap:  %s (%d processes in all)", summarize(during), len(during))

	for pid, c := range during {
		if prioRank(c) > prioRank(windows.BELOW_NORMAL_PRIORITY_CLASS) {
			t.Errorf("during the overlap process %d is still %s", pid, className(c))
		}
		if old, ok := before[pid]; ok && old == windows.IDLE_PRIORITY_CLASS && c != windows.IDLE_PRIORITY_CLASS {
			t.Errorf("process %d was Idle before it was switched on and was raised to %s during the overlap", pid, className(c))
		}
	}

	b.SetOverlapLowPriority(false)
	time.Sleep(300 * time.Millisecond)
	after := classTable(root)
	t.Logf("after the restore:   %s (%d processes in all)", summarize(after), len(after))
	for pid, old := range before {
		now, alive := after[pid]
		if !alive {
			continue
		}
		if old == windows.IDLE_PRIORITY_CLASS && now != windows.IDLE_PRIORITY_CLASS {
			t.Errorf("process %d was Idle before it was switched on and is %s after the restore", pid, className(now))
		}
		if pid == uint32(root) && now != old {
			t.Errorf("the main process should be back at %s after the restore, got %s", className(old), className(now))
		}
	}
	// Processes started after the polling has stopped are unaffected
	visit(2)
	time.Sleep(200 * time.Millisecond)
	late := classTable(root)
	for pid, c := range late {
		if _, known := before[pid]; !known && c == windows.BELOW_NORMAL_PRIORITY_CLASS {
			t.Logf("new process %d after the restore is BelowNormal (the browser's own choice, not something we set)", pid)
		}
	}
}
