package main

import (
	"fmt"
	"math"
	"os"
	"runtime/debug"
	"runtime/metrics"
	"strconv"
	"strings"
	"time"
)

// defaultMemLimit is the default soft cap on process memory.
//
// Go's default collection policy (GOGC=100) is "collect once the heap grows to twice the live set", and the
// memory collected is then returned to the operating system lazily. When scanning a big site a live set of
// several GB is perfectly normal; double that, add the return delay on top, and the process's committed memory
// can shoot up to tens of GB.
//
// On Windows that bill is finally paid out of the hard disk: the part of committed memory beyond physical
// memory is backed by the page file, and the page file only grows, never shrinks. One runaway long scan can
// permanently take tens of GB of disk, and at the same time drag the whole machine into paging thrash -- the
// symptom being exactly "the longer it scans the slower it gets", and it does not recover without a reboot.
//
// A soft cap makes the GC collect harder of its own accord as it approaches that line, trading a little CPU for
// memory that no longer runs away. 8 GiB is generous for this scanner: a single response is capped at 8 MB, and
// the live set of a normal scan is on the order of a hundred MB.
const defaultMemLimit = 8 << 30 // 8 GiB

// applyMemLimit sets the soft cap on process memory and returns the number of bytes actually in effect, 0 means unlimited.
//
// Priority: --mem-limit > the GOMEMLIMIT environment variable > the default value. GOMEMLIMIT has already been
// parsed and applied by the runtime itself, and once the user has set it explicitly it should not be quietly
// overwritten by the default value.
func applyMemLimit(flagValue string) (int64, error) {
	if v := strings.TrimSpace(flagValue); v != "" {
		n, err := parseSize(v)
		if err != nil {
			return 0, fmt.Errorf("--mem-limit %q: %w", v, err)
		}
		return setMemLimit(n), nil
	}
	if strings.TrimSpace(os.Getenv("GOMEMLIMIT")) != "" {
		// The runtime has already set it from the environment variable, so reading the current value back and reporting it as is will do.
		if cur := debug.SetMemoryLimit(-1); cur != math.MaxInt64 {
			return cur, nil
		}
		return 0, nil
	}
	return setMemLimit(defaultMemLimit), nil
}

// setMemLimit puts the cap into effect, n <= 0 means unlimited.
func setMemLimit(n int64) int64 {
	if n <= 0 {
		debug.SetMemoryLimit(math.MaxInt64)
		return 0
	}
	debug.SetMemoryLimit(n)
	return n
}

// parseSize parses the forms "8GiB" / "8GB" / "8g" / "512m" / "0" and a bare byte count.
func parseSize(s string) (int64, error) {
	up := strings.ToUpper(strings.TrimSpace(s))
	if up == "" {
		return 0, fmt.Errorf("it cannot be empty")
	}
	up = strings.TrimSuffix(up, "IB")
	up = strings.TrimSuffix(up, "B")
	mult := int64(1)
	switch {
	case strings.HasSuffix(up, "T"):
		mult, up = 1<<40, strings.TrimSuffix(up, "T")
	case strings.HasSuffix(up, "G"):
		mult, up = 1<<30, strings.TrimSuffix(up, "G")
	case strings.HasSuffix(up, "M"):
		mult, up = 1<<20, strings.TrimSuffix(up, "M")
	case strings.HasSuffix(up, "K"):
		mult, up = 1<<10, strings.TrimSuffix(up, "K")
	}
	n, err := strconv.ParseFloat(strings.TrimSpace(up), 64)
	if err != nil {
		return 0, fmt.Errorf("unintelligible size notation, 8GiB / 512m / 0 can be used")
	}
	if n < 0 {
		return 0, fmt.Errorf("it cannot be negative")
	}
	return int64(n * float64(mult)), nil
}

// formatSize writes a byte count in a form that is easy to read.
func formatSize(n int64) string {
	switch {
	case n <= 0:
		return "unlimited"
	case n >= 1<<30:
		return fmt.Sprintf("%g GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%g MiB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%d B", n)
}

// memWarnRatio is the usage ratio that triggers the reminder.
const memWarnRatio = 0.85

// memWarnInterval is the minimum gap between two reminders, so they do not flood the screen and bury the scan output.
const memWarnInterval = 5 * time.Minute

// watchMemLimit reminds the user when the live heap approaches the soft memory cap.
//
// The soft cap does not make the scan go wrong: it will not make an allocation fail, it will not interrupt the
// scan, and it certainly will not lose findings -- it only makes the GC work harder. But when the heap sits
// against the cap for a long time the GC takes a considerable amount of CPU, which shows up as "the scan got
// mysteriously slower", and it would never occur to the user to connect that to a default value they never set.
//
// A silent performance degradation is harder to track down than a plain error. Rather than letting it happen
// quietly, better to say it out loud, and put the next step straight into the message.
func watchMemLimit(limit int64) {
	if limit <= 0 {
		return // unlimited leaves nothing to remind about
	}
	threshold := int64(float64(limit) * memWarnRatio)
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		var last time.Time
		for range t.C {
			used := memoryInUse()
			if used < threshold || time.Since(last) < memWarnInterval {
				continue
			}
			last = time.Now()
			fmt.Fprintf(os.Stderr,
				"\nHint: memory use %s is already close to the cap %s.\n"+
					"      The scan will not go wrong and will not miss findings, but the GC runs more often and the speed may drop.\n"+
					"      If this target really does need more memory, raise it with --mem-limit, for example --mem-limit 16GiB.\n\n",
				formatSize(used), formatSize(limit))
		}
	}()
}

// memoryInUse returns the number of bytes of memory the runtime currently holds and has not yet returned to the operating system.
//
// This is the measure GOMEMLIMIT actually accounts against: all mapped memory minus the part already returned.
// /gc/heap/live:bytes cannot be used -- that is only the live heap marked by the previous GC round, which both
// leaves out the stacks and the runtime's own overhead and is constantly 0 before the first GC happens, so the
// watchdog would silently stop working.
func memoryInUse() int64 {
	s := []metrics.Sample{
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
	}
	metrics.Read(s)
	if s[0].Value.Kind() != metrics.KindUint64 || s[1].Value.Kind() != metrics.KindUint64 {
		return 0
	}
	used := int64(s[0].Value.Uint64()) - int64(s[1].Value.Uint64())
	if used < 0 {
		return 0
	}
	return used
}
