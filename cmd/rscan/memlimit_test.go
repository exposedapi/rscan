package main

import (
	"math"
	"runtime"
	"runtime/debug"
	"testing"
)

func TestParseSize(t *testing.T) {
	cases := []struct {
		in   string
		want int64
	}{
		{"0", 0},
		{"1024", 1024},
		{"512B", 512},
		{"8K", 8 << 10},
		{"512m", 512 << 20},
		{"512MiB", 512 << 20},
		{"512MB", 512 << 20},
		{"8G", 8 << 30},
		{"8g", 8 << 30},
		{"8GiB", 8 << 30},
		{"8GB", 8 << 30},
		{" 8GiB ", 8 << 30},
		{"1T", 1 << 40},
		// Decimal notation is very common in disk and memory units, and should not be rejected just for not being an integer.
		{"1.5G", 1536 << 20},
	}
	for _, c := range cases {
		got, err := parseSize(c.in)
		if err != nil {
			t.Errorf("parseSize(%q) reported an error: %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("parseSize(%q) = %d, want %d", c.in, got, c.want)
		}
	}
}

func TestParseSizeRejects(t *testing.T) {
	// An unintelligible notation must report an error rather than quietly becoming 0 --
	// taking it as 0 means "unlimited", exactly the opposite of what the user meant to say.
	for _, in := range []string{"", "  ", "abc", "8X", "-1", "-1G", "G"} {
		if got, err := parseSize(in); err == nil {
			t.Errorf("parseSize(%q) should have reported an error but returned %d", in, got)
		}
	}
}

func TestApplyMemLimitFlagWins(t *testing.T) {
	old := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(old) })

	got, err := applyMemLimit("512m")
	if err != nil {
		t.Fatalf("applyMemLimit reported an error: %v", err)
	}
	if got != 512<<20 {
		t.Errorf("the value in effect = %d, want %d", got, int64(512<<20))
	}
	if cur := debug.SetMemoryLimit(-1); cur != 512<<20 {
		t.Errorf("the runtime cap = %d, want %d", cur, int64(512<<20))
	}
}

func TestApplyMemLimitZeroMeansUnlimited(t *testing.T) {
	old := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(old) })

	got, err := applyMemLimit("0")
	if err != nil {
		t.Fatalf("applyMemLimit reported an error: %v", err)
	}
	if got != 0 {
		t.Errorf("the value in effect = %d, want 0 (unlimited)", got)
	}
	if cur := debug.SetMemoryLimit(-1); cur != math.MaxInt64 {
		t.Errorf("the runtime cap = %d, want MaxInt64", cur)
	}
}

func TestApplyMemLimitDefault(t *testing.T) {
	old := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(old) })
	t.Setenv("GOMEMLIMIT", "")

	got, err := applyMemLimit("")
	if err != nil {
		t.Fatalf("applyMemLimit reported an error: %v", err)
	}
	if got != defaultMemLimit {
		t.Errorf("the value in effect = %d, want the default value %d", got, int64(defaultMemLimit))
	}
}

func TestFormatSize(t *testing.T) {
	cases := []struct {
		in   int64
		want string
	}{
		{0, "unlimited"},
		{-1, "unlimited"},
		{8 << 30, "8 GiB"},
		{512 << 20, "512 MiB"},
		{512, "512 B"},
	}
	for _, c := range cases {
		if got := formatSize(c.in); got != c.want {
			t.Errorf("formatSize(%d) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestMemoryInUse(t *testing.T) {
	// Not being able to read the usage means the watchdog never warns, which is a silent failure --
	// precisely the opposite of the reason this metric exists, so it has to be held.
	// This test caught a real problem once: the /gc/heap/live:bytes used at first is constantly 0 before
	// the first GC, no GC happens in a unit test, and the watchdog was therefore never fitted at all.
	if got := memoryInUse(); got <= 0 {
		t.Fatalf("memoryInUse() = %d, want a positive number", got)
	}
}

func TestWatchMemLimitIgnoresUnlimited(t *testing.T) {
	// When unlimited no watchdog goroutine should start: with no cap there is no "approaching the cap" to speak of.
	before := runtime.NumGoroutine()
	watchMemLimit(0)
	watchMemLimit(-1)
	if after := runtime.NumGoroutine(); after > before {
		t.Errorf("no goroutine should start when unlimited, %d before, %d after", before, after)
	}
}
