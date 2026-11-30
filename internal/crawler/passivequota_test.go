package crawler

import (
	"strconv"
	"strings"
	"testing"
)

// mkSigs builds a batch of signatures; the first weak of them belong to the low-scoring tier.
func mkSigs(scored, weak int) ([]string, func(string) bool) {
	var out []string
	for i := 0; i < scored; i++ {
		out = append(out, "s"+strconv.Itoa(i))
	}
	for i := 0; i < weak; i++ {
		out = append(out, "w"+strconv.Itoa(i))
	}
	return out, func(s string) bool { return strings.HasPrefix(s, "w") }
}

func countWeak(sigs []string) int {
	n := 0
	for _, s := range sigs {
		if strings.HasPrefix(s, "w") {
			n++
		}
	}
	return n
}

// The core rule: however many high-scoring endpoints there are, the low-scoring
// tier must not come away with none at all.
//
// This is exactly what happened on example.com -- 25927 endpoints, quota 914,
// zero slots for the low-scoring tier, while 7 of the 8 findings that really
// yielded were in that tier.
func TestWeakTierIsNeverStarved(t *testing.T) {
	sigs, isWeak := mkSigs(20000, 5000)
	got := takeByTier(sigs, 914, isWeak)

	if len(got) != 914 {
		t.Fatalf("took %d, the quota is 914", len(got))
	}
	w := countWeak(got)
	if w == 0 {
		t.Fatal("not one entry from the low-scoring tier was taken -- this is where the missed findings come from")
	}
	want := 914 * weakReservePercent / 100
	if w != want {
		t.Errorf("the low-scoring tier got %d, the reserve should be %d", w, want)
	}
}

// The high-scoring tier must not be starved the other way round either.
func TestScoredTierKeepsItsShare(t *testing.T) {
	sigs, isWeak := mkSigs(5000, 20000)
	got := takeByTier(sigs, 1000, isWeak)

	scored := len(got) - countWeak(got)
	if scored == 0 {
		t.Fatal("not one entry from the high-scoring tier was taken")
	}
	if scored < 1000*(100-weakReservePercent)/100 {
		t.Errorf("the high-scoring tier got only %d, less than the %d it is due",
			scored, 1000*(100-weakReservePercent)/100)
	}
}

// If one side does not use its slots up they must go back to the other side,
// never be wasted.
func TestUnusedReserveGoesToTheOtherTier(t *testing.T) {
	// only 10 in the low-scoring tier, so the 500 reserved for it cannot be used up
	sigs, isWeak := mkSigs(20000, 10)
	got := takeByTier(sigs, 1000, isWeak)

	if len(got) != 1000 {
		t.Fatalf("quota 1000 but only %d taken, slots were wasted", len(got))
	}
	if countWeak(got) != 10 {
		t.Errorf("the low-scoring tier has only 10 in all, all should be taken, got %d", countWeak(got))
	}
}

// The same the other way round: when the high-scoring tier falls short, the
// remainder goes to the low-scoring tier.
func TestUnusedScoredShareGoesToWeak(t *testing.T) {
	sigs, isWeak := mkSigs(10, 20000)
	got := takeByTier(sigs, 1000, isWeak)

	if len(got) != 1000 {
		t.Fatalf("quota 1000 but only %d taken", len(got))
	}
	if scored := len(got) - countWeak(got); scored != 10 {
		t.Errorf("the high-scoring tier has only 10 in all, all should be taken, got %d", scored)
	}
}

// When the total does not exceed the quota, return it unchanged, not one may go
// missing.
func TestUnderQuotaKeepsEverything(t *testing.T) {
	sigs, isWeak := mkSigs(100, 200)
	got := takeByTier(sigs, 1000, isWeak)
	if len(got) != 300 {
		t.Errorf("the quota was not exceeded yet only %d were kept, should be 300", len(got))
	}
}

// The result must keep the relative order of the input -- the same input always
// yields the same output.
// Reproducible scan results must not be lost just because the way of taking them
// changed.
func TestOrderIsPreservedAndStable(t *testing.T) {
	sigs, isWeak := mkSigs(50, 50)
	a := takeByTier(sigs, 40, isWeak)
	b := takeByTier(sigs, 40, isWeak)

	if len(a) != len(b) {
		t.Fatalf("the two runs took different counts: %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("entry %d is not identical: %s vs %s", i, a[i], b[i])
		}
	}
	// the relative order is identical to the original list
	pos := map[string]int{}
	for i, s := range sigs {
		pos[s] = i
	}
	for i := 1; i < len(a); i++ {
		if pos[a[i-1]] >= pos[a[i]] {
			t.Fatalf("the order is scrambled: %s is ranked ahead of %s", a[i-1], a[i])
		}
	}
}

// Edge cases: neither a quota of zero nor an empty list may crash.
func TestQuotaEdgeCases(t *testing.T) {
	sigs, isWeak := mkSigs(10, 10)
	if got := takeByTier(sigs, 0, isWeak); len(got) != 20 {
		// limit <= 0 means unlimited, return unchanged
		t.Errorf("a quota of 0 should return the 20 unchanged, got %d", len(got))
	}
	if got := takeByTier(nil, 10, isWeak); len(got) != 0 {
		t.Errorf("an empty list should return empty, got %d", len(got))
	}
	s, w := splitQuota(0, 100, 100)
	if s != 0 || w != 0 {
		t.Errorf("with a quota of 0 both sides should be 0, got %d/%d", s, w)
	}
}

// The two parts handed out must not add up to more than the quota.
func TestSplitNeverExceedsQuota(t *testing.T) {
	cases := [][3]int{
		{914, 20000, 5000}, {1000, 10, 20000}, {1000, 20000, 10},
		{100, 0, 0}, {7, 3, 3}, {1, 1, 1}, {3000, 12000, 14000},
	}
	for _, c := range cases {
		limit, sc, wk := c[0], c[1], c[2]
		s, w := splitQuota(limit, sc, wk)
		if s+w > limit {
			t.Errorf("quota %d (high-scoring stock %d, low-scoring stock %d): handing out %d+%d is over",
				limit, sc, wk, s, w)
		}
		if s > sc || w > wk {
			t.Errorf("quota %d: the %d/%d handed out exceeds the stock %d/%d", limit, s, w, sc, wk)
		}
		// if both sides have enough stock, no slot should sit idle
		if sc+wk >= limit && s+w != limit {
			t.Errorf("quota %d has ample stock (%d+%d) yet only %d+%d was handed out, slots were wasted",
				limit, sc, wk, s, w)
		}
	}
}
