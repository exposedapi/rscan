package crawler

// How the archive endpoint quota is divided between the score tiers.
//
// This file was bought with one real missed finding.
//
// The original approach was: line every endpoint up by score from high to low,
// then take the first N. It looks reasonable, but in practice it has one fatal
// consequence -- as soon as the high-scoring endpoints exceed the quota, not a
// single one from the low-scoring tier gets in. Measured on example.com:
// 25927 distinct endpoints were merged out, quota 914, so the "name is not
// recognised" tier got zero slots.
//
// And the real yield is in exactly that tier. Going through the reports of
// every real site on hand, of the 12 Reflected findings:
//
//	scoreEcho     6 pts    1 finding  ( 8%)   q
//	scoreURL      5 pts    1 finding  ( 8%)   openerurl
//	scoreTemplate 4 pts    0 findings ( 0%)
//	scoreWeak     1 pt    10 findings (83%)   centerLatitude, dtm_source, idx, sm ...
//
// Eighty-three percent of the findings come from the layer that is ranked last
// and that is starved as a whole tier.
//
// This is no accident. Names like q, search, page are ones developers see every
// day and therefore defend every day; names a site invents for itself, such as
// centerLatitude or dtm_source, nobody remembers, and so nobody encodes them.
// The bounty is exactly where nobody remembers -- sorting by "how familiar the
// name looks" amounts to deliberately attacking what is best defended.
//
// So it was changed to: keep a block of reserved slots for the low-scoring tier,
// so neither tier starves the other. Scoring has not been abandoned -- it still
// decides the order inside each tier, and it still gives high-scoring endpoints
// priority within their own block of slots. The only thing that changed is the
// rule that "the high-scoring tier may eat the whole quota".
const (
	// weakReservePercent is the proportion of reserved slots kept for the
	// scoreWeak tier.
	//
	// Fifty percent. The number the evidence supports is eighty-three percent;
	// this is deliberately more conservative: the sample is only 12 items, from
	// a handful of targets, and should not be bet on all at once. Fifty percent
	// is already enough to give that tier meaningful coverage, while the
	// high-scoring tier still keeps half, so if later evidence turns the other
	// way the loss is limited.
	weakReservePercent = 50
)

// splitQuota divides the quota into two parts, the "high-scoring tier" and the
// "low-scoring reserved tier".
//
// Whichever part is not used up, the rest goes to the other one -- slots must
// not be wasted. If a site has no low-scoring endpoints at all, for instance,
// that fifty-percent reserve should all go back to the high-scoring tier.
func splitQuota(limit, scoredCount, weakCount int) (scored, weak int) {
	if limit <= 0 {
		return 0, 0
	}
	weak = limit * weakReservePercent / 100
	scored = limit - weak

	// One side cannot take that many, so the leftover goes back to the other side.
	if weakCount < weak {
		scored += weak - weakCount
		weak = weakCount
	}
	if scoredCount < scored {
		weak += scored - scoredCount
		scored = scoredCount
	}
	// After the giving back it may exceed the other side's stock again, so clamp once more.
	if weak > weakCount {
		weak = weakCount
	}
	if scored > scoredCount {
		scored = scoredCount
	}
	return scored, weak
}

// takeByTier takes enough to fill the quota tier by tier, keeping the original
// order inside each tier.
//
// sigs must be the complete list, already sorted (those with parameters first,
// then by score, parameter count, lexicographic order), and isWeak decides
// whether an endpoint belongs to the low-scoring reserved tier.
//
// The returned result keeps the relative order of the original list, so the same
// input always yields the same output -- reproducible scan results must not be
// lost just because the way of taking them changed.
func takeByTier(sigs []string, limit int, isWeak func(string) bool) []string {
	if limit <= 0 || len(sigs) <= limit {
		return sigs
	}
	weakCount := 0
	for _, s := range sigs {
		if isWeak(s) {
			weakCount++
		}
	}
	scoredQuota, weakQuota := splitQuota(limit, len(sigs)-weakCount, weakCount)

	keep := make(map[string]bool, limit)
	for _, s := range sigs {
		if isWeak(s) {
			if weakQuota > 0 {
				keep[s] = true
				weakQuota--
			}
			continue
		}
		if scoredQuota > 0 {
			keep[s] = true
			scoredQuota--
		}
	}

	out := make([]string, 0, len(keep))
	for _, s := range sigs {
		if keep[s] {
			out = append(out, s)
		}
	}
	return out
}
