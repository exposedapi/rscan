package passive

import (
	"strings"
	"testing"
)

// A SURT prefix writes the hostname backwards, so that a domain and all of its
// subdomains sit next to each other in the index.
func TestCCSURTPrefix(t *testing.T) {
	cases := map[string]string{
		"example.com":      "com,example",
		"blog.example.com": "com,example,blog",
		"example.co.uk":    "uk,co,example",
		"  ITER.ORG  ":     "org,iter",
	}
	for in, want := range cases {
		if got := ccSURTPrefix(in); got != want {
			t.Errorf("ccSURTPrefix(%q) = %q, want %q", in, got, want)
		}
	}
}

// The prefix must cover both the domain itself and its subdomains.
//
// In SURT ')' is 0x29 and ',' is 0x2C, so com,example) sorts before com,example,blog),
// and both begin with "com,example" -- one prefix can fence in the whole stretch.
func TestCCSURTPrefixCoversDomainAndSubdomains(t *testing.T) {
	p := ccSURTPrefix("example.com")
	for _, key := range []string{
		"com,example)/",
		"com,example,blog)/mapview/foreignsinglemapview.do?x=1",
		"com,example,sh.game)/bbs/view.html",
	} {
		if !strings.HasPrefix(key, p) {
			t.Errorf("prefix %q does not cover %q", p, key)
		}
	}
	// keys that are adjacent but do not belong to this domain must not be fenced in
	for _, key := range []string{"com,exampleblog)/", "com,examplex)/"} {
		if strings.HasPrefix(key, p+")") || strings.HasPrefix(key, p+",") {
			t.Errorf("prefix %q wrongly caught %q", p, key)
		}
	}
}

func TestCCKeyOf(t *testing.T) {
	line := "com,example,blog)/library/libraryview.do?blogid=x 20240807062522\tcdx-00105.gz\t72437226\t215569\t3"
	if got := ccKeyOf(line); got != "com,example,blog)/library/libraryview.do?blogid=x" {
		t.Errorf("took the wrong key: %q", got)
	}
	if got := ccKeyOf("nospace"); got != "nospace" {
		t.Errorf("with no space it should be returned unchanged, got %q", got)
	}
}

func TestParseCCBlock(t *testing.T) {
	line := "com,example)/ 20240807062522\tcdx-00105.gz\t72437226\t215569\t3"
	b, ok := parseCCBlock(line)
	if !ok {
		t.Fatal("parsing a normal line failed")
	}
	if b.Shard != "cdx-00105.gz" || b.Offset != 72437226 || b.Length != 215569 {
		t.Errorf("parse result is wrong: %+v", b)
	}
	// A bad line must be recognised; it must not be fetched as a block at offset=0 --
	// that would fetch back an unrelated stretch of data
	for _, bad := range []string{
		"too few fields\tcdx-1.gz",
		"key ts\tcdx-1.gz\tnot a number\t100\t1",
		"key ts\tcdx-1.gz\t100\t0\t1", // length is zero
		"",
	} {
		if _, ok := parseCCBlock(bad); ok {
			t.Errorf("the bad line %q should not have parsed successfully", bad)
		}
	}
}

// ---------- block sampling ----------

func mkBlocks(n int) []ccBlock {
	out := make([]ccBlock, n)
	for i := range out {
		out[i] = ccBlock{Shard: "cdx-0.gz", Offset: int64(i) * 1000, Length: 1000}
	}
	return out
}

// If it can all be taken, take it all, without losing one.
//
// This one is the point of the whole thing. The first version took the first N blocks;
// example.com came back with sixty thousand URLs and looked lovely, but there was not
// a single entry of the target endpoint -- the index is sorted by SURT key, and taking
// them from the start in sequence covers only the neighbourhood that sorts early
// alphabetically. This is the same problem as Wayback's old limit= truncation.
func TestSampleBlocksKeepsAllWhenItFits(t *testing.T) {
	in := mkBlocks(40)
	got := sampleBlocks(in, 250)
	if len(got) != 40 {
		t.Errorf("if it fits it should all be taken, only %d were taken", len(got))
	}
	for i := range got {
		if got[i] != in[i] {
			t.Fatalf("entry %d does not match", i)
		}
	}
}

// Only sample when over the cap, and sample spread out, never take the first stretch.
func TestSampleBlocksSpreadsAcrossRange(t *testing.T) {
	in := mkBlocks(1000)
	got := sampleBlocks(in, 10)
	if len(got) != 10 {
		t.Fatalf("should draw 10, got %d", len(got))
	}
	// the last stretch must be represented, otherwise it is "take the first stretch" written another way
	last := got[len(got)-1].Offset
	if last < in[len(in)-1].Offset/2 {
		t.Errorf("the last sample point is at %d while the whole interval runs to %d -- not spread out",
			last, in[len(in)-1].Offset)
	}
	// increasing and without duplicates
	for i := 1; i < len(got); i++ {
		if got[i].Offset <= got[i-1].Offset {
			t.Errorf("the sample points do not increase: %d is followed by %d", got[i-1].Offset, got[i].Offset)
		}
	}
}

func TestSampleBlocksEdgeCases(t *testing.T) {
	if got := sampleBlocks(mkBlocks(5), 0); len(got) != 5 {
		t.Errorf("want<=0 should be returned unchanged, got %d", len(got))
	}
	if got := sampleBlocks(nil, 10); len(got) != 0 {
		t.Errorf("empty input should return empty, got %d", len(got))
	}
}

// ---------- batch selection ----------

func TestSpreadCollectionsGoesBackInTime(t *testing.T) {
	all := []string{
		"CC-MAIN-2026-39", "CC-MAIN-2026-30", "CC-MAIN-2026-18", "CC-MAIN-2026-04",
		"CC-MAIN-2025-51", "CC-MAIN-2025-33", "CC-MAIN-2025-21",
		"CC-MAIN-2024-51", "CC-MAIN-2024-33",
		"CC-MAIN-2023-50",
	}
	got := spreadCollections(all, 3, 1)
	if len(got) != 3 {
		t.Fatalf("should pick 3 batches, got %d: %v", len(got), got)
	}
	if got[0] != "CC-MAIN-2026-39" {
		t.Errorf("the first batch should be the newest, got %s", got[0])
	}
	// the three batches must land in three different years -- taking only the most recent few is exactly the thing to avoid
	years := map[int]bool{}
	for _, c := range got {
		years[ccYearOf(c)] = true
	}
	if len(years) != 3 {
		t.Errorf("the three batches should span three years, got %v (%v)", years, got)
	}
}

// For each year, take that year's newest batch.
func TestSpreadCollectionsPicksNewestOfEachYear(t *testing.T) {
	all := []string{
		"CC-MAIN-2026-39", "CC-MAIN-2026-04",
		"CC-MAIN-2025-51", "CC-MAIN-2025-10",
	}
	got := spreadCollections(all, 2, 1)
	if len(got) != 2 || got[1] != "CC-MAIN-2025-51" {
		t.Errorf("the second batch should be 2025's newest, CC-MAIN-2025-51, got %v", got)
	}
}

func TestSpreadCollectionsEdgeCases(t *testing.T) {
	if got := spreadCollections(nil, 3, 1); got != nil {
		t.Errorf("empty input should return nil, got %v", got)
	}
	if got := spreadCollections([]string{"CC-MAIN-2026-39"}, 3, 1); len(got) != 1 {
		t.Errorf("with only one batch it should return that batch, got %v", got)
	}
	// it must not crash on malformed names, it falls back to taking the first few
	if got := spreadCollections([]string{"bad name", "also bad", "still bad", "even worse"}, 2, 1); len(got) != 2 {
		t.Errorf("on malformed names it should fall back to taking the first N, got %v", got)
	}
}

func TestCCYearOf(t *testing.T) {
	if got := ccYearOf("CC-MAIN-2026-39"); got != 2026 {
		t.Errorf("took the wrong year: %d", got)
	}
	for _, bad := range []string{"CC-MAIN", "", "CC-MAIN-abcd-39"} {
		if got := ccYearOf(bad); got != 0 {
			t.Errorf("%q should return 0, got %d", bad, got)
		}
	}
}

// The relationship between the quotas must hold up: the per-batch cap must not exceed the total cap.
func TestCCBlockQuotasAreConsistent(t *testing.T) {
	if ccMaxBlocks > ccMaxBlocksTotal {
		t.Errorf("the per-batch cap %d exceeds the total cap %d", ccMaxBlocks, ccMaxBlocksTotal)
	}
	if ccMaxListed < ccMaxBlocks {
		t.Errorf("the candidate list cap %d is smaller than the download cap %d -- if the list "+
			"is truncated first, sampling can only draw the first stretch", ccMaxListed, ccMaxBlocks)
	}
	// Measured, example.com occupies 158 blocks in that 2024 batch, and the per-batch cap must hold it
	const measuredBiggest = 158
	if ccMaxBlocks < measuredBiggest {
		t.Errorf("the per-batch cap %d cannot hold the largest measured domain (%d blocks), it would fall back to sampling",
			ccMaxBlocks, measuredBiggest)
	}
}
