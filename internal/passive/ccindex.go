package passive

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Read Common Crawl's index files directly, instead of going through its query API.
//
// Why the query API is bypassed: index.commoncrawl.org has been unavailable for a long
// time. Measured over two days running, three measurements, and retried after switching
// the local proxy: connection timeout and zero bytes every time;
// while example.com answered instantly through the same proxy -- what is down is their
// own service, not the network on this side.
//
// But the index data itself sits perfectly well on data.commoncrawl.org, which is a CDN;
// measured, it connects in seven hundred milliseconds, and the index files of the last
// seven crawl batches are all online.
//
// The weight of this is more than "a source won back". Measured by pulling down one
// block (215 KB, 3000 records), it contained 1146 entries of
// blog.example.com/mapview/ForeignSingleMapView.do
// -- the very endpoint this project reported early on and could then never scan up
// again anywhere else.
// To hit that same endpoint in Wayback you have to draw 9 of 5563 pages, a probability
// of under one percent, while in the Common Crawl index it sits right there in plain sight.
//
// The reason is that the two indexes are different in nature: Wayback records "any
// snapshot anyone ever saved", so several million user blog articles drown the key
// space; Common Crawl records
// "the pages we really did fetch this round", which is far denser, and not one URL with
// a query string is missing.
//
// The way the index is organised is what makes "fetch only the part needed" possible:
//
//	cluster.idx   a block index sorted by SURT key, each line pointing at one stretch inside some shard
//	cdx-000NN.gz  three hundred shards, each stretch an independently compressed gzip member that can be unzipped on its own
//
// So the procedure is: do a Range binary search over cluster.idx, find the few stretches
// that correspond to the target domain, then fetch those stretches by Range and unzip
// them. The whole process downloads only a few MB, instead of the full 114 MB index.

const (
	// ccDataBase is the CDN the index data lives on.
	ccDataBase = "https://data.commoncrawl.org"

	// ccMaxCollections is how many crawl batches are queried.
	//
	// Three, and not "the three most recent" -- three spread out along the timeline.
	//
	// The reason came out of measurement: how much of one domain is crawled differs by
	// an order of magnitude between batches.
	// example.com occupies 158 blocks in CC-MAIN-2024-33, and by CC-MAIN-2026-39 only
	// 17 are left. Querying only the most recent few batches amounts to seeing only the
	// most recent, and also the smallest, side of this site.
	//
	// And for finding vulnerabilities the old batches are worth more: they hold the old
	// endpoints that are already retired but that the server can in fact still reach.
	// The endpoint named above
	// (blog.example.com/mapview/ForeignSingleMapView.do) can only be found
	// in that 2024 batch, and there is not a single entry of it in the last four batches.
	ccMaxCollections = 3

	// ccYearGap is how many years apart the batches are as it goes back in time.
	//
	// One year. Take the newest batch, last year's newest batch, and the newest batch of
	// the year before that, covering the stretch from now back to two years ago.
	// Measured, the target endpoint was in the batch from two years ago.
	ccYearGap = 1

	// ccMaxBlocks is how many blocks are downloaded at most for one batch.
	//
	// Two hundred and fifty -- set high enough that domains of the common size can be
	// **fetched as one whole stretch** rather than sampled. This one was learned the hard way:
	//
	// The first version set it to sixty and took the first sixty blocks; example.com came
	// back with sixty thousand URLs and looked lovely,
	// but there was not a single entry of the target endpoint -- the index is sorted by
	// SURT key, and taking them from the start in sequence covers only the
	// com,example,blog)/library neighbourhood, so /mapview, which sorts further back,
	// never gets its turn.
	// This is exactly the same problem as Wayback's old limit= truncating in alphabetical order.
	//
	// After switching to even sampling it still could not be caught: picking 8 out of
	// 158 blocks is a 5% sampling rate,
	// which for any one specific endpoint is still a lottery.
	//
	// Only taking all of them works. Measured by taking all 158 blocks of example.com in
	// CC-MAIN-2024-33: 467 thousand URLs, 33 MB, 47 seconds, target endpoint hit.
	// For comparison, Wayback's sampling took two minutes twelve seconds and bought only
	// 52 thousand.
	ccMaxBlocks = 250

	// ccMaxBlocksTotal is how many blocks are downloaded at most across all batches.
	//
	// Two hundred and fifty per batch is only the floor for one batch; the three batches
	// added up still need an overall gate --
	// otherwise a huge domain would mean downloading a hundred-odd MB in a row.
	// Four hundred blocks is about 85 MB and two minutes, the same order as Wayback,
	// while the yield is much greater.
	ccMaxBlocksTotal = 400

	// ccMaxListed is how many blocks are registered into the candidate list at most.
	//
	// This number can be much larger than ccMaxBlocks, because registering is only
	// reading a few lines of cluster.idx,
	// and downloads no block content at all. A complete list is the precondition for
	// even sampling:
	// if the list itself is truncated, then however you sample afterwards you can only
	// ever sample the first stretch.
	ccMaxListed = 4000

	// ccProbeWindow is how large a window each probe of the binary search takes.
	//
	// The line length in cluster.idx is between one hundred and three hundred bytes (a
	// SURT key can be very long),
	// and four thousand bytes guarantees that a complete line can always be cut out of
	// the window.
	ccProbeWindow = 4096

	// ccScanWindow is how much is taken each time while scanning forward to collect
	// blocks after the position is found.
	ccScanWindow = 256 << 10
)

// ccBlock is one entry in cluster.idx: one stretch inside some shard.
type ccBlock struct {
	Shard  string
	Offset int64
	Length int64
}

// ccCollectionRe recognises the names of the crawl batches in the directory page.
var ccCollectionRe = regexp.MustCompile(`CC-MAIN-\d{4}-\d{2}`)

// ccCollections lists the available crawl batches, newest first.
func ccCollections(ctx context.Context, c *http.Client) ([]string, error) {
	body, err := getTextRetry(ctx, c, ccDataBase+"/cc-index/collections/index.html")
	if err != nil {
		return nil, fmt.Errorf("fetching the batch list failed: %w", err)
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range ccCollectionRe.FindAllString(body, -1) {
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("not one CC-MAIN was recognised in the batch list")
	}
	// The name carries the year and the week number, so sorting in reverse puts the
	// newest first.
	sort.Sort(sort.Reverse(sort.StringSlice(out)))
	return out, nil
}

// ccRange fetches one stretch of bytes.
//
// It is wrapped separately because Range is mandatory here -- a plain GET would pull
// the whole 114 MB index down, which is precisely the thing to avoid.
func ccRange(ctx context.Context, c *http.Client, url string, from, to int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", browserUA)
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", from, to))
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, statusError{Code: resp.StatusCode}
	}
	return io.ReadAll(io.LimitReader(resp.Body, to-from+2))
}

// ccFileSize asks how large a file is, which the binary search needs.
func ccFileSize(ctx context.Context, c *http.Client, url string) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", browserUA)
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return 0, statusError{Code: resp.StatusCode}
	}
	if resp.ContentLength <= 0 {
		return 0, fmt.Errorf("cannot get the file size")
	}
	return resp.ContentLength, nil
}

// ccKeyOf takes the SURT key out of a line.
//
// What a line looks like: "<SURT key> <timestamp>\t<shard>\t<offset>\t<length>\t<block number>"
func ccKeyOf(line string) string {
	if i := strings.IndexByte(line, ' '); i > 0 {
		return line[:i]
	}
	return line
}

// ccSeek binary-searches cluster.idx and returns a byte position no later than target.
//
// What it returns is a "safe starting point" rather than the exact position: the caller
// scans forward from here in sequence and finds the right spot itself by comparing keys.
// The binary search is only responsible for shrinking 114 MB down to a few tens of KB.
func ccSeek(ctx context.Context, c *http.Client, idxURL string, size int64, target string) (int64, error) {
	lo, hi := int64(0), size
	for lo+ccProbeWindow < hi {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		mid := (lo + hi) / 2
		buf, err := ccRange(ctx, c, idxURL, mid, mid+ccProbeWindow)
		if err != nil {
			return 0, err
		}
		// Jump to the first complete line in the window; the key of a half line cannot
		// be compared.
		nl := bytes.IndexByte(buf, '\n')
		if nl < 0 {
			hi = mid
			continue
		}
		rest := string(buf[nl+1:])
		line := rest
		if i := strings.IndexByte(rest, '\n'); i >= 0 {
			line = rest[:i]
		}
		if ccKeyOf(line) < target {
			lo = mid
		} else {
			hi = mid
		}
	}
	// Step back one window, so that the line before the target line is in view too.
	if lo > ccProbeWindow {
		lo -= ccProbeWindow
	} else {
		lo = 0
	}
	return lo, nil
}

// ccBlocksFor finds every block that covers a given SURT prefix.
//
// A domain is one continuous stretch in the index (SURT writes the hostname backwards,
// so com,example) and com,example,blog) sit next to each other), so once the starting
// point is found, scanning forward in sequence is enough.
func ccBlocksFor(ctx context.Context, c *http.Client, coll, prefix string) ([]ccBlock, error) {
	idxURL := fmt.Sprintf("%s/cc-index/collections/%s/indexes/cluster.idx", ccDataBase, coll)
	size, err := ccFileSize(ctx, c, idxURL)
	if err != nil {
		return nil, err
	}
	pos, err := ccSeek(ctx, c, idxURL, size, prefix)
	if err != nil {
		return nil, err
	}

	var out []ccBlock
	carry := ""
	started := false
	for pos < size && len(out) < ccMaxListed {
		if ctx.Err() != nil {
			break
		}
		end := pos + ccScanWindow
		if end > size {
			end = size
		}
		buf, err := ccRange(ctx, c, idxURL, pos, end)
		if err != nil {
			if len(out) > 0 {
				break // got part of it, make do with that for now
			}
			return nil, err
		}
		text := carry + string(buf)
		lines := strings.Split(text, "\n")
		// The last line may be cut off by the window; keep it for the next round to join.
		carry = lines[len(lines)-1]
		lines = lines[:len(lines)-1]

		done := false
		for _, l := range lines {
			key := ccKeyOf(l)
			if key == "" {
				continue
			}
			if !strings.HasPrefix(key, prefix) {
				if started {
					done = true // already walked past this stretch
					break
				}
				continue // not there yet
			}
			started = true
			if b, ok := parseCCBlock(l); ok {
				out = append(out, b)
				if len(out) >= ccMaxListed {
					done = true
					break
				}
			}
		}
		if done {
			break
		}
		pos = end
	}
	return out, nil
}

// parseCCBlock parses one line of cluster.idx.
func parseCCBlock(line string) (ccBlock, bool) {
	parts := strings.Split(line, "\t")
	if len(parts) < 4 {
		return ccBlock{}, false
	}
	off, err1 := strconv.ParseInt(parts[2], 10, 64)
	ln, err2 := strconv.ParseInt(parts[3], 10, 64)
	if err1 != nil || err2 != nil || ln <= 0 {
		return ccBlock{}, false
	}
	return ccBlock{Shard: parts[1], Offset: off, Length: ln}, true
}

// ccFetchBlock fetches one block back and unzips the URLs inside it.
//
// Every stretch is an independently compressed gzip member, so what Range brings down
// can be unzipped directly -- that is exactly why this index can be accessed randomly.
func ccFetchBlock(ctx context.Context, c *http.Client, coll string, b ccBlock, domain string) ([]string, error) {
	u := fmt.Sprintf("%s/cc-index/collections/%s/indexes/%s", ccDataBase, coll, b.Shard)
	blob, err := ccRange(ctx, c, u, b.Offset, b.Offset+b.Length-1)
	if err != nil {
		return nil, err
	}
	zr, err := gzip.NewReader(bytes.NewReader(blob))
	if err != nil {
		return nil, fmt.Errorf("unzip failed: %w", err)
	}
	defer zr.Close()
	raw, err := io.ReadAll(io.LimitReader(zr, maxBodyBytes))
	if err != nil && !strings.Contains(err.Error(), "EOF") {
		return nil, err
	}

	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		// What CDXJ looks like: "<SURT key> <timestamp> {json}"
		i := strings.IndexByte(line, '{')
		if i < 0 {
			continue
		}
		var rec struct {
			URL string `json:"url"`
		}
		if json.Unmarshal([]byte(line[i:]), &rec) != nil || rec.URL == "" {
			continue
		}
		// Check the hostname once more. The index is taken by prefix, so an adjacent
		// domain may slip in -- when querying example.com, for instance, the records of
		// example.com.cn sort nearby.
		h := hostOf(rec.URL)
		if h == "" || !sameSite(h, domain) {
			continue
		}
		out = append(out, rec.URL)
	}
	return out, nil
}

// ccSURTPrefix turns a domain into a SURT prefix.
//
// example.com -> "com,example"; this prefix covers both com,example) itself
// and subdomains such as com,example,www), which is exactly the scope we want.
func ccSURTPrefix(domain string) string {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(domain)), ".")
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	return strings.Join(parts, ",")
}

// sampleBlocks draws at most want blocks evenly out of the candidates.
//
// This step cannot be left out, and the cost of learning that was paid the hard way.
// The first version simply took the first sixty blocks;
// measured, example.com came back with sixty thousand URLs and looked very lovely, but
// blog.example.com/mapview/ForeignSingleMapView.do was not there at all --
// while on binary-searching down to that stretch by hand, a single block held one
// thousand one hundred and forty-six entries of it.
//
// The reason is that the index is sorted by SURT key, so taking sixty blocks from the
// start in sequence covers only the
// com,example,blog)/library neighbourhood, and /mapview, which sorts further back,
// never gets its turn.
// This is exactly the same problem as Wayback's old limit= truncating in alphabetical
// order, committed once again somewhere else.
//
// Only drawing them spread out evenly gives every directory a chance to come into view.
func sampleBlocks(blocks []ccBlock, want int) []ccBlock {
	if want <= 0 || len(blocks) <= want {
		return blocks
	}
	out := make([]ccBlock, 0, want)
	for i := 0; i < want; i++ {
		// Multiplication first, division second, which guarantees that the last few
		// blocks can be taken too,
		// and that the step does not degenerate to 0 because of integer division.
		out = append(out, blocks[i*len(blocks)/want])
	}
	return out
}

// spreadCollections picks a few crawl batches spread out along the timeline, instead of
// taking only the most recent few.
//
// It picks by year, not by index step. Common Crawl's publication frequency has changed
// over the years
// (a dozen-odd batches a year in the early days, four to six in recent years), so how
// many years a fixed step goes back is uncertain --
// measured, a gap of eight batches only went back a little over a year, while the target
// data was in the batch from two years ago.
//
// Why go back at all: measured, how much of one domain is crawled differs by an order of
// magnitude between batches;
// example.com shrank from 158 blocks in that 2024 batch to 17 in the most recent one.
// Looking only at the most recent few batches means seeing only the most recent, and
// also the smallest, side of this site;
// while those endpoints in the old batches that are already retired yet still reachable
// on the server are precisely the ones that most readily deliver.
//
// How they are taken: the newest batch, plus the newest batch of each year going back
// every yearGap years.
func spreadCollections(all []string, want, yearGap int) []string {
	if want <= 0 || len(all) == 0 {
		return nil
	}
	if len(all) <= want {
		return all
	}
	// all is already in reverse name order, so the first appearance of each year is that
	// year's newest batch.
	newestOfYear := map[int]string{}
	var years []int
	for _, c := range all {
		y := ccYearOf(c)
		if y == 0 {
			continue
		}
		if _, ok := newestOfYear[y]; !ok {
			newestOfYear[y] = c
			years = append(years, y)
		}
	}
	if len(years) == 0 {
		return all[:want]
	}
	sort.Sort(sort.Reverse(sort.IntSlice(years)))

	out := []string{all[0]} // the newest batch is always wanted
	for i := 1; i < want; i++ {
		target := years[0] - i*yearGap
		best := 0
		for _, y := range years {
			// take the closest year no later than the target year
			if y <= target && y > best {
				best = y
			}
		}
		if best == 0 {
			break
		}
		c := newestOfYear[best]
		if c != "" && !containsStr(out, c) {
			out = append(out, c)
		}
	}
	return out
}

// ccYearOf takes the year out of a batch name, of the form CC-MAIN-2026-39 -> 2026.
func ccYearOf(coll string) int {
	parts := strings.Split(coll, "-")
	if len(parts) < 3 {
		return 0
	}
	y, err := strconv.Atoi(parts[2])
	if err != nil {
		return 0
	}
	return y
}

func containsStr(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
