package crawler

import (
	"net/url"
	"strconv"
	"strings"

	"github.com/r1s1226/rscan/internal/model"
)

// varSlotThreshold is the number of distinct values required before a path
// position is judged a "variable segment".
//
// Having seen that many different values at the same position, one can
// essentially conclude it is a placeholder parameter in the route rather than a
// hard-coded directory name. Setting it to 4 is a compromise: too small and real
// directories with only a few enumerated values, such as /api, /v1, /v2, are
// misjudged as variable segments; too large and folding starts only after a long
// wait, so the probing of the first few dozen articles on a site like a blog is
// spent for nothing.
const varSlotThreshold = 4

// learnPathSlots records the values that have appeared at each position of a
// path.
//
// This is the basis for folding templated paths: /blog/article-A and
// /blog/article-B are backed by the same handler, so testing path injection on
// each of them separately is doing one and the same thing twice. On real sites
// this duplication is considerable -- a blog with 589 articles swells into more
// than one thousand seven hundred path injection points, all pointing at the
// same piece of code, and they compete for the same request budget as the query
// parameter endpoints that are genuinely worth testing.
func (c *Crawler) learnPathSlots(host string, segs []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.slotValues == nil {
		c.slotValues = map[string]map[string]bool{}
	}
	for i := 1; i < len(segs); i++ { // position 0 does not take part, see the note on foldSegment
		k := slotKey(host, segs, i)
		vs := c.slotValues[k]
		if vs == nil {
			vs = map[string]bool{}
			c.slotValues[k] = vs
		}
		if len(vs) < varSlotThreshold {
			vs[segs[i]] = true
		}
	}
}

// slotKey identifies the position "segment i under a given parent path".
func slotKey(host string, segs []string, i int) string {
	var b strings.Builder
	b.WriteString(host)
	b.WriteByte('|')
	for j := 0; j < i && j < len(segs); j++ {
		b.WriteString(digitsToPlaceholder("/" + segs[j]))
	}
	b.WriteByte('|')
	b.WriteString(strconv.Itoa(i))
	return b.String()
}

// isVarSlot reports whether a position has already been judged a variable
// segment. The caller must hold the lock.
func (c *Crawler) isVarSlot(host string, segs []string, i int) bool {
	if i == 0 {
		return false
	}
	return len(c.slotValues[slotKey(host, segs, i)]) >= varSlotThreshold
}

// foldSegment returns how one segment is written in the dedup key.
//
// Position 0 is not folded. What the top-level segment distinguishes is usually
// mutually independent applications or subsystems (/blog, /admin, /api), and
// merging them into one would leave the whole site with a single path injection
// point. Its values are only a limited few dozen anyway, so leaving them
// unfolded will not explode.
func (c *Crawler) foldSegment(host string, segs []string, i int) string {
	if c.isVarSlot(host, segs, i) {
		return "{var}"
	}
	n := strings.TrimPrefix(digitsToPlaceholder("/"+segs[i]), "/")
	// Segments that normalisation recognises outright as an ID ({n}, {uuid},
	// {hash}) and "too many values, so judged a variable segment" say the same
	// thing, and must land on the same token. Otherwise one and the same position
	// produces two kinds of key in succession -- {n} for the first few, then
	// {var} once enough values have accumulated -- and half the folding is missed.
	if strings.HasPrefix(n, "{") {
		return "{var}"
	}
	return n
}

// pathSuffixSamples is how many entries at most are tested for one and the same
// "prefix + position + number of remaining segments".
//
// Setting it to 2 was measured. Measured on four thousand archive URLs of one
// research site: the current dedup yields 7334 path injection points, keeping
// only 1 brings that down to 3703 (50% saved), keeping 2 gives 3820 (48% saved),
// keeping 3 gives 3899 (47% saved).
// That is, the second sample costs almost nothing, while it halves the risk that
// "sibling pages actually route to different handlers". From the third one on it
// is only spending.
const pathSuffixSamples = 2

// pathPointKey computes the dedup key for a path injection point.
//
// The key is made of "the path before the segment under test + the position
// under test + how many segments are left after it".
// Note that the suffix does not go into the key -- this is the biggest
// difference from the earlier form, and it is where half the requests are saved.
//
// The reasoning: when injecting into segment i, what decides which handler is
// reached is the stretch of path in front of it, and what is left behind does
// not change what is being tested this time. In real measurements the screen is
// full of this duplication:
//
//	/about/visiting-iter/group-visits       segment 0  <- inject into about
//	/about/visiting-iter/individual-visits  segment 0  <- still injecting into about
//
// The injection position and the prefix of the two are exactly the same, so
// sending two requests asks one and the same question.
//
// The number of remaining segments does still go into the key: /a/b and /a/b/c
// have a different route arity, and that really is two different things.
func (c *Crawler) pathPointKey(host string, segs []string, name string) string {
	c.mu.Lock()
	defer c.mu.Unlock()

	idx := len(segs) // the appended segment lands after the end
	if name != model.PathAppendName {
		n, err := strconv.Atoi(strings.TrimPrefix(name, model.PathSegPrefix))
		if err != nil {
			return host + "|" + name
		}
		idx = n
	}

	var b strings.Builder
	b.WriteString(host)
	b.WriteByte('|')
	for j := 0; j < idx && j < len(segs); j++ {
		b.WriteByte('/')
		b.WriteString(c.foldSegment(host, segs, j))
	}
	b.WriteString("|*|")
	rest := len(segs) - idx
	if rest < 0 {
		rest = 0
	}
	b.WriteString(strconv.Itoa(rest))
	return b.String()
}

// takePathShape reports whether this shape has not been tested yet, and if so takes the slot.
// takePathShape reports whether one more entry of this shape can still be tested, and if so takes the slot.
//
// It is not "seen it, so do not test it": pathSuffixSamples entries are kept per
// shape, leaving a little margin for the case where "sibling pages actually
// route to different handlers".
func (c *Crawler) takePathShape(key, suffix string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pathShapeSeen == nil {
		c.pathShapeSeen = map[string]map[string]bool{}
	}
	seen := c.pathShapeSeen[key]
	if seen == nil {
		seen = map[string]bool{}
		c.pathShapeSeen[key] = seen
	}
	// One suffix takes only one slot.
	//
	// Counting by number of occurrences is wrong: the same URL crawled twice
	// would waste two slots, while the two ask one and the same question. Slots
	// should be spent on "suffixes that genuinely differ".
	if seen[suffix] {
		return false
	}
	if len(seen) >= pathSuffixSamples {
		return false
	}
	seen[suffix] = true
	return true
}

// pathSuffix returns the stretch of path after the segment under test, as it
// looks once folded.
//
// It does not go into the dedup key (the key stops at the position under test),
// but it is used to count "how many different suffixes have actually been seen"
// -- when there are fifty sibling pages under one prefix, testing two of them is
// enough.
func (c *Crawler) pathSuffix(host string, segs []string, idx int) string {
	if idx >= len(segs) {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var b strings.Builder
	for j := idx + 1; j < len(segs); j++ {
		b.WriteByte('/')
		b.WriteString(c.foldSegment(host, segs, j))
	}
	return b.String()
}

// pathPointsFor produces the deduplicated path injection points for one
// request.
func (c *Crawler) pathPointsFor(r *model.Request) []*model.InjectionPoint {
	u, err := url.Parse(r.URL)
	if err != nil {
		return nil
	}
	// [fixC2 hook] The path segments used in the key have the session token values
	// erased (sessionKey: the segment count is unchanged, so the indexes still line
	// up with the names model.PathPoints gives). The redirect landing
	// /login;jsessionid=<a new token for every page> is therefore registered only
	// once; the point registered is still the URL exactly as it is in r, token included.
	segs := model.SplitPathSegments(sessionKey(u.Path))
	c.learnPathSlots(u.Hostname(), segs)

	var out []*model.InjectionPoint
	for _, p := range model.PathPoints(r) {
		key := "PATH " + c.pathPointKey(u.Hostname(), segs, p.Name)
		idx := len(segs)
		if p.Name != model.PathAppendName {
			if n, err := strconv.Atoi(strings.TrimPrefix(p.Name, model.PathSegPrefix)); err == nil {
				idx = n
			}
		}
		if !c.takePathShape(key, c.pathSuffix(u.Hostname(), segs, idx)) {
			continue
		}
		out = append(out, p)
	}
	return out
}
