package crawler

import (
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/r1s1226/rscan/internal/fingerprint"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
)

// noteTech runs technology identification on one response and, when a new product matches,
// registers the entries known for it.
//
// This step must be done for every response, including non-HTML and 4xx responses.
// It is precisely the responses with "no content to crawl" that are the most valuable: a root
// path that returns nothing but a JSON error has nothing at all on the page, yet that error
// structure itself spells out which product the backend is.
// Recognise the product and you know which endpoints it exposes -- for this kind of host that
// is the only source of entries.
//
// "what was identified" is recorded once per product name (the reporting basis of Techs is
// unchanged), while "whether the known entries of that product have been registered" is
// recorded per product+host. The two things used to share one ledger: under a wildcard scan the
// same product sits on dozens of hosts, the entries were registered on the first host only, and
// nobody ever asked for the wp-login.php and the like on the other hosts -- yet each host is a
// separately deployed installation of its own.
//
// The cost: every additional matching host adds all the known entries of that product (one entry
// fetches one page), and the entries among them that carry parameters register query injection
// points on top of that. With the current entry table a single product is at most 8 pages and 19
// points (WSO2), WordPress is 3 pages and 6 points; for the per-product numbers see the log of
// TestKnownEntriesCostBounds, which only guards a loose cap, so adding a product to the entry
// table does not mean coming back to change this. For a product with a loose signature
// (WordPress, for instance, recognises any page that references /wp-content/) a misjudgement
// spreads to more hosts along with it, but the total is still bounded by the page cap and by the
// global request budget.
func (c *Crawler) noteTech(base *url.URL, resp *httpx.Response) []string {
	if resp == nil || resp.Blocked || c.NoFingerprint {
		return nil
	}
	hits := fingerprint.Detect(resp.Header, resp.Text())
	if len(hits) == 0 {
		return nil
	}

	host := ""
	if base != nil {
		host = strings.ToLower(base.Host)
	}

	var fresh []string            // products seen for the first time on this host; their entries must be registered
	announce := map[string]bool{} // only a product seen for the first time in the whole scan gets an "identified" log line
	c.mu.Lock()
	if c.techHosts == nil {
		c.techHosts = map[string]bool{}
	}
	for tech, why := range hits {
		if _, seen := c.techs[tech]; !seen {
			c.techs[tech] = why
			announce[tech] = true
		}
		key := tech + "|" + host
		if c.techHosts[key] {
			continue
		}
		c.techHosts[key] = true
		fresh = append(fresh, tech)
	}
	c.mu.Unlock()
	if len(fresh) == 0 {
		return nil
	}
	sort.Strings(fresh)

	var paths []string
	for _, tech := range fresh {
		entries := fingerprint.EntriesFor(tech)
		// The log line is printed only the first time this product is recognised. Printed again
		// for every host after that, a single wildcard scan could flush out dozens of identical
		// "identified WordPress" lines.
		if announce[tech] {
			if len(entries) == 0 {
				c.Log("identified %s (%s)", tech, hits[tech])
			} else {
				c.Log("identified %s (%s), adding the %d known entries of this product", tech, hits[tech], len(entries))
			}
		}
		for _, e := range entries {
			if u := c.registerEntry(base, e); u != "" {
				paths = append(paths, u)
			}
		}
	}
	return paths
}

// registerEntry registers one known entry as an injection point and returns its absolute URL.
func (c *Crawler) registerEntry(base *url.URL, e fingerprint.Entry) string {
	ref, err := url.Parse(e.Path)
	if err != nil {
		return ""
	}
	abs := normalizeURL(base.ResolveReference(ref).String())
	if !c.cfg.InScope(abs) || c.cfg.IsDangerous(abs) {
		return ""
	}

	if len(e.Params) > 0 {
		r := newRequest(http.MethodGet, abs)
		for _, name := range e.Params {
			if !c.cfg.SkipParam(name) {
				r.Params[name] = []string{""}
			}
		}
		if len(r.Params) > 0 {
			c.addPointsForRequest(r, model.LocQuery)
		}
	}
	return abs
}

// Techs returns the identified technologies and the basis for each verdict.
func (c *Crawler) Techs() map[string]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]string, len(c.techs))
	for k, v := range c.techs {
		out[k] = v
	}
	return out
}
