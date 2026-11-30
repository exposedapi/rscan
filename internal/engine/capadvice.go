package engine

import (
	"fmt"
	"strings"

	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/report"
)

// Explanatory text for when an adjustable cap (see crawler/capopts.go) is reached.
//
// The coverage panel used to say only "each host's share is fixed" and "cap 500", yet those few
// numbers could not be adjusted at all.
// All five caps now have options, so this file is in charge of saying in plain words "which option
// got in the way, what value we suggest raising it to, and what will hold it down at that value".
// It only reads counters CapAdvice already has; it sends no requests and changes no crawl result.

// describeCaps writes the caps the user set as a single line, listing only the non-default
// (non-zero) items.
func describeCaps(o crawler.CapOptions) string {
	var parts []string
	add := func(v int, label string) {
		if v > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", label, v))
		}
	}
	add(o.DeepFetches, "deep-mining global quota --deep-fetches")
	add(o.DeepPerHost, "deep-mining per-host share --deep-per-host")
	add(o.SitemapEntries, "site entries --sitemap-entries")
	add(o.HostEntries, "entries per discovered host --host-entries")
	add(o.HostEntriesTotal, "total entries across discovered hosts --host-entries-total")
	return strings.Join(parts, "; ")
}

// deepAdviceLines holds the advice lines for when the deep-mining quota is reached.
func deepAdviceLines(d *report.DeepAdvice) []string {
	if d == nil {
		return nil
	}
	var out []string
	if d.NeedGlobal > 0 {
		x := fmt.Sprintf("      to fetch more: the global quota is now %d, raise --deep-fetches to >= %d", d.Limit, d.NeedGlobal)
		if d.OverGlobal == 0 {
			// The global quota never got in anyone's way, but it is now exactly used up: raising only the
			// per-host share eats into the global slots, so the hosts further down the list end up with nothing.
			x += " (raise it together with --deep-per-host: raising the per-host share alone takes up the global slots, and the hosts further down the list get squeezed out)"
		}
		if d.MaxEffectiveGlobal > 0 && d.NeedGlobal > d.MaxEffectiveGlobal {
			x += fmt.Sprintf(" (at most %d takes effect under the current request budget, that is a tenth of the budget; raise --max-requests too for more)", d.MaxEffectiveGlobal)
		}
		out = append(out, x+".")
	}
	if d.OverHost > 0 {
		out = append(out, fmt.Sprintf("      to fetch more: the per-host share is now %d, raise --deep-per-host to >= %d (max %d).",
			d.HostShare, d.NeedHost, crawler.MaxDeepPerHostOpt))
	}
	if d.OverBytes > 0 {
		out = append(out, fmt.Sprintf("      another %d were held back by the cumulative size cap (%d MB): that one is the floor for memory and traffic, and has no option to adjust.",
			d.OverBytes, d.BytesCapMB))
	}
	if d.OverGlobal > 0 || d.OverHost > 0 {
		out = append(out, "      each slot is one real request plus one script body in memory, the larger you set it the slower and heavier it gets.")
	}
	return out
}

// sitemapAdviceLine is the advice for when the target site's robots/sitemap entries reach the cap.
func sitemapAdviceLine(s *report.SitemapAdvice) string {
	if s == nil {
		return ""
	}
	x := fmt.Sprintf("      to adopt more: raise --sitemap-entries to >= %d (it is now %d)", s.Need, s.Cap)
	if s.Need > s.MaxEffective {
		switch s.BoundBy {
		case "max_pages":
			x += fmt.Sprintf("; at most %d takes effect under the current settings (half of Max pages --max-pages), raise --max-pages too for more", s.MaxEffective)
		case "max_requests":
			x += fmt.Sprintf("; at most %d takes effect under the current settings (a twentieth of the request budget --max-requests), raise --max-requests too for more", s.MaxEffective)
		default:
			x += fmt.Sprintf("; max %d", s.MaxEffective)
		}
	}
	return x + "."
}

// hostAdviceLines holds the advice lines for when the entries of the wildcard-discovered hosts
// reach a cap.
func hostAdviceLines(h *report.HostEntriesAdvice) []string {
	if h == nil {
		return nil
	}
	var out []string
	if h.PerHostDropped > 0 {
		if h.PerHostBoundByPages {
			out = append(out, fmt.Sprintf("      per-host entries are held at %d by half of \"Pages per host\", raising --host-entries will not help, raise --pages-per-host first.", h.PerHost))
		} else {
			out = append(out, fmt.Sprintf("      to adopt more: it is now %d per host, raise --host-entries to >= %d (max %d); they share the same pool as the host's own page quota.",
				h.PerHost, h.NeedPerHost, crawler.MaxHostEntriesOpt))
			if h.MaxEffectivePerHost > 0 && h.NeedPerHost > h.MaxEffectivePerHost {
				// Per-host entries can take at most half of the per-host pages: if you want more than that,
				// raising --host-entries alone will not all take effect.
				out = append(out, fmt.Sprintf("      but per-host entries can take at most half of \"Pages per host\", at most %d takes effect under the current settings, raise --pages-per-host too for more.", h.MaxEffectivePerHost))
			}
		}
	}
	if h.NeedTotal > 0 {
		x := fmt.Sprintf("      to adopt more: the total is now %d, raise --host-entries-total to >= %d", h.Total, h.NeedTotal)
		if h.MaxEffectiveTotal > 0 && h.NeedTotal > h.MaxEffectiveTotal {
			x += fmt.Sprintf(" (at most %d takes effect under the current request budget, that is a fiftieth of the budget; raise --max-requests too for more)", h.MaxEffectiveTotal)
		}
		out = append(out, x+".")
	}
	return out
}
