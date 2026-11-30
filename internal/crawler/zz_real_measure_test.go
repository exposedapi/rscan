package crawler

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Measure the output of the newly added extraction once against real pages. RSCAN_PAGES points at
// the directory of crawled html.
func TestMeasureRealPages(t *testing.T) {
	dir := os.Getenv("RSCAN_PAGES")
	if dir == "" {
		t.Skip("no RSCAN_PAGES given")
	}
	origins := map[string]string{
		"p1.html": "https://www.example.org/",
		"p2.html": "https://retail.example.com/",
		"p3.html": "https://www.gov.uk/",
		"p4.html": "https://www.python.org/",
		"p5.html": "https://www.sohu.com/",
		"p6.html": "https://portal.example.com/",
		"p7.html": "https://www.jd.com/",
		"p8.html": "https://stackoverflow.com/",
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.html"))
	totOld, totNew, totForm, totFormNew := 0, 0, 0, 0
	for _, fp := range files {
		b, err := os.ReadFile(fp)
		if err != nil || len(b) == 0 {
			continue
		}
		name := filepath.Base(fp)
		base, _ := url.Parse(origins[name])
		if base == nil {
			continue
		}
		info := Extract(base, b)

		// Keep only the output of the three newly added routes, and take the difference against
		// the old routes.
		nEvent, nNoscript, nFormAct := countNew(base, b)
		newLinks := nEvent + nNoscript
		old := len(info.Links) - newLinks
		totOld += old
		totNew += newLinks
		totForm += len(info.Forms) - nFormAct
		totFormNew += nFormAct

		hosts := map[string]bool{}
		for _, l := range info.Links {
			if u, err := url.Parse(l); err == nil {
				hosts[u.Host] = true
			}
		}
		t.Logf("%-10s links %4d (event handler +%d, noscript +%d)  forms %d (formaction +%d)  hosts %d",
			name, len(info.Links), nEvent, nNoscript, len(info.Forms), nFormAct, len(hosts))
	}
	t.Logf("total: links %d -> %d (+%d, %.1f%%)   forms %d -> %d (+%d)",
		totOld, totOld+totNew, totNew, float64(totNew)/float64(max1(totOld))*100,
		totForm, totForm+totFormNew, totFormNew)
}

func max1(n int) int {
	if n < 1 {
		return 1
	}
	return n
}

// countNew counts how many each of the three new routes contributed, computing the difference the
// "remove that route and run again" way.
func countNew(base *url.URL, body []byte) (event, noscript, formAction int) {
	full := Extract(base, body)

	// Run again after removing the noscript content
	noNoscript := stripTag(string(body), "noscript")
	a := Extract(base, []byte(noNoscript))
	noscript = len(full.Links) - len(a.Links)
	if noscript < 0 {
		noscript = 0
	}

	// Run again after removing the event handlers
	noEvent := stripEventAttrs(noNoscript)
	b := Extract(base, []byte(noEvent))
	event = len(a.Links) - len(b.Links)
	if event < 0 {
		event = 0
	}

	for _, f := range full.Forms {
		_ = f
	}
	formAction = len(full.Forms) - len(Extract(base, []byte(stripAttr(string(body), "formaction"))).Forms)
	if formAction < 0 {
		formAction = 0
	}
	return
}

func stripTag(s, tag string) string {
	lo := strings.ToLower(s)
	open, close_ := "<"+tag, "</"+tag+">"
	var out strings.Builder
	i := 0
	for {
		j := strings.Index(lo[i:], open)
		if j < 0 {
			out.WriteString(s[i:])
			return out.String()
		}
		j += i
		k := strings.Index(lo[j:], close_)
		if k < 0 {
			out.WriteString(s[i:])
			return out.String()
		}
		out.WriteString(s[i:j])
		i = j + k + len(close_)
	}
}

func stripEventAttrs(s string) string {
	var out strings.Builder
	lo := strings.ToLower(s)
	i := 0
	for i < len(s) {
		j := strings.Index(lo[i:], " on")
		if j < 0 {
			out.WriteString(s[i:])
			break
		}
		j += i
		// Find the quoted block after the =
		k := j + 3
		for k < len(s) && ((s[k] >= 'a' && s[k] <= 'z') || (s[k] >= 'A' && s[k] <= 'Z')) {
			k++
		}
		if k >= len(s) || s[k] != '=' {
			out.WriteString(s[i : j+3])
			i = j + 3
			continue
		}
		k++
		if k < len(s) && (s[k] == '"' || s[k] == '\'') {
			q := s[k]
			e := strings.IndexByte(s[k+1:], q)
			if e >= 0 {
				out.WriteString(s[i:j])
				i = k + 1 + e + 1
				continue
			}
		}
		out.WriteString(s[i : j+3])
		i = j + 3
	}
	return out.String()
}

func stripAttr(s, attr string) string {
	lo := strings.ToLower(s)
	var out strings.Builder
	i := 0
	for {
		j := strings.Index(lo[i:], attr+"=")
		if j < 0 {
			out.WriteString(s[i:])
			return out.String()
		}
		j += i
		k := j + len(attr) + 1
		if k < len(s) && (s[k] == '"' || s[k] == '\'') {
			q := s[k]
			e := strings.IndexByte(s[k+1:], q)
			if e >= 0 {
				out.WriteString(s[i:j])
				i = k + 1 + e + 1
				continue
			}
		}
		out.WriteString(s[i:k])
		i = k
	}
}
