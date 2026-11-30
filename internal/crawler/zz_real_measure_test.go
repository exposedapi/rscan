package crawler

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 拿真实页面量一遍新增提取的产出。RSCAN_PAGES 指向抓下来的 html 目录。
func TestMeasureRealPages(t *testing.T) {
	dir := os.Getenv("RSCAN_PAGES")
	if dir == "" {
		t.Skip("没给 RSCAN_PAGES")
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

		// 只保留新增三条通路的产出, 跟旧通路做差。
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
		t.Logf("%-10s 链接 %4d (事件处理器 +%d, noscript +%d)  表单 %d (formaction +%d)  主机 %d",
			name, len(info.Links), nEvent, nNoscript, len(info.Forms), nFormAct, len(hosts))
	}
	t.Logf("合计: 链接 %d -> %d (+%d, %.1f%%)   表单 %d -> %d (+%d)",
		totOld, totOld+totNew, totNew, float64(totNew)/float64(max1(totOld))*100,
		totForm, totForm+totFormNew, totFormNew)
}

func max1(n int) int {
	if n < 1 {
		return 1
	}
	return n
}

// countNew 数出三条新通路各自贡献了多少条, 用"去掉该通路重跑"的方式算差值。
func countNew(base *url.URL, body []byte) (event, noscript, formAction int) {
	full := Extract(base, body)

	// 去掉 noscript 内容后重跑
	noNoscript := stripTag(string(body), "noscript")
	a := Extract(base, []byte(noNoscript))
	noscript = len(full.Links) - len(a.Links)
	if noscript < 0 {
		noscript = 0
	}

	// 去掉事件处理器后重跑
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
		// 找到 = 后的引号块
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
