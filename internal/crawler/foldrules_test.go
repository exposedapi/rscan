package crawler

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"testing"
)

// c2OldDigitsToPlaceholder 是补充"编号页"折叠规则之前 digitsToPlaceholder 的原样拷贝,
// 用来证明新规则只改写原来原样放行的路径段, 已有的归一化结果一个字节都没变。
func c2OldDigitsToPlaceholder(path string) string {
	segs := strings.Split(path, "/")
	for i, s := range segs {
		if s == "" {
			continue
		}
		allDigit := true
		for k := 0; k < len(s); k++ {
			if s[k] < '0' || s[k] > '9' {
				allDigit = false
				break
			}
		}
		if allDigit {
			segs[i] = "{n}"
			continue
		}
		if len(s) >= 8 && isHex(s) {
			segs[i] = "{hash}"
			continue
		}
		if isUUID(s) {
			segs[i] = "{uuid}"
			continue
		}
		if looksRandom(s) {
			segs[i] = "{tok}"
		}
	}
	return strings.Join(segs, "/")
}

// 三种编号页写法各自折成什么。
func TestFoldIDShapes(t *testing.T) {
	for in, want := range map[string]string{
		// <数字>.<扩展名>
		"/news/12345.html":  "/news/{n}.html",
		"/news/1.htm":       "/news/{n}.htm",
		"/news/12345.shtml": "/news/{n}.shtml",
		"/a/12345.shtm":     "/a/{n}.shtm",
		"/a/7.php":          "/a/{n}.php",
		"/a/7.jsp":          "/a/{n}.jsp",
		"/a/7.asp":          "/a/{n}.asp",
		"/a/7.aspx":         "/a/{n}.aspx",
		"/a/7.HTML":         "/a/{n}.HTML", // 扩展名大小写不敏感, 但原样保留
		"/100020.html":      "/{n}.html",
		"/1/2/3.html":       "/{n}/{n}/{n}.html",
		// ISO 日期
		"/cal/2026-09-05":                     "/cal/{date}",
		"/cal/2026-09":                        "/cal/{date}",
		"/cal/1999-12-31/":                    "/cal/{date}/",
		"/cal/2000-01-01":                     "/cal/{date}",
		"/calendar/2024-10/datedata/date.xml": "/calendar/{date}/datedata/date.xml",
		// 名字 + 分隔符 + 至少三位编号
		"/conf/fusionConference_1082": "/conf/fusionConference_{n}",
		"/n/some-title-20687":         "/n/some-title-{n}",
		"/n/some-title-20687.html":    "/n/some-title-{n}.html",
		"/n/some_title_123.HTM":       "/n/some_title_{n}.HTM",
		"/n/a-100":                    "/n/a-{n}",
		"/n/2026-0905":                "/n/2026-{n}",
		"/n/x-2026-09-05-123":         "/n/x-2026-09-05-{n}",
		"/cal/sept-2026":              "/cal/sept-{n}", // 名字-四位年份也是"名字-编号"
	} {
		if got := digitsToPlaceholder(in); got != want {
			t.Errorf("digitsToPlaceholder(%q) = %q, 期望 %q", in, got, want)
		}
	}
}

// 不该折叠的写法: 一个字节都不能变。
func TestFoldIDShapesLeavesOthersAlone(t *testing.T) {
	for _, in := range []string{
		"/news/12345.pdf", "/news/12345.json", "/news/12345.js", "/news/12345.txt", "/x/12345.min.html",
		"/x/12345.html.bak", "/x/.html", "/x/a.html", "/x/index.html", "/x/12a.html",
		// 日期形态但数值不合法, 或者不是整段
		"/cal/2026-13-05", "/cal/2026-09-32", "/cal/2026-00", "/cal/2026-09-00", "/cal/1899-09-05",
		"/cal/2100-01", "/cal/4000-12", "/cal/2026-9-5", "/cal/2026_09", "/cal/2026-09-05-title",
		"/cal/2026-09-05T10", "/cal/20260905x",
		// 编号不足三位、没有分隔符、分隔符不对、名字为空
		"/n/page-12", "/n/v2-10", "/n/abc123", "/n/abc.123", "/n/abc-12x", "/n/abc-1234x", "/n/-123", "/n/_123",
		"/n/jquery-1.12.4", "/n/a-1.html", "/n/a-12.html", "/n/a+123", "/n/a 123", "/n/sha-abc",
		// 名字里的数字不在末尾
		"/n/a-123-b", "/n/123-abc",
		// 已有规则负责的写法, 结果照旧 (下面的对照测试会逐条验证, 这里只列几个)
		"/order/detail", "/products", "/my_account", "/credit-pret", "/AB", "/blog/post-1", "/a;b=c",
	} {
		if got := digitsToPlaceholder(in); got != c2OldDigitsToPlaceholder(in) {
			t.Errorf("digitsToPlaceholder(%q) = %q, 应当和改动前一致 %q", in, got, c2OldDigitsToPlaceholder(in))
		}
	}
}

// 对照: 在一个覆盖面很宽的语料上, 新规则只会改写"原来原样放行"的段。
// 原来就被 {n}/{hash}/{uuid}/{tok} 归一的段, 结果和以前一字不差。
func TestFoldIDShapesOnlyRewritesPassThroughSegments(t *testing.T) {
	var segs []string
	for _, s := range []string{
		"", "a", "index", "index.html", "products", "my_account", "credit-pret", "AB", "post-1", "post-12", "post-123",
		"12", "12345", "007", "12345.html", "2026-09-05", "2026-09", "fusionConference_1082", "some-title-20687",
		"deadbeef", "DEADBEEF1234", "7f629960-1917-4c4c-9d56-a6d84ea6d1a1", "zpbVRn2YlB", "AbCd1234", "aB3", "1a2b3c4d5e6f",
		"a1b2c3d4e5f6g7h8", "ABCDEF0123456789ABCDEF012", "20260905123045", "x_20260905123045", "ID-0000123", "v1", "v1.2.3",
		"p1.html", "p1", "user-42", "user_42_x", "%E4%B8%AD%E6%96%87", "中文", "a.b.c", "a;b=c", "jsessionid=1",
	} {
		segs = append(segs, s)
	}
	folded := 0
	for _, s := range segs {
		path := "/" + s
		oldOut, newOut := c2OldDigitsToPlaceholder(path), digitsToPlaceholder(path)
		if oldOut == newOut {
			continue
		}
		folded++
		// 有差异就必须是"原来原样放行"的段
		if oldOut != path {
			t.Errorf("%q: 原来已经被归一成 %q, 现在变成 %q —— 已有规则的结果被改动了", s, oldOut, newOut)
		}
	}
	if folded == 0 {
		t.Fatal("语料里没有任何一段触发新规则, 对照没有意义")
	}
}

// 归并: 同一段模板的编号页只算一个端点; 不同的东西仍然分开。
func TestEndpointSignatureFoldsIDShapes(t *testing.T) {
	sigOf := func(u string) string {
		pu, _ := url.Parse(u)
		return endpointSignature(http.MethodGet, u, queryNamesOf(u)) + "|" + pu.Host
	}
	oneSig := func(name string, urls []string) {
		t.Helper()
		sigs := map[string]bool{}
		for _, u := range urls {
			sigs[sigOf(u)] = true
		}
		if len(sigs) != 1 {
			t.Errorf("%s: 应当归并成 1 个端点, 实际 %d 个", name, len(sigs))
		}
	}
	var num, date, conf, slug []string
	for i := 1000; i < 1100; i++ {
		num = append(num, fmt.Sprintf("https://a.com/news/%d.html", i))
		conf = append(conf, fmt.Sprintf("https://a.com/events/fusionConference_%d", i))
		slug = append(slug, fmt.Sprintf("https://a.com/n/some-title-%d.html?ref=x", i))
	}
	for m := 1; m <= 12; m++ {
		for d := 1; d <= 28; d++ {
			date = append(date, fmt.Sprintf("https://a.com/cal/2026-%02d-%02d", m, d))
		}
		date = append(date, fmt.Sprintf("https://a.com/cal/2026-%02d", m))
	}
	oneSig("数字.html", num)
	oneSig("日期", date)
	oneSig("名字_编号", conf)
	oneSig("名字-编号.html 带参数", slug)

	// 不同的名字、不同的扩展名、不同的参数名、不同的层级: 仍然是不同端点。
	distinct := []string{
		"https://a.com/news/1001.html",
		"https://a.com/news/1001.php",
		"https://a.com/news/1001.html?id=1",
		"https://a.com/news/1001.html?q=1",
		"https://a.com/news/1001.html?id=1&q=1",
		"https://a.com/blog/1001.html",
		"https://a.com/news/x/1001.html",
		"https://b.com/news/1001.html",
		"https://a.com/events/alpha_1082",
		"https://a.com/events/beta_1082",
		"https://a.com/events/alpha_1082?id=1",
		"https://a.com/events/alpha-1082",
	}
	sigs := map[string]bool{}
	for _, u := range distinct {
		sigs[sigOf(u)] = true
	}
	if len(sigs) != len(distinct) {
		t.Errorf("这 %d 个地址是不同的端点, 却只归出 %d 个签名", len(distinct), len(sigs))
	}
}

// 抓取策略: 编号页只抓前几个实例, 和数字 ID 页面完全同一套策略 (maxPagesPerEndpoint);
// 其余的照样记进已见集合, 注入点也照常登记。
func TestFoldedIDShapesFollowNumericIDPolicy(t *testing.T) {
	run := func(mk func(i int) string) (next, seen, idPoints int) {
		c := c2NewCrawler(t, "https://a.com/")
		var links []string
		for i := 1; i <= 50; i++ {
			links = append(links, mk(1000+i))
		}
		next = len(c.collect(links))
		for _, l := range links {
			if c.seenURL[l] {
				seen++
			}
		}
		for _, p := range c.Points() {
			if p.Name == "id" && p.Base.Method == http.MethodGet {
				idPoints++
			}
		}
		return
	}
	// 基准: 已有的数字 ID 策略
	wantNext, wantSeen, wantPts := run(func(i int) string { return fmt.Sprintf("https://a.com/news/%d?id=1", i) })
	if wantNext != maxPagesPerEndpoint || wantSeen != 50 || wantPts != 1 {
		t.Fatalf("基准 (数字 ID) 不是预期的 %d/50/1: %d/%d/%d", maxPagesPerEndpoint, wantNext, wantSeen, wantPts)
	}
	for name, mk := range map[string]func(i int) string{
		"数字.html": func(i int) string { return fmt.Sprintf("https://a.com/news/%d.html?id=1", i) },
		"名字_编号":   func(i int) string { return fmt.Sprintf("https://a.com/news/fusionConference_%d?id=1", i) },
		"日期":      func(i int) string { return fmt.Sprintf("https://a.com/news/2026-%02d-%02d?id=1", 1+i%12, 1+i%28) },
	} {
		next, seen, pts := run(mk)
		if next != wantNext || seen != wantSeen || pts != wantPts {
			t.Errorf("%s: 抓取 %d 个 / 记入已见 %d 个 / id 注入点 %d 个, 期望和数字 ID 一致 (%d/%d/%d)",
				name, next, seen, pts, wantNext, wantSeen, wantPts)
		}
	}
}

// 路径注入点: 编号页折叠成一份, 和数字 ID 路径的行为一致; 不同名字的仍各自产出。
func TestFoldedIDShapesPathPoints(t *testing.T) {
	c := c2NewCrawler(t, "https://a.com/")
	total := 0
	for i := 1000; i < 1010; i++ {
		total += len(c.pathPointsFor(newRequest("GET", fmt.Sprintf("https://a.com/news/%d.html", i))))
	}
	if total > 3 {
		t.Errorf("十个编号页产出 %d 个路径注入点, 期望折叠成一份 (3 个)", total)
	}

	c = c2NewCrawler(t, "https://a.com/")
	for _, u := range []string{
		"https://a.com/events/alpha_1082", "https://a.com/events/beta_1082",
		"https://a.com/events/alpha_1083", "https://a.com/events/beta_1083",
	} {
		if got := c.pathPointsFor(newRequest("GET", u)); len(got) == 0 && strings.HasSuffix(u, "1082") {
			t.Errorf("%s 是不同名字的页面, 第一次出现时应当产出注入点", u)
		}
	}
}

// 归档: 三千个编号页归并成一个端点, 只留两个种子。
func TestAbsorbPassiveCollapsesNumberedPages(t *testing.T) {
	for name, gen := range map[string]func(i int) string{
		"数字.html":   func(i int) string { return fmt.Sprintf("https://example.com/news/%d.html", 100000+i) },
		"名字_编号":     func(i int) string { return fmt.Sprintf("https://example.com/conf/fusionConference_%d", 1000+i) },
		"日期":        func(i int) string { return fmt.Sprintf("https://example.com/cal/2026-%02d-%02d", 1+i%12, 1+i%28) },
		"名字-编号.htm": func(i int) string { return fmt.Sprintf("https://example.com/n/some-title-%d.htm", 1000+i) },
	} {
		var raw []string
		for i := 0; i < 3000; i++ {
			raw = append(raw, gen(i))
		}
		seeds, st := c2NewCrawler(t, "https://example.com/").AbsorbPassive(raw)
		if st.Distinct != 1 {
			t.Errorf("%s: 三千个同模板页面应当归并成 1 个端点, 实际 %d", name, st.Distinct)
		}
		if len(seeds) > maxPassivePerEndpoint {
			t.Errorf("%s: 同一端点最多留 %d 个种子, 实际 %d", name, maxPassivePerEndpoint, len(seeds))
		}
	}

	// 对照: 名字不同的编号页各算各的。
	var raw []string
	for i := 0; i < 30; i++ {
		raw = append(raw, fmt.Sprintf("https://example.com/conf/name%c%c_%d", 'a'+byte(i/26), 'a'+byte(i%26), 1000+i))
	}
	if _, st := c2NewCrawler(t, "https://example.com/").AbsorbPassive(raw); st.Distinct != 30 {
		t.Errorf("30 个名字各不相同的页面应当是 30 个端点, 实际 %d", st.Distinct)
	}
}

// 真实归档上的收益与代价, 用改动前的折叠函数做对照。
// 语料不随仓库分发: RSCAN_REAL_URLS 指向存放归档 *.txt 的目录, 没给就跳过。
func TestFoldRulesOnRealArchives(t *testing.T) {
	c2EachRealArchive(t, func(name string, urls []string) {
		oldAll, newAll := map[string]bool{}, map[string]bool{}
		oldParam, newParam := map[string]bool{}, map[string]bool{}
		for _, raw := range urls {
			u := normalizePassive(raw)
			if u == "" || hasStaticSuffix(u) {
				continue
			}
			pu, err := url.Parse(u)
			if err != nil {
				continue
			}
			names := queryNamesOf(u)
			sort.Strings(names)
			tail := " [" + strings.Join(names, ",") + "]"
			o := "GET " + pu.Host + c2OldDigitsToPlaceholder(pu.Path) + tail
			n := endpointSignature(http.MethodGet, u, names)
			oldAll[o], newAll[n] = true, true
			if len(names) > 0 {
				oldParam[o], newParam[n] = true, true
			}
		}
		if len(newAll) > len(oldAll) || len(newParam) > len(oldParam) {
			t.Errorf("%s: 折叠之后签名数不该变多: 全部 %d -> %d, 带参数 %d -> %d",
				name, len(oldAll), len(newAll), len(oldParam), len(newParam))
		}
		t.Logf("%s: 不同端点签名 %d -> %d (带参数 %d -> %d, 无参数 %d -> %d)", name,
			len(oldAll), len(newAll), len(oldParam), len(newParam),
			len(oldAll)-len(oldParam), len(newAll)-len(newParam))
	})
}
