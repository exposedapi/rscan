package crawler

import (
	"fmt"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

func passiveCrawler(t *testing.T) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{"https://example.com/"}
	cfg.AllowHosts = []string{"*.example.com"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	return New(cfg, httpx.New(cfg))
}

// TestAbsorbPassiveCollapsesTemplates 是归并的核心用例。
//
// 内容站点在归档里能有几万条记录, 绝大多数是同一段模板代码的不同实例。
// 不归并的话, 请求预算会全部消耗在重复劳动上, 站点上真正不同的入口一个都轮不到。
func TestAbsorbPassiveCollapsesTemplates(t *testing.T) {
	var raw []string
	for i := 1; i <= 3000; i++ {
		raw = append(raw, fmt.Sprintf("https://example.com/article/%d", i))
	}
	_, st := passiveCrawler(t).AbsorbPassive(raw)

	if st.Distinct != 1 {
		t.Errorf("三千个详情页走同一段模板, 应当归并成 1 个端点, 实际 %d", st.Distinct)
	}
	if st.Seeds > maxPassivePerEndpoint {
		t.Errorf("同一端点最多保留 %d 个实例, 实际 %d", maxPassivePerEndpoint, st.Seeds)
	}
}

// TestAbsorbPassivePrefersParameterized 验证超出上限时优先保住带参数的端点。
//
// 归档条数远超预算时必然要丢掉一部分。按遇到的先后丢等于随机取样,
// 而带参数的端点才是能注入的地方, 必须优先保住。
func TestAbsorbPassivePrefersParameterized(t *testing.T) {
	c := passiveCrawler(t)
	c.MaxPassiveEndpoints = 10

	var raw []string
	// 先放一批无参数的静态页, 让它们在遍历顺序上占先
	for i := 0; i < 200; i++ {
		raw = append(raw, fmt.Sprintf("https://example.com/page-%c%c", 'a'+byte(i/26), 'a'+byte(i%26)))
	}
	// 再放少量带参数的
	for i := 0; i < 5; i++ {
		raw = append(raw, fmt.Sprintf("https://example.com/search-%d?q=x&lang=fr", i))
	}

	seeds, st := c.AbsorbPassive(raw)
	if st.Endpoints != 10 {
		t.Fatalf("应当采纳 10 个端点, 实际 %d", st.Endpoints)
	}
	withQ := 0
	for _, s := range seeds {
		if strings.Contains(s, "?") {
			withQ++
		}
	}
	if withQ < 5 {
		t.Errorf("带参数的端点应当全部保住, 实际只留下 %d 个种子", withQ)
	}
	if st.Points == 0 {
		t.Error("带参数的归档地址应当产出注入点")
	}
}

// TestAbsorbPassiveRespectsScope 验证超出授权范围的地址被丢弃。
// 归档里返回什么不代表有权扫描它。
func TestAbsorbPassiveRespectsScope(t *testing.T) {
	raw := []string{
		"https://example.com/a?x=1",
		"https://api.example.com/b?x=1",
		"https://evil.com/c?x=1",
		"https://notexample.com/d?x=1",
	}
	seeds, st := passiveCrawler(t).AbsorbPassive(raw)
	if st.OutOfScope != 2 {
		t.Errorf("应当丢弃 2 条越界地址, 实际 %d", st.OutOfScope)
	}
	for _, s := range seeds {
		if strings.Contains(s, "evil.com") || strings.Contains(s, "notexample.com") {
			t.Errorf("越界地址不应进入种子: %s", s)
		}
	}
}

func TestAbsorbPassiveDropsStaticAndDangerous(t *testing.T) {
	raw := []string{
		"https://example.com/app.js",
		"https://example.com/logo.png?v=2",
		"https://example.com/style.css",
		"https://example.com/logout?next=/",
		"https://example.com/real?q=1",
	}
	_, st := passiveCrawler(t).AbsorbPassive(raw)
	if st.Static != 3 {
		t.Errorf("应当丢弃 3 条静态资源, 实际 %d", st.Static)
	}
	if st.Dangerous != 1 {
		t.Errorf("应当丢弃 1 条破坏性地址, 实际 %d", st.Dangerous)
	}
}

func TestNormalizePassive(t *testing.T) {
	cases := map[string]string{
		"http://example.com:80/a":    "https://example.com/a",
		"https://example.com:443/a":  "https://example.com/a",
		"https://example.com/a#frag": "https://example.com/a",
		"https://example.com":        "https://example.com/",
		"//example.com/a":            "https://example.com/a",
		"ftp://example.com/a":        "",
		"not a url":                  "",
		"https://example.com/a b":    "",
	}
	for in, want := range cases {
		if got := normalizePassive(in); got != want {
			t.Errorf("normalizePassive(%q) = %q, 期望 %q", in, got, want)
		}
	}
}

// TestPathNormalizationCollapsesIDs 验证路径里的各类 ID 都被归一。
func TestPathNormalizationCollapsesIDs(t *testing.T) {
	sigs := map[string]bool{}
	for _, u := range []string{
		"https://example.com/order/1001/view",
		"https://example.com/order/99999/view",
		"https://example.com/c/7f629960-1917-4c4c-9d56-a6d84ea6d1a1/view",
		"https://example.com/c/aa629960-1917-4c4c-9d56-a6d84ea6d1b2/view",
	} {
		sigs[endpointSignature("GET", u, nil)] = true
	}
	if len(sigs) != 2 {
		t.Errorf("数字 ID 与 UUID 应当各归并成一个端点, 实际产生 %d 个签名", len(sigs))
	}

	if !isUUID("7f629960-1917-4c4c-9d56-a6d84ea6d1a1") {
		t.Error("应当识别标准 UUID")
	}
	if isUUID("7f629960-1917-4c4c-9d56-a6d84ea6d1az") {
		t.Error("含非十六进制字符的不是 UUID")
	}
	if !looksRandom("zpbVRn2YlB") {
		t.Error("大小写数字混排的长串应当判为随机令牌")
	}
	for _, s := range []string{"credit-pret", "products", "my_account", "AB"} {
		if looksRandom(s) {
			t.Errorf("%q 是正常路径段, 不应判为随机令牌", s)
		}
	}
}

// TestPassiveSubdomainsRespectScope 验证子域同样要过作用域闸门。
// 证书透明度里查出来的域名不等于有权扫描它。
func TestPassiveSubdomainsRespectScope(t *testing.T) {
	c := passiveCrawler(t)
	seeds, dropped := c.PassiveSubdomains([]string{
		"api.example.com", "www.example.com", "evil.com", "api.example.com",
	})
	if len(seeds) != 2 {
		t.Errorf("应当接受 2 个作用域内子域, 实际 %d", len(seeds))
	}
	if dropped != 1 {
		t.Errorf("应当丢弃 1 个越界子域, 实际 %d", dropped)
	}
}

func TestPassiveParamNames(t *testing.T) {
	names := PassiveParamNames([]string{
		"https://example.com/a?sessionDataKey=x&relyingParty=y",
		"https://example.com/b?tenantDomain=z",
		"https://example.com/c",
	}, 10)
	for _, want := range []string{"sessionDataKey", "relyingParty", "tenantDomain"} {
		hit := false
		for _, n := range names {
			if n == want {
				hit = true
			}
		}
		if !hit {
			t.Errorf("应当挖出参数名 %s, 实际 %v", want, names)
		}
	}
}

// TestWildcardTargetParsing 验证通配符目标的识别与域名提取。
func TestWildcardTargetParsing(t *testing.T) {
	wildcards := map[string]string{
		"*.example.com":         "example.com",
		"https://*.example.com": "example.com",
		"http://*.example.com/": "example.com",
		"*.sub.example.co.uk":   "sub.example.co.uk",
	}
	for in, want := range wildcards {
		if !IsWildcard(in) {
			t.Errorf("%q 应当识别为通配符目标", in)
		}
		if got := WildcardDomain(in); got != want {
			t.Errorf("WildcardDomain(%q) = %q, 期望 %q", in, got, want)
		}
	}

	for _, in := range []string{
		"example.com", "https://example.com/", "https://a.example.com/path?x=1",
	} {
		if IsWildcard(in) {
			t.Errorf("%q 不是通配符目标", in)
		}
	}
}

// TestPerHostPageCap 验证单个主机的页数上限。
//
// 通配符扫描下几十个主机共用一份全局页数预算, 其中随便一个内容站点
// 就能把预算吃光, 剩下的主机连首页都轮不到。
func TestPerHostPageCap(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []string{"https://example.com/"}
	cfg.AllowHosts = []string{"*.example.com"}
	cfg.MaxPages = 1000
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c := New(cfg, httpx.New(cfg))
	c.MaxPagesPerHost = 3

	var links []string
	for i := 0; i < 40; i++ {
		links = append(links, fmt.Sprintf("https://big.example.com/p%d", i))
	}
	for i := 0; i < 5; i++ {
		links = append(links, fmt.Sprintf("https://small.example.com/q%d", i))
	}

	next := c.collect(links)

	perHost := map[string]int{}
	for _, u := range next {
		perHost[hostOfURL(u)]++
	}
	if perHost["big.example.com"] > 3 {
		t.Errorf("单个主机最多 3 页, 实际 %d", perHost["big.example.com"])
	}
	if perHost["small.example.com"] == 0 {
		t.Error("大站点吃光额度后, 其他主机应当仍有机会被抓到")
	}
}

func TestPerHostCapDisabledByDefault(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []string{"https://example.com/"}
	cfg.AllowHosts = []string{"*.example.com"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c := New(cfg, httpx.New(cfg))

	var links []string
	for i := 0; i < 20; i++ {
		links = append(links, fmt.Sprintf("https://a.example.com/p%d", i))
	}
	if n := len(c.collect(links)); n < 20 {
		t.Errorf("未设置按主机上限时不应限量, 实际只留下 %d 条", n)
	}
}
