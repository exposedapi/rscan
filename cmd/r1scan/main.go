// 命令 r1scan 是 rscan 的增强版: 在原有 XSS 扫描能力的基础上,
// 补强了端点侦察、爬取深度和 DOM 型检测这三块。
//
// 与 rscan 的关系是叠加, 不是替换:
//
//   - rscan 的全部开关、全部检测路径、全部报告格式都原样保留;
//   - 新增的能力全部在 rscan 之外发生 (之前找入口, 之后做 DOM 专项),
//     某一层关掉或出错都不会影响 rscan 原本的结论;
//   - `--baseline` 可以把新增层全部关掉, 得到与 rscan 一字不差的行为,
//     便于对照两次扫描的差别。
//
// 只应当被用于扫描你自己拥有或已获得书面授权的系统。
package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/engine"
	"github.com/r1s1226/rscan/internal/memguard"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/r1scan"
	"github.com/r1s1226/rscan/internal/report"
	"github.com/r1s1226/rscan/internal/scanner"
)

// version 是 r1scan 自己的版本号。报告里会写上, 便于对照两次扫描的差别。
const version = "1.0.0"

type flags struct {
	// ---- 与 rscan 一致的开关 ----
	scope       []string
	exclude     []string
	include     []string
	depth       int
	maxPages    int
	maxRequests int
	concurrency int
	rate        float64
	timeout     time.Duration
	headers     []string
	cookie      string
	userAgent   string
	urlFile     string
	skipParams  []string

	noBrowser     bool
	browserPath   string
	browserPool   int
	stored        bool
	noPath        bool
	noCombo       bool
	sequential    bool
	parallelDOM   bool
	noDOM         bool
	paramFuzz     bool
	confirm       bool
	noFingerprint bool
	noPassive     bool
	noRender      bool
	noLive        bool
	outDir        string
	maxHosts      int
	pagesPerHost  int
	allowPrivate  bool
	blindURL      string
	passiveSubs   bool
	passiveMax    int
	noHeaders     bool

	outJSON string
	outHTML string
	failOn  string
	verbose bool
	quiet   bool

	// ---- r1scan 新增的开关 ----
	baseline      bool
	deep          bool
	noEndpoints   bool
	noExpand      bool
	noParamMine   bool
	noDeepDOM     bool
	dirDepth      int
	endpointShare int
	expandShare   int
	paramShare    int
	paramBatch    int
	domShare      int
	domMaxPages   int
	domNoBrowser  bool
	// engineDOMMax 限制主引擎自带的 DOM 那一轮测几个页面, 0 = 不限。
	engineDOMMax  int
	wordlistFile  string
	showInventory bool

	wildcards []string
}

func main() {
	if err := newRootCmd().Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		os.Exit(2)
	}
}

func newRootCmd() *cobra.Command {
	var f flags
	var memLimit string

	cmd := &cobra.Command{
		Use:   "r1scan [flags] <目标 URL 或 *.域名>...",
		Short: "增强版 XSS 扫描器 (端点侦察 / 爬取深度 / DOM 型)",
		Long: "r1scan 在 rscan 的基础上补强三块能力, 其余行为与 rscan 完全一致。\n\n" +
			"一、端点侦察。rscan 的入口全部来自\"别人提到过的地址\": 页面链接、sitemap、\n" +
			"历史归档、脚本里拼出来的接口。这一套覆盖面不小, 但它看不见**没有任何\n" +
			"人提到过的地方** —— 而后台入口、内部接口、测试页面、备份文件全是这一类。\n" +
			"r1scan 加了主动词表爆破: 先试几个必然不存在的路径做软 404 标定,\n" +
			"再按技术指纹优先试产品专属路径 (Spring 的 actuator、Jenkins 的 /script……),\n" +
			"命中后递归展开并从中挖出更多地址。\n\n" +
			"二、爬取深度。单页应用的路由在 # 后面, 分页的下一页是个按钮,\n" +
			"JSON 接口返回的地址在响应体里 —— 这三类地址 HTML 里一个链接都没有。\n" +
			"r1scan 多跑一小轮\"拉取 -> 挖 -> 再拉取\"的循环, 把翻页、前端路由、\n" +
			"接口地址和按需分包挖出来再喂回抓取器。\n\n" +
			"三、DOM 型。多挂一类接收点 (全部 on* 处理器属性、embed/track/media 的地址属性、\n" +
			"script.text、cssText、fetch/XHR/WebSocket、postMessage 二级跳转) 与两处输入源\n" +
			"(history.state、URLSearchParams), 再加一层静态数据流分析 —— 运行时钩子\n" +
			"只能看见页面真的执行到的那一行, 惰性加载的分支要靠静态分析才看得见。\n\n" +
			"请仅用于扫描你自己拥有或已取得书面授权的系统。",
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 && f.urlFile == "" {
				return errors.New("请给出扫描目标, 或用 --url-file 指定地址清单")
			}
			return nil
		},
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(cmd, args, &f)
		},
	}

	fs := cmd.Flags()
	fs.StringSliceVarP(&f.scope, "scope", "s", nil, "额外允许触达的主机, 支持 *.example.com 通配, 可重复")
	fs.StringSliceVar(&f.exclude, "exclude", nil, "命中该正则的 URL 跳过, 可重复")
	fs.StringSliceVar(&f.include, "include", nil, "只扫描命中该正则的 URL, 可重复")
	fs.IntVarP(&f.depth, "depth", "d", 3, "爬取深度")
	fs.IntVar(&f.maxPages, "max-pages", config.DefaultMaxPages, "最多抓取的页面数。真正卡住覆盖面的通常是 --max-requests")
	fs.IntVar(&f.maxRequests, "max-requests", config.DefaultMaxRequests,
		"全局请求预算上限。覆盖面的总闸, 新增各层的额度都按它的比例推算")
	fs.IntVarP(&f.concurrency, "concurrency", "c", 10,
		"并发数。开启渲染时它同时决定同时渲染几个页面, 是抓取阶段的主要吞吐开关")
	fs.Float64Var(&f.rate, "rate", 20, "每秒请求数上限, 0 表示不限速")
	fs.DurationVar(&f.timeout, "timeout", 15*time.Second, "单请求超时")
	fs.StringArrayVarP(&f.headers, "header", "H", nil, "附加请求头, 形如 \"Authorization: Bearer xxx\", 可重复")
	fs.StringVar(&f.cookie, "cookie", "", "Cookie 请求头, 用于扫描需登录的页面")
	fs.StringVar(&f.userAgent, "user-agent", "", "自定义 User-Agent")
	fs.StringVar(&f.urlFile, "url-file", "", "从文件读入已知 URL 列表, 每行一个, 与爬虫结果合并")
	fs.StringSliceVar(&f.skipParams, "skip-param", nil, "不注入的参数名, 可重复")

	fs.BoolVar(&f.noBrowser, "no-browser", false, "完全不启动无头浏览器, 将同时禁用 DOM 型检测, 置信度降为 probable")
	fs.StringVar(&f.browserPath, "browser-path", "", "指定 Chrome 或 Edge 可执行文件路径")
	fs.IntVar(&f.browserPool, "browser-tabs", 4,
		"无头浏览器并发标签页数。开渲染时建议不低于 --concurrency, 否则会成为瓶颈")
	fs.BoolVar(&f.stored, "stored", false, "额外开启存储型检测 (默认关闭: 会向目标写入数据)")
	fs.BoolVar(&f.noPath, "no-path", false, "不把 URL 路径段当作注入点")
	fs.BoolVar(&f.noCombo, "no-combo", false, "不做多参数组合注入检测")
	fs.BoolVar(&f.sequential, "sequential", false, "抓取全部结束后再开始检测, 不并行")
	fs.BoolVar(&f.parallelDOM, "parallel-dom", false,
		"抓取的同时提前做 DOM 检测, 结果更早出现, 没测完的抓完补测")
	fs.BoolVar(&f.noDOM, "no-dom", false, "关闭 DOM 型检测")
	fs.BoolVar(&f.noFingerprint, "no-fingerprint", false, "关闭技术识别与已知入口探测")
	fs.BoolVar(&f.noRender, "no-render", false,
		"抓取时不用浏览器渲染页面。快约三倍, 但前端渲染的站点会大幅漏发现")
	fs.BoolVar(&f.noPassive, "no-passive", false,
		"关闭被动情报源。默认会向 Wayback、Common Crawl、OTX、URLScan 查询目标的历史地址")
	fs.IntVar(&f.passiveMax, "passive-endpoints", 0,
		"从归档里最多采纳多少个端点; 0 表示按 --max-requests 自动推算")
	fs.BoolVar(&f.passiveSubs, "passive-subdomains", false,
		"同时从证书透明度与被动 DNS 收集子域")
	fs.BoolVar(&f.paramFuzz, "param-fuzz", false, "对已知端点批量试探候选参数名 (rscan 自带的那一路)")
	fs.StringVar(&f.blindURL, "blind-url", "",
		"盲打回调地址, 例如 https://xxx.oast.me。这一步会真的发送攻击载荷")
	fs.BoolVar(&f.confirm, "confirm", false,
		"在侦察之外继续发送攻击载荷并用浏览器验证执行。会暴露扫描特征, 仅建议在自有环境使用")
	fs.BoolVar(&f.noHeaders, "no-headers", false, "不把 Referer、User-Agent 等请求头作为注入点")
	fs.IntVar(&f.maxHosts, "max-hosts", 40, "通配符扫描时最多扫几个主机, 按发现顺序取")
	fs.IntVar(&f.pagesPerHost, "pages-per-host", 40, "通配符扫描时单个主机最多抓几页, 0 表示不限")
	fs.BoolVar(&f.allowPrivate, "allow-private", false,
		"允许扫描解析到内网地址的主机。在企业内网里扫描时需要打开")
	fs.StringVar(&f.outDir, "out-dir", ".", "即时落档文件的输出目录")
	fs.BoolVar(&f.noLive, "no-live", false, "关闭即时落档。默认每发现一条就立刻写入文件")
	fs.StringVar(&f.outJSON, "json", "", "JSON 报告输出路径")
	fs.StringVar(&f.outHTML, "html", "", "HTML 报告输出路径")
	fs.StringVar(&f.failOn, "fail-on", "", "发现达到该级别的漏洞时以非零码退出: critical/high/medium/low")
	fs.BoolVarP(&f.verbose, "verbose", "v", false, "输出详细过程")
	fs.BoolVarP(&f.quiet, "quiet", "q", false, "不打印过程信息, 扫描结果仍输出到标准输出")

	// ---- 新增能力的开关 ----
	fs.BoolVar(&f.baseline, "baseline", false,
		"只跑 rscan 原本的流程, 关闭全部新增层。用于和增强模式做对照")
	fs.BoolVar(&f.deep, "deep", true,
		"开启全部新增层 (端点发现 / 深度扩张 / 参数挖掘 / DOM 专项)。--baseline 会覆盖它")
	fs.BoolVar(&f.noEndpoints, "no-endpoints", false, "关闭主动端点发现 (词表爆破)")
	fs.BoolVar(&f.noExpand, "no-expand", false, "关闭深度扩张 (翻页 / 前端路由 / JSON 接口)")
	fs.BoolVar(&f.noParamMine, "no-param-mine", false, "关闭隐藏参数挖掘")
	fs.BoolVar(&f.noDeepDOM, "no-deep-dom", false, "关闭 DOM 专项检测 (扩展钩子 + 静态分析 + 浏览器验证)")
	fs.IntVar(&f.dirDepth, "dir-depth", 2, "端点发现的递归层数, 1 表示只试起始目录")
	fs.IntVar(&f.endpointShare, "endpoint-share", 25, "端点发现最多占请求预算的百分比 (1-60)")
	fs.IntVar(&f.expandShare, "expand-share", 10, "深度扩张最多占请求预算的百分比 (1-40)")
	fs.IntVar(&f.paramShare, "param-share", 8, "隐藏参数挖掘最多占请求预算的百分比 (1-30)")
	fs.IntVar(&f.paramBatch, "param-batch", 4,
		"参数挖掘每批试几个名字。调大省请求但可能漏掉\"不认识就整体拒绝\"的接口")
	fs.IntVar(&f.domShare, "dom-share", 3, "DOM 专项的浏览器访问次数占请求预算的百分比 (1-20)")
	fs.IntVar(&f.domMaxPages, "dom-max-pages", 150, "DOM 专项最多看几个页面")
	fs.IntVar(&f.engineDOMMax, "engine-dom-max-pages", 0,
		"主引擎自带的 DOM 检测最多测几个页面, 0 表示不限 (与 rscan 一致)。"+
			"大站点上这一轮的目标数按「页面 + 带参端点」算, 实测能到几千个, "+
			"每个都要用浏览器打开并跑完污点追踪 —— 它是整轮扫描里最耗时的一步, "+
			"想快点出结论就把它压下来 (代价是没测到的那部分这次算没覆盖)")
	fs.BoolVar(&f.domNoBrowser, "dom-no-browser", false,
		"DOM 专项只做静态数据流分析, 不开浏览器 (结论降级为线索)")
	fs.StringVar(&f.wordlistFile, "dir-wordlist", "", "外部端点词表文件, 每行一个路径; 内嵌词表仍会一起使用")
	fs.BoolVar(&f.showInventory, "inventory", false, "结束时打印新增层发现的完整资产清单 (目录/接口/参数)")

	cmd.PersistentFlags().StringVar(&memLimit, "mem-limit", "",
		"进程内存软上限, 如 8GiB / 512m, 0 表示不限。默认 8GiB, 也可用环境变量 GOMEMLIMIT 指定")
	cmd.PersistentPreRunE = func(*cobra.Command, []string) error {
		n, err := memguard.Apply(memLimit)
		if err != nil {
			return err
		}
		memguard.Watch(n)
		return nil
	}

	cmd.AddCommand(newServeCmd())
	cmd.AddCommand(&cobra.Command{
		Use:   "version",
		Short: "显示版本号",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("r1scan v%s (基于 rscan v%s)\n", version, report.Version)
		},
	})
	return cmd
}

// r1opts 把命令行开关翻译成新增层的选项。
func r1opts(f *flags) r1scan.Options {
	if f.baseline {
		return r1scan.Options{}
	}
	deep := f.deep
	return r1scan.Options{
		Endpoints:     deep && !f.noEndpoints,
		DirDepth:      clamp(f.dirDepth, 1, 4),
		EndpointShare: clamp(f.endpointShare, 1, 60),
		ExtProbe:      deep && !f.noEndpoints,
		Expand:        deep && !f.noExpand,
		ExpandShare:   clamp(f.expandShare, 1, 40),
		Params:        deep && !f.noParamMine,
		ParamShare:    clamp(f.paramShare, 1, 30),
		ParamBatch:    clamp(f.paramBatch, 1, 16),
		DeepDOM:       deep && !f.noDeepDOM,
		DOMShare:      clamp(f.domShare, 1, 20),
		DOMMaxPages:   clamp(f.domMaxPages, 1, 2000),
		DOMNoBrowser:  f.domNoBrowser,
		Words:         readWordlist(f.wordlistFile),
	}
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// readWordlist 读外部词表。读不到只提示, 不影响扫描 —— 内嵌词表照样用。
func readWordlist(path string) []string {
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "警告: 读取词表失败 (%v), 改用内嵌词表\n", err)
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out
}

// buildConfig 把命令行参数翻译成扫描配置。与 rscan 的口径保持一致。
func buildConfig(args []string, f *flags) (*config.Config, error) {
	cfg := config.Default()

	var plain []string
	for _, a := range args {
		if crawler.IsWildcard(a) {
			d := crawler.WildcardDomain(a)
			if d == "" {
				return nil, fmt.Errorf("通配符目标格式不对: %q, 应当形如 *.example.com", a)
			}
			f.wildcards = append(f.wildcards, d)
			cfg.AllowHosts = append(cfg.AllowHosts, "*."+d, d)
			plain = append(plain, "https://"+d+"/")
			continue
		}
		plain = append(plain, a)
	}
	cfg.Targets = normalizeTargets(plain)
	cfg.AllowHosts = append(cfg.AllowHosts, f.scope...)
	cfg.ExcludeRe = f.exclude
	cfg.IncludeRe = f.include
	cfg.MaxDepth = f.depth
	cfg.MaxPages = f.maxPages
	cfg.MaxRequests = f.maxRequests
	cfg.Concurrency = f.concurrency
	cfg.RateLimit = f.rate
	cfg.Timeout = f.timeout
	cfg.Cookies = f.cookie
	cfg.TestHeaders = !f.noHeaders
	cfg.EnableStored = f.stored
	cfg.TestPath = !f.noPath
	cfg.TestCombo = !f.noCombo
	cfg.VerifyExec = !f.noBrowser
	cfg.EnableDOM = !f.noDOM && !f.noBrowser
	cfg.BrowserPath = f.browserPath
	cfg.BrowserPool = f.browserPool
	cfg.OutJSON = f.outJSON
	cfg.OutHTML = f.outHTML
	cfg.Verbose = f.verbose

	if f.userAgent != "" {
		cfg.UserAgent = f.userAgent
	}
	for _, h := range f.headers {
		k, v, ok := strings.Cut(h, ":")
		if !ok {
			return nil, fmt.Errorf("请求头格式应为 \"名称: 值\", 收到 %q", h)
		}
		cfg.Headers[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	cfg.SkipParams = append(cfg.SkipParams, f.skipParams...)

	if f.urlFile != "" {
		seeds, err := readURLFile(f.urlFile)
		if err != nil {
			return nil, err
		}
		cfg.SeedURLs = seeds
		if len(cfg.Targets) == 0 {
			cfg.Targets = targetsFromSeeds(seeds)
			if len(cfg.Targets) == 0 {
				return nil, fmt.Errorf("%s 里没有可用的地址", f.urlFile)
			}
		}
	}
	if err := cfg.Compile(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func targetsFromSeeds(seeds []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range seeds {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			continue
		}
		root := u.Scheme + "://" + u.Host + "/"
		if seen[root] {
			continue
		}
		seen[root] = true
		out = append(out, root)
	}
	return out
}

func normalizeTargets(args []string) []string {
	out := make([]string, 0, len(args))
	for _, a := range args {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		if !strings.HasPrefix(a, "http://") && !strings.HasPrefix(a, "https://") {
			a = "https://" + a
		}
		out = append(out, a)
	}
	return out
}

func readURLFile(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取 URL 列表失败: %w", err)
	}
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, "http://") && !strings.HasPrefix(line, "https://") {
			line = "https://" + line
		}
		if seen[line] {
			continue
		}
		seen[line] = true
		out = append(out, line)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("URL 列表 %s 里没有可用的地址", path)
	}
	return out, nil
}

// ---- 输出 ----

type cliSink struct {
	quiet   bool
	verbose bool
	live    *report.LiveWriter
	logf    func(string, ...any)
	seq     atomic.Int64
}

func (s *cliSink) Log(format string, args ...any) { s.logf(format, args...) }

func (s *cliSink) Verbose(format string, args ...any) {
	if s.verbose {
		s.logf(format, args...)
	}
}

func (s *cliSink) CrawlProgress(done, queued int, url, note string) {
	if s.quiet {
		return
	}
	fmt.Fprintf(os.Stderr, "  [抓取 %4d/%-4d] %-58s %s\n", done, queued, url, note)
}

func (s *cliSink) ScanProgress(ev scanner.Event) {
	if s.quiet {
		return
	}
	total := fmt.Sprintf("%4d", ev.Total)
	if ev.Total == 0 {
		total = "   ?"
	}
	fmt.Fprintf(os.Stderr, "  [%4d/%s] %-4s %-58s %-18s %s\n",
		ev.Done, total, ev.Method, ev.URL, truncParam(ev.Param), ev.Result)
}

func (s *cliSink) Finding(fd *model.Finding, seq int) {
	n := seq
	if n <= 0 {
		n = int(s.seq.Add(1))
	}
	if !s.quiet {
		fmt.Fprint(os.Stderr, report.RenderFindingBrief(fd, n))
	}
	if s.live != nil {
		if err := s.live.Write(fd, n); err != nil {
			s.logf("警告: 落档写入失败: %v", err)
		}
	}
}

func truncParam(s string) string {
	if len(s) <= 18 {
		return s
	}
	return s[:15] + "..."
}

func onOff(b bool) string {
	if b {
		return "已开启"
	}
	return "已关闭"
}

func printPlan(cfg *config.Config, f *flags, extra r1scan.Options, logf func(string, ...any)) {
	if len(f.wildcards) > 0 {
		var w []string
		for _, d := range f.wildcards {
			w = append(w, "*."+d)
		}
		logf("扫描目标: %s (通配符, 主机待发现)", strings.Join(w, ", "))
	} else {
		logf("扫描目标: %s", strings.Join(cfg.Targets, ", "))
	}
	logf("作用域:   仅限目标主机及其子域; 深度 %d, 最多 %d 个页面, 请求预算 %d",
		cfg.MaxDepth, cfg.MaxPages, cfg.MaxRequests)
	rate := "不限速"
	if cfg.RateLimit > 0 {
		rate = fmt.Sprintf("每秒最多 %g 个请求", cfg.RateLimit)
	}
	logf("速率:     并发 %d, %s", cfg.Concurrency, rate)

	var modes []string
	modes = append(modes, "反射型")
	if cfg.EnableStored {
		modes = append(modes, "存储型")
	}
	if cfg.EnableDOM {
		modes = append(modes, "DOM 型")
	}
	logf("检测类型: %s; 浏览器验证 %s", strings.Join(modes, ", "), onOff(cfg.VerifyExec))

	var add []string
	if extra.Endpoints {
		add = append(add, fmt.Sprintf("端点发现(预算%d%%)", extra.EndpointShare))
	}
	if extra.Expand {
		add = append(add, fmt.Sprintf("深度扩张(预算%d%%)", extra.ExpandShare))
	}
	if extra.Params {
		add = append(add, fmt.Sprintf("参数挖掘(预算%d%%)", extra.ParamShare))
	}
	if extra.DeepDOM {
		add = append(add, "DOM 专项")
	}
	if len(add) == 0 {
		logf("增强层:   全部关闭 (等价于 rscan)")
	} else {
		logf("增强层:   %s", strings.Join(add, ", "))
		logf("         这些额度从总预算里单独划分, 不会挤掉主引擎的配额")
	}
	if cfg.EnableStored {
		logf("")
		logf("提示: 存储型检测会向目标系统写入测试数据, 内容带 \"rscan\" 前缀便于事后清理。")
		logf("      生产环境上请去掉 --stored。")
	}
	logf("")
}

func runScan(cmd *cobra.Command, args []string, f *flags) error {
	cfg, err := buildConfig(args, f)
	if err != nil {
		return err
	}
	var failLevel model.Severity
	if f.failOn != "" {
		lvl, ok := severityFromString(f.failOn)
		if !ok {
			return fmt.Errorf("--fail-on 取值无效: %q, 可选 critical/high/medium/low", f.failOn)
		}
		failLevel = lvl
	}

	logf := func(format string, a ...any) {
		if f.quiet {
			return
		}
		fmt.Fprintf(os.Stderr, format+"\n", a...)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	extra := r1opts(f)
	printPlan(cfg, f, extra, logf)

	var live *report.LiveWriter
	if !f.noLive {
		lw, lerr := report.NewLiveWriter(f.outDir, cfg.Targets[0])
		if lerr != nil {
			logf("警告: 即时落档不可用: %v", lerr)
		} else {
			live = lw
			jp, tp := lw.Paths()
			logf("即时落档: %s", tp)
			logf("          %s", jp)
			logf("")
			defer func() {
				live.Close(fmt.Sprintf("扫描结束, 共落档 %d 条", live.Count()))
			}()
		}
	}

	sink := &cliSink{quiet: f.quiet, verbose: f.verbose, live: live, logf: logf}

	res, add, err := r1scan.Run(ctx, cfg, engine.Options{
		Confirm:       f.confirm,
		Sequential:    f.sequential,
		ParallelDOM:   f.parallelDOM,
		ParamFuzz:     f.paramFuzz,
		BlindURL:      f.blindURL,
		NoRender:      f.noRender,
		NoFingerprint: f.noFingerprint,
		NoPassive:     f.noPassive,
		PassiveSubs:   f.passiveSubs,
		PassiveMax:    f.passiveMax,
		Wildcards:     f.wildcards,
		PagesPerHost:  f.pagesPerHost,
		MaxHosts:      f.maxHosts,
		AllowPrivate:  f.allowPrivate,
		DOMPageCap:    f.engineDOMMax,
	}, extra, nil, sink)
	if err != nil {
		return err
	}
	if res == nil || res.Report == nil {
		return errors.New("扫描没有返回结果")
	}

	if res.BlindTable != "" {
		fmt.Fprint(os.Stdout, "\n"+res.BlindTable)
		if live != nil {
			_ = live.WriteNote(res.BlindTable)
		}
	}

	// ---- 新增层的明细 ----
	printExtras(add, f, logf)

	// ---- 引擎的补充信息 (与 rscan 一致) ----
	if gs := res.Gadgets; len(gs) > 0 {
		logf("")
		logf("前端库已知可利用构造 (%d 条):", len(gs))
		for _, g := range gs {
			id := g.ID
			if id == "" {
				id = "无公开编号"
			}
			mark := "版本命中"
			if g.ReachedSink != "" {
				mark = "数据流已对上: " + g.ReachedSink
			}
			logf("  %s %s   [%s]  %s", g.Lib, g.Version, id, mark)
			logf("      页面: %s", shortenTarget(g.Page))
			logf("      构造: %s", g.Payload)
		}
	}
	if n := res.PartialPoints; n > 0 {
		logf("")
		logf("注意: 有 %d 个注入点有回显, 但探针未能完整回显, 无法判定是否可利用。", n)
	}
	if hosts := res.BlockedHosts; len(hosts) > 0 {
		logf("")
		logf("注意: 以下主机因持续拦截已被放弃, 它们的结果不可信:")
		for _, h := range hosts {
			logf("      %s", h)
		}
	}

	res.Report.WriteText(os.Stdout)
	if cfg.OutJSON != "" {
		if err := res.Report.WriteJSON(cfg.OutJSON); err != nil {
			return fmt.Errorf("写 JSON 报告失败: %w", err)
		}
		logf("JSON 报告已写入 %s", cfg.OutJSON)
		if add != nil {
			if err := writeAdditions(cfg.OutJSON+".r1scan.json", add); err != nil {
				logf("警告: 增强层明细落档失败: %v", err)
			} else {
				logf("增强层明细已写入 %s", cfg.OutJSON+".r1scan.json")
			}
		}
	}
	if cfg.OutHTML != "" {
		if err := res.Report.WriteHTML(cfg.OutHTML); err != nil {
			return fmt.Errorf("写 HTML 报告失败: %w", err)
		}
		logf("HTML 报告已写入 %s", cfg.OutHTML)
	}

	if f.showInventory && add != nil {
		printInventory(add)
	}

	if failLevel != "" && res.Report.HasBlocking(failLevel) {
		logf("存在达到 %s 级别的漏洞, 按 --fail-on 约定以非零码退出。", failLevel)
		os.Exit(1)
	}
	return nil
}

// printExtras 把新增层发现的资产明细打出来。
//
// 这一段是 r1scan 相对 rscan 最直观的差别: 它回答"这次到底多找到了什么"。
func printExtras(add *r1scan.Additions, f *flags, logf func(string, ...any)) {
	if add == nil {
		return
	}
	if dr := add.Endpoints; dr != nil && len(dr.Hits) > 0 {
		logf("")
		logf("端点发现命中 (%d 个, 按信息量排序):", len(dr.Hits))
		shown := 0
		for _, h := range dr.Hits {
			if shown >= 40 {
				break
			}
			shown++
			note := h.Note
			if h.Title != "" {
				note = strings.TrimSpace(h.Title + " " + note)
			}
			logf("  %-6s %-4d %-58s %s", h.Kind, h.Status, shortenTarget(h.URL), note)
		}
		if len(dr.Hits) > shown {
			logf("  ... 另有 %d 个, 完整列表见 JSON 明细", len(dr.Hits)-shown)
		}
	}
	if ex := add.Expand; ex != nil && (len(ex.Pages) > 0 || len(ex.HashRoutes) > 0 || len(ex.APIs) > 0) {
		logf("")
		logf("深度扩张新增地址: 翻页 %d, 前端路由 %d, 接口 %d",
			len(ex.Pages), len(ex.HashRoutes), len(ex.APIs))
		shown := 0
		for _, u := range append(append(append([]string{}, ex.HashRoutes...), ex.APIs...), ex.Pages...) {
			if shown >= 15 {
				break
			}
			shown++
			logf("  %s", shortenTarget(u))
		}
		if n := len(ex.HashRoutes) + len(ex.APIs) + len(ex.Pages); n > shown {
			logf("  ... 另有 %d 个, 完整列表见 JSON 明细", n-shown)
		}
	}
	if pr := add.Params; pr != nil && len(pr.Discoveries) > 0 {
		logf("")
		logf("参数挖掘确认 (%d 个接口上有额外参数):", len(pr.Discoveries))
		shown := 0
		for _, d := range pr.Discoveries {
			if shown >= 20 {
				break
			}
			shown++
			var all []string
			all = append(append(all, d.Reflected...), d.Changed...)
			logf("  %-58s %s", shortenTarget(d.Endpoint), strings.Join(all, ", "))
		}
		if len(pr.Discoveries) > shown {
			logf("  ... 另有 %d 个, 完整列表见 JSON 明细", len(pr.Discoveries)-shown)
		}
	}
}

// printInventory 打印资产清单。给"扫完想知道到底摸到了哪些入口"的场景用。
func printInventory(add *r1scan.Additions) {
	var b strings.Builder
	b.WriteString("\n===== r1scan 资产清单 =====\n")
	if dr := add.Endpoints; dr != nil {
		b.WriteString(fmt.Sprintf("\n-- 端点发现 (%d) --\n", len(dr.Hits)))
		for _, h := range dr.Hits {
			b.WriteString(fmt.Sprintf("%-6s %-4d %s\n", h.Kind, h.Status, h.URL))
		}
	}
	if ex := add.Expand; ex != nil {
		b.WriteString(fmt.Sprintf("\n-- 前端路由 (%d) --\n", len(ex.HashRoutes)))
		for _, u := range ex.HashRoutes {
			b.WriteString(u + "\n")
		}
		b.WriteString(fmt.Sprintf("\n-- 接口地址 (%d) --\n", len(ex.APIs)))
		for _, u := range ex.APIs {
			b.WriteString(u + "\n")
		}
		b.WriteString(fmt.Sprintf("\n-- 翻页 (%d) --\n", len(ex.Pages)))
		for _, u := range ex.Pages {
			b.WriteString(u + "\n")
		}
	}
	if pr := add.Params; pr != nil {
		names := pr.AllParams()
		sort.Strings(names)
		b.WriteString(fmt.Sprintf("\n-- 确认可用的参数 (%d) --\n", len(names)))
		for _, n := range names {
			b.WriteString(n + "\n")
		}
	}
	b.WriteString("\n===== 清单结束 =====\n")
	fmt.Fprint(os.Stdout, b.String())
}

func shortenTarget(u string) string {
	u = strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	if len(u) <= 58 {
		return u
	}
	return u[:31] + "..." + u[len(u)-24:]
}

func severityFromString(s string) (model.Severity, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return model.SevCritical, true
	case "high":
		return model.SevHigh, true
	case "medium":
		return model.SevMedium, true
	case "low":
		return model.SevLow, true
	}
	return "", false
}
