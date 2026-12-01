// Command rscan is an XSS scanner that by default fires no attack payloads.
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
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/engine"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/report"
	"github.com/r1s1226/rscan/internal/scanner"
)

type flags struct {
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
	testPost      bool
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
	// wildcards holds the wildcard domains given on the command line, filled in by buildConfig.
	wildcards   []string
	passiveSubs bool
	passiveMax  int
	noHeaders   bool

	// The five adjustable fixed caps (advanced options), 0 = default; see crawler/capopts.go for the notes.
	deepFetches      int
	deepPerHost      int
	sitemapEntries   int
	hostEntries      int
	hostEntriesTotal int

	outJSON string
	outHTML string
	failOn  string
	verbose bool
	quiet   bool

	// When verboseJSON is true the JSON report always carries diagnostics (the crawl ledger); otherwise only degraded scans carry them.
	verboseJSON bool
}

// memLimitInEffect is the soft memory cap actually in effect for this run, 0 means unlimited.
// It lets subcommands tell the user the truth in their startup banner.
var memLimitInEffect int64

func main() {
	if err := newRootCmd().Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}
}

func newRootCmd() *cobra.Command {
	var f flags
	var memLimit string

	cmd := &cobra.Command{
		Use:   "rscan [flags] <target URL or *.domain>...",
		Short: "XSS scanner, sends only harmless probes by default",
		Long: "rscan is an XSS scanner covering the reflected and DOM kinds.\n" +
			"By default it sends only harmless probes: one request is enough to find out what syntactic position a parameter is reflected in, which special characters are kept,\n" +
			"and from that to judge whether it is injectable and to suggest payloads, without sending them. The attack payloads are left for a human to fire,\n" +
			"so the scanner's fingerprint is not exposed to the WAF and no chance to tune a bypass by hand is wasted.\n" +
			"Add --confirm when execution should be verified automatically.\n\n" +
			"A target can be a concrete URL, or a wildcard such as *.example.com. For the latter the subdomains are first gathered from certificate transparency\n" +
			"and passive DNS, probed for liveness and merged by content, then scanned one by one.",
		// Given a URL list there is no need to repeat the target: the list itself already says what to scan.
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 && f.urlFile == "" {
				return errors.New("give a scan target, or use --url-file to point at a URL list")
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
	fs.StringSliceVarP(&f.scope, "scope", "s", nil, "extra hosts the scan may reach, *.example.com wildcards supported, repeatable")
	fs.StringSliceVar(&f.exclude, "exclude", nil, "skip URLs matching this regex, repeatable")
	fs.StringSliceVar(&f.include, "include", nil, "only scan URLs matching this regex, repeatable")
	fs.IntVarP(&f.depth, "depth", "d", 3, "crawl depth")
	fs.IntVar(&f.maxPages, "max-pages", config.DefaultMaxPages, "max pages to crawl. what usually caps coverage is --max-requests")
	fs.IntVar(&f.maxRequests, "max-requests", config.DefaultMaxRequests,
		"global cap on the request budget. the master gate on coverage; the archive endpoint and script quotas are all derived from it")
	fs.IntVarP(&f.concurrency, "concurrency", "c", 10,
		"concurrency. with rendering on it also decides how many pages are rendered at once, the main throughput switch of the crawl stage")
	fs.Float64Var(&f.rate, "rate", 20, "max requests per second, 0 means no rate limit")
	fs.DurationVar(&f.timeout, "timeout", 15*time.Second, "per-request timeout")
	fs.StringArrayVarP(&f.headers, "header", "H", nil, "extra request header, in the form \"Authorization: Bearer xxx\", repeatable")
	fs.StringVar(&f.cookie, "cookie", "", "Cookie request header, for scanning pages that need a login")
	fs.StringVar(&f.userAgent, "user-agent", "", "custom User-Agent")
	fs.StringVar(&f.urlFile, "url-file", "", "read a list of known URLs from a file, one per line, merged with the crawl results")
	fs.StringSliceVar(&f.skipParams, "skip-param", nil, "parameter names not to inject into, repeatable")

	fs.BoolVar(&f.noBrowser, "no-browser", false, "do not start the headless browser at all, which also disables DOM detection and lowers confidence to probable")
	fs.StringVar(&f.browserPath, "browser-path", "", "path to the Chrome or Edge executable")
	fs.IntVar(&f.browserPool, "browser-tabs", 4,
		"concurrent tabs in the headless browser. with rendering on, keep it no lower than --concurrency or it becomes the bottleneck")
	fs.BoolVar(&f.stored, "stored", false, "also enable stored detection (off by default: it writes data into the target)")
	fs.BoolVar(&f.noPath, "no-path", false, "do not treat URL path segments as injection points")
	fs.BoolVar(&f.noCombo, "no-combo", false, "do not run multi-parameter combination injection detection")
	fs.BoolVar(&f.sequential, "sequential", false, "start detection only after the whole crawl has finished, not in parallel")
	fs.BoolVar(&f.parallelDOM, "parallel-dom", false,
		"checks DOM early while crawling so results appear sooner, pages not finished are completed after the crawl; aims for coverage identical to the default, pages that depend on browser state may differ slightly, the crawl may be a little slower, browser page loads rise by about 0-3%. "+
			"It is ignored together with --sequential / --confirm / --no-dom / --no-browser")
	fs.BoolVar(&f.noDOM, "no-dom", false, "turn off DOM detection")
	fs.BoolVar(&f.noFingerprint, "no-fingerprint", false, "turn off technology identification and known-entry probing")
	fs.BoolVar(&f.noRender, "no-render", false,
		"do not render pages with a browser while crawling. about three times faster, but front-end-rendered sites will miss a lot of findings, DOM detection is unaffected")
	fs.BoolVar(&f.noPassive, "no-passive", false,
		"turn off the passive intelligence sources. by default Wayback, Common Crawl, OTX and URLScan are queried for the target's historical URLs")
	fs.IntVar(&f.passiveMax, "passive-endpoints", 0,
		"how many endpoints to adopt from the archives at most; 0 derives it from --max-requests automatically")
	fs.BoolVar(&f.passiveSubs, "passive-subdomains", false,
		"also collect subdomains from certificate transparency and passive DNS. a discovered subdomain still has to fall inside the scope to be scanned")
	fs.BoolVar(&f.paramFuzz, "param-fuzz", false, "try candidate parameter names in bulk against known endpoints, which produces a lot of requests and easily trips the WAF")
	fs.StringVar(&f.blindURL, "blind-url", "",
		"blind XSS callback URL, e.g. https://xxx.oast.me. once given, payloads carrying a unique ID are planted into writable parameters, "+
			"and a table matching IDs to injection points is printed. this step really does send attack payloads")
	fs.BoolVar(&f.confirm, "confirm", false,
		"beyond reconnaissance, go on to send attack payloads and verify execution with the browser. it exposes the scanner's fingerprint, recommended only on your own environment")
	fs.BoolVar(&f.noHeaders, "no-headers", false,
		"do not use request headers such as Referer and User-Agent as injection points")
	fs.BoolVar(&f.testPost, "test-post", false,
		"test write requests too (POST forms, JSON endpoints). off by default: the probe is harmless, but the form really is submitted")

	fs.IntVar(&f.maxHosts, "max-hosts", 40, "how many hosts a wildcard scan fetches at most, taken in discovery order")
	fs.IntVar(&f.pagesPerHost, "pages-per-host", 40, "how many pages a wildcard scan fetches at most per host, 0 means unlimited")
	// The knobs the coverage panel points the user at: these numbers used to be hard-coded. The default (0) is identical to before, word for word;
	// each slot is one real request plus memory, so they all have a cap, and the value actually in effect is still held down by the request budget / page count.
	fs.IntVar(&f.deepFetches, "deep-fetches", 0,
		fmt.Sprintf("global slots for deep-mining (lazy chunks and source maps); 0 derives it from --max-requests automatically (0.2%%, 30-300). Max %d, and never more than a tenth of the request budget. Each slot is one request plus one script body in memory", crawler.MaxDeepFetchesOpt))
	fs.IntVar(&f.deepPerHost, "deep-per-host", 0,
		fmt.Sprintf("deep-mining slots per host; 0 means default %d. Max %d. Still limited by the --deep-fetches master gate", crawler.DefaultDeepPerHost, crawler.MaxDeepPerHostOpt))
	fs.IntVar(&f.sitemapEntries, "sitemap-entries", 0,
		fmt.Sprintf("how many entries to adopt at most from the target site robots.txt / sitemap (beyond that, chosen round-robin by shape); 0 means default %d. Max %d, and never more than half of --max-pages or a twentieth of --max-requests. Each entry is one page queued into the first level", crawler.DefaultSitemapEntries, crawler.MaxSitemapEntriesOpt))
	fs.IntVar(&f.hostEntries, "host-entries", 0,
		fmt.Sprintf("how many robots/sitemap entries a wildcard scan adopts at most per discovered host; 0 means default %d. Max %d, and never more than half of --pages-per-host", crawler.DefaultHostEntries, crawler.MaxHostEntriesOpt))
	fs.IntVar(&f.hostEntriesTotal, "host-entries-total", 0,
		fmt.Sprintf("how many robots/sitemap entries a wildcard scan adopts at most across all discovered hosts; 0 means default %d (still shrunk by the request budget). Max %d, and once raised never more than a fiftieth of the request budget", crawler.DefaultHostEntriesTotal, crawler.MaxHostEntriesTotalOpt))
	fs.BoolVar(&f.allowPrivate, "allow-private", false,
		"allow scanning hosts that resolve to an internal address. needed when scanning inside a corporate network")
	fs.StringVar(&f.outDir, "out-dir", ".", "output directory for the live-write files")
	fs.BoolVar(&f.noLive, "no-live", false, "turn off live-write. by default every finding is written to the file the moment it is found")
	fs.StringVar(&f.outJSON, "json", "", "JSON report output path")
	fs.StringVar(&f.outHTML, "html", "", "HTML report output path")
	fs.BoolVar(&f.verboseJSON, "verbose-json", false,
		"the JSON report always carries diagnostics (entry landing, crawl health, why discovered URLs were not fetched, render ledger); by default it is only attached when at most 1 page was fetched, when fetch failures are a tenth or more, or when none of the fetched responses was a normal page (all off-site redirects / blocked / failed)")
	fs.StringVar(&f.failOn, "fail-on", "", "exit non-zero when a vulnerability at this level is found: critical/high/medium/low")
	fs.BoolVarP(&f.verbose, "verbose", "v", false, "print the detailed process")
	fs.BoolVarP(&f.quiet, "quiet", "q", false, "do not print progress information, the scan result still goes to standard output")

	// The soft memory cap applies to every subcommand. Serve mode needs it most: once started it stays up for days,
	// and without a cap the process gets fatter with every scan round, until what it drags down is the whole machine.
	cmd.PersistentFlags().StringVar(&memLimit, "mem-limit", "",
		"soft memory cap for the process, such as 8GiB / 512m, 0 means unlimited. default 8GiB, can also be set through the GOMEMLIMIT environment variable")
	cmd.PersistentPreRunE = func(*cobra.Command, []string) error {
		n, err := applyMemLimit(memLimit)
		if err != nil {
			return err
		}
		memLimitInEffect = n
		watchMemLimit(n)
		return nil
	}

	cmd.AddCommand(newServeCmd())
	cmd.AddCommand(&cobra.Command{
		Use:   "version",
		Short: "show the version number",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("rscan v%s\n", report.Version)
		},
	})
	return cmd
}

// capOptions gathers the command-line values of the five adjustable caps into one struct (shared by the validation and the engine).
func (f *flags) capOptions() crawler.CapOptions {
	return crawler.CapOptions{
		DeepFetches:      f.deepFetches,
		DeepPerHost:      f.deepPerHost,
		SitemapEntries:   f.sitemapEntries,
		HostEntries:      f.hostEntries,
		HostEntriesTotal: f.hostEntriesTotal,
	}
}

// buildConfig translates the command-line arguments into a scan configuration.
func buildConfig(args []string, f *flags) (*config.Config, error) {
	// Validate the adjustable caps first: a negative value or a value above the maximum fails on the spot, rather than being discovered halfway through a scan.
	if err := f.capOptions().Validate(); err != nil {
		return nil, err
	}
	cfg := config.Default()

	// Wildcard targets have to be split out separately: https://*.example.com is not a valid URL,
	// what it expresses is "every host under this domain", and which ones exist has to be discovered first.
	var plain []string
	for _, a := range args {
		if crawler.IsWildcard(a) {
			d := crawler.WildcardDomain(a)
			if d == "" {
				return nil, fmt.Errorf("the wildcard target has the wrong format: %q, it should look like *.example.com", a)
			}
			f.wildcards = append(f.wildcards, d)
			cfg.AllowHosts = append(cfg.AllowHosts, "*."+d, d)
			// The apex domain serves as the bootstrap target; the scope check and the initial crawl both need a concrete URL
			plain = append(plain, "https://"+d+"/")
			continue
		}
		plain = append(plain, a)
	}
	cfg.Targets = normalizeTargets(plain)
	// Append instead of assign: wildcard targets have already written the apex domain into AllowHosts above.
	// The scope decision itself does not depend on these two entries (AllowSubdoms is always true, and the target apex already covers the subdomains),
	// but passiveURLScope needs them to know how wide this archive query may go.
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
	// Read-only unless asked otherwise. --stored has to submit forms to plant its seeds, so it
	// implies --test-post.
	cfg.ReadOnly = !f.testPost && !f.stored
	cfg.EnableStored = f.stored
	cfg.TestPath = !f.noPath
	cfg.TestCombo = !f.noCombo
	cfg.VerifyExec = !f.noBrowser
	// DOM detection depends entirely on the headless browser: this class of vulnerability is not visible in the server response.
	// --no-browser has to turn it off as well, otherwise the browser gets started all the same,
	// and the resulting confidence is marked confirmed too, which does not match what the user expects.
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
			return nil, fmt.Errorf("the request header format must be \"Name: value\", got %q", h)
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
				return nil, fmt.Errorf("there is no usable URL in %s", f.urlFile)
			}
		}
	}

	if err := cfg.Compile(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// targetsFromSeeds takes the root URL of every distinct host in the URL list and uses them as scan targets.
// The targets decide the scope, so every host that appears in the list has to be counted in, otherwise the URLs
// fed in by hand would be the very ones the scope keeps outside the door.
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

// normalizeTargets adds https to targets that are missing a scheme.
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

// severityFromString parses the gate level.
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
	case "":
		return "", false
	}
	return "", false
}

// printPlan spells out what this scan is going to do before it starts.
// The behaviour of a security tool should be completely transparent to its user, especially the parts that write data.
func printPlan(cfg *config.Config, f *flags, logf func(string, ...any)) {
	if len(f.wildcards) > 0 {
		var w []string
		for _, d := range f.wildcards {
			w = append(w, "*."+d)
		}
		logf("scan target:     %s (wildcard, hosts to be discovered)", strings.Join(w, ", "))
	} else {
		logf("scan target:     %s", strings.Join(cfg.Targets, ", "))
	}
	logf("scope:           the target host only%s; depth %d, at most %d pages, request budget %d",
		subdomNote(cfg.AllowSubdoms), cfg.MaxDepth, cfg.MaxPages, cfg.MaxRequests)
	logf("rate:            concurrency %d, %s", cfg.Concurrency, rateNote(cfg.RateLimit))

	var modes []string
	modes = append(modes, "Reflected")
	if cfg.EnableStored {
		modes = append(modes, "Stored")
	}
	if cfg.EnableDOM {
		modes = append(modes, "DOM")
	}
	logf("detection kinds: %s; browser verification %s", strings.Join(modes, " + "), onOff(cfg.VerifyExec))

	if cfg.EnableStored {
		logf("")
		logf("Hint: stored detection writes test data into the target system; the content carries an \"rscan\" prefix to make cleanup afterwards easy.")
		logf("      Drop --stored on production environments.")
	}
	logf("")
}

func subdomNote(b bool) string {
	if b {
		return " and its subdomains"
	}
	return ""
}

func rateNote(r float64) string {
	if r <= 0 {
		return "no rate limit"
	}
	return fmt.Sprintf("at most %g requests per second", r)
}

func onOff(b bool) string {
	if b {
		return "enabled"
	}
	return "disabled"
}

// cliSink prints the engine's callbacks to the terminal, and is responsible for the live-write.
//
// The engine itself touches neither an output device nor a file; how things are presented is decided entirely here --
// the web interface only swaps in another Sink implementation, and not one line of the detection logic has to change.
type cliSink struct {
	quiet   bool
	verbose bool
	live    *report.LiveWriter
	logf    func(string, ...any)
}

func (s *cliSink) Log(format string, args ...any) { s.logf(format, args...) }

func (s *cliSink) Verbose(format string, args ...any) {
	if s.verbose {
		s.logf(format, args...)
	}
}

func (s *cliSink) CrawlProgress(done, queued int, url, note string) {
	// Page-by-page feedback during the crawl stage. Without it, when there are many seeds the user would see
	// a single line "crawling the site..." hanging there for minutes, with no way to tell work from a hang.
	if s.quiet {
		return
	}
	fmt.Fprintf(os.Stderr, "  [crawl %4d/%-4d] %-58s %s\n", done, queued, url, note)
}

func (s *cliSink) ScanProgress(ev scanner.Event) {
	if s.quiet {
		return
	}
	// While crawling and scanning at the same time the total is not settled yet, so print a question mark instead of 0 --
	// "12/0" looks like something went wrong.
	total := fmt.Sprintf("%4d", ev.Total)
	if ev.Total == 0 {
		total = "   ?"
	}
	fmt.Fprintf(os.Stderr, "  [%4d/%s] %-4s %-58s %-26s %s\n",
		ev.Done, total, ev.Method, ev.URL, truncParam(ev.Param), ev.Result)
}

func (s *cliSink) Finding(fd *model.Finding, seq int) {
	if !s.quiet {
		fmt.Fprint(os.Stderr, report.RenderFindingBrief(fd, seq))
	}
	if s.live != nil {
		if err := s.live.Write(fd, seq); err != nil {
			s.logf("Warning: live-write failed: %v", err)
		}
	}
}

// engineOptions translates the command-line arguments into the engine's flow switches (a function of its own, so a test can check field by field that everything is wired up).
func engineOptions(f *flags) engine.Options {
	return engine.Options{
		Confirm:       f.confirm,
		Sequential:    f.sequential,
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
		VerboseJSON:   f.verboseJSON,
		Caps:          f.capOptions(),
		ParallelDOM:   f.parallelDOM,
	}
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
			return fmt.Errorf("--fail-on value is invalid: %q, choose one of critical/high/medium/low", f.failOn)
		}
		failLevel = lvl
	}

	logf := func(format string, a ...any) {
		if f.quiet {
			return
		}
		fmt.Fprintf(os.Stderr, format+"\n", a...)
	}

	// On an interrupt signal it has to be able to stop gracefully and write the results that already came out into a report,
	// rather than simply throwing away half an hour of scanning.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	printPlan(cfg, f, logf)

	// The live-write.
	//
	// One full scan easily runs for tens of minutes, and if it is Ctrl+C'd halfway, banned by the target or the machine loses power,
	// everything found so far is gone. Every finding is written to disk and fsynced the moment it is found, so whatever is in the file is certainly still there.
	// A person can also verify while the scan runs, taking the earlier injection points away to tune by hand instead of waiting for the end.
	var live *report.LiveWriter
	if !f.noLive {
		lw, lerr := report.NewLiveWriter(f.outDir, cfg.Targets[0])
		if lerr != nil {
			logf("Warning: the live-write is unavailable: %v", lerr)
		} else {
			live = lw
			jp, tp := lw.Paths()
			logf("live-write: %s", tp)
			logf("          %s", jp)
			logf("")
			defer func() {
				live.Close(fmt.Sprintf("scan finished, %d entries live-written", live.Count()))
			}()
		}
	}

	sink := &cliSink{quiet: f.quiet, verbose: f.verbose, live: live, logf: logf}

	res, err := engine.Run(ctx, cfg, engineOptions(f), sink)
	if err != nil {
		return err
	}

	if res.BlindTable != "" {
		fmt.Fprint(os.Stdout, "\n"+res.BlindTable)
		if live != nil {
			if err := live.WriteNote(res.BlindTable); err != nil {
				logf("Warning: the blind table live-write failed: %v", err)
			}
		}
	}

	// The progress information goes to stderr and the scan result to stdout. --quiet only silences the former,
	// so that rscan ... --quiet gives a clean result, while redirecting stdout does not lose the process log either.
	rep := res.Report
	// The injection points that could not be judged get their own account.
	//
	// Without saying so, a user who sees "0 found" takes it as "the site is clean", while what actually happened may be
	// that a whole batch of parameters have a length limit, the probe did not come back in full, and we never saw clearly at all.
	// The endpoints with unusual encoding are listed separately.
	//
	// On a mature site the framework encodes uniformly, so several hundred reflections across the site converge into one or two encoding fingerprints.
	// The odd ones out -- where a key character actually survived -- are the ones genuinely worth a human glance,
	// and in a report that says "0 found" they are completely invisible.
	if gs := res.Gadgets; len(gs) > 0 {
		logf("")
		logf("known exploitable gadgets in front-end libraries (%d):", len(gs))
		logf("this class and character probing are two different matters -- the site may encode characters cleanly and these gadgets can still hold,")
		logf("because the problem is in the library's own handling logic. The ones whose data flow already lines up come first.")
		for _, g := range gs {
			mark := "version match"
			if g.ReachedSink != "" {
				mark = "data flow already lines up: " + g.ReachedSink
			}
			id := g.ID
			if id == "" {
				id = "no public ID"
			}
			logf("  %s %s   [%s]  %s", g.Lib, g.Version, id, mark)
			logf("      page: %s", shortenTarget(g.Page))
			logf("      gadget: %s", g.Payload)
			logf("      reason: %s", g.Why)
		}
	}

	if reads := res.GadgetReads; len(reads) > 0 {
		n := 0
		for _, gs := range reads {
			n += len(gs)
		}
		logf("")
		logf("prototype-pollution exploit chains (%d): this host's prototype can be polluted, and there is a place in the script", n)
		logf("that reads a property which is never assigned and then hands it to a dangerous sink -- that is the link in the chain")
		logf("to arbitrary code execution. Poison the matching key and it goes through.")
		pages := make([]string, 0, len(reads))
		for page := range reads {
			pages = append(pages, page)
		}
		sort.Strings(pages) // fixed order, so the output of one scan is reproducible
		shown := 0
		for _, page := range pages {
			for _, g := range reads[page] {
				if shown >= 10 {
					break
				}
				shown++
				logf("  %s", shortenTarget(page))
				logf("      sink: %s   reads: %s", g.Sink, g.Expr)
				logf("      poison this key: #__proto__[%s]=<payload>", g.Key)
				if g.Snippet != "" {
					logf("      code: %s", g.Snippet)
				}
			}
		}
		if n > shown {
			logf("  ... %d more, the full list is in the JSON report", n-shown)
		}
	}

	if leads := res.MessageLeads; len(leads) > 0 {
		n := 0
		for _, hs := range leads {
			n += len(hs)
		}
		logf("")
		logf("cross-window entry points (%d): the message handler does not check the origin, and can reach a dangerous sink.", n)
		logf("Any page can post data into these entry points. The scanner sends a generic message, and if the handler")
		logf("only accepts a particular structure it never enters that branch -- for these, craft the message by hand from the field names and try again.")
		shown := 0
		pages := make([]string, 0, len(leads))
		for page := range leads {
			pages = append(pages, page)
		}
		sort.Strings(pages) // fixed order, so the output of one scan is reproducible
		for _, page := range pages {
			for _, h := range leads[page] {
				if shown >= 10 {
					break
				}
				shown++
				logf("  %s", shortenTarget(page))
				logf("      sink: %s", strings.Join(h.Sinks, ", "))
				if len(h.Fields) > 0 {
					logf("      fields read: %s", strings.Join(h.Fields, ", "))
				}
				if h.Snippet != "" {
					logf("      code: %s", h.Snippet)
				}
			}
		}
		if n > shown {
			logf("  ... %d more, the full list is in the JSON report", n-shown)
		}
	}

	if out := res.Outliers; len(out) > 0 {
		logf("")
		logf("injection points with unusual encoding (%d): it does not go through, but the key characters of that context survived.", len(out))
		logf("These are the minority among the site-wide encoding styles, worth a glance by hand.")
		n := len(out)
		if n > 12 {
			n = 12
		}
		for _, o := range out[:n] {
			logf("  %-52s %-16s kept: %q  (%d of the same kind site-wide)",
				shortenTarget(o.Point.Base.URL), o.Point.Label(), o.Survived, o.SameShape)
			// The blocked structural fragments have to spell out what they were rewritten into.
			//
			// Only saying "it does not go through" leaves the person stranded. Knowing whether the other side turns it into &lt;/script,
			// </script or <\/script is what tells you which direction to try next --
			// behind those three sit three different handling logics, and the bypasses are nothing alike.
			if bs := o.Info.BlockedSeqs(); len(bs) > 0 {
				logf("      blocked structures: %s", strings.Join(bs, ", "))
			}
		}
		if len(out) > n {
			logf("  ... %d more, the full list is in the JSON report", len(out)-n)
		}
	}

	if n := res.PartialPoints; n > 0 {
		logf("")
		logf("Caution: %d injection points are reflected, but the probe did not come back in full, so whether they are exploitable is inconclusive.", n)
		logf("      the usual cause is a length limit or a format check on the parameter. These points are worth a glance by hand --")
		logf("      add -v to see their URLs and parameters.")
	}
	if hosts := res.BlockedHosts; len(hosts) > 0 {
		logf("")
		logf("Caution: the following hosts were given up on because of continuous blocking, their results are not trustworthy:")
		for _, h := range hosts {
			logf("      %s", h)
		}
	}

	if c := rep.Summary.Coverage; c != nil && c.QueryProbeOffCount > 0 {
		logf("")
		logf("Caution: the following hosts were blocked many times in total (rate limiting included), so the DOM query string probe was switched off for them and that round was left undone for some pages (%d in all; input sources that do not go through the server, such as the fragment, are still tested):", c.QueryProbeOffCount)
		for _, h := range c.QueryProbeOffHosts {
			if h == "*" { // the other hosts merged because they are beyond the tracking cap (not a real hostname)
				h = "* (the other hosts beyond the tracking cap, merged)"
			}
			logf("      %s", h)
		}
	}

	rep.WriteText(os.Stdout)
	if cfg.OutJSON != "" {
		if err := rep.WriteJSON(cfg.OutJSON); err != nil {
			return fmt.Errorf("writing the JSON report failed: %w", err)
		}
		logf("the JSON report was written to %s", cfg.OutJSON)
	}
	if cfg.OutHTML != "" {
		if err := rep.WriteHTML(cfg.OutHTML); err != nil {
			return fmt.Errorf("writing the HTML report failed: %w", err)
		}
		logf("the HTML report was written to %s", cfg.OutHTML)
	}

	if failLevel != "" && rep.HasBlocking(failLevel) {
		logf("a vulnerability at the %s level exists, exiting non-zero as --fail-on asks.", failLevel)
		os.Exit(1)
	}
	return nil
}

// readURLFile reads an external URL list.
//
// The usual workflow in bug hunting and asset inventory is to collect the historical URLs first with tools
// such as gau, waybackurls or katana, and then hand them to the scanner. Those URLs carry a great many parameters
// the crawler cannot discover by itself, and often give far wider coverage than crawling on the spot.
func readURLFile(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading the URL list failed: %w", err)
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
		return nil, fmt.Errorf("there is no usable URL in the URL list %s", path)
	}
	return out, nil
}

// truncParam shortens a parameter name to keep the progress lines aligned.
func truncParam(s string) string {
	// Counting runes, not bytes: a parameter name on the target can be non-ASCII, and slicing by
	// byte would cut a character in half and print a broken glyph.
	r := []rune(s)
	if len(r) <= 26 {
		return s
	}
	return string(r[:23]) + "..."
}

// shortenTarget shortens a URL to fit a single terminal line.
func shortenTarget(u string) string {
	u = strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	if len(u) <= 52 {
		return u
	}
	return u[:28] + "..." + u[len(u)-21:]
}
