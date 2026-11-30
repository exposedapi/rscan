package r1scan

import (
	"context"
	"net/url"
	"strings"
	"sync"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/r1scan/wordlists"
)

// fingerprintHosts 对每个起始主机发一个请求, 从响应头与正文里认出技术栈。
//
// 为什么需要这一步: 端点发现用的是通用词表, 而**最有价值的路径是产品专属的** ——
// 目标跑的是 Spring Boot 就该去试 actuator/env, 是 Jenkins 就该去试 /script,
// 是 Nacos 就该去试 /nacos/v1/auth/users。这些路径在任何通用词表里都排不到前面,
// 而认出门后面的产品只需要一个请求。
//
// 与 rscan 的技术识别分工不同: 那一套是在抓取过程中顺带做的 (准, 但要有页面);
// 这里是在开扫之前主动问一次, 目的是决定接下来试哪些路径。
func fingerprintHosts(ctx context.Context, cfg *config.Config, cli *httpx.Client, seeds []string, logf func(string, ...any)) map[string]string {
	out := map[string]string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)

	for _, seed := range seeds {
		u, err := url.Parse(seed)
		if err != nil || u.Host == "" {
			continue
		}
		root := u.Scheme + "://" + u.Host + "/"
		if !cfg.InScope(root) {
			continue
		}
		wg.Add(1)
		go func(host, target string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if ctx.Err() != nil {
				return
			}
			resp, err := cli.Do(ctx, &model.Request{Method: "GET", URL: target})
			if err != nil || resp == nil {
				return
			}
			tech := guessTech(resp.Header.Get("Server"), resp.Header, resp.Text())
			if tech == "" {
				return
			}
			mu.Lock()
			out[host] = tech
			mu.Unlock()
		}(u.Host, root)
	}
	wg.Wait()
	if len(out) > 0 {
		names := make([]string, 0, len(out))
		for h, t := range out {
			names = append(names, h+"="+t)
		}
		logf("阶段 0/6 技术指纹: %s", strings.Join(names, ", "))
	}
	return out
}

// guessTech 从 Server 头、各种框架头与正文特征里认产品。
//
// 返回的是拼接后的产品名, 后面用子串匹配去取专属路径 ——
// 所以这里宁可多报几个: 多试几条路径的成本是几个请求, 漏掉一个产品的
// 成本是整片后台入口看不见。
func guessTech(server string, h interface{ Get(string) string }, body string) string {
	var found []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		low := strings.ToLower(s)
		for _, f := range found {
			if f == low {
				return
			}
		}
		found = append(found, low)
	}

	add(server)
	// 框架自己发的头。这几个是"门后面是什么"最直接的证据。
	for _, name := range []string{"X-Powered-By", "X-AspNet-Version", "X-Generator",
		"X-Drupal-Cache", "X-Shopify-Stage", "X-Runtime", "X-Varnish"} {
		if v := h.Get(name); v != "" {
			add(v)
		}
	}
	low := strings.ToLower(body)
	if len(low) > 64<<10 {
		low = low[:64<<10]
	}
	// 正文特征。只认那些"出现了就基本确定"的标记。
	marks := []struct{ needle, name string }{
		{"springboot", "spring"}, {"whitelabel error page", "spring"},
		{"/actuator", "spring"}, {"x-application-context", "spring"},
		{"tomcat", "tomcat"}, {"jetty", "jetty"}, {"jboss", "jboss"},
		{"websphere", "websphere"}, {"weblogic", "weblogic"},
		{"nginx", "nginx"}, {"apache", "apache"}, {"iis", "iis"},
		{"jenkins", "jenkins"}, {"gitlab", "gitlab"}, {"grafana", "grafana"},
		{"kibana", "kibana"}, {"elasticsearch", "elasticsearch"},
		{"phpmyadmin", "phpmyadmin"}, {"wordpress", "wordpress"},
		{"drupal", "drupal"}, {"joomla", "joomla"},
		{"django", "django"}, {"laravel", "laravel"}, {"thinkphp", "thinkphp"},
		{"struts", "struts"}, {"shiro", "shiro"},
		{"fastapi", "fastapi"}, {"swagger-ui", "swagger"},
		{"__next_data__", "nextjs"}, {"__nuxt__", "nuxt"},
		{"nacos", "nacos"}, {"eureka", "eureka"}, {"druid", "druid"},
		{"harbor", "harbor"}, {"zabbix", "zabbix"}, {"confluence", "confluence"},
		{"sonarqube", "sonarqube"}, {"rabbitmq", "rabbitmq"}, {"minio", "minio"},
		{"php", "php"},
	}
	for _, m := range marks {
		if strings.Contains(low, m.needle) {
			add(m.name)
		}
	}
	return strings.Join(found, " ")
}

// techPathsFor 按识别到的产品取出专属路径。
func techPathsFor(tech string) []string {
	if tech == "" {
		return nil
	}
	return wordlists.TechPaths(tech)
}

// wordExts 返回文件扩展名补测表。
func wordExts() []string { return wordlists.FileExts() }

// wordlistNames 返回词表里的隐藏参数候选。
func wordlistNames() []string { return wordlists.ParamCandidates() }
