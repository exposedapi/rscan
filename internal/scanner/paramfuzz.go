package scanner

import (
	"context"
	"sort"
	"strings"
	"sync"

	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/model"
)

// 批量试探时单次请求携带的候选参数个数。
//
// 不能太大: 往 URL 里一次塞十几个陌生参数容易被 WAF 判成扫描行为。
// 也不能太小, 否则请求数会成倍上涨。八个是实测下来比较稳的折中。
const paramBatchSize = 8

// 单个端点最多试探的候选参数数量。
const maxParamsPerEndpoint = 120

// ParamDiscovery 对已知端点批量试探候选参数, 找出那些确实会回显的。
//
// 为什么需要这一步: 爬虫只能发现"页面上写出来的"参数, 而很多参数既不在链接里
// 也不在表单里, 只在前端脚本拼 URL 时出现。真实案例里那个漏洞参数就是如此 ——
// bundle 里只有 "&ark=/ark:/" 这一处痕迹, 站点上没有任何一个链接带着它。
// 挖出名字还不够, 还得确认它在具体端点上有没有回显, 否则会凭空造出大量
// 根本不存在的注入点。
type ParamDiscovery struct {
	Endpoint *model.Request
	Found    []string
}

// DiscoverParams 对一批端点做参数试探, 返回新发现的注入点。
func (s *Scanner) DiscoverParams(ctx context.Context, endpoints []*model.Request, candidates []string) []*model.InjectionPoint {
	if len(candidates) == 0 || len(endpoints) == 0 {
		return nil
	}
	if len(candidates) > maxParamsPerEndpoint {
		candidates = candidates[:maxParamsPerEndpoint]
	}

	var (
		mu    sync.Mutex
		out   []*model.InjectionPoint
		wg    sync.WaitGroup
		semCh = make(chan struct{}, s.cfg.Concurrency)
	)

	for _, ep := range endpoints {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		semCh <- struct{}{}
		go func(ep *model.Request) {
			defer wg.Done()
			defer func() { <-semCh }()

			found := s.discoverOne(ctx, ep, candidates)
			if len(found) == 0 {
				return
			}
			mu.Lock()
			for _, name := range found {
				r := ep.Clone()
				if r.Params == nil {
					r.Params = map[string][]string{}
				}
				r.Params[name] = []string{""}
				out = append(out, &model.InjectionPoint{
					Base: r, Location: model.LocQuery, Name: name,
				})
			}
			mu.Unlock()
		}(ep)
	}
	wg.Wait()
	return out
}

// discoverOne 对单个端点分批试探候选参数。
func (s *Scanner) discoverOne(ctx context.Context, ep *model.Request, candidates []string) []string {
	known := map[string]bool{}
	for k := range ep.Params {
		known[k] = true
	}

	var found []string
	for i := 0; i < len(candidates); i += paramBatchSize {
		if ctx.Err() != nil {
			break
		}
		j := i + paramBatchSize
		if j > len(candidates) {
			j = len(candidates)
		}

		batch := candidates[i:j]
		prefix := "xp" + detect.RandToken(6)
		req := ep.Clone()
		if req.Params == nil {
			req.Params = map[string][]string{}
		}
		marks := make(map[string]string, len(batch))
		for k, name := range batch {
			if known[name] {
				continue
			}
			m := prefix + taintLetters(k)
			marks[name] = m
			req.Params[name] = []string{m}
		}
		if len(marks) == 0 {
			continue
		}

		resp, err := s.cli.Do(ctx, req)
		if err != nil {
			continue
		}
		if resp.RateLimited {
			s.noteAuxInconclusive(req.URL) // 这一批候选参数没有结论, 不是"整批都没回显"
		}
		if resp.Blocked {
			s.noteBlocked(req.URL)
			continue
		}
		if !resp.IsHTML() {
			continue
		}
		body := resp.Text()
		if !strings.Contains(body, prefix) {
			continue // 整批都没回显, 省去逐个比对
		}
		for name, m := range marks {
			if strings.Contains(body, m) {
				found = append(found, name)
			}
		}
	}
	return found
}

// taintLetters 生成纯字母后缀, 保证标记整体只含字母数字。
func taintLetters(i int) string {
	const letters = "abcdefghijklmnopqrstuvwxyz"
	if i < len(letters) {
		return string(letters[i])
	}
	return string(letters[i/len(letters)%len(letters)]) + string(letters[i%len(letters)])
}

// maxEndpointsForFuzz 限制参与参数试探的端点数量。
// 试探的请求量是 端点数 乘以 批次数, 不设上限会迅速吃光请求预算。
const maxEndpointsForFuzz = 30

// EndpointsForFuzz 从抓取结果里整理出去重后的端点。
//
// 只保留无请求体的 GET 端点: 往 POST 接口上试探陌生参数, 既容易破坏业务数据,
// 回显判断也不可靠。
func EndpointsForFuzz(pages []string, points []*model.InjectionPoint) []*model.Request {
	seen := map[string]bool{}
	var out []*model.Request

	push := func(r *model.Request) {
		if r == nil || r.BodyKind != model.BodyNone || len(out) >= maxEndpointsForFuzz {
			return
		}
		key := strings.ToUpper(r.Method) + " " + stripFragment(r.URL)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, r)
	}

	for _, p := range points {
		if p.Location == model.LocQuery {
			push(p.Base)
		}
	}
	for _, pg := range pages {
		push(&model.Request{
			Method: "GET", URL: stripFragment(pg), BodyKind: model.BodyNone,
			Params: map[string][]string{},
		})
	}
	return out
}

// ParamPool 汇总全站已知的参数名, 作为试探的候选集。
//
// 先放前端脚本挖出来的, 再放页面上已经出现过的。脚本里的名字更有价值:
// 页面上出现过的参数, 爬虫本来就已经把它们变成注入点了, 不需要再试探一遍。
func ParamPool(jsParams map[string][]string, points []*model.InjectionPoint, limit int) []string {
	seen := map[string]bool{}
	var out []string
	add := func(n string) {
		n = strings.TrimSpace(n)
		if n == "" || seen[n] || len(out) >= limit {
			return
		}
		seen[n] = true
		out = append(out, n)
	}

	var pages []string
	for k := range jsParams {
		pages = append(pages, k)
	}
	sort.Strings(pages)
	for _, k := range pages {
		for _, n := range jsParams[k] {
			add(n)
		}
	}
	for _, p := range points {
		add(p.Name)
	}
	for _, n := range commonFragmentParams {
		add(n)
	}
	return out
}
