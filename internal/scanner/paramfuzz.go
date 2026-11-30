package scanner

import (
	"context"
	"sort"
	"strings"
	"sync"

	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/model"
)

// How many candidate parameters one request carries during batch discovery.
//
// It must not be too large: stuffing a dozen-odd unknown parameters into a URL at once is easily
// judged to be scanning behaviour by a WAF.
// It must not be too small either, or the request count multiplies. Eight is the compromise that
// proved reasonably stable in practice.
const paramBatchSize = 8

// The maximum number of candidate parameters probed on a single endpoint.
const maxParamsPerEndpoint = 120

// ParamDiscovery probes candidate parameters on known endpoints in batches and finds the ones that
// really do reflect.
//
// Why this step is needed: the crawler can only discover the parameters "written out on the page",
// while many parameters are in neither a link nor a form, they appear only where a front-end script
// assembles a URL. That is exactly how it was for the vulnerable parameter in the real case --
// the bundle held the single trace "&ark=/ark:/", and not one link on the site carried it.
// Mining the name out is still not enough, it also has to be confirmed whether it reflects on a
// concrete endpoint, otherwise a great many injection points that do not exist at all are invented
// out of thin air.
type ParamDiscovery struct {
	Endpoint *model.Request
	Found    []string
}

// DiscoverParams runs param discovery on a batch of endpoints and returns the newly found injection
// points.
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

// discoverOne probes the candidate parameters on a single endpoint in batches.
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
			s.noteAuxInconclusive(req.URL) // this batch of candidate parameters has no verdict, it is not "the whole batch did not reflect"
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
			continue // the whole batch did not reflect, which saves comparing one by one
		}
		for name, m := range marks {
			if strings.Contains(body, m) {
				found = append(found, name)
			}
		}
	}
	return found
}

// taintLetters produces a letters-only suffix, which keeps the mark as a whole alphanumeric.
func taintLetters(i int) string {
	const letters = "abcdefghijklmnopqrstuvwxyz"
	if i < len(letters) {
		return string(letters[i])
	}
	return string(letters[i/len(letters)%len(letters)]) + string(letters[i%len(letters)])
}

// maxEndpointsForFuzz limits how many endpoints take part in param discovery.
// The request volume of discovery is the endpoint count times the batch count; with no cap it eats
// up the request budget fast.
const maxEndpointsForFuzz = 30

// EndpointsForFuzz collects the deduplicated endpoints out of the crawl results.
//
// Only GET endpoints with no request body are kept: probing unknown parameters against a POST
// endpoint both easily destroys business data and makes the reflection verdict unreliable.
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

// ParamPool gathers the parameter names known across the whole site as the candidate set for
// discovery.
//
// The ones mined out of the front-end scripts go first, then the ones that have already appeared on
// a page. The names in the scripts are worth more: the parameters that appeared on a page have
// already been turned into injection points by the crawler, there is no need to probe them again.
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
