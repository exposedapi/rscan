// Package hosts probes whether a batch of hostnames is alive, sifting out the targets
// really worth scanning for a wildcard scan.
//
// Subdomain discovery can hand over hundreds or thousands of names at once, but only a
// small part of them is usually usable: some do not resolve at all, some point at a
// private address that cannot be reached from outside, and more often dozens of domains
// share the same parking page or all redirect to www. Start scanning without sifting and
// the budget is spent entirely on duplicate and dead targets, while the few that really
// have content never get their turn.
package hosts

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/r1s1226/rscan/internal/block"
)

// Host is the probe result for one host.
type Host struct {
	Name    string // hostname
	BaseURL string // the usable base URL, https preferred
	Status  int
	Title   string
	Server  string
	Size    int
	IP      string
	Alive   bool
	Reason  string // explains the reason when it is unusable
	Private bool   // resolved to a private address
	Blocked bool   // blocked by the WAF
	// Fingerprint is used to merge hosts whose content is identical.
	Fingerprint string
	// SameAs, when non-empty, means this host has content identical to that host and has been merged.
	SameAs string
}

// Prober probes host liveness concurrently.
type Prober struct {
	Timeout     time.Duration
	Concurrency int
	UserAgent   string
	Headers     map[string]string
	// AllowPrivate, when true, probes hosts that resolve to a private address as usual.
	// It needs to be switched on when scanning inside a corporate intranet.
	AllowPrivate bool
	Log          func(format string, args ...any)
}

const maxProbeBody = 256 << 10

// New constructs the prober.
func New() *Prober {
	return &Prober{
		Timeout:     12 * time.Second,
		Concurrency: 20,
		Log:         func(string, ...any) {},
	}
}

// Probe probes a batch of hostnames concurrently.
func (p *Prober) Probe(ctx context.Context, names []string) []Host {
	conc := p.Concurrency
	if conc < 1 {
		conc = 1
	}
	client := p.newClient()

	out := make([]Host, len(names))
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	var done int64
	var mu sync.Mutex

	for i, name := range names {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, host string) {
			defer wg.Done()
			defer func() { <-sem }()

			h := p.probeOne(ctx, client, host)
			out[idx] = h

			mu.Lock()
			done++
			n := done
			mu.Unlock()
			if n%25 == 0 {
				p.Log("  probed %d/%d", n, len(names))
			}
		}(i, name)
	}
	wg.Wait()

	return dedupeByContent(out)
}

func (p *Prober) newClient() *http.Client {
	return &http.Client{
		Timeout: p.Timeout,
		Transport: &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			DialContext:         (&net.Dialer{Timeout: 6 * time.Second}).DialContext,
			TLSHandshakeTimeout: 6 * time.Second,
			// subdomains commonly use a self-signed or expired certificate, the probe stage does not give up over that
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
			MaxIdleConnsPerHost: 2,
			DisableKeepAlives:   true,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

// probeOne probes a single host: first see whether it resolves, then try https and http.
func (p *Prober) probeOne(ctx context.Context, client *http.Client, name string) Host {
	h := Host{Name: name}

	ips, err := net.DefaultResolver.LookupIPAddr(ctx, name)
	if err != nil || len(ips) == 0 {
		h.Reason = "the domain cannot be resolved"
		return h
	}
	h.IP = ips[0].IP.String()
	h.Private = isPrivate(ips[0].IP)
	if h.Private && !p.AllowPrivate {
		// A private address cannot be reached from an external network. When the scanner
		// runs on the public side, requests sent to it only time out all the way through,
		// burning time for nothing.
		h.Reason = fmt.Sprintf("resolved to the private address %s", h.IP)
		return h
	}

	for _, scheme := range []string{"https", "http"} {
		if ctx.Err() != nil {
			break
		}
		base := scheme + "://" + name + "/"
		st, title, server, size, body, err := p.fetch(ctx, client, base)
		if err != nil {
			h.Reason = shortErr(err)
			continue
		}
		h.BaseURL = base
		h.Status, h.Title, h.Server, h.Size = st, title, server, size
		h.Alive = true
		h.Reason = ""
		if block.LooksHTTP(st, body) {
			h.Blocked = true
			h.Reason = "blocked by the WAF"
		}
		h.Fingerprint = fingerprint(st, title, server, size)
		return h
	}
	return h
}

func (p *Prober) fetch(ctx context.Context, client *http.Client, base string) (int, string, string, int, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base, nil)
	if err != nil {
		return 0, "", "", 0, "", err
	}
	if p.UserAgent != "" {
		req.Header.Set("User-Agent", p.UserAgent)
	}
	for k, v := range p.Headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")

	resp, err := client.Do(req)
	if err != nil {
		return 0, "", "", 0, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxProbeBody))
	body := string(b)
	return resp.StatusCode, block.ExtractTitle(body), resp.Header.Get("Server"), len(b), body, nil
}

// fingerprint builds the content fingerprint used for merging.
//
// The size is taken at hundred-byte granularity: the same parking page on different hosts
// often differs by only a few bytes (the domain reflected back, a timestamp), and an exact
// comparison would treat them as different content.
func fingerprint(status int, title, server string, size int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d|%s|%s|%d", status, title, server, size/100)))
	return hex.EncodeToString(sum[:8])
}

// dedupeByContent merges the hosts whose content is identical, keeping only one representative.
//
// Dozens of subdomains sharing one parking page, or all redirecting to www, is a very
// common situation. Scanning every one of them in full is pure waste -- the same set of
// code sits behind them all.
func dedupeByContent(in []Host) []Host {
	rep := map[string]string{}
	// pick the representative only after sorting by name, so the same batch of input gives the same result every time
	idx := make([]int, len(in))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool { return in[idx[a]].Name < in[idx[b]].Name })

	for _, i := range idx {
		h := &in[i]
		if !h.Alive || h.Fingerprint == "" {
			continue
		}
		if first, ok := rep[h.Fingerprint]; ok && first != h.Name {
			h.SameAs = first
			continue
		}
		rep[h.Fingerprint] = h.Name
	}
	return in
}

// Scannable picks the hosts worth scanning out of the probe results.
func Scannable(in []Host) []Host {
	var out []Host
	for _, h := range in {
		if h.Alive && h.SameAs == "" && !h.Blocked {
			out = append(out, h)
		}
	}
	return out
}

// Summary tallies the probe results, to account for them to the user.
func Summary(in []Host) (alive, dup, dead, private, blocked int) {
	for _, h := range in {
		switch {
		case h.Private:
			private++
		case !h.Alive:
			dead++
		case h.Blocked:
			blocked++
		case h.SameAs != "":
			dup++
		default:
			alive++
		}
	}
	return
}

func isPrivate(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsUnspecified() || ip.IsLinkLocalMulticast()
}

func shortErr(err error) string {
	s := err.Error()
	switch {
	case strings.Contains(s, "timeout"), strings.Contains(s, "deadline"):
		return "connect or response timeout"
	case strings.Contains(s, "refused"):
		return "connection refused"
	case strings.Contains(s, "no such host"):
		return "the domain cannot be resolved"
	case strings.Contains(s, "certificate"):
		return "certificate error"
	}
	if len(s) > 60 {
		s = s[:60]
	}
	return s
}
