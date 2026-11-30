package passive

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// DefaultSubdomainSources returns the default subdomain sources. All of them are free and need no
// API key.
//
// Subdomain discovery can widen the asset surface considerably. Measured on one financial site,
// certificate transparency turned up the pre-release environment and the internal API domains --
// assets of that kind often have weaker protection, and they have also been scanned by fewer
// people.
func DefaultSubdomainSources() []Source {
	return []Source{
		crtsh{},
		certSpotter{},
		hackerTarget{},
	}
}

// ---------- Certificate transparency: crt.sh ----------

type crtsh struct{}

func (crtsh) Name() string { return "crt.sh" }

func (crtsh) Fetch(ctx context.Context, c *http.Client, domain string) ([]string, error) {
	u := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", url.QueryEscape(domain))
	body, err := getText(ctx, c, u)
	if err != nil {
		return nil, err
	}
	var recs []struct {
		NameValue  string `json:"name_value"`
		CommonName string `json:"common_name"`
	}
	if err := json.Unmarshal([]byte(body), &recs); err != nil {
		return nil, err
	}

	var out []string
	for _, r := range recs {
		// One name_value record may contain several domains, separated by newlines
		for _, n := range strings.Split(r.NameValue, "\n") {
			if h := cleanHost(n, domain); h != "" {
				out = append(out, h)
			}
		}
		if h := cleanHost(r.CommonName, domain); h != "" {
			out = append(out, h)
		}
	}
	return out, nil
}

// ---------- Certificate transparency: CertSpotter ----------

type certSpotter struct{}

func (certSpotter) Name() string { return "CertSpotter" }

func (certSpotter) Fetch(ctx context.Context, c *http.Client, domain string) ([]string, error) {
	u := fmt.Sprintf(
		"https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names",
		url.QueryEscape(domain))
	body, err := getText(ctx, c, u)
	if err != nil {
		return nil, err
	}
	var recs []struct {
		DNSNames []string `json:"dns_names"`
	}
	if err := json.Unmarshal([]byte(body), &recs); err != nil {
		return nil, err
	}

	var out []string
	for _, r := range recs {
		for _, n := range r.DNSNames {
			if h := cleanHost(n, domain); h != "" {
				out = append(out, h)
			}
		}
	}
	return out, nil
}

// ---------- Passive DNS: HackerTarget ----------

type hackerTarget struct{}

func (hackerTarget) Name() string { return "HackerTarget" }

func (hackerTarget) Fetch(ctx context.Context, c *http.Client, domain string) ([]string, error) {
	u := fmt.Sprintf("https://api.hackertarget.com/hostsearch/?q=%s", url.QueryEscape(domain))
	body, err := getText(ctx, c, u)
	if err != nil {
		return nil, err
	}
	// When the free quota is used up, what comes back is a message rather than data
	if strings.Contains(body, "API count exceeded") || strings.Contains(body, "error") {
		return nil, fmt.Errorf("the free quota is exhausted")
	}

	var out []string
	for _, line := range strings.Split(body, "\n") {
		host := line
		if i := strings.IndexByte(line, ','); i > 0 {
			host = line[:i]
		}
		if h := cleanHost(host, domain); h != "" {
			out = append(out, h)
		}
	}
	return out, nil
}

// cleanHost normalises and validates a hostname, keeping only the ones that belong to the target
// domain.
//
// The asterisk in a wildcard certificate's *.example.com has to come off; certificates also often
// carry completely unrelated domains (one certificate covering several sites), and those must be
// dropped, otherwise the scan would hit somebody else's assets.
func cleanHost(h, domain string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimPrefix(h, "*.")
	h = strings.TrimSuffix(h, ".")
	// Whitespace, a slash, a backslash or an @ appearing in a hostname all mean this is not a clean domain
	if h == "" || strings.ContainsAny(h, " \t/@") || strings.ContainsRune(h, 0x5c) {
		return ""
	}
	if !sameSite(h, domain) {
		return ""
	}
	return h
}
