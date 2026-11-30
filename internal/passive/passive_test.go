package passive

import "testing"

// TestIsPublicDomainProtectsInternalAssets is a privacy constraint.
//
// Internal assets must not be sent off to the archives. Those services can find nothing
// at all about them, while the very fact that "we are scanning this domain" is instead
// leaked to a third party. Corporate intranet domains are especially sensitive.
func TestIsPublicDomainProtectsInternalAssets(t *testing.T) {
	internal := []string{
		"127.0.0.1", "10.0.0.5", "192.168.1.1", "::1",
		"localhost", "jenkins", "gitlab",
		"app.local", "api.internal", "srv.intranet", "host.lan",
		"portal.corp", "dev.test",
	}
	for _, h := range internal {
		if IsPublicDomain(h) {
			t.Errorf("%q is an internal or local target, it must not be sent off to the archives", h)
		}
	}

	public := []string{"example.com", "www.example.com", "a.b.example.co.uk"}
	for _, h := range public {
		if !IsPublicDomain(h) {
			t.Errorf("%q is a public-internet domain, querying the archives should be allowed", h)
		}
	}
}

// TestRegistrableDomain verifies taking the registrable domain.
// Archive services organise their data by domain, so querying with the full hostname
// misses the other subdomains of the same site.
func TestRegistrableDomain(t *testing.T) {
	cases := map[string]string{
		"example.com":          "example.com",
		"www.example.com":      "example.com",
		"a.b.c.example.com":    "example.com",
		"rct-api.sofinco.fr":   "sofinco.fr",
		"shop.example.co.uk":   "example.co.uk",
		"a.b.example.com.cn":   "example.com.cn",
		"www.example.com:8443": "example.com",
	}
	for in, want := range cases {
		if got := RegistrableDomain(in); got != want {
			t.Errorf("RegistrableDomain(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestSameSiteRejectsLookalikes verifies that lookalike domains are rejected.
//
// Spoofed domains often mix into the results of the archive and search services. A real
// query for sofinco.fr returned URLs of phishing sites such as
// espace-sofinco.com. Scanning those as the target amounts to hitting someone else's assets.
func TestSameSiteRejectsLookalikes(t *testing.T) {
	if sameSite("espace-sofinco.com", "sofinco.fr") {
		t.Error("a spoofed domain must be rejected")
	}
	if sameSite("notsofinco.fr", "sofinco.fr") {
		t.Error("a domain with a similar suffix must be rejected")
	}
	if !sameSite("api.sofinco.fr", "sofinco.fr") {
		t.Error("a real subdomain should be accepted")
	}
	if !sameSite("sofinco.fr", "sofinco.fr") {
		t.Error("the domain itself should be accepted")
	}
}

func TestCleanHostStripsWildcard(t *testing.T) {
	cases := map[string]string{
		"*.example.com":      "example.com",
		"  API.Example.com ": "api.example.com",
		"a.example.com.":     "a.example.com",
		"other.com":          "",
		"bad host.com":       "",
		"":                   "",
	}
	for in, want := range cases {
		if got := cleanHost(in, "example.com"); got != want {
			t.Errorf("cleanHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDefaultSourcesRegistered(t *testing.T) {
	if len(DefaultURLSources()) < 4 {
		t.Error("there should be at least 4 URL sources")
	}
	if len(DefaultSubdomainSources()) < 3 {
		t.Error("there should be at least 3 subdomain sources")
	}
	seen := map[string]bool{}
	for _, s := range append(DefaultURLSources(), DefaultSubdomainSources()...) {
		if s.Name() == "" {
			t.Error("a source must have a name")
		}
		if seen[s.Name()] {
			t.Errorf("duplicate source name: %s", s.Name())
		}
		seen[s.Name()] = true
	}
}
