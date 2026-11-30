package crawler

import (
	"strings"
	"testing"
)

// TestMineEndpointsAssociatesParams covers the URL-concatenation style seen in a real case.
//
// This snippet comes from the bundled output of a real site. The vulnerable parameter ark is
// in no link and in no form either, it appears only in this one URL concatenation.
// Mining paths alone misses the parameter, mining parameters alone leaves it unknown which
// endpoint the parameter belongs to; the two must be read together.
func TestMineEndpointsAssociatesParams(t *testing.T) {
	js := `return "http://".concat(window.location.host,"/in/imageReader.xhtml?id=")` +
		`.concat(i.replace("h::","")).concat(a?"&ark=/ark:/".concat(a):"")` +
		`.concat(p?"&highlight=".concat(p):"")`

	eps := MineEndpoints(js)
	var found *MinedEndpoint
	for i := range eps {
		if strings.Contains(eps[i].Path, "imageReader") {
			found = &eps[i]
		}
	}
	if found == nil {
		t.Fatalf("should read out the imageReader endpoint, got %+v", eps)
	}
	for _, want := range []string{"id", "ark", "highlight"} {
		hit := false
		for _, p := range found.Params {
			if p == want {
				hit = true
			}
		}
		if !hit {
			t.Errorf("the endpoint should associate parameter %s, got %v", want, found.Params)
		}
	}
}

// TestMineEndpointsDoesNotCrossCode verifies that parameter association does not run over into
// the next piece of code.
func TestMineEndpointsDoesNotCrossCode(t *testing.T) {
	js := `var a = "/api/first?x=";` + strings.Repeat(" ", 20) + `var b = "/api/second?y=";`
	eps := MineEndpoints(js)
	for _, e := range eps {
		if strings.Contains(e.Path, "first") {
			for _, p := range e.Params {
				if p == "y" {
					t.Errorf("the first endpoint should not be associated with the second endpoint's parameter: %+v", e)
				}
			}
		}
	}
}

func TestMineEndpointsSkipsStaticAssets(t *testing.T) {
	js := `var a = "/static/app.js?v="; var b = "/img/logo.png?w=";`
	if eps := MineEndpoints(js); len(eps) != 0 {
		t.Errorf("a static asset should not serve as an endpoint: %+v", eps)
	}
}

func TestMinePathsSkipsStaticAssets(t *testing.T) {
	js := `var h = location.hash; var urls = ["/api/user", "/static/x.css", "/a/b.png", "/search?q="];`
	paths := MinePaths(js)
	for _, p := range paths {
		if hasStaticSuffix(p) {
			t.Errorf("a static asset should not enter the crawl queue: %s", p)
		}
	}
	hit := false
	for _, p := range paths {
		if p == "/api/user" {
			hit = true
		}
	}
	if !hit {
		t.Errorf("a normal API path should be mined out, got %v", paths)
	}
}

// TestRobotsPathExtraction verifies that paths are read out of robots.txt.
// Disallow entries often expose admin panels, export APIs and other places with no entry link
// of their own.
func TestRobotsPathExtraction(t *testing.T) {
	body := "User-agent: *\n" +
		"Disallow: /admin/\n" +
		"Disallow: /internal/export\n" +
		"Allow: /public\n" +
		"Disallow: /*.json$\n" +
		"Sitemap: https://a.example.com/sitemap.xml\n"

	var paths []string
	for _, m := range robotsPathRe.FindAllStringSubmatch(body, 100) {
		paths = append(paths, m[1])
	}
	for _, want := range []string{"/admin/", "/internal/export", "/public"} {
		hit := false
		for _, p := range paths {
			if p == want {
				hit = true
			}
		}
		if !hit {
			t.Errorf("should read out path %s, got %v", want, paths)
		}
	}

	sm := robotsSitemapRe.FindAllStringSubmatch(body, 10)
	if len(sm) != 1 || sm[0][1] != "https://a.example.com/sitemap.xml" {
		t.Errorf("should read out the sitemap declaration, got %v", sm)
	}
}

// TestSitemapLocExtraction verifies that URLs are read out of the sitemap.
func TestSitemapLocExtraction(t *testing.T) {
	body := `<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
	<url><loc>https://a.example.com/page1</loc><lastmod>2024-01-01</lastmod></url>
	<url><loc>  https://a.example.com/page2?id=5  </loc></url>
	</urlset>`
	ms := sitemapLocRe.FindAllStringSubmatch(body, 100)
	if len(ms) != 2 {
		t.Fatalf("should read out 2 URLs, got %d", len(ms))
	}
	if strings.TrimSpace(ms[1][1]) != "https://a.example.com/page2?id=5" {
		t.Errorf("the URL should have its leading and trailing whitespace stripped, got %q", ms[1][1])
	}
}

// TestNetworkRequestFiltering verifies that runtime requests are only followed up for the
// worthwhile types.
func TestNetworkRequestFiltering(t *testing.T) {
	for _, tc := range []struct {
		typ  string
		want bool
	}{
		{"XHR", true}, {"Fetch", true}, {"Document", true},
		{"Image", false}, {"Stylesheet", false}, {"Font", false},
		{"Media", false}, {"Script", false},
	} {
		if usefulResourceTypes[tc.typ] != tc.want {
			t.Errorf("the follow-up verdict for resource type %s should be %v", tc.typ, tc.want)
		}
	}
}
