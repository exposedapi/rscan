package passive

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// plainHTTPRe finds plaintext http URLs hard-coded in the source.
var plainHTTPRe = regexp.MustCompile(`"http://[^"]+"`)

// Intelligence sources all go over https.
//
// This rule was bought at a price: the Wayback CDX URL used to be written as plaintext http, and
// on some networks it gave connection reset by peer three times in a row without receiving a
// single byte, while https shook hands at that same moment. The archive URL sources are the most
// valuable link in the reconnaissance stage, and when one dies without a sound what the user sees
// is "this site has no footprint in the archives" rather than "we did not connect to the
// archives".
//
// So this does not watch only the one cdxBase constant, it scans the whole package's source:
// the next time somebody adds a new source and casually writes http, this test catches it on the
// spot.
func TestPassiveSourcesUseHTTPS(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("listing the source files failed: %v", err)
	}
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue // http pointing at a local test server inside a test is legitimate
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("reading %s failed: %v", f, err)
		}
		checked++
		for _, m := range plainHTTPRe.FindAllString(string(b), -1) {
			// Loopback has no middlebox that could interfere, and no certificate to speak of.
			if strings.Contains(m, "127.0.0.1") || strings.Contains(m, "localhost") {
				continue
			}
			t.Errorf("%s contains the plaintext http URL %s: intelligence sources must go over https, "+
				"plaintext is reset outright on some networks, and it fails without a sound", f, m)
		}
	}
	if checked == 0 {
		t.Fatal("not a single source file was scanned, so this test amounts to not having run")
	}
}

// cdxBase is the worst-hit spot, so pin it once more on its own, in case somebody changes only the
// constant without looking at the tests.
func TestCDXBaseIsHTTPS(t *testing.T) {
	if !strings.HasPrefix(cdxBase, "https://") {
		t.Fatalf("cdxBase = %q, must be https", cdxBase)
	}
}
