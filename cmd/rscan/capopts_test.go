package main

import (
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/crawler"
)

// The command-line wiring of the five adjustable fixed caps (crawler.CapOptions):
// the option exists, defaults to 0, a value lands by name in the matching field, going over the limit fails on the spot, and the help text states the default and the maximum.

func TestCapFlagsAreRegisteredWithZeroDefaults(t *testing.T) {
	fs := newRootCmd().Flags()
	for _, c := range []struct {
		name string
		want []string // what must appear in the help text: the default / the maximum
	}{
		{"deep-fetches", []string{"0 derives it from --max-requests automatically", "5000"}},
		{"deep-per-host", []string{"default 30", "500"}},
		{"sitemap-entries", []string{"default 500", "50000"}},
		{"host-entries", []string{"default 15", "200"}},
		{"host-entries-total", []string{"default 300", "5000"}},
	} {
		fl := fs.Lookup(c.name)
		if fl == nil {
			t.Errorf("the command-line option --%s is missing", c.name)
			continue
		}
		if fl.DefValue != "0" {
			t.Errorf("the default of --%s must be 0 (= default, behaviour word for word as before this option existed), got %q", c.name, fl.DefValue)
		}
		for _, w := range c.want {
			if !strings.Contains(fl.Usage, w) {
				t.Errorf("the help of --%s is missing %q: %s", c.name, w, fl.Usage)
			}
		}
	}
}

// The value written on the command line lands in the matching field, without crossing over.
func TestCapFlagsParseIntoTheRightFields(t *testing.T) {
	cmd := newRootCmd()
	if err := cmd.Flags().Parse([]string{
		"--deep-fetches", "401", "--deep-per-host", "62", "--sitemap-entries", "803",
		"--host-entries", "34", "--host-entries-total", "605",
	}); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"deep-fetches": "401", "deep-per-host": "62", "sitemap-entries": "803",
		"host-entries": "34", "host-entries-total": "605",
	} {
		if got := cmd.Flags().Lookup(name).Value.String(); got != want {
			t.Errorf("--%s parsed into %s, want %s", name, got, want)
		}
	}
	f := &flags{deepFetches: 401, deepPerHost: 62, sitemapEntries: 803, hostEntries: 34, hostEntriesTotal: 605}
	want := crawler.CapOptions{DeepFetches: 401, DeepPerHost: 62, SitemapEntries: 803, HostEntries: 34, HostEntriesTotal: 605}
	if got := f.capOptions(); got != want {
		t.Errorf("capOptions crossed the fields over: %+v, want %+v", got, want)
	}
	// The engine options really do carry this set of caps (runScan uses exactly engineOptions).
	if got := engineOptions(f).Caps; got != want {
		t.Errorf("engineOptions did not carry the caps to the engine: %+v, want %+v", got, want)
	}
	if got := (&flags{}).capOptions(); !got.IsZero() {
		t.Errorf("giving no option should be the same as changing no cap at all: %+v", got)
	}
}

// Going over the limit or passing a negative value fails on the spot (before any request is sent), and the error states the option name and the maximum; the default and a value exactly equal to the maximum pass.
func TestCapFlagsAreValidatedBeforeScanning(t *testing.T) {
	for _, c := range []struct {
		name string
		f    flags
		want []string
	}{
		{"deep-mining global", flags{deepFetches: 5001}, []string{"--deep-fetches", "5000"}},
		{"deep-mining per-host", flags{deepPerHost: 501}, []string{"--deep-per-host", "500"}},
		{"site entries", flags{sitemapEntries: 50001}, []string{"--sitemap-entries", "50000"}},
		{"per-host entries", flags{hostEntries: 201}, []string{"--host-entries", "200"}},
		{"total entries", flags{hostEntriesTotal: 5001}, []string{"--host-entries-total", "5000"}},
		{"negative", flags{deepPerHost: -3}, []string{"negative"}},
	} {
		f := c.f
		_, err := buildConfig([]string{"https://a.example/"}, &f)
		if err == nil {
			t.Errorf("%s: it should report an error", c.name)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: the error is missing %q: %v", c.name, w, err)
			}
		}
	}
	for name, f := range map[string]flags{
		"default":   {},
		"max value": {deepFetches: 5000, deepPerHost: 500, sitemapEntries: 50000, hostEntries: 200, hostEntriesTotal: 5000},
	} {
		f := f
		if _, err := buildConfig([]string{"https://a.example/"}, &f); err != nil {
			t.Errorf("%s: it should pass validation: %v", name, err)
		}
	}
}
