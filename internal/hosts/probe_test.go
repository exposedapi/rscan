package hosts

import (
	"net"
	"testing"
)

// TestDedupeByContentMergesIdenticalHosts is the most valuable one at this layer.
//
// Dozens of subdomains sharing one parking page, or all redirecting to www, is an
// extremely common situation.
// Scanning every one of them in full is pure waste -- the same set of code sits behind them all.
// Measured on a real domain: 29 of its 93 subdomains were duplicates by content.
func TestDedupeByContentMergesIdenticalHosts(t *testing.T) {
	same := fingerprint(200, "parking page", "nginx", 1200)
	other := fingerprint(200, "business system", "nginx", 48000)

	in := []Host{
		{Name: "b.example.com", Alive: true, Fingerprint: same},
		{Name: "a.example.com", Alive: true, Fingerprint: same},
		{Name: "c.example.com", Alive: true, Fingerprint: same},
		{Name: "app.example.com", Alive: true, Fingerprint: other},
	}
	out := dedupeByContent(in)

	merged := 0
	var rep string
	for _, h := range out {
		if h.Fingerprint != same {
			continue
		}
		if h.SameAs == "" {
			rep = h.Name
		} else {
			merged++
		}
	}
	if rep != "a.example.com" {
		t.Errorf("the representative should be the first one in name order, so the result is reproducible, got %q", rep)
	}
	if merged != 2 {
		t.Errorf("three hosts with identical content should have two of them merged away, got %d", merged)
	}

	scannable := Scannable(out)
	if len(scannable) != 2 {
		t.Errorf("only 2 hosts worth scanning should be left, got %d", len(scannable))
	}
}

// TestFingerprintToleratesSmallDifferences checks that a tiny difference in size does not affect merging.
//
// The same parking page on different hosts often differs by only a few bytes: the domain
// reflected back, a timestamp.
// An exact comparison would treat them as different content, and the merging would stop working.
func TestFingerprintToleratesSmallDifferences(t *testing.T) {
	a := fingerprint(200, "parking page", "nginx", 1234)
	b := fingerprint(200, "parking page", "nginx", 1289)
	if a != b {
		t.Error("a difference of a few dozen bytes should not produce a different fingerprint")
	}
	c := fingerprint(200, "parking page", "nginx", 5600)
	if a == c {
		t.Error("a size an order of magnitude apart should be a different fingerprint")
	}
	d := fingerprint(200, "business system", "nginx", 1234)
	if a == d {
		t.Error("a different title should be a different fingerprint")
	}
	e := fingerprint(404, "parking page", "nginx", 1234)
	if a == e {
		t.Error("a different status code should be a different fingerprint")
	}
}

// TestPrivateAddressDetection checks that a private address is recognised.
//
// When scanning from the public side, a host that resolves to a private address cannot be
// reached at all, and requests sent to it only time out all the way through. Measured on a
// real domain, some of its subdomains pointed at 10.253.x.x.
func TestPrivateAddressDetection(t *testing.T) {
	private := []string{
		"10.253.146.98", "192.168.1.1", "172.16.0.1",
		"127.0.0.1", "169.254.1.1", "::1", "fd00::1",
	}
	for _, s := range private {
		if !isPrivate(net.ParseIP(s)) {
			t.Errorf("%s should be recognised as a private address", s)
		}
	}
	public := []string{"158.191.150.167", "8.8.8.8", "2001:4860:4860::8888"}
	for _, s := range public {
		if isPrivate(net.ParseIP(s)) {
			t.Errorf("%s is a public address, it should not be skipped", s)
		}
	}
}

// TestScannableExcludesUnusable checks that only the hosts that can really be scanned are handed over.
func TestScannableExcludesUnusable(t *testing.T) {
	in := []Host{
		{Name: "ok.example.com", Alive: true},
		{Name: "dup.example.com", Alive: true, SameAs: "ok.example.com"},
		{Name: "waf.example.com", Alive: true, Blocked: true},
		{Name: "dead.example.com", Alive: false, Reason: "connect or response timeout"},
		{Name: "priv.example.com", Alive: false, Private: true},
	}
	got := Scannable(in)
	if len(got) != 1 || got[0].Name != "ok.example.com" {
		t.Errorf("only one host is worth scanning, got %+v", got)
	}

	alive, dup, dead, private, blocked := Summary(in)
	if alive != 1 || dup != 1 || blocked != 1 || private != 1 || dead != 1 {
		t.Errorf("the tally is wrong: scannable=%d duplicate=%d blocked=%d private=%d unreachable=%d",
			alive, dup, blocked, private, dead)
	}
}

func TestShortErrIsReadable(t *testing.T) {
	cases := map[string]string{
		"dial tcp: i/o timeout":               "connect or response timeout",
		"connect: connection refused":         "connection refused",
		"lookup x.example.com: no such host":  "the domain cannot be resolved",
		"x509: certificate signed by unknown": "certificate error",
	}
	for in, want := range cases {
		if got := shortErr(&testErr{in}); got != want {
			t.Errorf("shortErr(%q) = %q, want %q", in, got, want)
		}
	}
}

type testErr struct{ s string }

func (e *testErr) Error() string { return e.s }
