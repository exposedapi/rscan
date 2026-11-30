package crawler

import (
	"context"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// wkFakeDNS is an in-process fake DNS: Go's resolver is pointed at a UDP service that only listens
// on 127.0.0.1, so no query can ever leave this machine.
//
//	a name starting with "dead" -> NXDOMAIN (the domain does not exist, the same as a subdomain that has gone offline)
//	a name starting with "flap" -> NXDOMAIN within wkFlapOutage after it is first asked about, then it recovers (the fake NXDOMAIN seen with network jitter, a VPN dropping out)
//	anything else               -> 127.0.0.1
//
// It is used because "how much every attempt at a dead domain costs" can only be measured by really
// going through a resolution once: the request count (the client records one budget unit per
// attempt) and the DNS query count can both be counted exactly here, without gambling on timing.
type wkFakeDNS struct {
	pc   net.PacketConn
	addr string
	mu   sync.Mutex
	q    map[string]int
	// first records the moment a name starting with "flap" was first asked about.
	first map[string]time.Time
}

// wkFlapOutage is how long a name starting with "flap" answers a fake NXDOMAIN after it is first
// asked about.
const wkFlapOutage = 1500 * time.Millisecond

// wkStartFakeDNS starts the fake DNS and points net.DefaultResolver at it, restoring it when the
// test ends. The port is taken from 40000-49999.
//
// It changes the process-level default resolver: tests that use it cannot run in parallel, and
// every live host they use must be an IP literal (wktSite already is), it cannot depend on system
// resolution.
func wkStartFakeDNS(t *testing.T) *wkFakeDNS {
	t.Helper()
	var pc net.PacketConn
	var addr string
	for i := 0; i < 300 && pc == nil; i++ {
		addr = fmt.Sprintf("127.0.0.1:%d", 40000+rand.Intn(10000))
		if p, err := net.ListenPacket("udp", addr); err == nil {
			pc = p
		}
	}
	if pc == nil {
		t.Fatal("no free UDP port found in 40000-49999")
	}
	d := &wkFakeDNS{pc: pc, addr: addr, q: map[string]int{}, first: map[string]time.Time{}}
	go d.serve()
	old := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		var dl net.Dialer
		return dl.DialContext(ctx, "udp", d.addr)
	}}
	t.Cleanup(func() {
		net.DefaultResolver = old
		pc.Close()
	})
	return d
}

// queries returns how many queries for names starting with prefix were received in total (A and
// AAAA each count once).
func (d *wkFakeDNS) queries(prefix string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for name, c := range d.q {
		if strings.HasPrefix(name, prefix) {
			n += c
		}
	}
	return n
}

func (d *wkFakeDNS) serve() {
	buf := make([]byte, 1500)
	for {
		n, from, err := d.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < 17 {
			continue
		}
		q := append([]byte(nil), buf[:n]...)
		i := 12
		var labels []string
		for i < n && q[i] != 0 {
			l := int(q[i])
			if i+1+l > n {
				break
			}
			labels = append(labels, string(q[i+1:i+1+l]))
			i += 1 + l
		}
		i++
		if i+4 > n {
			continue
		}
		qtype := binary.BigEndian.Uint16(q[i:])
		qend := i + 4
		name := strings.ToLower(strings.Join(labels, "."))
		d.mu.Lock()
		d.q[name]++
		known := !strings.HasPrefix(name, "dead")
		if known && strings.HasPrefix(name, "flap") {
			t0, seen := d.first[name]
			if !seen {
				t0 = time.Now()
				d.first[name] = t0
			}
			known = time.Since(t0) >= wkFlapOutage
		}
		d.mu.Unlock()

		resp := []byte{q[0], q[1]}
		rcode := byte(0)
		if !known {
			rcode = 3 // NXDOMAIN
		}
		resp = append(resp, 0x81, 0x80|rcode, 0, 1)
		an := byte(0)
		if known && qtype == 1 {
			an = 1
		}
		resp = append(resp, 0, an, 0, 0, 0, 0)
		resp = append(resp, q[12:qend]...)
		if an == 1 {
			resp = append(resp, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1)
		}
		d.pc.WriteTo(resp, from)
	}
}
