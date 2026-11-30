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

// wkFakeDNS 是进程内的假 DNS: Go 的解析器被指到一个只听 127.0.0.1 的 UDP 服务上, 任何查询都出不了本机。
//
//	名字以 "dead" 开头 -> NXDOMAIN (域名不存在, 与已下线的子域名一样)
//	名字以 "flap" 开头 -> 第一次被问到之后的 wkFlapOutage 内答 NXDOMAIN, 之后恢复 (网络抖动、VPN 掉线时的假 NXDOMAIN)
//	其余              -> 127.0.0.1
//
// 用它是因为"死域名每次尝试花多少代价"只有真走一遍解析才量得出: 请求数 (客户端每次尝试记一个预算单位)
// 和 DNS 查询数都能在这里数清楚, 不靠时间碰运气。
type wkFakeDNS struct {
	pc   net.PacketConn
	addr string
	mu   sync.Mutex
	q    map[string]int
	// first 记着 "flap" 开头的名字第一次被问到的时刻。
	first map[string]time.Time
}

// wkFlapOutage 是 "flap" 开头的名字在第一次被问到之后答假 NXDOMAIN 的时长。
const wkFlapOutage = 1500 * time.Millisecond

// wkStartFakeDNS 起假 DNS 并把 net.DefaultResolver 指过去, 测试结束时还原。端口取 40000-49999。
//
// 会改进程级的默认解析器: 用它的测试不能并行, 而且里面用到的存活主机都得是 IP 字面量
// (wktSite 本来就是), 不能依赖系统解析。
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
		t.Fatal("40000-49999 里找不到空闲的 UDP 端口")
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

// queries 返回名字以 prefix 开头的查询一共收到多少次 (A 和 AAAA 各算一次)。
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
