package passive

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// plainHTTPRe 找出源码里写死的明文 http 地址。
var plainHTTPRe = regexp.MustCompile(`"http://[^"]+"`)

// 情报源一律走 https。
//
// 这条规则是拿代价换来的: Wayback 的 CDX 地址原来写的是明文 http,
// 在某些网络下连续三次连接被重置, 一个字节都收不到, 而换成 https
// 同一时刻就能握手。归档地址源是侦察阶段最值钱的一环, 它悄无声息地挂掉,
// 用户看到的是"这个站在归档里没有足迹", 而不是"我们没连上归档"。
//
// 所以这里不只盯住 cdxBase 那一个常量, 而是扫整个包的源码:
// 下次有人加新源时顺手写个 http, 这个测试会当场拦下来。
func TestPassiveSourcesUseHTTPS(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("列源码文件失败: %v", err)
	}
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue // 测试里指向本地测试服务器的 http 是正当的
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("读 %s 失败: %v", f, err)
		}
		checked++
		for _, m := range plainHTTPRe.FindAllString(string(b), -1) {
			// 本地回环没有中间设备可干扰, 也没有证书可言。
			if strings.Contains(m, "127.0.0.1") || strings.Contains(m, "localhost") {
				continue
			}
			t.Errorf("%s 里有明文 http 地址 %s: 情报源必须走 https, "+
				"明文在部分网络下会被直接重置, 而且失败得没有声音", f, m)
		}
	}
	if checked == 0 {
		t.Fatal("一个源码文件都没扫到, 这个测试等于没跑")
	}
}

// cdxBase 是重灾区, 单独再钉一遍, 免得有人只改常量不看测试。
func TestCDXBaseIsHTTPS(t *testing.T) {
	if !strings.HasPrefix(cdxBase, "https://") {
		t.Fatalf("cdxBase = %q, 必须是 https", cdxBase)
	}
}
