package verify

import (
	"strings"
	"testing"
)

// 注入脚本里不能出现裸的换行字符串字面量。
//
// 这条守卫是拿一次静默归零换来的。
//
// 钩子和状态采集脚本都放在 Go 的反引号原始字符串里, 所以 JS 的 \n 转义
// 写起来很容易出事: 编辑时被某一层工具吞掉反斜杠, 就会变成
//
//	"...".split("
//	")
//
// 也就是一个跨行的、没闭合的字符串字面量。浏览器抛 SyntaxError,
// 整段采集脚本一行都不执行 —— 而扫描器把 Visit 的错误当成"这页没东西",
// 于是每一个页面都"干干净净"。实测后果: 一次真实扫描从三百多条掉到零条,
// 全程没有一句报错。
//
// 所以这类字符串一律用 String.fromCharCode(10), 不依赖任何一层的转义。
func TestInjectedJSHasNoRawNewlineInStringLiteral(t *testing.T) {
	// 四段注入脚本全都要查 —— 它们都在反引号原始字符串里, 风险一样。
	for name, src := range map[string]string{
		"hookJS":         hookJS,
		"pageStateJS":    pageStateJS,
		"interactionJS":  interactionJS,
		"extractLinksJS": extractLinksJS,
	} {
		for i, line := range strings.Split(src, "\n") {
			// 数一行里有多少个没被转义的双引号。奇数就说明这行里
			// 有一个字符串literal 跨到了下一行 —— JS 里那是语法错误。
			n := 0
			for j := 0; j < len(line); j++ {
				if line[j] != '"' {
					continue
				}
				if j > 0 && line[j-1] == '\\' {
					continue
				}
				n++
			}
			if n%2 != 0 {
				t.Errorf("%s 第 %d 行有奇数个双引号, 字符串跨行了:\n  %s",
					name, i+1, strings.TrimSpace(line))
			}
		}
	}
}

// 采集脚本必须返回一个对象字面量, 而且带上我们依赖的那几个字段。
//
// 字段名对不上时不会报错, 只会让对应的能力悄悄失效 —— 跟上面那条一样,
// 表现是"什么都没发现", 而不是"出错了"。
func TestStateJSReturnsExpectedFields(t *testing.T) {
	for _, field := range []string{
		"polluted:", "pollutedBy:", "hits:", "libs:",
	} {
		if !strings.Contains(pageStateJS, field) {
			t.Errorf("采集脚本里没有 %s 字段, 对应能力会静默失效", field)
		}
	}
}

// 钩子里的原型链污染陷阱必须把值真的存下来。
//
// setter 只记录不存值的话, ({})["__rscanPP__"] !== undefined 永远为假,
// 污染反而测不出来 —— 加了个"增强"却把原有能力弄没了。
func TestPollutionTrapStoresTheValue(t *testing.T) {
	if !strings.Contains(hookJS, "__rscanPPStack") {
		t.Fatal("钩子里没有污染调用栈的陷阱")
	}
	// 陷阱的 setter 必须在记录之后把值定义成自有属性
	i := strings.Index(hookJS, "__rscanPPStack")
	tail := hookJS[i:]
	if !strings.Contains(tail, "Object.defineProperty(this, PPMARK") {
		t.Error("陷阱的 setter 没有把值存下来, 污染会测不出来")
	}
}
