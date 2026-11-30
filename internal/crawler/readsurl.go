package crawler

import "strings"

// 挖参数名之前那道门槛的一道前置检查。
//
// 这段代码是量出来的, 而且第一版量错了方向, 记在这里免得再走一遍。
//
// 起点: 8MB 的打包产物上, urlReadRe.MatchString 要跑 1.02 秒 ——
// 比同一份输入上的 MinePaths (2.2ms) 慢四百倍。Go 的正则是 RE2,
// 不会指数爆炸, 但这条规则是一串没有公共前缀的或分支, 引擎只能退回
// NFA 逐字节走。
//
// 于是把整条规则改写成了 strings.Index 的手写版本。跑分一看, 反了:
//
//	命中的输入   正则 51µs    手写 5.8ms
//	不命中的输入 正则 1.02s   手写 ~3ms
//
// MatchString 撞上第一个匹配就返回, 所以"命中"这一侧它快得很;
// 那 1.02 秒是我自己构造的、什么都不含的输入 —— 一个不具代表性的最坏情况。
// 真实脚本上二十个文件里十四个通过门槛, 占 83% 的字节。
// 换句话说: 手写版本在真实分布上是负优化。
//
// 留下来的是这个折中: 正则仍然是判据本身, 前面只加一道"只会否定、
// 绝不会肯定"的便宜检查。urlReadRe 的每一个分支都要求下面某个词出现,
// 一个都没有就绝不可能命中, 这时候不必让 NFA 走完八百万字节。
//
//	命中   多扫一遍 location (SIMD, 毫秒级), 然后照常跑正则
//	不命中 八次 strings.Contains 代替 1.02 秒的 NFA
//
// 两个方向都不会更差。

// urlReadWords 是 urlReadRe 各个分支各自必需的词。
//
// 一一对应, 少一个就会漏判:
//
//	location\s*\.\s*(hash|search|href)  ->  location
//	URLSearchParams                     ->  URLSearchParams
//	getParameterByName                  ->  getParameterByName
//	getUrlVars?                         ->  getUrlVar
//	getVars                             ->  getVars
//	parseQuery                          ->  parseQuery
//	queryString                         ->  queryString
//	\bqs\s*\.\s*parse                   ->  qs
//
// 按出现概率排序: 命中时越早撞上, 越早不用往下扫。
var urlReadWords = []string{
	"location", "qs", "queryString", "URLSearchParams",
	"getParameterByName", "getUrlVar", "getVars", "parseQuery",
}

// readsURL 判断一段脚本有没有读 URL 的写法。
//
// 结果必须和 urlReadRe.MatchString 完全一致 —— 这里只是省掉注定不命中的
// 那次全文 NFA 扫描, 判据一个字都没改。readsurl_test.go 拿真实脚本、
// 构造用例和两万条随机输入逐条比对。
func readsURL(js string) bool {
	for _, w := range urlReadWords {
		if strings.Contains(js, w) {
			return urlReadRe.MatchString(js)
		}
	}
	return false
}
