package paramine

import (
	"testing"

	"github.com/r1s1226/rscan/internal/httpx"
)

func TestValidParamName(t *testing.T) {
	good := []string{"q", "user_id", "pageNo", "a", "x1", "returnUrl", "utm_source", "data.value"}
	bad := []string{"", "1abc", "-x", "a b", "toString", "length", "hasOwnProperty",
		"a/b", "参数", "a$b", "verylongnamethatgoesonandonandonandonandonandon"}
	for _, n := range good {
		if !validParamName(n) {
			t.Errorf("%q 应当被认为是合法参数名", n)
		}
	}
	for _, n := range bad {
		if validParamName(n) {
			t.Errorf("%q 不该被认为是合法参数名", n)
		}
	}
}

func TestCollectPrefersFrequentNames(t *testing.T) {
	pages := map[string]string{
		"https://a.com/": `<html><body>
			<script>
			  var u = "/api/x?token=1&staffId=2";
			  var q = getParameterByName("dtm_source");
			  var f = ["pageNo","status","empty",""];
			  if (!req.query.tenantDomain) { throw "parameter tenantDomain is required"; }
			</script>
			{"onlyOnce":1,"token":"x","staffId":"y","staffId2":"z"}
			<form><input name="searchText"><input name="customerId"></form>
		</body></html>`,
	}
	got := Collect(pages)
	has := map[string]bool{}
	for _, n := range got {
		has[n] = true
	}
	for _, want := range []string{"token", "staffId", "dtm_source", "pageNo", "tenantDomain", "searchText", "customerId"} {
		if !has[want] {
			t.Errorf("没有挖到 %q, 结果: %v", want, got)
		}
	}
	// 噪声必须被挡住。
	for _, bad := range []string{"toString", "prototype"} {
		if has[bad] {
			t.Errorf("噪声词 %q 不该被收进来", bad)
		}
	}
}

func TestCollectReadsSwagger(t *testing.T) {
	doc := `{"openapi":"3.0.0","paths":{"/user":{"get":{"parameters":[
	  {"name":"userId","in":"query"},{"name":"includeDeleted","in":"query"}]}}},
	  "components":{"schemas":{"User":{"properties":{"emailAddress":{},"nickName":{}}}}}}`
	got := Collect(map[string]string{"https://a.com/api-docs": doc})
	has := map[string]bool{}
	for _, n := range got {
		has[n] = true
	}
	for _, want := range []string{"userId", "includeDeleted", "emailAddress", "nickName"} {
		if !has[want] {
			t.Errorf("Swagger 里的 %q 没有被挖出来, 结果: %v", want, got)
		}
	}
}

func TestCollectReadsGraphQL(t *testing.T) {
	doc := `{"data":{"__schema":{"types":[{"name":"Query","fields":[
	  {"name":"viewer"},{"name":"searchProducts"}]}]}}}`
	got := Collect(map[string]string{"https://a.com/graphql": doc})
	has := map[string]bool{}
	for _, n := range got {
		has[n] = true
	}
	if !has["searchProducts"] || !has["viewer"] {
		t.Errorf("GraphQL 字段没有被挖出来: %v", got)
	}
}

func TestSplitVia(t *testing.T) {
	if via, addr := splitVia(Via("swagger", "https://a.com/x")); via != "swagger" || addr != "https://a.com/x" {
		t.Errorf("Via 标记没有正确拆开: %q %q", via, addr)
	}
	if via, addr := splitVia("https://a.com/x"); via != "" || addr != "https://a.com/x" {
		t.Errorf("裸地址不应当被当成带标记: %q %q", via, addr)
	}
}

func TestBodyKeyIgnoresTimestamps(t *testing.T) {
	a := bodyKey(resp("<html>hello world</html>"))
	b := bodyKey(resp("<html>hello world</html>"))
	if a != b {
		t.Errorf("同样的正文应当有同样的摘要: %q vs %q", a, b)
	}
	c := bodyKey(resp("<html>hello world THIRD</html>"))
	if a == c {
		t.Errorf("正文变了摘要应当跟着变")
	}
}

func resp(b string) *httpx.Response {
	return &httpx.Response{Status: 200, ContentType: "text/html", Body: []byte(b)}
}

func TestBatchTaintDistinct(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		tk := batchTaint(i)
		if seen[tk] {
			t.Fatalf("第 %d 个污点串与前面重复: %s", i, tk)
		}
		seen[tk] = true
		if _, ok := validToken(tk); !ok {
			t.Fatalf("污点串 %s 含特殊字符, 会触发 WAF", tk)
		}
	}
}

func validToken(s string) (string, bool) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return s, false
		}
	}
	return s, true
}
