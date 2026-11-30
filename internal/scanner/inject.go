package scanner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/r1s1226/rscan/internal/model"
)

// inject 把给定值写入注入点, 返回一个可直接发送的新请求。
// 原请求不会被修改, 因为同一个注入点会被并发地反复测试。
func inject(p *model.InjectionPoint, value string) *model.Request {
	r := p.Base.Clone()
	if r.Headers == nil {
		r.Headers = http.Header{}
	}

	switch p.Location {
	case model.LocQuery, model.LocForm, model.LocMulti:
		if r.Params == nil {
			r.Params = map[string][]string{}
		}
		r.Params[p.Name] = []string{value}

	case model.LocHeader:
		r.Headers.Set(p.Name, value)

	case model.LocCookie:
		r.Headers.Set("Cookie", replaceCookie(r.Headers.Get("Cookie"), p.Name, value))

	case model.LocJSON:
		r.JSONBody = replaceJSONString(r.JSONBody, p.Name, value)

	case model.LocPath:
		r.URL = injectPathSegment(r.URL, p.Name, value)
	}
	return r
}

// replaceCookie 替换 Cookie 头中某一项的值, 其余项保持不变。
func replaceCookie(raw, name, value string) string {
	parts := strings.Split(raw, ";")
	found := false
	for i, p := range parts {
		kv := strings.SplitN(strings.TrimSpace(p), "=", 2)
		if len(kv) == 2 && kv[0] == name {
			parts[i] = name + "=" + value
			found = true
		}
	}
	if !found {
		if strings.TrimSpace(raw) == "" {
			return name + "=" + value
		}
		parts = append(parts, name+"="+value)
	}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return strings.Join(out, "; ")
}

// replaceJSONString 把 JSON 文本中指定键的字符串值换掉。
//
// 这里刻意不做反序列化再序列化: 一旦走 encoding/json 往返,
// 键的顺序和数字格式都可能变化, 服务端的签名校验会失败,
// 而且 payload 里的特殊字符会被重新转义, 反而测不出问题。
// 做法是直接在原文上定位并替换, 尽量少动其它字节。
func replaceJSONString(body, key, value string) string {
	needle := "\"" + key + "\""
	i := strings.Index(body, needle)
	if i < 0 {
		return body
	}
	j := i + len(needle)
	for j < len(body) && (body[j] == ' ' || body[j] == '\t' || body[j] == '\n' || body[j] == '\r') {
		j++
	}
	if j >= len(body) || body[j] != ':' {
		return body
	}
	j++
	for j < len(body) && (body[j] == ' ' || body[j] == '\t' || body[j] == '\n' || body[j] == '\r') {
		j++
	}
	if j >= len(body) || body[j] != '"' {
		return body // 非字符串值, 不处理
	}
	start := j
	j++
	for j < len(body) {
		if body[j] == 0x5c { // 反斜杠转义, 跳过下一个字节
			j += 2
			continue
		}
		if body[j] == '"' {
			j++
			break
		}
		j++
	}
	return body[:start] + jsonQuote(value) + body[j:]
}

// jsonQuote 把字符串编码成 JSON 字符串字面量。
//
// 必须关掉 encoding/json 默认的 HTML 转义。默认行为会把尖括号和 & 号
// 写成 u003c 这类 Unicode 转义形式, payload 送到服务端时已经失去攻击性,
// 真实漏洞会因此被漏掉。
func jsonQuote(s string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return `""`
	}
	// Encode 会在末尾补一个换行, 去掉它
	return strings.TrimRight(buf.String(), "\n")
}

// replacePathSegment 替换 URL 路径中的某一段。
// injectPathSegment 把值放进 URL 路径的指定段。
//
// 不能在原始 URL 上做字符串替换: 段值常常也出现在主机名或查询串里
// (比如 /api/api?v=api), 替换会打到错的位置。按段下标重建路径才可靠。
//
// 重建时自己拼字符串而不是走 url.URL.String(): 后者会把我们已经编码好的
// %3C 再编一遍变成 %253C, 探针就废了。
func injectPathSegment(rawURL, name, value string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	segs := model.SplitPathSegments(u.Path)
	enc := escapePathValue(value)
	if name == model.PathAppendName {
		segs = append(segs, enc)
	} else {
		i, err := strconv.Atoi(strings.TrimPrefix(name, model.PathSegPrefix))
		if err != nil || i < 0 || i >= len(segs) {
			return rawURL
		}
		segs[i] = enc
	}
	out := u.Scheme + "://" + u.Host + "/" + strings.Join(segs, "/")
	if u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	return out
}

// escapePathValue 把探针值编成能安全放进一个路径段的形式。
//
// 只编码在路径里有结构含义的那几个: / 会切出新的一段, ? 和 # 会提前结束路径,
// % 会打乱后续解码, 空格和控制字符不少服务端直接拒收。反斜杠也要编 ——
// 很多服务端和反向代理会把它规范化成斜杠, 同样会把段切开。
// 其余特殊字符必须原样送达, 否则就测不出它们在路径上下文里到底活不活。
func escapePathValue(v string) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c == 0x2f || c == 0x3f || c == 0x23 || c == 0x25 || c == 0x5c || c <= 0x20 || c >= 0x7f {
			fmt.Fprintf(&b, "%%%02X", c)
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}
