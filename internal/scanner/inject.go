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

// inject writes the given value into the injection point and returns a new request that can be sent as is.
// The original request is never modified, because the same injection point gets tested over and over concurrently.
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

// replaceCookie replaces the value of one item in the Cookie header, leaving the other items unchanged.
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

// replaceJSONString swaps out the string value of the named key in a JSON text.
//
// Deserialising and re-serialising is deliberately avoided here: once it goes through an
// encoding/json round trip, the key order and the number format can both change, the server's
// signature check then fails, and on top of that the special characters in the payload get escaped
// again, so the problem cannot be detected at all.
// The approach is to locate and replace directly in the original text, touching as few of the other bytes as possible.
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
		return body // not a string value, left alone
	}
	start := j
	j++
	for j < len(body) {
		if body[j] == 0x5c { // a backslash escape, skip the next byte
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

// jsonQuote encodes a string into a JSON string literal.
//
// encoding/json's default HTML escaping has to be turned off. The default behaviour writes angle
// brackets and the & sign as Unicode escapes such as u003c, so the payload has already lost its
// bite by the time it reaches the server, and a real vulnerability gets missed because of it.
func jsonQuote(s string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return `""`
	}
	// Encode adds a newline at the end, strip it
	return strings.TrimRight(buf.String(), "\n")
}

// replacePathSegment replaces one segment in the URL path.
// injectPathSegment puts the value into the named segment of the URL path.
//
// A string replacement on the original URL will not do: the segment value often also appears in the
// hostname or in the query string (for example /api/api?v=api), so the replacement would land in the
// wrong place. Rebuilding the path by segment index is the only reliable way.
//
// The rebuild concatenates the string by hand rather than going through url.URL.String(): the latter
// re-encodes the %3C we have already encoded into %253C, and then the probe is useless.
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

// escapePathValue encodes the probe value into a form that can safely go inside one path segment.
//
// Only the few characters that carry structural meaning in a path are encoded: / cuts out a new
// segment, ? and # end the path early, % disturbs the decoding that follows, and quite a few servers
// refuse spaces and control characters outright. The backslash has to be encoded too --
// many servers and reverse proxies normalise it into a slash, which cuts the segment apart just the same.
// Every other special character must arrive verbatim, or there is no way to detect whether it really survives in a path context.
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
