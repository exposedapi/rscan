package httpx

import (
	"net/http"
	"net/http/cookiejar"
	"strings"
)

// The cap on how many server-set cookies are taken in within one redirect chain.
//
// A normal site sets a single-digit number of cookies per response; this only puts a floor under a malicious
// or runaway server: without it a single response header could carry up to MaxResponseHeaderBytes (10MB by default)
// of Set-Cookie, and multiplied by 8 hops and the concurrency that is another unbounded-growth memory path.
//
// maxChainCookies / maxChainCookieBytes: 50 cookies / 4096 bytes is the amount RFC 6265 requires an implementation to support at least
// (50 per domain, 4096 bytes each), and browsers drop over-limit cookies at that same order of magnitude,
// so the excess could never be carried out anyway. RFC section 6.1 measures "a single cookie" as the sum of the name, the value and the attributes,
// which is why what is counted here is Name+Value+Path+Domain: the jar also joins Path and Domain with the name into an index key,
// so if only Name+Value were counted, a Path of several MB could sneak in, leaving twice as much memory on one chain as having no jar at all
// (reproduced in review: 7 hops x 3 cookies x 3MB Path, heap 66MB -> 129MB).
//
// The real upper bound: the only extra the jar holds is that one copy of the index key, each cookie no larger than maxChainCookieBytes,
// so 50 of them come to about 200KB; the names, values and paths of the entries in the jar share the same memory as the strings in the response headers,
// and each hop's response headers are held by the redirect chain until this request ends anyway, so that is not extra growth.
//
// maxChainCookieHeaderBytes: the cap on the total length of the whole Cookie header (the explicit header plus the appended items) on each subsequent hop's request.
// With only a count cap and a per-cookie cap, 50 x 4096 would allow a Cookie header of about 200KB, whereas before the change none of these cookies was sent at all;
// most servers refuse an over-large request header (Apache defaults to 8190 bytes for a single header field, nginx to 8KB for a single line),
// so pages that could be fetched before would no longer be fetched. 8000 is taken to leave room for the "Cookie: " prefix and the line break.
// We do not touch the explicit header (cfg.Cookies, injection points), but it counts towards the total length: when it is already long we simply append less or nothing,
// so the header after appending can never be refused more readily than it was before the change.
//
// chainCookieItemOverhead: the fixed overhead of each item appended to the Cookie header, estimated on the high side:
// "=" 1 byte, the "; " separator 2 bytes, and when the value contains a space or a comma the standard library wraps the value in a pair of quotes, 2 bytes.
const (
	maxChainCookies           = 50
	maxChainCookieBytes       = 4096
	maxChainCookieHeaderBytes = 8000
	chainCookieItemOverhead   = 5
)

// withChainCookies wraps CheckRedirect so that the later requests within one redirect chain carry the cookies the server set along the way.
//
// Why it is needed: "set a cookie first, then 302 back to the same URL, and only let it through once the cookie is there" is a very common way
// to initialise a session. A client with no cookie jar never receives the cookie on such a site, and once the 8-hop cap is reached the whole thing fails --
// one fetch fires off 8 real requests for nothing (only 1 is charged to the budget), 24 of them when Retries=2, and the page count is still 0.
//
// Why not just hang a Jar on the http.Client: in practice, once the standard library has a Jar, as soon as the server resets
// "a cookie that was already in the request header" during a redirect, it rebuilds the Cookie header from the table of successfully parsed cookies --
// a value with quotes in it (very common for the payload of a cookie injection point) does not parse, is dropped outright, and a same-named one is replaced by the server's value.
// That amounts to letting cookie injection points quietly stop working over the second half of the redirect chain, which is a negative optimisation. So no Jar is hung here:
// the standard library copies an explicit Cookie header through verbatim (byte for byte identical to before the change), and we only append,
// inside CheckRedirect, "the cookies this chain's server set that this request does not already have under the same name".
//
// The jar is temporary, one per once() call, thrown away as soon as the redirect chain ends, so no state ever crosses requests:
// a shared jar would make concurrent detection requests carry each other's cookies, changing reflection behaviour,
// and would also fight with cookie injection points and cfg.Cookies.
//
// next is the original CheckRedirect (the 8-hop cap and the scope check); it runs first, and if it refuses we return that verbatim,
// so a redirect out of scope is still stopped and the cookies do not go out with it.
func withChainCookies(next func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	var jar *cookiejar.Jar // built only when the first Set-Cookie arrives, so a request that does not redirect or sets no cookie does not pay that allocation
	stored := 0            // how many have been taken in; the whole chain shares one cap
	return func(req *http.Request, via []*http.Request) error {
		if err := next(req, via); err != nil {
			return err
		}
		if req.Response == nil || len(via) == 0 {
			return nil
		}
		if rc := saneCookies(req.Response.Cookies(), maxChainCookies-stored, len(via[len(via)-1].URL.Path)); len(rc) > 0 {
			stored += len(rc)
			if jar == nil {
				j, err := cookiejar.New(nil)
				if err != nil {
					return nil
				}
				jar = j
			}
			// record them against the URL of the request that produced this response, so the domain and path matching is right
			jar.SetCookies(via[len(via)-1].URL, rc)
		}
		if jar == nil {
			return nil
		}
		cks := jar.Cookies(req.URL)
		if len(cks) == 0 {
			return nil
		}
		// names this request already has are left alone: the explicit Cookie header (cfg.Cookies, cookie injection points)
		// takes precedence over a same-named item set by the server, so it is neither duplicated nor replaced, identical to before the change
		existing := req.Header.Get("Cookie")
		have := cookieNames(existing)
		// the remaining allowance for the whole Cookie header; when the explicit header is already over the limit room is negative and nothing is appended
		room := maxChainCookieHeaderBytes - len(existing)
		// the order of cks is fixed by the jar (longer paths first, same length in the order they were set), so which ones "do not fit and are dropped" is fixed too:
		// the ones set earlier are kept first. One that does not fit skips only itself, and the small cookies after it that do fit (a session gate is usually a small cookie) are still carried.
		for _, ck := range cks {
			if have[ck.Name] {
				continue
			}
			cost := len(ck.Name) + len(ck.Value) + chainCookieItemOverhead
			if cost > room {
				continue
			}
			room -= cost
			req.AddCookie(ck)
		}
		return nil
	}
}

// saneCookies filters out over-large cookies (Name+Value+Path+Domain together exceeding maxChainCookieBytes),
// and truncates the number taken in to within room.
//
// For a cookie with no Path (or whose Path does not begin with /) the jar uses "the directory of the request that produced this response" as the default path,
// and copies that into its own key -- so if the request path is several MB long, that copy can blow up memory just the same.
// The path length of such a cookie is therefore counted as reqPathLen (which is the upper bound of the default path).
func saneCookies(in []*http.Cookie, room int, reqPathLen int) []*http.Cookie {
	if len(in) == 0 || room <= 0 {
		return nil
	}
	out := make([]*http.Cookie, 0, min(len(in), room))
	for _, ck := range in {
		if len(out) >= room {
			break
		}
		pathLen := len(ck.Path)
		if ck.Path == "" || ck.Path[0] != '/' {
			pathLen = reqPathLen
		}
		if len(ck.Name)+len(ck.Value)+pathLen+len(ck.Domain) > maxChainCookieBytes {
			continue
		}
		out = append(out, ck)
	}
	return out
}

// cookieNames loosely extracts the names that appear in a Cookie header.
// An injection payload may carry a semicolon or a quote, and however finely it is split apart the only effect is a few extra "names",
// whose consequence is appending a few fewer server cookies -- erring on the side that matches the behaviour before the change.
func cookieNames(hdr string) map[string]bool {
	if hdr == "" {
		return nil
	}
	names := map[string]bool{}
	for _, part := range strings.Split(hdr, ";") {
		name, _, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && name != "" {
			names[name] = true
		}
	}
	return names
}
