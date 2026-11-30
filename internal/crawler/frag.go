package crawler

import "strings"

// dropPlainFragment strips an "ordinary anchor" fragment and leaves a route-style fragment exactly as it
// is.
//
// A fragment is never sent to the server, so /p, /p# and /p#content are one and the same GET as far as
// the server is concerned.
// Links returned by the renderer do not go through normalizeURL, and measurement on the render results
// of real sites shows about 2% of the URLs waiting to be crawled differ only in how the anchor is
// written (#content, #header ...), taking up page slots and requests for nothing.
//
// The keep rule: a fragment starting with '/', '!' or '?' (#/route, #!/x, #?q=1) is never touched;
// those are front-end routes, and different values may be different pages, which has nothing to do with
// the existing decision that "hash routes are not expanded".
func dropPlainFragment(u string) string {
	i := strings.IndexByte(u, '#')
	if i < 0 {
		return u
	}
	frag := u[i+1:]
	if frag != "" && (frag[0] == '/' || frag[0] == '!' || frag[0] == '?') {
		return u
	}
	return u[:i]
}
