package model

import (
	"net/url"
	"path"
	"strconv"
	"strings"
)

const (
	// PathSegPrefix is the name prefix for path injection points of the "replace segment i" kind, e.g. seg2.
	PathSegPrefix = "seg"
	// PathAppendName means "a piece appended at the end of the path".
	//
	// It is kept as a kind of its own because it covers two situations that replacing an existing
	// segment cannot reach:
	// first, PATH_INFO style routing, where the extra segment is read by the application as a parameter;
	// second, a 404 page that prints an unknown path back into the page verbatim, which is the most
	// common source of path-type reflections.
	PathAppendName = "append"
)

// maxPathSegments caps how many segments of a single path are taken as injection points.
//
// Expanding a deep path segment by segment swells fast, while the genuinely controllable segments
// are almost always at the end: the earlier a segment sits, the more likely it is a hard-coded
// module name or directory name. So beyond the cap they are taken from the back forwards.
const maxPathSegments = 5

// staticPathExts is the static asset extensions that plainly do not go through application logic; the whole path is skipped.
var staticPathExts = map[string]bool{
	".js": true, ".css": true, ".png": true, ".jpg": true, ".jpeg": true,
	".gif": true, ".svg": true, ".ico": true, ".webp": true, ".woff": true,
	".woff2": true, ".ttf": true, ".eot": true, ".map": true, ".mp4": true,
	".webm": true, ".pdf": true, ".zip": true, ".gz": true,
}

// PathPoints generates the path-type injection points for one URL.
//
// A path segment is user-controllable input just like a query parameter, and is just as likely to be
// reflected into breadcrumbs, 404 pages, canonical links and og:url, yet a scanner that looks for
// injection points purely by parameter cannot see them at all.
// This is also why a site without a single query parameter may still have a reflected XSS.
func PathPoints(base *Request) []*InjectionPoint {
	u, err := url.Parse(base.URL)
	if err != nil || u.Host == "" {
		return nil
	}
	if staticPathExts[strings.ToLower(path.Ext(u.Path))] {
		return nil
	}

	segs := SplitPathSegments(u.Path)

	// a piece appended at the end: it relies on nothing already present in the path, so it applies to an empty path too.
	out := []*InjectionPoint{{
		Base:     base,
		Location: LocPath,
		Name:     PathAppendName,
	}}

	start := 0
	if len(segs) > maxPathSegments {
		start = len(segs) - maxPathSegments
	}
	for i := start; i < len(segs); i++ {
		if segs[i] == "" {
			continue // an empty segment cut out by consecutive slashes; replacing it would only change the shape of the path
		}
		out = append(out, &InjectionPoint{
			Base:     base,
			Location: LocPath,
			Name:     PathSegPrefix + strconv.Itoa(i),
			Original: segs[i],
		})
	}
	return out
}

// Label returns the readable name of the injection point as it appears in the report.
//
// A query parameter's own name already reads well, so it is used directly; a path segment's internal
// name is an index like seg2, and printing that out directly leaves nobody able to tell which stretch
// of the path it refers to.
func (p *InjectionPoint) Label() string {
	if p.Location != LocPath {
		return p.Name
	}
	if p.Name == PathAppendName {
		return "a segment appended at the end of the path"
	}
	i := strings.TrimPrefix(p.Name, PathSegPrefix)
	if p.Original != "" {
		return "path segment " + i + " (original value " + p.Original + ")"
	}
	return "path segment " + i
}

// SplitPathSegments cuts a URL path into segments.
//
// The place that generates injection points and the place that actually builds the request URL must
// share this one function: the segment index is the injection point's identity, and if the two sides
// cut differently, "segment 2" no longer points at the same stretch of the path. We stepped on this once.
//
// The trailing empty segment has to go. Cutting /a/b/ straight away gives ["a","b",""], and appending
// onto that yields /a/b//PROBE; the extra slash gets normalised by the server, so one redirect is
// taken -- and on a redirect the URL is encoded all over again, %3C becomes %253C, and the probe is ruined.
func SplitPathSegments(p string) []string {
	clean := strings.TrimPrefix(p, "/")
	if clean == "" {
		return nil
	}
	segs := strings.Split(clean, "/")
	if n := len(segs); n > 0 && segs[n-1] == "" {
		segs = segs[:n-1]
	}
	return segs
}
