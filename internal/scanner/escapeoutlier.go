package scanner

import (
	"sort"
	"strings"

	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/model"
)

// criticalChars returns the characters in a given context that "decide whether it can be broken through".
//
// Every context has a different way out, so measuring all contexts with one and the same set of
// characters both misses things and is noisy: in HTML text nothing at all can be done without a left
// angle bracket, while inside a JS string angle brackets are not needed at all --
// closing the quote the value sits in is enough.
func criticalChars(ctx model.Context, quote byte) []byte {
	switch ctx {
	case model.CtxHTMLText, model.CtxRCDATA, model.CtxHTMLComment, model.CtxScriptData:
		return []byte{'<'}
	case model.CtxAttrDouble:
		return []byte{0x22}
	case model.CtxAttrSingle:
		return []byte{0x27}
	case model.CtxAttrUnquoted:
		// in an unquoted attribute a space is enough to start another attribute, and an angle bracket closes the tag outright
		return []byte{' ', '>'}
	case model.CtxScriptString:
		// closing the quote the value sits in is the main route; a backslash can break the application's own escaping, which counts as a way out just the same
		if quote != 0 {
			return []byte{quote, 0x5c}
		}
		return []byte{0x22, 0x27, 0x5c}
	case model.CtxURLAttr:
		// a pseudo-protocol needs a colon
		return []byte{':'}
	case model.CtxScriptBlock, model.CtxEventHandler:
		// already inside code, so parentheses are all it takes to make a call
		return []byte{'(', ')'}
	case model.CtxScriptRegex:
		// inside a regex the only way out is to close it with a slash
		return []byte{'/'}
	}
	return nil
}

// escapeSignature compresses the way one reflection is escaped into a comparable signature.
//
// When one framework escapes the whole site uniformly, the signature repeats heavily. Only the rare ones are worth a human's time.
func escapeSignature(sv *detect.Survival) string {
	var b strings.Builder
	for _, c := range detect.SpecialChars() {
		if raw, ok := sv.Raw[c]; ok {
			b.WriteByte(c)
			b.WriteByte('>')
			b.WriteString(raw)
			b.WriteByte('|')
		}
	}
	return b.String()
}

// EscapeOutlier is a reflection that "did not go through, but the critical characters survived".
type EscapeOutlier struct {
	Point *model.InjectionPoint
	Info  *reconInfo
	// Survived holds the ones that survived among that context's critical characters.
	Survived string
	// SameShape is how many reflections site-wide share the same escape signature.
	//
	// The smaller this number, the more it is worth looking at: a signature produced by uniform
	// framework escaping repeats hundreds of times, while the kind that shows up only once or twice
	// usually means some piece of code took a different path.
	SameShape int
}

// EscapeOutliers finds the reflections whose escaping is unusual and worth one human glance.
//
// What it solves is this dilemma: one real scan can turn up hundreds of points that are "reflected
// but do not go through", reporting them all is noise, and reporting none of them buries the one
// endpoint that slipped through the net along with everything else.
//
// The criterion is "any one of that context's critical characters survived". On a site that escapes
// uniformly through its framework not a single point satisfies it (measured on toom.de: all 126
// reflections were percent-encoded, not one of them would be reported), while as soon as one piece
// of code misses a quote it jumps out on its own.
func (s *Scanner) EscapeOutliers() []EscapeOutlier {
	s.mu.Lock()
	snapshot := make(map[string]*reconInfo, len(s.recon))
	for k, v := range s.recon {
		snapshot[k] = v
	}
	points := make(map[string]*model.InjectionPoint, len(s.reconPoints))
	for k, v := range s.reconPoints {
		points[k] = v
	}
	s.mu.Unlock()

	// first count how many times each escape signature occurs, to measure "how rare it is".
	shape := map[string]int{}
	for _, info := range snapshot {
		if info == nil || info.sv == nil || info.feasible {
			continue
		}
		shape[escapeSignature(info.sv)]++
	}

	var out []EscapeOutlier
	for id, info := range snapshot {
		if info == nil || info.sv == nil || info.feasible {
			continue
		}
		sv := info.sv
		var lived []byte
		for _, c := range criticalChars(sv.Context, sv.Quote) {
			if sv.Kept[c] {
				lived = append(lived, c)
			}
		}
		if len(lived) == 0 {
			continue // not one critical character survived, this is protection done right
		}
		p := points[id]
		if p == nil {
			continue
		}
		out = append(out, EscapeOutlier{
			Point: p, Info: info,
			Survived:  string(lived),
			SameShape: shape[escapeSignature(sv)],
		})
	}

	// the rarer it is, and the more critical characters survived, the further forward it belongs.
	sort.Slice(out, func(i, j int) bool {
		if out[i].SameShape != out[j].SameShape {
			return out[i].SameShape < out[j].SameShape
		}
		if len(out[i].Survived) != len(out[j].Survived) {
			return len(out[i].Survived) > len(out[j].Survived)
		}
		return out[i].Point.ID() < out[j].Point.ID()
	})
	return out
}
