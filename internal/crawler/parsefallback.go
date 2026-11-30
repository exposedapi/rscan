package crawler

import (
	"bytes"
	"strings"

	"golang.org/x/net/html"
)

// This file holds the "fallback for when the parser walks out": the page bytes clearly did come
// back, and yet not one link can be read out of them.
//
// golang.org/x/net/html's Parse errors out and gives up on the whole page as soon as there are
// more than 512 nested open elements ("html: open stack of elements exceeds 512 nodes"), and what
// Extract used to do with that error was return an empty result -- every link, form and script on
// the page silently went to zero, nothing looked wrong in the report, and it read as "nothing on
// this page".
// A forum thread list or an old CMS loop template only has to miss one </div> / </font> / </center>
// to trigger it (measured: 600 unclosed div, 700 unclosed font and 700 levels of li>ul nesting all
// do).
//
// The fallback runs only when Parse errors out; for a page that parses normally not one byte of
// behaviour changes.

const (
	// maxFallbackDepth is the nesting-depth cap of the fallback tree. An element beyond it is no
	// longer nested any deeper, it is hung on the cap level as a leaf -- not one attribute and not
	// one piece of text is lost, there is simply no more hierarchy. 400 was chosen: lower than
	// x/net/html's 512, leaving headroom, and it also gives every recursion below (walk / textOf /
	// findBase / newFormOwn) a hard stack-depth cap.
	maxFallbackDepth = 400

	// fallbackDepthReserve is the extra levels left for the elements that "must carry their
	// children": a form and its select / textarea / button, plus raw-text elements like script /
	// style / title (their text is a child node, and without it an inline script cannot be read,
	// nor can a select's options).
	// Past maxFallbackDepth they may nest at most this many levels further, so the total depth
	// still has a hard cap (400+32).
	fallbackDepthReserve = 32

	// maxFallbackNodes is the cap on the total node count of the fallback tree, there to cap
	// memory.
	// An 8 MB page (httpx's size cap) holds at worst over a million tags: measured, a 10.7 MB page
	// of 1,000,000 nested div needs 132 MB of transient memory with no cap. 300,000 nodes is enough
	// for a genuine giant list page; bytes beyond it are simply ignored (see FallbackTruncated).
	maxFallbackNodes = 300000
)

// voidElems are the elements with no end tag; they are not pushed onto the stack after their start
// tag.
var voidElems = map[string]bool{
	"area": true, "base": true, "br": true, "col": true, "embed": true, "hr": true, "img": true,
	"input": true, "keygen": true, "link": true, "meta": true, "param": true, "source": true,
	"track": true, "wbr": true,
}

// textContainerElems are the elements whose content the tokenizer hands over as raw text: the text
// follows immediately after the start tag and has to be hung underneath them.
var textContainerElems = map[string]bool{
	"script": true, "style": true, "textarea": true, "title": true, "noscript": true,
	"noframes": true, "noembed": true, "iframe": true, "xmp": true, "plaintext": true,
}

// formPartElems are forms and their "controls with content": their child nodes (controls, options,
// button text) decide what the form reads as.
var formPartElems = map[string]bool{
	"form": true, "select": true, "optgroup": true, "option": true, "textarea": true, "button": true,
}

// fallbackResult is the side information from the fallback parse.
type fallbackResult struct {
	truncated bool // the node count reached maxFallbackNodes, the bytes after that were ignored
}

// parseBounded builds a tree with a cap on both depth and node count out of the tokenizer itself.
// Used only when html.Parse errors out.
//
// Where it differs from the standard parser (all of it so as not to trip the depth cap again):
//   - it does not add html/head/body, every top-level element hangs directly under the document
//     node;
//   - it does no error recovery such as "implied end tags" (<p> closing automatically on the next
//     <p>), only <option> (otherwise an unclosed option list can nest down level by level) and
//     nested <form> (ignored outright per the spec, same as the standard parser);
//   - an orphan end tag is ignored; an end tag searches upwards for the nearest element of the same
//     name, and on finding it pops everything unclosed in between along with it;
//   - the self-closing form (<div/>) is treated as a leaf and not pushed (the standard parser treats
//     it as a start tag; here one level less nesting is the preferred mistake).
func parseBounded(body []byte) (*html.Node, fallbackResult) {
	var res fallbackResult
	z := html.NewTokenizer(bytes.NewReader(body))
	doc := &html.Node{Type: html.DocumentNode}
	stack := []*html.Node{doc}
	formAt := 0 // the position in the stack of the currently open <form>, 0 means none
	nodes := 0
	// Elements turned into leaves because they were too deep, counted per tag name: their end tags
	// have to be eaten in pairs, otherwise one surplus </div> pops some real level off the stack
	// early (possibly the very level wrapping the form).
	leaves := map[string]int{}
	// How many of each tag name are currently open in the stack. An end tag checks this first: an
	// orphan end tag whose name was never opened at all is ignored in O(1), otherwise every one of
	// them would have to scan the whole stack (up to 432 levels) end to end -- a hostile page with
	// 2,000,000 </x> can drag that out to 1.7 seconds.
	open := map[string]int{}

	push := func(n *html.Node) {
		stack = append(stack, n)
		open[n.Data]++
	}
	pop := func(to int) { // cut the stack down to to levels (keep stack[:to])
		for _, n := range stack[to:] {
			// Delete the key once the count reaches zero: on a hostile page thousands upon thousands
			// of mutually distinct tag names (<t1></t1><t2></t2> ...) are opened and closed again,
			// and without the delete the map only ever grows, all the way up to the node cap
			// (measured: 14 MB more). A key that is not there is equivalent to 0 (the open[nm] <= 0
			// test is unchanged).
			if open[n.Data]--; open[n.Data] <= 0 {
				delete(open, n.Data)
			}
		}
		stack = stack[:to]
		if formAt >= to {
			formAt = 0
		}
	}
	for {
		tt := z.Next()
		cur := stack[len(stack)-1]
		if tt == html.ErrorToken {
			return doc, res
		}
		if nodes >= maxFallbackNodes {
			res.truncated = true
			return doc, res
		}
		switch tt {
		case html.TextToken:
			t := z.Text()
			if len(bytes.TrimSpace(t)) == 0 {
				continue // pure whitespace is not kept: it saves node slots and the extraction logic never looks at it
			}
			cur.AppendChild(&html.Node{Type: html.TextNode, Data: string(t)})
			nodes++
		case html.CommentToken:
			cur.AppendChild(&html.Node{Type: html.CommentNode, Data: string(z.Text())})
			nodes++
		case html.StartTagToken, html.SelfClosingTagToken:
			t := z.Token()
			if t.Data == "form" && formAt != 0 {
				continue // nested <form>: ignored per the spec
			}
			if t.Data == "option" || t.Data == "optgroup" {
				// An option's end tag may be omitted: a new option appearing means the previous one
				// has already ended
				if top := stack[len(stack)-1]; top.Data == "option" && len(stack) > 1 {
					pop(len(stack) - 1)
					cur = stack[len(stack)-1]
				}
			}
			n := &html.Node{Type: html.ElementNode, Data: t.Data, DataAtom: t.DataAtom, Attr: t.Attr}
			cur.AppendChild(n)
			nodes++
			if voidElems[t.Data] {
				continue
			}
			if tt == html.SelfClosingTagToken && !textContainerElems[t.Data] {
				continue
			}
			// Even when a raw-text element is written self-closing, the tokenizer will still hand
			// over its content as raw text next, so it is pushed all the same.
			depth := len(stack)
			if depth < maxFallbackDepth ||
				(depth < maxFallbackDepth+fallbackDepthReserve && (textContainerElems[t.Data] || formPartElems[t.Data])) {
				push(n)
				if t.Data == "form" {
					formAt = len(stack) - 1
				}
			} else {
				leaves[t.Data]++
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			nm := strings.ToLower(string(name))
			if leaves[nm] > 0 {
				leaves[nm]--
				if leaves[nm] == 0 {
					delete(leaves, nm) // no key left behind: a hostile page pads this table out with hundreds of thousands of distinct tag names
				}
				continue
			}
			if open[nm] <= 0 {
				continue
			}
			for i := len(stack) - 1; i >= 1; i-- {
				if stack[i].Data == nm {
					pop(i)
					break
				}
			}
		}
	}
}

// parseDoc parses one page: the standard parser comes first, and only when it errors out (nesting
// beyond 512 levels) does it fall back to parseBounded.
// fallback says the fallback was taken; truncated says the fallback tree hit the node cap and the
// bytes after that were ignored.
func parseDoc(body []byte) (doc *html.Node, fallback, truncated bool) {
	doc, err := html.Parse(bytes.NewReader(body))
	if err == nil {
		return doc, false, false
	}
	doc, res := parseBounded(body)
	return doc, true, res.truncated
}
