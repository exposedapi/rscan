// Package detect is responsible for locating reflections and identifying contexts.
//
// Design points: deciding whether a reflection point can be exploited hinges not on "does my
// string appear in the response", but on "which syntactic position of the HTML did that string
// land in, and which special characters survived verbatim".
// Those two things determine what escape sequence is needed, and also determine whether this
// record is a real vulnerability or noise.
package detect

import (
	"strings"

	"github.com/r1s1226/rscan/internal/model"
)

// htmlState is the main state of the HTML lexical scan.
type htmlState int

const (
	stText htmlState = iota
	stTagOpen
	stTagName
	stEndTagName
	stBeforeAttrName
	stAttrName
	stAfterAttrName
	stBeforeAttrValue
	stAttrDouble
	stAttrSingle
	stAttrUnquoted
	stComment
	stRawText // the content area of script / style / textarea / title
)

// jsState is the sub-state inside <script>.
type jsState int

const (
	jsNormal jsState = iota
	jsSingleStr
	jsDoubleStr
	jsTemplate
	jsLineComment
	jsBlockComment
	// jsRegex is a regex literal, jsRegexClass is the [...] character class inside it.
	//
	// They must be recognised separately: quotes and slashes inside a regex are ordinary
	// characters, and taking them for string delimiters or the start of a comment makes the
	// state of the whole rest of the script wrong. The character class needs one more layer,
	// because the slash inside [/] does not end the regex.
	jsRegex
	jsRegexClass
)

// regexPrevOK decides whether a / appearing after this character starts a regex rather than
// being a division sign.
//
// JS is notoriously hard to tokenise on this point: the same slash can be either division or
// the start of a regex, and it can only be told from the previous meaningful token. Division
// cannot possibly follow these characters -- the left-hand side of a division always has to be
// a value, and none of them ends a value.
var regexPrevOK = [256]bool{
	'(': true, ',': true, '=': true, ':': true, '[': true, '!': true,
	'&': true, '|': true, '?': true, '{': true, '}': true, ';': true,
	'+': true, '-': true, '~': true, '^': true, '%': true, '<': true,
	'>': true, '*': true,
}

// regexPrevWords are the keywords that likewise let a / start a regex.
// Miss them and a form like return /re/ is taken for division.
var regexPrevWords = map[string]bool{
	"return": true, "typeof": true, "instanceof": true, "in": true,
	"of": true, "new": true, "delete": true, "void": true, "do": true,
	"else": true, "case": true, "yield": true, "await": true,
}

// isIdentChar decides whether this is a character that can occur in an identifier.
func isIdentChar(c byte) bool {
	return isAlpha(c) || (c >= '0' && c <= '9') || c == '_' || c == '$'
}

// regexAllowed decides whether the / at the current position should be handled as a regex
// literal.
func (s *scanner) regexAllowed() bool {
	if s.jsLast == 0 {
		return true // the start of the script
	}
	if regexPrevOK[s.jsLast] {
		return true
	}
	if isIdentChar(s.jsLast) {
		return regexPrevWords[s.jsWordTail()]
	}
	return false
}

// rawTextTags are the tags whose content is not parsed as ordinary HTML.
// A reflection landing inside these tags has to close the tag first before execution is even
// on the table.
var rawTextTags = map[string]bool{
	"script":    true,
	"style":     true,
	"textarea":  true,
	"title":     true,
	"xmp":       true,
	"iframe":    true,
	"noscript":  true,
	"plaintext": true,
}

// urlAttrExec are the element+attribute combinations where "stuffing javascript: in really does
// execute".
//
// Looking at the attribute name alone is not enough -- this entry was bought with a false
// positive.
//
// The original test only asked "is this attribute name one that holds a URL", so img[src] got
// counted in too, and a High finding of "the javascript: pseudo-protocol can be used" was
// reported. In practice the thumb parameter on api-se2.editor.example.com lands exactly inside
// <img src="...">, where javascript: does not execute in any modern browser. The url parameter
// on the same endpoint lands inside <a href>, and that one is real -- the two have different
// attribute names and different elements, and looking at the attribute name alone cannot tell
// them apart.
//
// The list was established by testing (with real pages served over http, not srcdoc):
//
//	executes:        a[href] on click, form[action] on submit, iframe[src] on load
//	does not execute: img[src], object[data], embed[src], input[type=image][src],
//	                 video[poster], link[href], script[src], body[background], a[ping]
//
// area[href] is of a piece with a[href], and the formaction of button/input is of a piece with
// form[action], so they are pushed in by the same kind. srcdoc is not on the list: what it
// holds is HTML, not a URL, which is a different (and equally real) injection path and should
// not be mixed into the pseudo-protocol category.
//
// Anything not on the list is demoted to an ordinary attribute context -- the only way out
// there is escaping the quote, and the quote is entity-encoded on this endpoint, so after the
// demotion nothing is reported again.
var urlAttrExec = map[string]bool{
	"a|href":            true,
	"area|href":         true,
	"form|action":       true,
	"button|formaction": true,
	"input|formaction":  true,
	"iframe|src":        true,
	"a|xlink:href":      true, // <a xlink:href> inside SVG
	"svg:a|xlink:href":  true,
}

// urlAttrs are the attributes whose value is treated as a URL.
//
// It only answers "is this value used as a URL", not "can a pseudo-protocol execute" --
// the latter depends on the element, see urlAttrExec.
var urlAttrs = map[string]bool{
	"href":       true,
	"src":        true,
	"action":     true,
	"formaction": true,
	"data":       true,
	"poster":     true,
	"xlink:href": true,
	"srcdoc":     true,
	"background": true,
	"ping":       true,
}

// jsScriptTypes are the type values the browser will execute as script.
//
// Taken from the HTML standard's list of JavaScript MIME types. An empty value is equivalent to
// text/javascript, module is a module script, and both execute; anything outside the list is a
// data block and does not execute.
var jsScriptTypes = map[string]bool{
	"":                         true,
	"module":                   true,
	"text/javascript":          true,
	"application/javascript":   true,
	"application/ecmascript":   true,
	"application/x-ecmascript": true,
	"application/x-javascript": true,
	"text/ecmascript":          true,
	"text/javascript1.0":       true,
	"text/javascript1.1":       true,
	"text/javascript1.2":       true,
	"text/javascript1.3":       true,
	"text/javascript1.4":       true,
	"text/javascript1.5":       true,
	"text/jscript":             true,
	"text/livescript":          true,
	"text/x-ecmascript":        true,
	"text/x-javascript":        true,
}

// isJSScriptType decides whether the type value of a script tag will be executed as script.
func isJSScriptType(t string) bool {
	// Only the main part of the MIME is compared: text/javascript; charset=utf-8 is script all
	// the same.
	if k := strings.IndexByte(t, ';'); k >= 0 {
		t = t[:k]
	}
	return jsScriptTypes[strings.TrimSpace(t)]
}

// scanner holds the complete context of the character-by-character scan.
type scanner struct {
	state    htmlState
	js       jsState
	tagName  string // the tag name currently being parsed
	attrName string // the attribute name currently being parsed
	rawTag   string // the name of the raw text tag we are currently inside
	// scriptType is the value of the type attribute on the <script> tag being parsed, already
	// lowercased.
	// scriptTypeSet records whether type has already appeared on this tag -- the empty string
	// is itself a legal value, and the two cannot be told apart.
	scriptType    string
	scriptTypeSet bool
	// When scriptData is true, what the current script block holds is not JavaScript and the
	// browser will not execute it.
	// The JS sub-state machine is then shut down entirely -- reading JSON by the rules of JS
	// only yields fake comments and fake strings.
	scriptData bool
	// isEndTag marks that what is being parsed is a closing tag. Without it, </script> would be
	// mistaken for entering the script area again.
	isEndTag bool
	// inRealComment tells <!-- --> apart from <!DOCTYPE>, whose end conditions differ.
	inRealComment bool
	// construction buffers for temporary storage
	tagBuf  strings.Builder
	attrBuf strings.Builder
	// the start offset of the attribute value, used to decide whether the reflection starts at
	// the beginning of the value
	attrValStart int

	// jsLast is the most recent non-whitespace character in the script, jsWord is the tail of
	// the most recent identifier.
	// Together they are used to decide whether a slash is a division sign or the start of a
	// regex.
	jsLast  byte
	jsWord  [12]byte
	jsWordN int
}

// jsWordTail returns the tail of the most recently recorded identifier.
//
// Only the last twelve characters are kept: the longest keyword that needs to be recognised is
// instanceof, ten characters, while identifiers in a minified script can be arbitrarily long
// and storing them all would be pointless.
func (s *scanner) jsWordTail() string {
	return string(s.jsWord[:s.jsWordN])
}

// noteJSChar records this character, for the later decision about a slash.
func (s *scanner) noteJSChar(c byte) {
	if isSpace(c) {
		return // whitespace does not change "what the previous token was"
	}
	s.jsLast = c
	if !isIdentChar(c) {
		s.jsWordN = 0
		return
	}
	if s.jsWordN == len(s.jsWord) {
		copy(s.jsWord[:], s.jsWord[1:])
		s.jsWordN--
	}
	s.jsWord[s.jsWordN] = c
	s.jsWordN++
}

// contextAt returns the context type the scanner is currently in.
// contextAt returns the context type the scanner is currently in.
//
// offset is the offset of the reflection site in the response body, used to decide whether it
// sits exactly at the beginning of an attribute value.
// That point is decisive for URL attributes: the javascript: pseudo-protocol only takes effect
// when it occupies the whole URL, and landing in the middle of a path is just a piece of
// ordinary text.
func (s *scanner) contextAt(offset int) model.Context {
	switch s.state {
	case stComment:
		return model.CtxHTMLComment
	case stRawText:
		switch s.rawTag {
		case "script":
			if s.scriptData {
				return model.CtxScriptData
			}
			switch s.js {
			case jsSingleStr, jsDoubleStr:
				return model.CtxScriptString
			case jsTemplate:
				return model.CtxScriptTmpl
			case jsLineComment, jsBlockComment:
				return model.CtxScriptComment
			case jsRegex, jsRegexClass:
				return model.CtxScriptRegex
			default:
				return model.CtxScriptBlock
			}
		case "style":
			return model.CtxStyleBlock
		default:
			// textarea / title / xmp / iframe / noscript
			return model.CtxRCDATA
		}
	case stTagName, stEndTagName, stTagOpen:
		// < or </ has just been consumed, so what follows immediately is the tag name
		return model.CtxTagName
	case stAttrName, stAfterAttrName, stBeforeAttrName:
		return model.CtxAttrName
	case stAttrDouble, stAttrSingle, stAttrUnquoted, stBeforeAttrValue:
		// stBeforeAttrValue means = has just been consumed, and if no quote follows immediately
		// the value starts here
		low := strings.ToLower(s.attrName)
		if strings.HasPrefix(low, "on") && len(low) > 2 {
			// onclick / onerror and the like: the attribute value is itself JS code, and
			// executes without any escaping
			return model.CtxEventHandler
		}
		// stBeforeAttrValue means the equals sign has just been consumed and the value starts
		// at the current position -- an unquoted attribute takes this path, and attrValStart
		// has not been updated yet at that moment.
		atValueStart := offset == s.attrValStart || s.state == stBeforeAttrValue
		if urlAttrs[low] && atValueStart && urlAttrExec[strings.ToLower(s.tagName)+"|"+low] {
			// Neither of the two conditions can be missing.
			//
			// First, the reflected value has to start at the first character of the attribute
			// value before the javascript: pseudo-protocol is even on the table.
			//
			// A real case: href="/assets/doc/merkblatt_<reflection point>.pdf".
			// This is the href attribute just the same, but injecting javascript:alert(1) only
			// yields "/assets/doc/merkblatt_javascript:alert(1).pdf" -- a broken relative path
			// that will not execute anything. Without this test a whole crop of URL-attribute
			// vulnerabilities that do not go through would be reported.
			//
			// When it lands in the middle of the value it is handled as an ordinary attribute:
			// the only way out is escaping out through the quote.
			//
			// Second, the element+attribute has to really be able to execute a pseudo-protocol.
			// In practice <img src="javascript:..."> does not execute in any modern browser,
			// while <a href="javascript:..."> executes on a single click.
			// Looking at the attribute name alone would report the former as High too -- see
			// urlAttrExec for the details.
			return model.CtxURLAttr
		}
		switch s.state {
		case stAttrDouble:
			return model.CtxAttrDouble
		case stAttrSingle:
			return model.CtxAttrSingle
		default:
			return model.CtxAttrUnquoted
		}
	case stText:
		return model.CtxHTMLText
	}
	return model.CtxUnknown
}

func isAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f'
}

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 32
	}
	return c
}

// hasFoldPrefix does a case-insensitive prefix match, avoiding allocating a new string for it.
func hasFoldPrefix(s string, i int, prefix string) bool {
	if i+len(prefix) > len(s) {
		return false
	}
	for k := 0; k < len(prefix); k++ {
		if lower(s[i+k]) != prefix[k] {
			return false
		}
	}
	return true
}

// noteAttrValue records the value of <script type=...> when an attribute value ends.
//
// Attribute values are not normally retained -- the state machine only cares where the
// reflection site is, not what the value is. The type of script is the exception:
// it decides whether the content in the block is read as JavaScript or as data, and it has to
// be in hand before the content area is entered.
func (s *scanner) noteAttrValue(body string, end int) {
	if s.isEndTag || s.tagName != "script" || s.attrName != "type" {
		return
	}
	// For a duplicated attribute the first one wins, consistent with the browser (HTML's
	// lexical analysis simply throws the later one away).
	// Take the last one and <script type="application/json" type="text/javascript">
	// would be judged an executable script, which loops right back to the class of false
	// positive being fixed this time.
	if s.scriptTypeSet {
		return
	}
	if s.attrValStart < 0 || s.attrValStart > end || end > len(body) {
		return
	}
	s.scriptType = strings.ToLower(strings.TrimSpace(body[s.attrValStart:end]))
	s.scriptTypeSet = true
}

// step advances the lexical state by one byte and returns the number of bytes consumed this
// time (usually 1).
func (s *scanner) step(body string, i int) int {
	c := body[i]

	switch s.state {
	case stText:
		if c == '<' {
			if hasFoldPrefix(body, i, "<!--") {
				s.state = stComment
				s.inRealComment = true
				return 4
			}
			s.state = stTagOpen
		}

	case stTagOpen:
		switch {
		case c == '/':
			s.state = stEndTagName
			s.isEndTag = true
			s.tagBuf.Reset()
		case isAlpha(c):
			s.state = stTagName
			s.isEndTag = false
			s.tagBuf.Reset()
			s.tagBuf.WriteByte(lower(c))
			// A new tag starts, so the type of the previous script must not be carried over:
			// without clearing it, the second block in
			// <script type=application/json>...</script><script>
			// would be taken for a data block, and the real bare-JS reflection would be missed.
			s.scriptType, s.scriptTypeSet = "", false
		case c == '!':
			// <!DOCTYPE and the like, consume up to >
			s.state = stComment
			s.inRealComment = false
		default:
			s.state = stText
		}

	case stTagName, stEndTagName:
		switch {
		case isSpace(c):
			s.tagName = s.tagBuf.String()
			s.state = stBeforeAttrName
		case c == '>':
			s.tagName = s.tagBuf.String()
			s.closeTag()
		case c == '/':
			s.tagName = s.tagBuf.String()
			s.state = stBeforeAttrName
		default:
			s.tagBuf.WriteByte(lower(c))
		}

	case stBeforeAttrName:
		switch {
		case isSpace(c) || c == '/':
			// stay put
		case c == '>':
			s.closeTag()
		default:
			s.state = stAttrName
			s.attrBuf.Reset()
			s.attrBuf.WriteByte(lower(c))
		}

	case stAttrName:
		switch {
		case isSpace(c):
			s.attrName = s.attrBuf.String()
			s.state = stAfterAttrName
		case c == '=':
			s.attrName = s.attrBuf.String()
			s.state = stBeforeAttrValue
		case c == '>':
			s.attrName = s.attrBuf.String()
			s.closeTag()
		default:
			s.attrBuf.WriteByte(lower(c))
		}

	case stAfterAttrName:
		switch {
		case isSpace(c):
			// stay put
		case c == '=':
			s.state = stBeforeAttrValue
		case c == '>':
			s.closeTag()
		default:
			s.state = stAttrName
			s.attrBuf.Reset()
			s.attrBuf.WriteByte(lower(c))
		}

	case stBeforeAttrValue:
		switch {
		case isSpace(c):
			// stay put
		case c == '"':
			s.state = stAttrDouble
			s.attrValStart = i + 1
		case c == '\'':
			s.state = stAttrSingle
			s.attrValStart = i + 1
		case c == '>':
			s.closeTag()
		default:
			s.state = stAttrUnquoted
			s.attrValStart = i
		}

	case stAttrDouble:
		if c == '"' {
			s.noteAttrValue(body, i)
			s.state = stBeforeAttrName
		}

	case stAttrSingle:
		if c == '\'' {
			s.noteAttrValue(body, i)
			s.state = stBeforeAttrName
		}

	case stAttrUnquoted:
		switch {
		case isSpace(c):
			s.noteAttrValue(body, i)
			s.state = stBeforeAttrName
		case c == '>':
			s.noteAttrValue(body, i)
			s.closeTag()
		}

	case stComment:
		if s.inRealComment {
			// a real comment can only be closed by -->
			if c == '-' && hasFoldPrefix(body, i, "-->") {
				s.state = stText
				s.inRealComment = false
				return 3
			}
		} else if c == '>' {
			// <!DOCTYPE ...> and that class end on a single >
			s.state = stText
		}

	case stRawText:
		return s.stepRawText(body, i)
	}
	return 1
}

// closeTag handles the state transition after >: an ordinary tag goes back to text, a raw text
// tag enters the content area.
func (s *scanner) closeTag() {
	s.attrName = ""
	defer func() { s.isEndTag = false }()
	if !s.isEndTag && rawTextTags[s.tagName] {
		s.state = stRawText
		s.rawTag = s.tagName
		s.js = jsNormal
		s.scriptData = s.tagName == "script" && !isJSScriptType(s.scriptType)
	} else {
		s.state = stText
	}
}

// stepRawText handles the raw content area of script/style/textarea and the like.
func (s *scanner) stepRawText(body string, i int) int {
	c := body[i]

	// The closing tag has the highest priority: even in the middle of a JS string, </script>
	// still ends the script block.
	// That is exactly why var a = "</script><img src=x onerror=alert(1)>" goes through, and a
	// backend that only does JS string escaping without filtering </script comes to grief here.
	if c == '<' && i+1 < len(body) && body[i+1] == '/' && hasFoldPrefix(body, i+2, s.rawTag) {
		n := i + 2 + len(s.rawTag)
		if n >= len(body) || isSpace(body[n]) || body[n] == '>' || body[n] == '/' {
			consumed := 2 + len(s.rawTag)
			s.isEndTag = true
			s.tagName = s.rawTag
			s.rawTag = ""
			s.js = jsNormal
			s.scriptData = false
			s.state = stBeforeAttrName
			return consumed
		}
	}

	// The content in a data block is not JavaScript, and the JS state machine must not take a
	// single step:
	// // in JSON is not a comment, and the parity of the quotes proves nothing either.
	if s.rawTag != "script" || s.scriptData {
		return 1
	}

	switch s.js {
	case jsNormal:
		switch {
		case c == '/' && i+1 < len(body) && body[i+1] == '/':
			s.js = jsLineComment
			return 2
		case c == '/' && i+1 < len(body) && body[i+1] == '*':
			s.js = jsBlockComment
			return 2
		case c == '/' && s.regexAllowed():
			// A regex literal. The cost of not recognising it is very concrete: in practice the
			// minified script on open.weixin.example.com contains a regex like
			// /['"<>`]|script:/gi, with all three kinds of quote in it --
			// take them for string delimiters and the quote parity of the whole script is
			// inverted, after which the // inside "https://..." is taken for a line comment, so
			// a reflection landing inside a JS string is judged script_comment and a High that
			// does not go through is reported.
			s.js = jsRegex
			s.noteJSChar(c)
			return 1
		case c == '\'':
			s.js = jsSingleStr
		case c == '"':
			s.js = jsDoubleStr
		case c == '`':
			s.js = jsTemplate
		}
		s.noteJSChar(c)
	case jsSingleStr:
		switch c {
		case 0x5c: // backslash, escapes the next character
			return 2 // skip the escaped next character
		case '\'':
			s.js = jsNormal
		case '\n':
			s.js = jsNormal // an unclosed string meeting a newline, handled as parser recovery
		}
	case jsDoubleStr:
		switch c {
		case 0x5c: // backslash, escapes the next character
			return 2
		case '"':
			s.js = jsNormal
		case '\n':
			s.js = jsNormal
		}
	case jsTemplate:
		switch c {
		case 0x5c: // backslash, escapes the next character
			return 2
		case '`':
			s.js = jsNormal
		}
	case jsRegex:
		switch c {
		case 0x5c: // a backslash escapes the next character, the slash in /\//g does not end the regex
			return 2
		case '[':
			s.js = jsRegexClass
		case '/':
			s.js = jsNormal
			// What follows immediately after the regex ends are flags like g/i/m, which are part
			// of the value, so a later slash should be handled as a division sign.
			s.jsLast = 'x'
			s.jsWordN = 0
		case '\n':
			// A regex cannot span lines. Getting here means the earlier judgement was wrong, so
			// recover on the spot and do not drag the mistake along.
			s.js = jsNormal
		}
	case jsRegexClass:
		switch c {
		case 0x5c:
			return 2
		case ']':
			s.js = jsRegex
		case '\n':
			s.js = jsNormal
		}
	case jsLineComment:
		if c == '\n' {
			s.js = jsNormal
		}
	case jsBlockComment:
		if c == '*' && i+1 < len(body) && body[i+1] == '/' {
			s.js = jsNormal
			return 2
		}
	}
	return 1
}

// ctxSnap is a lightweight snapshot of the state machine at one byte position.
type ctxSnap struct {
	state        htmlState
	js           jsState
	tagName      string
	attrName     string
	rawTag       string
	attrValStart int
	scriptData   bool
}

// quote returns the quote type of the current attribute value. CtxURLAttr and CtxEventHandler
// lose the quote information, and an escape sequence has to know which quote to close with, so
// this item is kept separately.
func (c ctxSnap) quote() byte {
	// A string inside script likewise needs to know which quote to close with.
	// The context type groups single-quoted and double-quoted strings alike as CtxScriptString,
	// so the quote information can only be filled in from here.
	if c.state == stRawText && c.rawTag == "script" && !c.scriptData {
		switch c.js {
		case jsSingleStr:
			return 0x27
		case jsDoubleStr:
			return 0x22
		case jsTemplate:
			return 0x60
		}
	}
	switch c.state {
	case stAttrDouble:
		return 0x22 // double quote
	case stAttrSingle:
		return 0x27 // single quote
	}
	return 0
}

func (s *scanner) snap() ctxSnap {
	return ctxSnap{
		state: s.state, js: s.js, tagName: s.tagName,
		attrName: s.attrName, rawTag: s.rawTag, attrValStart: s.attrValStart,
		scriptData: s.scriptData,
	}
}

func (c ctxSnap) kind(offset int) model.Context {
	s := &scanner{
		state: c.state, js: c.js, tagName: c.tagName,
		attrName: c.attrName, rawTag: c.rawTag, attrValStart: c.attrValStart,
		scriptData: c.scriptData,
	}
	return s.contextAt(offset)
}

// atValueStart decides whether the given offset is exactly the first character of the attribute
// value.
func (c ctxSnap) atValueStart(offset int) bool {
	switch c.state {
	case stAttrDouble, stAttrSingle, stAttrUnquoted, stBeforeAttrValue:
		return offset == c.attrValStart
	}
	return false
}

const snippetRadius = 70

// snippet cuts out the original text around the reflection site, for evidence in the report.
func snippet(body string, off int) string {
	lo := off - snippetRadius
	if lo < 0 {
		lo = 0
	}
	hi := off + snippetRadius
	if hi > len(body) {
		hi = len(body)
	}
	s := body[lo:hi]
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\t", " ")
	return strings.TrimSpace(s)
}

// Analyze walks the response body once and gives the syntactic context at each specified offset.
// offsets need not be sorted beforehand.
func Analyze(body string, offsets []int) []model.Reflection {
	if len(offsets) == 0 {
		return nil
	}
	sorted := append([]int(nil), offsets...)
	sortInts(sorted)

	out := make([]model.Reflection, 0, len(sorted))
	s := &scanner{state: stText}
	next := 0

	for i := 0; i < len(body) && next < len(sorted); {
		before := s.snap()
		n := s.step(body, i)
		if n < 1 {
			n = 1
		}
		for next < len(sorted) && sorted[next] < i+n {
			if sorted[next] >= i {
				out = append(out, model.Reflection{
					Context:  before.kind(sorted[next]),
					Offset:   sorted[next],
					TagName:  before.tagName,
					AttrName: before.attrName,
					Quote:    before.quote(),
					Snippet:  snippet(body, sorted[next]),
				})
			}
			next++
		}
		i += n
	}
	return out
}

func sortInts(a []int) {
	for i := 1; i < len(a); i++ {
		for j := i; j > 0 && a[j] < a[j-1]; j-- {
			a[j], a[j-1] = a[j-1], a[j]
		}
	}
}

// FindAll returns the byte offsets of every occurrence of needle in body.
func FindAll(body, needle string) []int {
	if needle == "" {
		return nil
	}
	var out []int
	for i := 0; ; {
		k := strings.Index(body[i:], needle)
		if k < 0 {
			break
		}
		out = append(out, i+k)
		i += k + len(needle)
	}
	return out
}
