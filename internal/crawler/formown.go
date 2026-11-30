package crawler

import (
	"bytes"
	"strings"

	"golang.org/x/net/html"
)

// This file covers "which form a form control belongs to": which controls belong to which form.
//
// parseForm used to walk downwards into the descendants only. But in the HTML spec a control's owner is
// not just of the "ancestor" kind:
//
//	1. form=ID -- the control is written anywhere and points at the form's id with its form attribute (a submit button, or an input box on a toolbar, is often written this way);
//	2. the parser's form element pointer -- in a Dreamweaver-era table layout such as <table><form><tr><td><input>, the parser puts the <form> outside the table and pops it straight off again, the controls land inside the cells and are not descendants of the form, yet the browser counts them as part of this form all the same.
//
// The consequence is that such a form parses out not a single field (a POST form with no field cannot
// register even one injection point), or that only the fields of the first cell are left.
// Old pages on a corporate intranet happen to be where this way of writing is most concentrated.
// Everything here only "tops up": not one field that was already there is removed, and the number of
// fields topped up has a cap of its own.

const (
	// maxFormsPerPage is how many of the leading forms on a page the ownership top-up serves at most.
	// Forms beyond it are parsed as usual, only no fields are topped up any more.
	// Dozens of forms on one page already means template repetition such as a product list or a toolbar,
	// and the gain from the top-up lies in the first few forms.
	maxFormsPerPage = 60

	// formIndexCap is how many forms the id index registers at most; beyond it (hundreds of forms on one
	// page) the pointer top-up is no longer done -- the risk of the form indices failing to line up grows
	// with the count, and such a page is not an old-style table layout in the first place.
	formIndexCap = 256

	// maxFieldsPerForm is how many fields the topped-up fields may fill one form up to at most. It limits
	// only the "top up" part; not one of the form's own descendant fields is cut.
	maxFieldsPerForm = 64

	// maxOwnPassBytes is the largest page the lexical scan of the pointer top-up pass will handle. Beyond
	// it nothing is scanned (rather than scanning only the first half -- truncation would make the form
	// indices fail to line up, and failing to line up already means "no top up"); however large the page,
	// all that is lost is this one top-up.
	maxOwnPassBytes = 2 << 20

	// maxFormAttrControls is how many controls carrying form= are recorded for the whole page at most,
	// purely to cap memory.
	maxFormAttrControls = 512

	// maxPointerControls / maxPointerPerForm are how many controls the pointer scan keeps at most (whole
	// page / a single form).
	// During the scan a form's own descendant controls are passed over as well; they top up nothing new
	// but they do take up slots, so the per-form cap is given a little more room.
	maxPointerControls = 1024
	maxPointerPerForm  = 256

	// maxPointerText is how many bytes of text the pointer scan keeps at most for a single button /
	// textarea / option.
	maxPointerText = 1024
)

// formOwn is the form-ownership index for one document. It is built only when the first <form> on the
// page appears (see Extract), so a page without a form costs nothing at all.
type formOwn struct {
	body    []byte
	nForms  int                         // total number of <form> elements in the document
	forms   []*html.Node                // the first formIndexCap of them, in document order
	ord     map[*html.Node]int          // form node -> index
	byID    map[string]*html.Node       // id -> form (for a duplicate id the first one is taken, as the browser does)
	attach  map[*html.Node][]*html.Node // form -> the controls written outside it that point at it with form=ID
	moved   map[*html.Node]*html.Node   // controls really moved away -> the form they were moved to (only those really registered into attach; see foreign)
	fps     []string                    // the identity fingerprint (formFingerprint) of each form in DOM document order, compared one by one against the lexical scan's side
	orphans bool                        // whether there is a named control that is "in no form and writes no form= either"

	ptrDone bool
	ptr     map[int][]*html.Node // form index -> the controls the parser pointer assigns to it
}

// How many of a form's leading attributes the fingerprint looks at at most, and how many bytes of each
// value: purely to cap memory (both sides use the same rule, so truncation cannot cause a wrong verdict).
const (
	fingerprintMaxAttrs = 16
	fingerprintValCap   = 128
)

// formFingerprint takes a <form>'s identity: its attributes (names and values, in the order they appear).
//
// The lexical scan numbers the forms by "the k-th accepted <form> tag" and the DOM numbers them in
// document order, and by default the two line up.
// But with a <form> inside a table plus markup such as <ul><form> that gets foster-parented out, the
// parser moves the later form in front of the table: the form counts are still equal while the indices
// swap -- each form would get the other's controls, a benign form would inherit _method=delete and be
// dropped, and the delete form would instead inherit the benign Search button and be let through. Equal
// counts cannot stop that, so the attributes are compared index by index, and if one pair fails to line
// up not a single control is topped up.
// The attributes on both sides come from the same markup through the same parser, so under normal
// conditions they are identical word for word.
func formFingerprint(attrs []html.Attribute) string {
	var b strings.Builder
	for i, a := range attrs {
		if i >= fingerprintMaxAttrs {
			break
		}
		v := a.Val
		if len(v) > fingerprintValCap {
			v = v[:fingerprintValCap]
		}
		b.WriteString(a.Key)
		b.WriteByte(0)
		b.WriteString(v)
		b.WriteByte(1)
	}
	return b.String()
}

// isControlTag decides whether a tag is a control tag that gets submitted.
func isControlTag(tag string) bool {
	switch tag {
	case "input", "select", "textarea", "button":
		return true
	}
	return false
}

// formAttr reads a control's form= attribute (whitespace trimmed) and returns an empty string when it is
// absent or empty.
func formAttr(x *html.Node) string {
	v, _ := attr(x, "form")
	return strings.TrimSpace(v)
}

// newFormOwn walks the document once to build the index.
func newFormOwn(doc *html.Node, body []byte) *formOwn {
	o := &formOwn{body: body, ord: map[*html.Node]int{}, byID: map[string]*html.Node{}}
	type pending struct{ ctl, in *html.Node }
	var refs []pending // controls carrying form=, resolved by id once the whole page has been walked (form= may be written before the form)

	var walk func(n, cur *html.Node)
	walk = func(n, cur *html.Node) {
		if n.Type == html.ElementNode {
			switch {
			case n.Data == "form":
				o.nForms++
				if len(o.forms) < formIndexCap {
					o.ord[n] = len(o.forms)
					o.forms = append(o.forms, n)
					o.fps = append(o.fps, formFingerprint(n.Attr))
					if id, ok := attr(n, "id"); ok && id != "" {
						if _, dup := o.byID[id]; !dup {
							o.byID[id] = n
						}
					}
				}
				cur = n
			case isControlTag(n.Data):
				if formAttr(n) != "" {
					if len(refs) < maxFormAttrControls {
						refs = append(refs, pending{n, cur})
					}
				} else if cur == nil {
					if name, _ := attr(n, "name"); name != "" {
						o.orphans = true
					}
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c, cur)
		}
	}
	walk(doc, nil)

	ownCount := map[*html.Node]int{} // target form -> the number of distinct named controls among its own descendants (counted to maxFieldsPerForm at most), see ownNamedCount
	for _, p := range refs {
		owner := o.byID[formAttr(p.ctl)]
		// A control whose id cannot be found, or that is a descendant of this form anyway (parseForm has
		// already walked it), needs no top up.
		if owner == nil || owner == p.in || o.ord[owner] >= maxFormsPerPage {
			continue
		}
		if len(o.attach[owner]) < maxFieldsPerForm {
			// Before a descendant control is moved away, make sure the target can hold it: once the
			// target's own fields plus what has already been attached reach maxFieldsPerForm nothing more
			// can be topped up (parseForm's "top up" is limited by full), and moving it then means
			// neither side has it -- before the change it stayed in its original form, and it stays now
			// as well.
			// A control that belongs to no form (p.in == nil) has no "original form" to stay in, so as
			// before it is only attached, never moved.
			if p.in != nil {
				n, ok := ownCount[owner]
				if !ok {
					n = ownNamedCount(owner)
					ownCount[owner] = n
				}
				if n+len(o.attach[owner]) >= maxFieldsPerForm {
					continue
				}
			}
			if o.attach == nil {
				o.attach = map[*html.Node][]*html.Node{}
				o.moved = map[*html.Node]*html.Node{}
			}
			o.attach[owner] = append(o.attach[owner], p.ctl)
			o.moved[p.ctl] = owner
		}
	}
	return o
}

// ownNamedCount counts how many "distinct named controls" there are among a form's own descendants, and
// stops counting at maxFieldsPerForm.
//
// It is used to decide whether a form= target can still hold more (see newFormOwn): only distinct names
// are counted (a same-named radio / checkbox group takes only one slot, the same rule as Form.Fields),
// with no distinction by type and with no deduction for the ones that point elsewhere themselves --
// better to over-count: over-counting only leaves a descendant control in its original form (the
// behaviour before the change), while under-counting is what would lose it.
func ownNamedCount(form *html.Node) int {
	names := map[string]struct{}{}
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if len(names) >= maxFieldsPerForm {
			return
		}
		if n.Type == html.ElementNode && isControlTag(n.Data) {
			if name, _ := attr(n, "name"); name != "" {
				names[name] = struct{}{}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(form)
	return len(names)
}

// foreign decides whether x points at another form through form= and was really moved over there. If so
// it does not belong to form, even when it is a descendant of form.
//
// "really moved over there" is the crux: when the target form is beyond maxFormsPerPage, when the whole
// page's form= controls exceed maxFormAttrControls, or when the target is already full with
// maxFieldsPerForm of them, newFormOwn does not attach it to the target -- it must then stay in its
// original form, otherwise neither side has it and the descendant field is quietly cut away. The same
// goes for pointing at an id that does not exist on the page (the original behaviour is kept: it still
// belongs to the enclosing form).
func (o *formOwn) foreign(x, form *html.Node) bool {
	if o == nil {
		return false
	}
	owner, ok := o.moved[x]
	return ok && owner != form
}

// attached returns the controls written outside form that point at it with form=ID.
func (o *formOwn) attached(form *html.Node) []*html.Node {
	if o == nil {
		return nil
	}
	return o.attach[form]
}

// fingerprintsMatch decides whether the lexical scan's sequence of form fingerprints is identical to the
// DOM's one by one (see formFingerprint).
func fingerprintsMatch(tok, dom []string) bool {
	if len(tok) != len(dom) {
		return false
	}
	for i := range tok {
		if tok[i] != dom[i] {
			return false
		}
	}
	return true
}

// pointerControls returns the controls the parser's form pointer assigns to form.
//
// The scan happens only when the page has both "a named control belonging to no form" and at least one
// form (the vast majority of pages are never scanned at all), and the forms the scan finds must line up
// one by one with the forms in the document (equal counts, and identical attribute fingerprints when
// compared index by index); if they do not line up, not a single control is topped up.
func (o *formOwn) pointerControls(form *html.Node) []*html.Node {
	if o == nil || !o.orphans || o.nForms == 0 || o.nForms > formIndexCap || len(o.body) > maxOwnPassBytes {
		return nil
	}
	i, ok := o.ord[form]
	if !ok || i >= maxFormsPerPage {
		return nil
	}
	if !o.ptrDone {
		o.ptrDone = true
		got, fps := formPointerOwned(o.body)
		if len(fps) == o.nForms && fingerprintsMatch(fps, o.fps) {
			o.ptr = got
		}
	}
	return o.ptr[i]
}

// formPointerOwned runs one lexical pass following the HTML spec's "form element pointer":
// while the pointer is empty a <form> start tag sets it (an ignored nested <form> does not count), and a
// </form> clears it;
// a named control with no form= that appears while the pointer is non-empty belongs to the form the
// pointer points at.
// Returns: form index (in the order of the accepted <form> tags) -> controls, plus the fingerprint of
// each accepted <form> tag (its length is the total number of accepted forms).
//
// A control is represented by a synthesised html.Node (carrying only attributes and text), so that
// parseForm handles it with the same logic and no second copy has to be written.
func formPointerOwned(body []byte) (map[int][]*html.Node, []string) {
	z := html.NewTokenizer(bytes.NewReader(body))
	out := map[int][]*html.Node{}
	forms, ptr, total := 0, -1, 0
	var fps []string
	var sel, text *html.Node // sel: the select being read; text: the button / textarea / option currently collecting text
	textLen := 0
	for {
		switch z.Next() {
		case html.ErrorToken:
			return out, fps
		case html.TextToken:
			if text != nil && textLen < maxPointerText {
				s := string(z.Text())
				if len(s) > maxPointerText-textLen {
					s = s[:maxPointerText-textLen]
				}
				textLen += len(s)
				text.AppendChild(&html.Node{Type: html.TextNode, Data: s})
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			t := z.Token()
			switch t.Data {
			case "form":
				if ptr < 0 {
					ptr = forms
					forms++
					fps = append(fps, formFingerprint(t.Attr))
				}
			case "option":
				if sel != nil {
					opt := &html.Node{Type: html.ElementNode, Data: "option", Attr: t.Attr}
					sel.AppendChild(opt)
					text, textLen = opt, 0
				}
			case "input", "select", "textarea", "button":
				text, textLen = nil, 0
				if t.Data == "select" {
					sel = nil
				}
				if ptr < 0 || total >= maxPointerControls || len(out[ptr]) >= maxPointerPerForm {
					continue
				}
				ctl := &html.Node{Type: html.ElementNode, Data: t.Data, Attr: t.Attr}
				if formAttr(ctl) != "" {
					continue // one that writes form= belongs elsewhere (see newFormOwn)
				}
				out[ptr] = append(out[ptr], ctl)
				total++
				switch t.Data {
				case "select":
					sel = ctl
				case "textarea", "button":
					text = ctl
				}
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			switch string(name) {
			case "form":
				ptr = -1
			case "option", "textarea", "button":
				text = nil
			case "select":
				sel, text = nil, nil
			}
		}
	}
}
