package detect

import (
	"crypto/rand"
	"encoding/binary"
	"sort"
	"strings"

	"github.com/r1s1226/rscan/internal/model"
)

// specials is the set of key characters that decides whether a payload is viable.
// The order is fixed, and the probe's delimiters correspond to the indices one by one.
var specials = []byte{
	'<', '>', '"', '\'', '`', '/', 0x5c, '(', ')', '{', '}', ';', '=', ':', '-', '+', '&',
	'$', '*', ' ', ',',
}

// SpecialChars returns a copy of the character set that is probed.
func SpecialChars() []byte { return append([]byte(nil), specials...) }

// Probe is one "character survival probe".
//
// The idea: send a pile of special characters concatenated together and all that comes back is
// one overall result, with no way to tell which character was filtered.
// So a unique delimiter is inserted before and after each character here, and when it is
// reflected the slices are cut by the delimiters, which makes it possible to judge, character
// by character, whether it was kept verbatim, entity-encoded, or simply deleted.
// One request gets two pieces of key information at once: the reflection context, and the fate
// of each character.
type Probe struct {
	Base    string   // the random base string
	Markers []string // len(chars)+1 delimiters
	Value   string   // the probe string actually injected
	chars   []byte   // which characters this one probe is responsible for testing
}

// Chars returns the character set this probe tests.
func (p *Probe) Chars() []byte { return append([]byte(nil), p.chars...) }

// NewProbe generates a brand-new probe. The base string is random, which guarantees that
// different injection points do not interfere with each other.
func NewProbe() *Probe { return NewProbeFor(specials) }

// NewProbeFor generates a probe that tests only the specified characters.
//
// The full probe has more than two hundred characters. On real sites parameters often have a
// length limit, and once the probe is truncated no conclusion can be drawn about the characters
// in the second half. Switching to a short probe containing only the key characters and
// retesting once then gets what needs asking asked clearly under the same length limit.
func NewProbeFor(chars []byte) *Probe {
	base := randToken(6)
	p := &Probe{Base: base, chars: append([]byte(nil), chars...)}
	var b strings.Builder
	for i := 0; i <= len(p.chars); i++ {
		m := base + string(rune('a'+i))
		p.Markers = append(p.Markers, m)
		b.WriteString(m)
		if i < len(p.chars) {
			b.WriteByte(p.chars[i])
		}
	}
	p.Value = b.String()
	return p
}

// Canary returns the first delimiter, which can be used for locating. It contains only
// lowercase letters and digits, so no encoder will rewrite it, and therefore "it cannot be
// found" is equivalent to "this parameter has no reflection".
func (p *Probe) Canary() string { return p.Markers[0] }

// Survival describes the complete analysis of one reflection site of the probe in the response.
type Survival struct {
	Offset   int
	Context  model.Context
	TagName  string
	AttrName string
	Quote    byte // the quote type of the attribute it sits in, which decides which quote to close with when escaping
	Snippet  string

	Kept     map[byte]bool   // the characters that survived verbatim
	Raw      map[byte]string // what each character was actually reflected as, e.g. < -> &lt;
	Complete bool            // all the delimiters were found, so the result is trustworthy

	// SeqRaw records what each sequence that was asked about was actually reflected as.
	//
	// Recording only "did it survive" is not enough. For one and the same </script, three sites
	// gave three different forms in practice: a portal's community site turns it into
	// &lt;/script, the sm parameter of its search site turns it into </script, and the
	// dtm_source of the same site turns it into <\/script. Behind those three are three
	// different pieces of handling logic, and for someone looking for a bypass by hand, knowing
	// "what it was changed into" is far more useful than knowing "it did not go through".
	SeqRaw map[string]string

	// Seqs records whether multi-character sequences survived, keyed by the sequence itself.
	//
	// It is a separate record because the character probe cannot ask this question: it inserted
	// a delimiter between every character, so those characters never occurred adjacent to each
	// other, while the protection is perfectly free to watch only the adjacent run.
	// A sequence that was not asked about is not in the table, and in that case it is handled
	// as "allowed", leaving the verdict as it was.
	Seqs map[string]bool
}

// AllowsSeq decides whether a given multi-character sequence can pass through verbatim.
//
// It returns true when the question was never asked: the stance here is the opposite of Allows,
// and that is deliberate.
// Allows returns false for a character where "no conclusion was reached" (conservative, no
// claiming exploitability out of thin air);
// sequences, however, are not asked about by default, and if false were returned across the
// board every verdict that depends on a sequence would be dragged down with it, which is not
// conservative, it is judging a whole class of real vulnerabilities out of existence. Only what
// was asked counts.
func (s *Survival) AllowsSeq(seq string) bool {
	if s.Seqs == nil {
		return true
	}
	v, asked := s.Seqs[seq]
	if !asked {
		return true
	}
	return v
}

// NoteSeq records the result of one sequence probe, where got is the form it was actually
// reflected as.
func (s *Survival) NoteSeq(seq string, kept bool, got string) {
	if s.Seqs == nil {
		s.Seqs = map[string]bool{}
	}
	s.Seqs[seq] = kept
	if kept {
		return
	}
	if s.SeqRaw == nil {
		s.SeqRaw = map[string]string{}
	}
	if len(got) > 60 {
		got = got[:60]
	}
	s.SeqRaw[seq] = strings.Clone(got) // got is most likely a substring of the response body, and only after copying does it stop pinning the whole page
}

// BlockedSeqs returns the sequences that were blocked along with their actual form, for the
// report to explain the state of the protection.
//
// The order is fixed, which guarantees that one and the same conclusion is printed identically
// every time.
func (s *Survival) BlockedSeqs() []string {
	if len(s.SeqRaw) == 0 {
		return nil
	}
	keys := make([]string, 0, len(s.SeqRaw))
	for k := range s.SeqRaw {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		got := s.SeqRaw[k]
		if got == "" {
			got = "(deleted)"
		}
		out = append(out, k+" -> "+got)
	}
	return out
}

// Allows decides that all of the given characters were kept verbatim. Payload selection depends
// on it directly.
func (s *Survival) Allows(chars ...byte) bool {
	for _, c := range chars {
		if !s.Kept[c] {
			return false
		}
	}
	return true
}

// KeptString returns the string form of the characters that were kept, for display in the
// report.
func (s *Survival) KeptString() string {
	var b strings.Builder
	for _, c := range specials {
		if s.Kept[c] {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// FilteredString returns the characters that were filtered or encoded along with their result,
// to explain the state of the protection.
func (s *Survival) FilteredString() string {
	var parts []string
	for _, c := range specials {
		if s.Kept[c] {
			continue
		}
		got := s.Raw[c]
		if got == "" {
			got = "(deleted)"
		}
		parts = append(parts, string(c)+" -> "+got)
	}
	return strings.Join(parts, ", ")
}

// The maximum length of a single character after reflection. The longest entity encoding, of
// the form &#x27;, is only a few bytes, and setting an upper bound avoids searching wildly
// across the whole document when the probe is truncated.
const maxEchoLen = 96

// Inspect locates every reflection site of the probe in the response body and judges survival
// character by character.
func (p *Probe) Inspect(body string) []Survival {
	starts := FindAll(body, p.Markers[0])
	if len(starts) == 0 {
		return nil
	}
	refs := Analyze(body, starts)

	out := make([]Survival, 0, len(starts))
	for i, st := range starts {
		s := Survival{
			Offset: st,
			Kept:   make(map[byte]bool, len(p.chars)),
			Raw:    make(map[byte]string, len(p.chars)),
		}
		if i < len(refs) {
			// These strings are all substrings of the response body, or strings sharing memory
			// with it. The reconnaissance conclusion stays around all the way into the later
			// stages (keepRecon), and without copying the substrings, as long as even one
			// fragment of a few dozen bytes is still referenced the whole page of the response
			// (8 MB at most) cannot be released -- in practice a service process doing a
			// wildcard scan held on to more than 2 GB extra because of this. The copies are
			// only a few dozen to a few hundred bytes.
			s.Context = refs[i].Context
			s.TagName = strings.Clone(refs[i].TagName)
			s.AttrName = strings.Clone(refs[i].AttrName)
			s.Quote = refs[i].Quote
			s.Snippet = strings.Clone(refs[i].Snippet)
		}

		cur := st + len(p.Markers[0])
		complete := true
		for k, c := range p.chars {
			next := p.Markers[k+1]
			hi := cur + maxEchoLen + len(next)
			if hi > len(body) {
				hi = len(body)
			}
			if cur > hi {
				complete = false
				break
			}
			rel := strings.Index(body[cur:hi], next)
			if rel < 0 {
				complete = false
				break
			}
			seg := body[cur : cur+rel]
			s.Raw[c] = strings.Clone(seg) // copy: do not let one small reflected fragment pin the whole page of the body, see above
			s.Kept[c] = len(seg) == 1 && seg[0] == c
			cur = cur + rel + len(next)
		}
		s.Complete = complete
		out = append(out, s)
	}
	return out
}

// randToken generates a random string of lowercase letters and digits of the given length.
// It deliberately contains no special characters, so that it is certain to come back alive
// through any encoder.
func randToken(n int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	var buf [8]byte
	b := make([]byte, n)
	for i := 0; i < n; i++ {
		if _, err := rand.Read(buf[:]); err != nil {
			// crypto/rand does not fail on a normal system; even if it really does, a usable
			// string still has to be produced
			b[i] = alphabet[i%len(alphabet)]
			continue
		}
		v := binary.LittleEndian.Uint64(buf[:])
		b[i] = alphabet[v%uint64(len(alphabet))]
	}
	// The first character is fixed to a letter, to avoid an all-digit start being handled as a
	// number in some situations
	if b[0] >= '0' && b[0] <= '9' {
		b[0] = 'x'
	}
	return string(b)
}

// RandToken exposes the random-string generation publicly; the correlation token of stored
// detection uses it.
func RandToken(n int) string { return randToken(n) }
