package policy

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// This file builds a *structural* matcher for a secret value, rather than
// enumerating every encoded string a server might reflect it as. The idea:
// within one encoding family, each character of the value may independently
// appear in any of that family's legal spellings. That is written down as a
// small tree (one alternation per character, concatenated), so mixed forms
// (e.g. %C3%b6, half-escaped JSON) and every framework's quirks are covered
// without listing any of them.
//
// Layering (a URL-encoded value reflected inside JSON, the httpbin "data" field
// where the body is JSON-escaped a second time, double URL-encoding, ...) is
// handled by applying one family's encoder to the tree of another. The outermost
// layer always gets the family's full spelling freedom. Inner JSON layers use
// jsonSerializerRune: still one independent choice per character, but limited to
// what a serializer can emit (it never spells a letter as \u0061), which keeps
// four layers of nesting from multiplying out.
//
// The tree is compiled to a byte automaton and run as a lazy DFA (secretdfa.go).

const (
	// maxEntityZeros bounds the leading zeros accepted in an HTML numeric entity
	// (&#065;). Unbounded leading zeros would make the longest possible match
	// unbounded, and every extra one widens the automaton; real encoders emit at
	// most one or two (&#039;).
	maxEntityZeros = 2
	// minLiteralPattern drops literal byte patterns (raw Latin-1, Base64 infixes)
	// shorter than this, which would false-match too easily.
	minLiteralPattern = 4
)

// ---------------------------------------------------------------------------
// Encoding AST. A node matches a set of byte strings; encodeNode rewrites a node
// so every rune it can match is replaced by that rune's encoding under a family,
// which is how layers compose.
// ---------------------------------------------------------------------------

type nodeKind int

const (
	nChars nodeKind = iota // match exactly one rune from set
	nSeq                   // concatenation of kids
	nAlt                   // alternation of kids
	nStar                  // kids[0] repeated lo..hi times
	nBytes                 // exactly the bytes raw (need not be valid UTF-8)
)

type mnode struct {
	kind   nodeKind
	kids   []*mnode
	set    []rune
	raw    []byte
	lo, hi int
}

func mlit(r rune) *mnode         { return &mnode{kind: nChars, set: []rune{r}} }
func mchars(rs ...rune) *mnode   { return &mnode{kind: nChars, set: rs} }
func mseq(kids ...*mnode) *mnode { return &mnode{kind: nSeq, kids: kids} }
func malt(kids ...*mnode) *mnode { return &mnode{kind: nAlt, kids: kids} }
func mstar(lo, hi int, k *mnode) *mnode {
	return &mnode{kind: nStar, lo: lo, hi: hi, kids: []*mnode{k}}
}
func mbytes(raw []byte) *mnode { return &mnode{kind: nBytes, raw: raw} }

// litString turns a fixed ASCII string into a seq of literals.
func litString(s string) *mnode {
	kids := make([]*mnode, 0, len(s))
	for _, r := range s {
		kids = append(kids, mlit(r))
	}
	return mseq(kids...)
}

func (n *mnode) maxBytes() int {
	switch n.kind {
	case nChars:
		m := 0
		for _, r := range n.set {
			if l := utf8.RuneLen(r); l > m {
				m = l
			}
		}
		if m == 0 {
			m = 1
		}
		return m
	case nSeq:
		sum := 0
		for _, k := range n.kids {
			sum += k.maxBytes()
		}
		return sum
	case nAlt:
		m := 0
		for _, k := range n.kids {
			if b := k.maxBytes(); b > m {
				m = b
			}
		}
		return m
	case nStar:
		return n.hi * n.kids[0].maxBytes()
	case nBytes:
		return len(n.raw)
	}
	return 0
}

// encodeNode rewrites n so each matched rune is replaced by enc(rune); this is
// how an outer encoding layer is applied over an inner matcher.
func encodeNode(n *mnode, enc func(rune) *mnode) *mnode {
	switch n.kind {
	case nChars:
		if len(n.set) == 1 {
			return enc(n.set[0])
		}
		alts := make([]*mnode, 0, len(n.set))
		for _, r := range n.set {
			alts = append(alts, enc(r))
		}
		return malt(alts...)
	case nSeq, nAlt:
		kids := make([]*mnode, len(n.kids))
		for i, k := range n.kids {
			kids[i] = encodeNode(k, enc)
		}
		return &mnode{kind: n.kind, kids: kids}
	case nStar:
		return mstar(n.lo, n.hi, encodeNode(n.kids[0], enc))
	}
	return n
}

func valueNode(value string) *mnode {
	rs := []rune(value)
	kids := make([]*mnode, len(rs))
	for i, r := range rs {
		kids[i] = mlit(r)
	}
	return mseq(kids...)
}

// encodeValueFull builds a matcher for s encoded once under a family, with full
// per-character spelling freedom.
func encodeValueFull(s string, enc func(rune) *mnode) *mnode {
	return encodeNode(valueNode(s), enc)
}

// ---------------------------------------------------------------------------
// Per-family rune encoders (full spelling freedom).
// ---------------------------------------------------------------------------

// hexNibble matches a single hex digit of fixed value n (0..15) in either case.
func hexNibble(n byte) *mnode {
	if n < 10 {
		return mlit(rune('0' + n))
	}
	return mchars(rune('a'+(n-10)), rune('A'+(n-10)))
}

func percentByte(b byte) *mnode {
	return mseq(mlit('%'), hexNibble(b>>4), hexNibble(b&0x0F))
}

// urlEncodeRune: a byte literal-or-%XX (any hex case); space may also be '+';
// non-ASCII as all-bytes-percent over the UTF-8 form, as a literal rune, or as a
// single Latin-1 %XX when representable.
func urlEncodeRune(r rune) *mnode {
	if r < 0x80 {
		b := byte(r)
		opts := []*mnode{percentByte(b)}
		if b == ' ' {
			opts = append(opts, mlit('+'))
		}
		opts = append(opts, mlit(r))
		return malt(opts...)
	}
	utf8b := []byte(string(r))
	perByte := make([]*mnode, 0, len(utf8b))
	for _, b := range utf8b {
		perByte = append(perByte, percentByte(b))
	}
	alts := []*mnode{mseq(perByte...)}
	if r <= 0xFF {
		alts = append(alts, percentByte(byte(r)))
	}
	alts = append(alts, mlit(r))
	return malt(alts...)
}

var jsonShortEscape = map[rune]rune{
	'"': '"', '\\': '\\', '/': '/',
	'\b': 'b', '\f': 'f', '\n': 'n', '\r': 'r', '\t': 't',
}

func jsonUEscape(cu uint16) *mnode {
	return mseq(mlit('\\'), mlit('u'),
		hexNibble(byte(cu>>12)&0x0F), hexNibble(byte(cu>>8)&0x0F),
		hexNibble(byte(cu>>4)&0x0F), hexNibble(byte(cu)&0x0F))
}

// jsonEncodeRune: literal (where legal), short escape (\" \\ \/ \n ...), or
// \uXXXX (any hex case; surrogate pair for astral runes).
func jsonEncodeRune(r rune) *mnode {
	var alts []*mnode
	if esc, ok := jsonShortEscape[r]; ok {
		alts = append(alts, mseq(mlit('\\'), mlit(esc)))
	}
	if r <= 0xFFFF {
		alts = append(alts, jsonUEscape(uint16(r)))
	} else {
		r1, r2 := utf16.EncodeRune(r)
		alts = append(alts, mseq(jsonUEscape(uint16(r1)), jsonUEscape(uint16(r2))))
	}
	if r != '"' && r != '\\' && r >= 0x20 {
		alts = append(alts, mlit(r)) // literal last
	}
	return malt(alts...)
}

// jsonSerializerRune is the spelling freedom of a JSON *serializer*, used for
// the inner layers of nested JSON. The switches serializers differ in are all
// open, independently for every character: `/` literal or `\/` (PHP), non-ASCII
// literal or \uXXXX (ensure_ascii, PHP default), punctuation literal or \u00XX
// (Go/.NET/Gson/Jinja HTML-safe modes, PHP JSON_HEX_*), either hex case. What no
// serializer does is left out -- a backslash is always `\\`, a letter or digit is
// never escaped -- and that is what keeps nesting small: one more layer only
// doubles the backslashes instead of multiplying every character's spellings.
func jsonSerializerRune(r rune) *mnode {
	switch {
	case r == '\\':
		return litString(`\\`)
	case r == ' ', r >= '0' && r <= '9', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
		return mlit(r)
	}
	var alts []*mnode
	if esc, ok := jsonShortEscape[r]; ok {
		alts = append(alts, mseq(mlit('\\'), mlit(esc)))
	}
	if r <= 0xFFFF {
		alts = append(alts, jsonUEscape(uint16(r)))
	} else {
		r1, r2 := utf16.EncodeRune(r)
		alts = append(alts, mseq(jsonUEscape(uint16(r1)), jsonUEscape(uint16(r2))))
	}
	if r != '"' && r >= 0x20 {
		alts = append(alts, mlit(r))
	}
	return malt(alts...)
}

func hexDigitsAnyCase(s string) *mnode {
	kids := make([]*mnode, 0, len(s))
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			kids = append(kids, mlit(r))
		case r >= 'a' && r <= 'f':
			kids = append(kids, mchars(r, r-('a'-'A')))
		case r >= 'A' && r <= 'F':
			kids = append(kids, mchars(r, r+('a'-'A')))
		default:
			kids = append(kids, mlit(r))
		}
	}
	return mseq(kids...)
}

// htmlEncodeRune: literal, named entity (every HTML5 name the rune has in
// htmlNamedEntities), decimal &#..; or hex &#x..;, each numeric form with
// 0..maxEntityZeros leading zeros and any hex case.
func htmlEncodeRune(r rune) *mnode {
	var alts []*mnode
	for _, name := range htmlNamedEntities[r] {
		alts = append(alts, mseq(mlit('&'), litString(name), mlit(';')))
	}
	dec := strconv.FormatInt(int64(r), 10)
	alts = append(alts, mseq(mlit('&'), mlit('#'), mstar(0, maxEntityZeros, mlit('0')), litString(dec), mlit(';')))
	hex := strconv.FormatInt(int64(r), 16)
	alts = append(alts, mseq(mlit('&'), mlit('#'), mchars('x', 'X'), mstar(0, maxEntityZeros, mlit('0')), hexDigitsAnyCase(hex), mlit(';')))
	alts = append(alts, mlit(r))
	return malt(alts...)
}

// ---------------------------------------------------------------------------
// Canonical encodings (concrete strings, a small set): the forms whose Base64
// is searched for. Base64 needs concrete bytes, so this is a list.
// ---------------------------------------------------------------------------

func dedupStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := in[:0]
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func urlCanon(v string) []string {
	return dedupStrings([]string{url.QueryEscape(v), url.PathEscape(v)})
}

func jsonCanon(v string) []string {
	plain := jsonEscapeGo(v, false)
	withHTML := jsonEscapeGo(v, true)
	slash := strings.ReplaceAll(plain, "/", `\/`) // PHP json_encode default
	return dedupStrings([]string{
		plain, asciiFold(plain, false),
		withHTML, asciiFold(withHTML, false),
		slash, asciiFold(slash, false),
	})
}

// ---------------------------------------------------------------------------
// Base64 (requirement 2): find the value's Base64 at every 3-byte alignment, in
// the standard and URL-safe alphabets, so it is caught inside a larger encoded
// blob (base64("user:secret"), a JSON document). A base64Pattern is the run of
// characters fully determined by the value (`middle`) plus the two boundary
// characters that share bits with the neighbours: those are matched as a
// character class (`lead`/`tail`) and masked too, so no partial value bits leak.
// ---------------------------------------------------------------------------

type base64Pattern struct {
	middle  []byte
	lead    [256]bool
	tail    [256]bool
	hasLead bool
	hasTail bool
}

// node is the pattern as a tree: middle [tail]?, and with a leading boundary
// character [lead] middle [tail]? as a separate branch. The lead is not written
// as an optional prefix of one branch on purpose: after consuming it the
// automaton would be in the very state it starts in, and "a match began one byte
// ago" would look like "nothing is pending" (see nfaProg.startIsolated).
func (p *base64Pattern) node() *mnode {
	class := func(set *[256]bool) *mnode {
		var rs []rune
		for b, ok := range set {
			if ok {
				rs = append(rs, rune(b))
			}
		}
		return mchars(rs...)
	}
	body := []*mnode{mbytes(p.middle)}
	if p.hasTail {
		body = append(body, mstar(0, 1, class(&p.tail)))
	}
	if !p.hasLead {
		return mseq(body...)
	}
	return malt(mseq(append([]*mnode{class(&p.lead)}, body...)...), mseq(body...))
}

const (
	b64StdAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	b64URLAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
)

// base64PatternsFor builds the patterns matching v (raw bytes) encoded at each
// 3-byte alignment, in both alphabets.
func base64PatternsFor(v []byte) []base64Pattern {
	if len(v) == 0 {
		return nil
	}
	var out []base64Pattern
	seen := make(map[string]struct{})
	for _, alpha := range []string{b64StdAlphabet, b64URLAlphabet} {
		enc := base64.NewEncoding(alpha).WithPadding(base64.NoPadding)
		for a := 0; a < 3; a++ {
			p, ok := computeBase64Pattern(v, alpha, enc, a)
			if !ok {
				continue
			}
			key := alpha[62:] + "\x00" + string(p.middle)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, p)
		}
	}
	return out
}

func computeBase64Pattern(v []byte, alpha string, enc *base64.Encoding, a int) (base64Pattern, bool) {
	L := len(v)
	iMin := (8*a + 5) / 6      // ceil(8a/6): first char with only value bits
	iMax := (8*(a+L))/6 - 1    // floor(8(a+L)/6)-1: last char with only value bits
	buf := make([]byte, a+L+2) // trailing filler so iMax is produced
	copy(buf[a:], v)
	s := enc.EncodeToString(buf)
	if iMax >= len(s) {
		iMax = len(s) - 1
	}
	if iMax < iMin || iMax-iMin+1 < minLiteralPattern {
		return base64Pattern{}, false
	}
	p := base64Pattern{middle: []byte(s[iMin : iMax+1])}
	// Leading boundary char (shares bits with the preceding byte): present when
	// the value does not start on a char boundary.
	if (8*a)%6 != 0 {
		leadIdx := iMin - 1
		fillerBits := 8*a - 6*leadIdx
		vbits := 6 - fillerBits
		top := v[0] >> (8 - vbits) // top vbits of v[0]
		for fill := 0; fill < (1 << fillerBits); fill++ {
			idx := (byte(fill) << vbits) | top
			p.lead[alpha[idx&0x3F]] = true
		}
		p.hasLead = true
	}
	// Trailing boundary char (shares bits with the following byte).
	if (8*(a+L))%6 != 0 {
		tailIdx := iMax + 1
		vbits := 8*(a+L) - 6*tailIdx
		fillerBits := 6 - vbits
		low := v[L-1] & ((1 << vbits) - 1) // low vbits of v[L-1]
		for fill := 0; fill < (1 << fillerBits); fill++ {
			idx := (low << fillerBits) | byte(fill)
			p.tail[alpha[idx&0x3F]] = true
		}
		p.hasTail = true
	}
	return p, true
}

// latin1Bytes returns the value's raw single-byte-per-rune form when every rune
// fits in a byte and at least one is non-ASCII (a response served in a legacy
// 8-bit charset). Those bytes are not valid UTF-8, so no rune of the tree stands
// for them; they are matched as a byte literal instead.
func latin1Bytes(value string) ([]byte, bool) {
	hasHigh := false
	b := make([]byte, 0, len(value))
	for _, r := range value {
		if r > 0xFF {
			return nil, false
		}
		if r > 0x7F {
			hasHigh = true
		}
		b = append(b, byte(r))
	}
	if !hasHigh {
		return nil, false
	}
	return b, true
}

// ---------------------------------------------------------------------------
// Compiled matcher.
// ---------------------------------------------------------------------------

// secretPattern is one secret to mask: its real value and what replaces it.
type secretPattern struct {
	value       string
	placeholder string
}

// secretMatcher masks a set of secrets in one pass. Pattern i of prog is
// patterns[i]; the order is fixed by the caller (sorted by secret name), so a
// tie between two secrets is always resolved the same way.
type secretMatcher struct {
	prog         *nfaProg
	placeholders [][]byte
	maxLen       int // longest possible match in bytes
	b64Patterns  int // Base64 patterns in the automaton, for diagnostics/tests
}

// maxCachedMatchers bounds Engine.maskMatchers. A matcher is only rebuilt when
// a file-backed value rotates or hosts see different secret sets, so the bound
// is not reached in practice; it keeps a long-lived engine from collecting
// automata for values that no longer exist.
const maxCachedMatchers = 16

// matcherFor returns the cached compiled matcher for the given patterns,
// building it once. Guarded by maskMu so it is safe to fill while e.mu is held
// as RLock.
func (e *Engine) matcherFor(pats []secretPattern) *secretMatcher {
	var kb strings.Builder
	for _, p := range pats {
		kb.WriteString(strconv.Itoa(len(p.value)))
		kb.WriteByte(':')
		kb.WriteString(p.value)
		kb.WriteString(strconv.Itoa(len(p.placeholder)))
		kb.WriteByte(':')
		kb.WriteString(p.placeholder)
	}
	key := kb.String()
	e.maskMu.Lock()
	defer e.maskMu.Unlock()
	if m, ok := e.maskMatchers[key]; ok {
		return m
	}
	m := buildMultiMatcher(pats)
	if len(e.maskMatchers) >= maxCachedMatchers {
		clear(e.maskMatchers)
	}
	e.maskMatchers[key] = m
	return m
}

// valueMatcher is matcherFor for a single secret.
func (e *Engine) valueMatcher(value, placeholder string) *secretMatcher {
	return e.matcherFor([]secretPattern{{value: value, placeholder: placeholder}})
}

// secretForms builds the tree of every form the value is searched in.
func secretForms(value string) (root *mnode, b64Patterns int) {
	raw := valueNode(value)
	enc := encodeNode
	alts := []*mnode{
		// Single layer, full spelling freedom (also matches the raw value, since
		// every character's literal form is one of its spellings).
		enc(raw, urlEncodeRune),
		enc(raw, jsonEncodeRune),
		enc(raw, htmlEncodeRune),
		// Two layers, both with per-character freedom.
		enc(enc(raw, urlEncodeRune), jsonEncodeRune),      // URL in JSON
		enc(enc(raw, htmlEncodeRune), jsonEncodeRune),     // HTML entity in JSON
		enc(enc(raw, jsonSerializerRune), htmlEncodeRune), // JSON in HTML
		enc(enc(raw, urlEncodeRune), htmlEncodeRune),      // URL in HTML (href reflected, escaped)
		enc(enc(raw, urlEncodeRune), urlEncodeRune),       // double URL-encoding (redirect param)
		enc(enc(raw, jsonSerializerRune), urlEncodeRune),  // JSON in a query string or cookie
	}
	// JSON nested two to four layers deep: every inner layer is any serializer's
	// output, chosen per character and per layer, the outermost is free-form.
	inner := raw
	for depth := 2; depth <= 4; depth++ {
		inner = enc(inner, jsonSerializerRune)
		alts = append(alts, enc(inner, jsonEncodeRune))
	}

	// Raw single-byte forms regular runes cannot express: a legacy 8-bit charset
	// response, and a value that is not valid UTF-8 to begin with.
	if lat, ok := latin1Bytes(value); ok && len(lat) >= minLiteralPattern {
		alts = append(alts, mbytes(lat))
	}
	if !utf8.ValidString(value) {
		alts = append(alts, mbytes([]byte(value)))
	}

	// Base64 of the raw value and of its canonical encoded forms (so base64 of a
	// JSON/URL-escaped value is caught too, including when the value contains " or
	// \). The boundary characters are optional parts of the match: present inside
	// a larger blob, absent when the value sits on a 3-byte boundary.
	b64forms := [][]byte{[]byte(value)}
	for _, f := range jsonCanon(value) {
		b64forms = append(b64forms, []byte(f))
	}
	for _, f := range urlCanon(value) {
		b64forms = append(b64forms, []byte(f))
	}
	seen := make(map[string]struct{})
	for _, f := range b64forms {
		for _, p := range base64PatternsFor(f) {
			k := string(p.middle)
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			alts = append(alts, p.node())
			b64Patterns++
		}
	}
	return malt(alts...), b64Patterns
}

// buildSecretMatcher compiles the structural matcher for one secret value.
func buildSecretMatcher(value, placeholder string) *secretMatcher {
	return buildMultiMatcher([]secretPattern{{value: value, placeholder: placeholder}})
}

// buildMultiMatcher compiles one automaton over all patterns. A value listed
// twice keeps its first entry (the later one could never win a tie). The result
// is cached by the Engine, so this runs once per distinct set of values, not
// per response.
func buildMultiMatcher(pats []secretPattern) *secretMatcher {
	m := &secretMatcher{}
	var roots []*mnode
	seen := make(map[string]struct{}, len(pats))
	for _, p := range pats {
		if p.value == "" || p.placeholder == "" {
			continue
		}
		if _, dup := seen[p.value]; dup {
			continue
		}
		seen[p.value] = struct{}{}
		root, b64 := secretForms(p.value)
		roots = append(roots, root)
		m.placeholders = append(m.placeholders, []byte(p.placeholder))
		m.b64Patterns += b64
		if l := root.maxBytes(); l > m.maxLen {
			m.maxLen = l
		}
	}
	if len(roots) == 0 {
		return nil
	}
	m.prog = compileNFA(roots...)
	return m
}

// ---------------------------------------------------------------------------
// Scanning. One scanner serves the buffered and the streamed path, so both mask
// byte-identically.
//
// What gets masked: the leftmost match, at that start the longest one over all
// secrets (a tie goes to the secret sorted first). Matches back to back are
// masked one after the other. A further match that starts inside an already
// masked stretch and reaches past its end extends the stretch instead of being
// dropped, so no part of an overlapping occurrence -- of the same or another
// secret -- is left standing. A stretch shows each secret's placeholder once,
// in the order the secrets were found.
//
// How: the unanchored DFA runs over every byte exactly once and reports each
// position a match ends at. Only an end beyond what is already masked needs
// work: the anchored DFA is then run from the candidate starts, left to right,
// until one yields a match reaching that far.
// ---------------------------------------------------------------------------

type scanMode int

const (
	// scanMore: more input follows; a start whose match may still grow is held.
	scanMore scanMode = iota
	// scanBoundary: decide and emit everything now, but keep the context, so a
	// match that began before the boundary still masks what follows it. Used at
	// the end of a WebSocket message.
	scanBoundary
	// scanEOF: the input is complete.
	scanEOF
)

type scanner struct {
	m     *secretMatcher
	c     *matchCache // borrowed for the duration of one run
	slot  int         // pool slot used last
	since time.Time   // when c was borrowed

	buf     []byte // window; everything before buf[hold] is decided
	own     []byte // the scanner's own storage while buf is borrowed (see feed)
	hold    int    // start of the oldest candidate that may still become a match
	work    int    // anchored steps taken so far
	debt    int    // steps liveStart has spent beyond what the bytes read paid for
	fed     int    // buf[:fed] has been consumed by the unanchored DFA
	fs      int32  // its state after buf[:fed]
	fsEpoch uint64 // table fs belongs to
	last    int    // lower bound for the start of any thread live at fed
	settled int    // no start before this can yield a match reaching past cover
	pend    int    // end of a reported match not resolved yet, 0 = none
	cover   int    // buf[:cover] is already accounted for in the output
	region  []int32

	// Anchored run from start hq, still live after buf[:hfed]: kept so a held
	// candidate arriving in small reads is not re-run from its first byte.
	hvalid bool
	hq     int
	hfed   int
	hn     int
	hid    int32
	hs     int32
	hEpoch uint64

	out     []byte
	matches int
	// Buffered mode: nothing is copied until the first match, so an unchanged
	// body is returned as is.
	lazy   bool
	copied bool
}

func newScanner(m *secretMatcher) scanner {
	return scanner{m: m, fs: dfaStart, slot: -1}
}

func (sc *scanner) attach() {
	sc.c, sc.slot = maskPool.acquire(sc.m.prog, sc.slot)
	sc.since = time.Now()
	if sc.fs != dfaStart && sc.fsEpoch != sc.c.find.epoch {
		// The table was reset or given to another matcher since the last run.
		// Every thread live at fed started at or after hold and after last, and
		// none can have consumed maxLen bytes, so replaying from the latest of
		// the three restores the position exactly.
		from := max(sc.hold, sc.last, sc.fed-sc.m.maxLen, 0)
		sc.fs = sc.c.replayFind(sc.buf[from:sc.fed])
	}
}

const (
	// yieldAfter is how long a scan keeps its cache while others wait for one.
	yieldAfter = 5 * time.Millisecond
	// yieldBytes is how far the unanchored DFA runs before the scan checks
	// whether to give its cache back.
	yieldBytes = 16 << 10
)

// yield gives the cache back between two slices of work when another scan is
// waiting and this one has held it for yieldAfter, then queues up for one
// again. The pool serves waiters in order, so a large hostile body is scanned
// in turns with everything else instead of blocking it until it is done.
func (sc *scanner) yield() {
	if !maskPool.contended() || time.Since(sc.since) < yieldAfter {
		return
	}
	sc.detach()
	sc.attach()
}

func (sc *scanner) detach() {
	sc.fsEpoch = sc.c.find.epoch
	maskPool.release(sc.slot)
	sc.c = nil
}

// verbatim emits buf[cover:upto] unchanged.
func (sc *scanner) verbatim(upto int) {
	if upto <= sc.cover {
		return
	}
	if !sc.lazy || sc.copied {
		sc.out = append(sc.out, sc.buf[sc.cover:upto]...)
	}
	sc.cover = upto
	sc.region = sc.region[:0]
}

// mask replaces buf[q:q+n], a match of pattern id reaching past cover.
func (sc *scanner) mask(q, n int, id int32) {
	if q >= sc.cover {
		sc.verbatim(q)
		sc.region = sc.region[:0]
	}
	if sc.lazy && !sc.copied {
		sc.out = append(make([]byte, 0, len(sc.buf)), sc.buf[:sc.cover]...)
		sc.copied = true
	}
	if !slices.Contains(sc.region, id) {
		sc.out = append(sc.out, sc.m.placeholders[id]...)
		sc.region = append(sc.region, id)
	}
	sc.cover = q + n
	sc.matches++
}

// anchored returns the longest match starting at buf[q] within the data seen so
// far (n == 0 if none), its pattern, and whether more input could extend it.
func (sc *scanner) anchored(q int) (n int, id int32, alive bool) {
	c := sc.c
	d := &c.at
	s, from := dfaStart, q
	id = -1
	if sc.hvalid && sc.hq == q && sc.hEpoch == d.epoch {
		s, from, n, id = sc.hs, sc.hfed, sc.hn, sc.hid
	}
	classOf := &c.prog.classOf
	ncls := c.prog.ncls
	alive = true
	sc.work += len(sc.buf) - from
	for i := from; i < len(sc.buf); i++ {
		cls := classOf[sc.buf[i]]
		nx := d.trans[int(s)*ncls+int(cls)]
		if nx < 0 {
			nx = c.step(d, s, cls)
		}
		s = nx
		if a := d.accept[s]; a >= 0 {
			n, id = i+1-q, a
		}
		if !d.live[s] {
			alive = false
			sc.work -= len(sc.buf) - 1 - i
			break
		}
	}
	if alive {
		sc.hvalid, sc.hq, sc.hfed, sc.hn, sc.hid, sc.hs, sc.hEpoch = true, q, len(sc.buf), n, id, s, d.epoch
	}
	return n, id, alive
}

// resolve handles the match end at sc.pend, which lies beyond cover. If a match
// starts exactly where the masked stretch ends, it is masked as the next one
// (values back to back each get their placeholder). Otherwise the leftmost
// start whose longest match reaches past cover is masked, which extends the
// stretch when it began inside it. It returns false when the start in question
// may still grow and more input follows.
func (sc *scanner) resolve(mode scanMode) bool {
	f := sc.pend
	lo := sc.settled
	if sc.last > lo {
		lo = sc.last
	}
	if l := f - sc.m.maxLen; l > lo {
		lo = l
	}
	// Nothing before lo is live or can end a match at f or later.
	sc.settled = lo

	if sc.cover >= lo && sc.cover < f {
		n, id, alive := sc.anchored(sc.cover)
		if alive && mode == scanMore {
			return false
		}
		if n > 0 {
			sc.mask(sc.cover, n, id)
			sc.pend = 0
			return true
		}
	}

	hold := -1 // first start that is still live (scanBoundary only)
	for q := lo; q < f; q++ {
		n, id, alive := sc.anchored(q)
		if alive && mode == scanMore {
			sc.settled = q
			return false
		}
		if alive && hold < 0 {
			hold = q
		}
		if n > 0 && q+n > sc.cover {
			sc.mask(q, n, id)
			lo = q + 1
			break
		}
		lo = q + 1
	}
	// Unless something before it is still live, every start up to lo is final:
	// dead, with a match (if any) that ends inside what is already masked.
	if hold >= 0 && mode != scanEOF {
		lo = hold
	}
	sc.settled = lo
	sc.pend = 0
	return true
}

// liveStart returns where to hold from: the start of the oldest partial match
// still live at the end of buf (len(buf) if none).
//
// Finding it exactly means proving every older candidate dead, one anchored run
// each. For ordinary content that is a step or two. For a value that resembles
// itself (aaaa...b in a run of a's) every candidate lives for the length of the
// value before it dies, and a new one dies with every byte read. The search is
// therefore on an account: every byte read pays for holdCredit steps, and
// while the account is overdrawn no new proof is started -- the hold then
// begins at the first candidate not yet proven dead. That holds back more than
// strictly necessary (never less, and never more than the longest possible
// match), changes nothing in the output, and keeps the cost per byte constant
// whatever the read size.
func (sc *scanner) liveStart() int {
	n := len(sc.buf)
	if sc.fs == dfaStart || sc.c.find.idle[sc.fs] {
		return n
	}
	lo := sc.settled
	if sc.last > lo {
		lo = sc.last
	}
	if l := n - sc.m.maxLen; l > lo {
		lo = l
	}
	d := &sc.c.at
	for p := lo; p < n; p++ {
		// Continuing the run kept from the last read costs only the new bytes.
		kept := sc.hvalid && sc.hq == p && sc.hEpoch == d.epoch
		if sc.debt > holdDebtLimit && !kept {
			return p
		}
		before := sc.work
		_, _, alive := sc.anchored(p)
		if !kept {
			sc.debt += sc.work - before
		}
		if alive {
			return p
		}
	}
	return n
}

const (
	holdCredit    = 2   // anchored steps each byte read pays for in liveStart
	holdDebtLimit = 256 // overdraft at which liveStart stops proving candidates dead
)

// run processes sc.buf as far as it can be decided and appends the result to
// sc.out. What cannot be decided yet stays in sc.buf.
func (sc *scanner) run(mode scanMode) {
	stalled := false
	for {
		if sc.pend > 0 {
			if !sc.resolve(mode) {
				stalled = true
				break
			}
			// A match end that leaves no thread behind is as good as the start
			// state: nothing live began before it.
			if sc.c.find.idle[sc.fs] {
				sc.last = sc.fed
			}
		}
		sc.yield()
		end := min(len(sc.buf), sc.fed+yieldBytes)
		var hit bool
		sc.fed, sc.fs, sc.last, hit = sc.c.runFind(sc.buf[:end], sc.fed, sc.fs, sc.last)
		if !hit {
			if sc.fed < len(sc.buf) {
				continue
			}
			break
		}
		if sc.fed > sc.cover {
			sc.pend = sc.fed
		} else if sc.c.find.idle[sc.fs] {
			sc.last = sc.fed
		}
	}

	n := len(sc.buf)
	if mode == scanEOF {
		sc.verbatim(n)
		if !sc.lazy {
			sc.buf = sc.buf[:0]
		}
		sc.fed, sc.fs, sc.last, sc.settled, sc.pend, sc.cover, sc.hold = 0, dfaStart, 0, 0, 0, 0, 0
		sc.region = sc.region[:0]
		sc.hvalid = false
		return
	}

	// Keep everything from the oldest start that can still become a match.
	h := sc.settled
	if !stalled {
		h = sc.liveStart()
		sc.settled = h
	}
	if mode == scanBoundary {
		sc.verbatim(n)
	} else {
		sc.verbatim(h)
	}
	sc.hold = h
	// Reclaim the decided prefix when nothing is held, or when it has become
	// the larger part of the window; moving the held tail on every call would
	// cost its length per byte read.
	if h == n || (h >= 4096 && h >= n/2) {
		sc.shift(h)
	}
}

// undecided is the number of bytes read but not yet reflected in the output.
func (sc *scanner) undecided() int {
	from := sc.hold
	if sc.cover > from {
		from = sc.cover
	}
	return len(sc.buf) - from
}

// shift drops buf[:h].
func (sc *scanner) shift(h int) {
	sc.hold = 0
	k := 0
	if h < len(sc.buf) {
		k = copy(sc.buf, sc.buf[h:])
	}
	sc.buf = sc.buf[:k]
	sub := func(v int) int {
		if v < h {
			return 0
		}
		return v - h
	}
	sc.fed, sc.last, sc.settled, sc.cover = sub(sc.fed), sub(sc.last), sub(sc.settled), sub(sc.cover)
	if sc.pend > 0 {
		sc.pend -= h
	}
	if sc.hvalid {
		if sc.hq < h {
			sc.hvalid = false
		} else {
			sc.hq -= h
			sc.hfed -= h
		}
	}
	if k == 0 && sc.pend == 0 {
		// Nothing is held, so no thread is live: an accepting state that left
		// none behind stands for the start state from here on.
		sc.fs, sc.last = dfaStart, 0
	}
}

// feed appends data to the window and scans it; the decided output is appended
// to sc.out. data must not be used by the caller afterwards.
func (sc *scanner) feed(data []byte, mode scanMode) {
	if len(data) == 0 && len(sc.buf) == 0 {
		return
	}
	if sc.debt -= holdCredit * len(data); sc.debt < 0 {
		sc.debt = 0
	}
	// With nothing held -- the usual case -- data is scanned where it is and
	// only a tail that has to be kept is copied.
	borrowed := len(sc.buf) == 0
	if borrowed {
		sc.own, sc.buf = sc.buf, data
	} else {
		sc.buf = append(sc.buf, data...)
	}
	sc.attach()
	sc.run(mode)
	sc.detach()
	if borrowed {
		sc.buf = append(sc.own[:0], sc.buf...)
	}
}

// maskAll masks every occurrence in a fully-buffered slice. An input without a
// match is returned as is, not copied.
func (m *secretMatcher) maskAll(buf []byte) []byte {
	if m == nil || len(buf) == 0 {
		return buf
	}
	sc := newScanner(m)
	sc.buf, sc.lazy = buf, true
	sc.attach()
	sc.run(scanEOF)
	sc.detach()
	if !sc.copied {
		return buf
	}
	return sc.out
}

// maskingReader streams bytes from src, masking the matcher's reflected values
// with their placeholders. It holds back only the bytes that can still turn
// into a match (see scanner.run), so a value spanning a read boundary is caught
// and an event that does not end in the beginning of a value passes at once.
// All secrets of a host are in the one matcher; readers are never chained.
// onEOF (optional) runs once the source is drained -- used to mask response
// trailers, whose values are only populated after the body is read.
type maskingReader struct {
	src    io.Reader
	sc     scanner
	out    []byte
	outOff int
	rbuf   []byte // reused read buffer, so a Read does not allocate per call
	done   bool   // src has ended; err is what it ended with
	err    error
	onEOF  func()
}

func newMaskingReader(src io.Reader, m *secretMatcher, onEOF func()) *maskingReader {
	return &maskingReader{src: src, sc: newScanner(m), onEOF: onEOF}
}

func (r *maskingReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for r.outOff == len(r.out) {
		if r.done {
			if r.err == io.EOF && r.onEOF != nil {
				r.onEOF()
				r.onEOF = nil
			}
			return 0, r.err
		}
		if r.rbuf == nil {
			r.rbuf = make([]byte, 32*1024)
		}
		n, err := r.src.Read(r.rbuf)
		if n == 0 && err == nil {
			continue
		}
		mode := scanMore
		if err != nil {
			// The stream ends here, cleanly or not. What was read is still
			// checked and delivered -- nothing held can grow into a match any
			// more -- and the error follows once it has been handed out.
			mode = scanEOF
			r.done, r.err = true, err
		}
		r.sc.out = r.out[:0]
		r.sc.feed(r.rbuf[:n], mode)
		r.out, r.outOff = r.sc.out, 0
	}
	n := copy(p, r.out[r.outOff:])
	r.outOff += n
	return n, nil
}

// maskHTTPHeader masks every value of an http.Header (used for headers and, once
// populated, trailers).
func maskHTTPHeader(h http.Header, m *secretMatcher) {
	for key, values := range h {
		for i, v := range values {
			if masked := string(m.maskAll([]byte(v))); masked != v {
				h[key][i] = masked
			}
		}
	}
}
