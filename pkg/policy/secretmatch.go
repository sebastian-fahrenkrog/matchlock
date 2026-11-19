package policy

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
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

type secretMatcher struct {
	prog        *nfaProg
	placeholder []byte
	maxLen      int // longest possible match in bytes
	b64Patterns int // Base64 patterns in the automaton, for diagnostics/tests
	caches      sync.Pool
}

func (m *secretMatcher) getCache() *matchCache {
	if c, ok := m.caches.Get().(*matchCache); ok {
		return c
	}
	return newMatchCache(m.prog)
}

func (m *secretMatcher) putCache(c *matchCache) { m.caches.Put(c) }

// valueMatcher returns the cached compiled matcher for (value, placeholder),
// building it once. Guarded by maskMu so it is safe to fill while e.mu is held
// as RLock.
func (e *Engine) valueMatcher(value, placeholder string) *secretMatcher {
	key := value + "\x00" + placeholder
	e.maskMu.Lock()
	defer e.maskMu.Unlock()
	if m, ok := e.maskMatchers[key]; ok {
		return m
	}
	m := buildSecretMatcher(value, placeholder)
	e.maskMatchers[key] = m
	return m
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

// buildSecretMatcher compiles the structural matcher for one secret value. The
// result is cached per value by the Engine, so this runs once per distinct
// value, not per response.
func buildSecretMatcher(value, placeholder string) *secretMatcher {
	if value == "" || placeholder == "" {
		return nil
	}
	root, b64Patterns := secretForms(value)
	return &secretMatcher{
		prog:        compileNFA(root),
		placeholder: []byte(placeholder),
		maxLen:      root.maxBytes(),
		b64Patterns: b64Patterns,
	}
}

// ---------------------------------------------------------------------------
// Scanning. One scanner serves the buffered and the streamed path, so both mask
// byte-identically: matches are non-overlapping, the leftmost start wins and at
// that start the longest match.
// ---------------------------------------------------------------------------

type scanner struct {
	m *secretMatcher
	c *matchCache

	buf  []byte // undecided bytes; everything before buf[0] has been emitted
	fed  int    // buf[:fed] has been consumed by the unanchored DFA
	fs   int32  // its state after buf[:fed]
	last int    // lower bound for the start of any thread live at fed

	// Anchored state for a held partial match starting at buf[0], so a match
	// arriving in small reads is not re-run from its first byte on every read.
	heldValid bool
	heldState int32
	heldFed   int
	heldEpoch int

	out     []byte
	matches int
	// Buffered mode: nothing is copied until the first match, so an unchanged
	// body is returned as is. skipped counts the input bytes emitted so far.
	lazy    []byte
	skipped int
}

func (sc *scanner) emit(seg []byte) {
	if sc.lazy != nil && sc.matches == 0 {
		sc.skipped += len(seg)
		return
	}
	sc.out = append(sc.out, seg...)
}

func (sc *scanner) emitPlaceholder() {
	if sc.lazy != nil && sc.matches == 0 {
		sc.out = make([]byte, 0, len(sc.lazy))
		sc.out = append(sc.out, sc.lazy[:sc.skipped]...)
	}
	sc.matches++
	sc.out = append(sc.out, sc.m.placeholder...)
}

// rebase drops buf[:k] and restarts the search at the new buf[0].
func (sc *scanner) rebase(k int) {
	sc.buf = sc.buf[k:]
	sc.fed, sc.fs, sc.last = 0, dfaStart, 0
	sc.heldValid = false
}

// run processes sc.buf as far as it can be decided. With eof nothing is held
// back; otherwise the undecided tail stays in sc.buf.
func (sc *scanner) run(eof bool) {
	for {
		var hit bool
		sc.fed, sc.fs, sc.last, hit = sc.c.runFind(sc.buf, sc.fed, sc.fs, sc.last)
		if !hit {
			sc.settle(eof)
			return
		}
		if !sc.resolve(eof) {
			return
		}
	}
}

// resolve is called when some match ends at sc.fed. It finds the leftmost
// position a match starts at and masks the longest match there. It returns false
// when that cannot be decided yet because the candidate may still grow.
func (sc *scanner) resolve(eof bool) bool {
	lo := sc.last
	if l := sc.fed - sc.m.maxLen; l > lo {
		lo = l
	}
	for p := lo; p < sc.fed; p++ {
		n, _, alive := sc.c.runAt(dfaStart, sc.buf[p:])
		if alive && !eof {
			sc.emit(sc.buf[:p])
			sc.rebase(p)
			return false
		}
		if n > 0 {
			sc.emit(sc.buf[:p])
			sc.emitPlaceholder()
			sc.rebase(p + n)
			return true
		}
	}
	// Not reachable: the match ending at fed starts within [lo, fed).
	sc.fs, sc.last = dfaStart, sc.fed
	return true
}

// settle is called when all of sc.buf has been searched without a match ending
// in it. It emits everything except the longest suffix that is still the
// beginning of a possible match -- the live state of the automaton, not a fixed
// window.
func (sc *scanner) settle(eof bool) {
	if eof || sc.fs == dfaStart {
		sc.emit(sc.buf)
		sc.rebase(len(sc.buf))
		return
	}
	hold, state := sc.liveSuffix()
	sc.emit(sc.buf[:hold])
	sc.buf = sc.buf[hold:]
	sc.fed -= hold
	sc.last = 0
	sc.heldValid = len(sc.buf) > 0
	sc.heldState, sc.heldFed, sc.heldEpoch = state, len(sc.buf), sc.c.at.epoch
}

// liveSuffix returns the start of the oldest partial match still live at the end
// of sc.buf (len(sc.buf) if none) and the anchored state reached from there.
func (sc *scanner) liveSuffix() (int, int32) {
	lo := sc.last
	if l := len(sc.buf) - sc.m.maxLen; l > lo {
		lo = l
	}
	for p := lo; p < len(sc.buf); p++ {
		state, from := dfaStart, p
		if p == 0 && sc.heldValid && sc.heldEpoch == sc.c.at.epoch {
			state, from = sc.heldState, sc.heldFed
		}
		if _, end, alive := sc.c.runAt(state, sc.buf[from:]); alive {
			return p, end
		}
	}
	return len(sc.buf), dfaDead
}

// maskAll masks every occurrence in a fully-buffered slice. An input without a
// match is returned as is, not copied.
func (m *secretMatcher) maskAll(buf []byte) []byte {
	if len(buf) == 0 {
		return buf
	}
	c := m.getCache()
	defer m.putCache(c)
	sc := scanner{m: m, c: c, buf: buf, fs: dfaStart, lazy: buf}
	sc.run(true)
	if sc.matches == 0 {
		return buf
	}
	return sc.out
}

// maskingReader streams bytes from src, masking one matcher's reflected value
// with the placeholder. It holds back only the bytes that can still turn into a
// match (see scanner.settle), so a value spanning a read boundary is caught and
// an event that does not end in the beginning of a value passes at once. For
// several secrets the readers are chained (one per matcher); placeholders never
// contain another secret, so order is irrelevant. onEOF (optional) runs once the
// source is drained -- used to mask response trailers, whose values are only
// populated after the body is read.
type maskingReader struct {
	src     io.Reader
	matcher *secretMatcher
	sc      *scanner
	held    []byte // backing store of the scanner's undecided tail
	out     []byte
	outOff  int
	rbuf    []byte // reused read buffer, so a Read does not allocate per call
	eof     bool
	onEOF   func()
}

// chainMaskingReaders wraps src with one maskingReader per matcher. onEOF is
// attached to the outermost reader, so it fires once the whole stream is drained.
func chainMaskingReaders(src io.Reader, matchers []*secretMatcher, onEOF func()) io.Reader {
	var r io.Reader = src
	for i, m := range matchers {
		mr := &maskingReader{src: r, matcher: m}
		if i == len(matchers)-1 {
			mr.onEOF = onEOF
		}
		r = mr
	}
	return r
}

func (r *maskingReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for r.outOff == len(r.out) {
		if r.eof {
			if r.sc != nil {
				r.matcher.putCache(r.sc.c)
				r.sc = nil
			}
			if r.onEOF != nil {
				r.onEOF()
				r.onEOF = nil
			}
			return 0, io.EOF
		}
		if r.rbuf == nil {
			r.rbuf = make([]byte, 32*1024)
			r.sc = &scanner{m: r.matcher, c: r.matcher.getCache(), fs: dfaStart}
		}
		n, err := r.src.Read(r.rbuf)
		if err == io.EOF {
			r.eof = true
		} else if err != nil {
			return 0, err
		}
		if n == 0 && !r.eof {
			continue
		}
		// The scanner works on held+new bytes and keeps its position in them, so
		// no byte is searched twice; afterwards only the undecided tail is kept.
		sc := r.sc
		work := append(r.held, r.rbuf[:n]...)
		sc.buf = work
		sc.out = r.out[:0]
		sc.run(r.eof)
		r.out, r.outOff = sc.out, 0
		k := copy(work, sc.buf)
		r.held = work[:k]
		sc.buf = r.held
	}
	n := copy(p, r.out[r.outOff:])
	r.outOff += n
	return n, nil
}

// maskBuffer applies every matcher to a fully-read slice.
func maskBuffer(buf []byte, matchers []*secretMatcher) []byte {
	for _, m := range matchers {
		buf = m.maskAll(buf)
	}
	return buf
}

// maskHeader masks every matcher across one header/trailer value.
func maskHeaderValue(v string, matchers []*secretMatcher) string {
	b := []byte(v)
	for _, m := range matchers {
		b = m.maskAll(b)
	}
	return string(b)
}

// maskHTTPHeader masks every value of an http.Header (used for headers and, once
// populated, trailers).
func maskHTTPHeader(h http.Header, matchers []*secretMatcher) {
	for key, values := range h {
		for i, v := range values {
			h[key][i] = maskHeaderValue(v, matchers)
		}
	}
}
