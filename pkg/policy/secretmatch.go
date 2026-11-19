package policy

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// This file builds a *structural* matcher for a secret value, rather than
// enumerating every encoded string a server might reflect it as. The idea:
// within one encoding family, each character of the value may independently
// appear in any of that family's legal spellings. A regexp (RE2, linear, no
// backtracking) expresses that per character as a small alternation and
// concatenates them, so mixed forms (e.g. %C3%b6, half-escaped JSON) and every
// framework's quirks are covered without listing any of them.
//
// Layering (a URL-encoded value reflected inside JSON, the httpbin "data" field
// where the body is JSON-escaped a second time, double URL-encoding, ...) is
// handled by composing a *canonical* inner encoding with a *full* structural
// outer layer. The inner layers are what we (or a deterministic serializer)
// produced, so a few canonical forms suffice; only the outermost, server-
// controlled layer needs full per-character freedom. This keeps the regexp
// small (its size is the per-byte cost of RE2), which deep full-freedom nesting
// would not.

const (
	// maxEntityZeros bounds the leading zeros accepted in an HTML numeric entity
	// (&#065;). Unbounded leading zeros would make the match length (and thus the
	// streaming hold-back window) unbounded, and every extra bound widens the
	// compiled program; real encoders emit at most one or two (&#039;).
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
)

type mnode struct {
	kind   nodeKind
	kids   []*mnode
	set    []rune
	lo, hi int
}

func mlit(r rune) *mnode         { return &mnode{kind: nChars, set: []rune{r}} }
func mchars(rs ...rune) *mnode   { return &mnode{kind: nChars, set: rs} }
func mseq(kids ...*mnode) *mnode { return &mnode{kind: nSeq, kids: kids} }
func malt(kids ...*mnode) *mnode { return &mnode{kind: nAlt, kids: kids} }
func mstar(lo, hi int, k *mnode) *mnode {
	return &mnode{kind: nStar, lo: lo, hi: hi, kids: []*mnode{k}}
}

// litString turns a fixed ASCII string into a seq of literals.
func litString(s string) *mnode {
	kids := make([]*mnode, 0, len(s))
	for _, r := range s {
		kids = append(kids, mlit(r))
	}
	return mseq(kids...)
}

func classEscape(r rune) string {
	switch r {
	case '\\', ']', '^', '-':
		return "\\" + string(r)
	}
	return string(r)
}

func (n *mnode) writeRegex(b *strings.Builder) {
	switch n.kind {
	case nChars:
		if len(n.set) == 1 {
			b.WriteString(regexp.QuoteMeta(string(n.set[0])))
			return
		}
		b.WriteByte('[')
		for _, r := range n.set {
			b.WriteString(classEscape(r))
		}
		b.WriteByte(']')
	case nSeq:
		for _, k := range n.kids {
			k.writeRegex(b)
		}
	case nAlt:
		b.WriteString("(?:")
		for i, k := range n.kids {
			if i > 0 {
				b.WriteByte('|')
			}
			k.writeRegex(b)
		}
		b.WriteByte(')')
	case nStar:
		b.WriteString("(?:")
		n.kids[0].writeRegex(b)
		b.WriteString("){")
		b.WriteString(strconv.Itoa(n.lo))
		b.WriteByte(',')
		b.WriteString(strconv.Itoa(n.hi))
		b.WriteByte('}')
	}
}

// addFirstBytes records every byte a match of n can begin with, returning
// whether n can match the empty string (so a following node also contributes
// leading bytes). Used to build a cheap prefilter: a position whose byte is not
// a possible first byte cannot start a match and is skipped without running the
// regex.
func (n *mnode) addFirstBytes(set *[256]bool) (nullable bool) {
	switch n.kind {
	case nChars:
		for _, r := range n.set {
			set[[]byte(string(r))[0]] = true
		}
		return false
	case nSeq:
		for _, k := range n.kids {
			if !k.addFirstBytes(set) {
				return false
			}
		}
		return true
	case nAlt:
		nullable := false
		for _, k := range n.kids {
			if k.addFirstBytes(set) {
				nullable = true
			}
		}
		return nullable
	case nStar:
		n.kids[0].addFirstBytes(set)
		return n.lo == 0
	}
	return false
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
// Alternatives are ordered encoded-forms first, literal last: with leftmost-
// first matching this makes the matcher prefer the longer encoded spelling when
// the bytes allow it (e.g. a trailing "&" written as "&#x26;"), so no tail of an
// encoding is left behind, without the cost of POSIX longest-match.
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

// htmlNamedEntities maps a rune to its common named HTML entity (without the
// surrounding & and ;). Covers the HTML metacharacters plus the Latin-1 letters
// a reflected password realistically contains.
var htmlNamedEntities = map[rune]string{
	'&': "amp", '<': "lt", '>': "gt", '"': "quot", '\'': "apos",
	' ': "nbsp",
	'ä': "auml", 'ö': "ouml", 'ü': "uuml",
	'Ä': "Auml", 'Ö': "Ouml", 'Ü': "Uuml",
	'ß': "szlig", 'é': "eacute", 'è': "egrave", 'à': "agrave",
	'ç': "ccedil", 'ñ': "ntilde",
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

// htmlEncodeRune: literal, named entity (if any), decimal &#..; or hex &#x..;,
// each numeric form with 0..maxEntityZeros leading zeros and any hex case.
func htmlEncodeRune(r rune) *mnode {
	var alts []*mnode
	if name, ok := htmlNamedEntities[r]; ok {
		alts = append(alts, mseq(mlit('&'), litString(name), mlit(';')))
	}
	dec := strconv.FormatInt(int64(r), 10)
	alts = append(alts, mseq(mlit('&'), mlit('#'), mstar(0, maxEntityZeros, mlit('0')), litString(dec), mlit(';')))
	hex := strconv.FormatInt(int64(r), 16)
	alts = append(alts, mseq(mlit('&'), mlit('#'), mchars('x', 'X'), mstar(0, maxEntityZeros, mlit('0')), hexDigitsAnyCase(hex), mlit(';')))
	alts = append(alts, mlit(r)) // literal last
	return malt(alts...)
}

// ---------------------------------------------------------------------------
// Canonical inner encodings (concrete strings, a small set) for layering.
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

func htmlCanon(v string) []string {
	return dedupStrings([]string{htmlEscapeNamed(v), htmlStd(v)})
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
// 8-bit charset). Those bytes are not valid UTF-8, so regexp cannot target them;
// they are matched as a literal instead.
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
	re          *regexp.Regexp  // anchored (\A...), leftmost-longest, run at candidates
	firstByte   [256]bool       // possible first bytes of any match (prefilter)
	literals    [][]byte        // raw byte patterns regexp cannot target (Latin-1)
	b64         []base64Pattern // Base64 of the value and its encoded forms
	placeholder []byte
	maxLen      int
	reSize      int // compiled-pattern length, for diagnostics/tests
}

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

// buildSecretMatcher compiles the structural matcher for one secret value. The
// result is cached per value by the Engine, so this runs once per distinct
// value, not per response.
func buildSecretMatcher(value, placeholder string) *secretMatcher {
	if value == "" || placeholder == "" {
		return nil
	}

	alts := []*mnode{
		// Single layer, full spelling freedom (also matches the raw value, since
		// every character's literal form is one of its spellings).
		encodeValueFull(value, urlEncodeRune),
		encodeValueFull(value, jsonEncodeRune),
		encodeValueFull(value, htmlEncodeRune),
	}
	// Two layers: canonical inner, full structural outer.
	addOuter := func(inners []string, outer func(rune) *mnode) {
		for _, s := range inners {
			alts = append(alts, encodeValueFull(s, outer))
		}
	}
	addOuter(urlCanon(value), jsonEncodeRune)  // URL in JSON
	addOuter(htmlCanon(value), jsonEncodeRune) // HTML entity in JSON
	addOuter(jsonCanon(value), htmlEncodeRune) // JSON in HTML
	addOuter(urlCanon(value), htmlEncodeRune)  // URL in HTML (href reflected, escaped)
	// Double URL-encoding (a redirect param re-encoded): both layers are the
	// server's, so give both full spelling freedom. URL's per-character encoding
	// is small, so the compiled program stays modest.
	alts = append(alts, encodeNode(encodeValueFull(value, urlEncodeRune), urlEncodeRune))
	// JSON nested up to four layers deep. A server re-serializes consistently, so
	// at each inner layer one of a few canonical serializers is applied (each a
	// single concrete string, not the product of per-character spellings); the
	// outermost, server-controlled layer gets full spelling freedom. The
	// serializers differ exactly where frameworks differ -- non-ASCII kept literal
	// (Go) vs. \uXXXX (Python/PHP ensure_ascii), HTML-escaped (Go/.NET), and `/`
	// as `\/` (PHP) -- so Python ensure_ascii and PHP `\/` are caught at every
	// depth, not only depth 2.
	jsonSerializers := []func(string) string{
		func(s string) string { return jsonEscapeGo(s, false) },                                                  // Go, non-ASCII literal
		func(s string) string { return jsonEscapeGo(s, true) },                                                   // Go, HTML-escaped
		func(s string) string { return asciiFold(jsonEscapeGo(s, false), false) },                                // Python ensure_ascii
		func(s string) string { return asciiFold(jsonEscapeGo(s, true), false) },                                 // .NET-style HTML+ascii
		func(s string) string { return asciiFold(strings.ReplaceAll(jsonEscapeGo(s, false), "/", `\/`), false) }, // PHP json_encode
	}
	for _, ser := range jsonSerializers {
		chain := value
		for depth := 2; depth <= 4; depth++ {
			chain = ser(chain) // value serialized (depth-1) times
			alts = append(alts, encodeValueFull(chain, jsonEncodeRune))
		}
	}

	root := malt(alts...)
	var b strings.Builder
	root.writeRegex(&b)
	pattern := b.String()
	// Anchored (\A), leftmost-longest: the matcher is run only at prefilter
	// candidate positions and must match exactly there. Longest makes it take the
	// full encoding of the final character even when a shorter family would also
	// match its literal form there (otherwise a trailing "&" written as "&#x26;"
	// would mask only "&" and leave "#x26;" behind), across all families.
	re := regexp.MustCompile(`\A(?:` + pattern + `)`)
	re.Longest()

	var firstByte [256]bool
	root.addFirstBytes(&firstByte)

	maxLen := root.maxBytes()

	// Latin-1 raw bytes (a legacy-charset response) cannot be targeted by regexp.
	var literals [][]byte
	if lat, ok := latin1Bytes(value); ok && len(lat) >= minLiteralPattern {
		literals = append(literals, lat)
	}

	// Base64 of the raw value and of its canonical encoded forms (so base64 of a
	// JSON/URL-escaped value is caught too, including when the value contains " or
	// \). Each pattern's first byte and the longest boundary feed the prefilter
	// and the hold-back window.
	b64forms := [][]byte{[]byte(value)}
	for _, f := range jsonCanon(value) {
		b64forms = append(b64forms, []byte(f))
	}
	for _, f := range urlCanon(value) {
		b64forms = append(b64forms, []byte(f))
	}
	var b64 []base64Pattern
	b64seen := make(map[string]struct{})
	for _, f := range b64forms {
		for _, p := range base64PatternsFor(f) {
			k := string(p.middle)
			if _, dup := b64seen[k]; dup {
				continue
			}
			b64seen[k] = struct{}{}
			b64 = append(b64, p)
		}
	}

	// Prefilter first bytes: regex starts, Latin-1 literal start, Base64 middle
	// start (boundary chars are reached by looking back from the middle, so they
	// need not be prefilter starts).
	for _, lit := range literals {
		firstByte[lit[0]] = true
		if len(lit) > maxLen {
			maxLen = len(lit)
		}
	}
	for i := range b64 {
		firstByte[b64[i].middle[0]] = true
		span := len(b64[i].middle)
		if b64[i].hasLead {
			span++
		}
		if b64[i].hasTail {
			span++
		}
		if span > maxLen {
			maxLen = span
		}
	}

	return &secretMatcher{
		re:          re,
		firstByte:   firstByte,
		literals:    literals,
		b64:         b64,
		placeholder: []byte(placeholder),
		maxLen:      maxLen,
		reSize:      len(pattern),
	}
}

// matchAt returns the longest match of the value starting at (or, for a Base64
// left boundary, just before) position i in buf, as a [start,end) span. A match
// is tried only at prefilter candidates. start may be i-1 when a Base64 leading
// boundary character precedes the middle and has not yet been emitted
// (start >= emitFrom guarantees that).
func (m *secretMatcher) matchAt(buf []byte, i, emitFrom int) (start, end int, ok bool) {
	start, end = i, i
	// Regex (anchored, leftmost-longest) over a bounded window.
	hi := i + m.maxLen
	if hi > len(buf) {
		hi = len(buf)
	}
	if loc := m.re.FindIndex(buf[i:hi]); loc != nil && loc[0] == 0 && loc[1] > 0 {
		end, ok = i+loc[1], true
	}
	// Latin-1 raw-byte literals.
	for _, lit := range m.literals {
		if bytes.HasPrefix(buf[i:], lit) && i+len(lit) > end {
			start, end, ok = i, i+len(lit), true
		}
	}
	// Base64, with optional boundary characters.
	for k := range m.b64 {
		p := &m.b64[k]
		if !bytes.HasPrefix(buf[i:], p.middle) {
			continue
		}
		s, e := i, i+len(p.middle)
		if p.hasLead && i-1 >= emitFrom && p.lead[buf[i-1]] {
			s = i - 1
		}
		if p.hasTail && e < len(buf) && p.tail[buf[e]] {
			e++
		}
		if e-s > end-start {
			start, end, ok = s, e, true
		}
	}
	return start, end, ok
}

// scan masks buf left-to-right. It runs the matcher only at prefilter candidate
// bytes and, when !eof, stops at the first candidate whose match window is not
// yet fully buffered, returning how many leading bytes were processed so the
// caller can drop them (processed bytes are never re-scanned). At eof everything
// is flushed.
func (m *secretMatcher) scan(buf []byte, eof bool) (out []byte, consumed int) {
	emitFrom, i := 0, 0
	for i < len(buf) {
		if !m.firstByte[buf[i]] {
			i++
			continue
		}
		if !eof && i+m.maxLen > len(buf) {
			break // match window may extend past the buffer; wait for more
		}
		s, e, ok := m.matchAt(buf, i, emitFrom)
		if ok {
			out = append(out, buf[emitFrom:s]...)
			out = append(out, m.placeholder...)
			i, emitFrom = e, e
			continue
		}
		i++
	}
	out = append(out, buf[emitFrom:i]...)
	return out, i
}

// maskAll masks every occurrence in a fully-buffered slice.
func (m *secretMatcher) maskAll(buf []byte) []byte {
	out, _ := m.scan(buf, true)
	return out
}

// maskingReader streams bytes from src, masking one matcher's reflected value
// with the placeholder and holding back a bounded window so a match spanning a
// read boundary is still caught. For several secrets the readers are chained
// (one per matcher); placeholders never contain another secret, so order is
// irrelevant. onEOF (optional) runs once the source is drained -- used to mask
// response trailers, whose values are only populated after the body is read.
type maskingReader struct {
	src     io.Reader
	matcher *secretMatcher
	buf     []byte
	out     []byte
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
	for len(r.out) == 0 {
		if r.eof && len(r.buf) == 0 {
			if r.onEOF != nil {
				r.onEOF()
				r.onEOF = nil
			}
			return 0, io.EOF
		}
		if !r.eof {
			if r.rbuf == nil {
				r.rbuf = make([]byte, 32*1024)
			}
			n, err := r.src.Read(r.rbuf)
			if n > 0 {
				r.buf = append(r.buf, r.rbuf[:n]...)
			}
			if err == io.EOF {
				r.eof = true
			} else if err != nil {
				return 0, err
			}
		}
		// Scan only the buffered bytes; scan() processes a prefix and reports how
		// much was consumed, retaining only an unresolved tail (from the first
		// candidate whose window is incomplete). Processed bytes are dropped, so
		// nothing is re-scanned as the stream grows.
		masked, consumed := r.matcher.scan(r.buf, r.eof)
		if len(masked) > 0 {
			r.out = append(r.out, masked...)
		}
		if consumed > 0 {
			r.buf = r.buf[consumed:]
		}
	}
	n := copy(p, r.out)
	r.out = r.out[n:]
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
