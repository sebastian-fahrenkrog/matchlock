package policy

import (
	"encoding/base64"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// maskResponseBody runs a plain buffered response through OnResponse for a host
// with a body-replacement secret and returns the masked body.
func maskResponseBody(t *testing.T, e *Engine, host, body string) string {
	t.Helper()
	resp := &http.Response{
		StatusCode:    200,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": {"text/plain"}},
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
	}
	out, err := e.OnResponse(resp, nil, host)
	require.NoError(t, err)
	got, err := io.ReadAll(out.Body)
	require.NoError(t, err)
	return string(got)
}

// ---- independent reference encoders (NOT the production ones) --------------

func refPyJSON(s string) string { // python json.dumps default
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 || r >= 0x80 {
				if r > 0xFFFF {
					r1, r2 := utf16.EncodeRune(r)
					fmt.Fprintf(&b, `\u%04x\u%04x`, r1, r2)
				} else {
					fmt.Fprintf(&b, `\u%04x`, r)
				}
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

func refPhpJSON(s string) string { // PHP json_encode: \/ for slash, \uXXXX lower
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '/':
			b.WriteString(`\/`)
		default:
			if r < 0x20 || r >= 0x80 {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

func refDotnetJSON(s string) string { // System.Text.Json: escape " \ & < > ' + and non-ascii, UPPER \u
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"', '&', '<', '>', '\'', '+':
			fmt.Fprintf(&b, `\u%04X`, r)
		default:
			if r < 0x20 || r >= 0x80 {
				fmt.Fprintf(&b, `\u%04X`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

func refOurInnerJSON(s string) string { // matchlock's own substitution (HTML off, non-ascii literal)
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		default:
			if r < 0x20 {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

func refReplacer(pairs ...string) func(string) string {
	r := strings.NewReplacer(pairs...)
	return func(s string) string { return r.Replace(s) }
}

func refURL(leave string, spaceToPlus bool) func(string) string {
	return func(s string) string {
		var b strings.Builder
		for _, by := range []byte(s) {
			c := rune(by)
			switch {
			case (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || strings.ContainsRune(leave, c):
				b.WriteByte(by)
			case by == ' ' && spaceToPlus:
				b.WriteByte('+')
			default:
				fmt.Fprintf(&b, "%%%02X", by)
			}
		}
		return b.String()
	}
}

func refLatin1Raw(s string) string {
	b := make([]byte, 0, len(s))
	for _, r := range s {
		b = append(b, byte(r))
	}
	return string(b)
}

func TestSecretMatcher_FrameworkTable(t *testing.T) {
	rich := `p&ss wörd"x='+/~<y>`
	latin := "wörd-secret-ö"
	cases := []struct {
		name string
		enc  func(string) string
		val  string
	}{
		{"python json.dumps", refPyJSON, rich},
		{"php json_encode (\\/)", refPhpJSON, rich},
		{"dotnet System.Text.Json", refDotnetJSON, rich},
		{"jinja tojson", refReplacer(`"`, `\"`, "\\", "\\\\", "<", "\\u003c", ">", "\\u003e", "&", "\\u0026", "'", "\\u0027"), rich},
		{"php htmlspecialchars (&#039;)", refReplacer("&", "&amp;", `"`, "&quot;", "'", "&#039;", "<", "&lt;", ">", "&gt;"), rich},
		{"django escape (&#x27;)", refReplacer("&", "&amp;", `"`, "&quot;", "'", "&#x27;", "<", "&lt;", ">", "&gt;"), rich},
		{"&apos; named", refReplacer("&", "&amp;", "'", "&apos;", `"`, "&quot;", "<", "&lt;", ">", "&gt;"), rich},
		{"hex entities", refReplacer("&", "&amp;", `"`, "&#x22;", "'", "&#x27;", "<", "&#x3C;", ">", "&#x3E;"), rich},
		{"ENT_NOQUOTES", refReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;"), rich},
		{"htmlentities (&ouml;)", refReplacer("&", "&amp;", `"`, "&quot;", "<", "&lt;", ">", "&gt;", "ö", "&ouml;"), rich},
		{"js encodeURIComponent", refURL("-_.!~*'()", false), rich},
		{"php urlencode", refURL("-_.", true), rich},
		{"java URLEncoder (~=%7E)", refURL("-_.*", true), rich},
		{"python quote (/ literal)", refURL("/_.-~", false), rich},
		{"double URL-encoded", func(s string) string { return refURL("-_.!~*'()", false)(refURL("-_.!~*'()", false)(s)) }, rich},
		{"JSON in JSON (httpbin data)", func(s string) string { return refPyJSON(refOurInnerJSON(s)) }, rich},
		{"latin-1 raw bytes", refLatin1Raw, latin},
		{"latin-1 %XX", refURL("", false), latin},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, ph := bodySecretEngine(t, tc.val, "POST /post")
			reflected := tc.enc(tc.val)
			in := "PREFIX[" + reflected + "]SUFFIX"
			out := maskResponseBody(t, e, "app.guestoo.de", in)
			assert.Equal(t, "PREFIX["+ph+"]SUFFIX", out, "reflected=%q", reflected)
		})
	}
}

// randEncode picks a random valid spelling per character for the given family
// (0=url,1=json,2=html); non-ASCII runes are kept whole. Independent of the
// production encoders, so the property test is not tautological.
func randEncode(value string, fam int, rng *rand.Rand) string {
	var b strings.Builder
	randPct := func(by byte) string {
		d := "0123456789abcdef"
		up := func(c byte) byte {
			if c >= 'a' && c <= 'f' && rng.Intn(2) == 0 {
				return c - 32
			}
			return c
		}
		return "%" + string(up(d[by>>4])) + string(up(d[by&0xF]))
	}
	randU := func(cu uint16) string {
		h := fmt.Sprintf("%04x", cu)
		out := []byte("\\u")
		for i := 0; i < 4; i++ {
			c := h[i]
			if c >= 'a' && c <= 'f' && rng.Intn(2) == 0 {
				c -= 32
			}
			out = append(out, c)
		}
		return string(out)
	}
	switch fam {
	case 0: // URL
		for _, r := range value {
			if r >= 0x80 {
				if rng.Intn(2) == 0 {
					b.WriteRune(r)
				} else {
					for _, by := range []byte(string(r)) {
						b.WriteString(randPct(by))
					}
				}
				continue
			}
			by := byte(r)
			switch rng.Intn(3) {
			case 0:
				b.WriteByte(by)
			case 1:
				if by == ' ' {
					b.WriteByte('+')
				} else {
					b.WriteString(randPct(by))
				}
			default:
				b.WriteString(randPct(by))
			}
		}
	case 1: // JSON
		short := map[rune]string{'"': `\"`, '\\': `\\`, '/': `\/`, '\n': `\n`, '\r': `\r`, '\t': `\t`}
		for _, r := range value {
			choice := rng.Intn(3)
			if r == '"' || r == '\\' {
				choice = 1 + rng.Intn(2)
			}
			switch choice {
			case 0:
				b.WriteRune(r)
			case 1:
				if s, ok := short[r]; ok {
					b.WriteString(s)
				} else if r <= 0xFFFF {
					b.WriteString(randU(uint16(r)))
				} else {
					r1, r2 := utf16.EncodeRune(r)
					b.WriteString(randU(uint16(r1)) + randU(uint16(r2)))
				}
			default:
				if r <= 0xFFFF {
					b.WriteString(randU(uint16(r)))
				} else {
					r1, r2 := utf16.EncodeRune(r)
					b.WriteString(randU(uint16(r1)) + randU(uint16(r2)))
				}
			}
		}
	case 2: // HTML
		for _, r := range value {
			switch rng.Intn(3) {
			case 0:
				b.WriteRune(r)
			case 1:
				fmt.Fprintf(&b, "&#%s%d;", strings.Repeat("0", rng.Intn(3)), r)
			default:
				x := "x"
				if rng.Intn(2) == 0 {
					x = "X"
				}
				hx := fmt.Sprintf("%x", r)
				if rng.Intn(2) == 0 {
					hx = strings.ToUpper(hx)
				}
				fmt.Fprintf(&b, "&#%s%s%s;", x, strings.Repeat("0", rng.Intn(3)), hx)
			}
		}
	}
	return b.String()
}

func TestSecretMatcher_PropertyRandomSpellings(t *testing.T) {
	// Fixed seed for reproducibility; it is printed on any failure so the exact
	// case can be replayed.
	const seed int64 = 1
	rng := rand.New(rand.NewSource(seed))
	alphabet := []rune(`abcXYZ0&=+%/~<>"' äöüß`)
	randStr := func(n int) string {
		rs := make([]rune, n)
		for i := range rs {
			rs[i] = alphabet[rng.Intn(len(alphabet))]
		}
		return string(rs)
	}
	for iter := 0; iter < 3000; iter++ {
		value := randStr(8 + rng.Intn(14)) // at least the body-secret floor
		e, ph := bodySecretEngine(t, value, "POST /post")
		m := e.valueMatcher(value, ph)
		require.NotNil(t, m)
		fam := rng.Intn(3)
		enc := randEncode(value, fam, rng)
		var pre, post string
		for {
			pre = randStr(rng.Intn(10))
			if !strings.Contains(pre, value) {
				break
			}
		}
		for {
			post = randStr(rng.Intn(10))
			if !strings.Contains(post, value) {
				break
			}
		}
		got := string(m.maskAll([]byte(pre + enc + post)))
		require.Equalf(t, pre+ph+post, got, "seed=%d iter=%d fam=%d value=%q enc=%q", seed, iter, fam, value, enc)
		// control: text without the value is unchanged
		ctrl := pre + post
		if !strings.Contains(ctrl, value) {
			require.Equalf(t, ctrl, string(m.maskAll([]byte(ctrl))), "seed=%d iter=%d control changed for value=%q", seed, iter, value)
		}
	}
}

func TestSecretMatcher_DeepJSONNesting(t *testing.T) {
	value := `p&ss/wörd"x` // contains / (PHP \/) and non-ASCII (ensure_ascii)
	e, ph := bodySecretEngine(t, value, "POST /post")
	m := e.valueMatcher(value, ph)
	require.NotNil(t, m)
	for depth := 2; depth <= 4; depth++ {
		py := value
		php := value
		for i := 0; i < depth; i++ {
			py = refPyJSON(py)
			php = refPhpJSON(php)
		}
		pyOut := string(m.maskAll([]byte("A[" + py + "]B")))
		assert.NotContainsf(t, pyOut, value, "python ensure_ascii depth %d", depth)
		assert.Containsf(t, pyOut, ph, "python ensure_ascii depth %d", depth)
		phpOut := string(m.maskAll([]byte("A[" + php + "]B")))
		assert.NotContainsf(t, phpOut, value, "php \\/ depth %d", depth)
		assert.Containsf(t, phpOut, ph, "php \\/ depth %d", depth)
	}
}

func TestSecretMatcher_Base64OfEncodedForms(t *testing.T) {
	// A value with " and \ , base64'd in its JSON-escaped form (what a server that
	// base64s a JSON token emits).
	value := `a"b\c/d-value`
	e, ph := bodySecretEngine(t, value, "POST /post")
	m := e.valueMatcher(value, ph)
	require.NotNil(t, m)
	jsonForm := refOurInnerJSON(value) // a\"b\\c/d-value
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
		blob := enc.EncodeToString([]byte(jsonForm))
		out := string(m.maskAll([]byte("x" + blob + "y")))
		assert.Containsf(t, out, ph, "base64 of JSON form not masked: blob=%q", blob)
	}
}

// A Base64 blob of prefix+value: every character that carries a value bit is
// masked -- including the boundary character shared with the prefix -- and
// every other character is kept. The expected output is exact, and the same
// buffered and streamed, with the blob at the very start of the body (where a
// stream reader once let the boundary character go) and embedded in text.
func TestSecretMatcher_Base64BoundaryMasked(t *testing.T) {
	value := `p&ss wörd"x`
	e, ph := bodySecretEngine(t, value, "POST /post")
	m := e.valueMatcher(value, ph)
	require.NotNil(t, m)
	for _, prefix := range []string{"", ":", "u:", "abc", "use:", "user:", "users:"} {
		for _, suffix := range []string{"", "Z", "ZZ"} {
			for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
				blob := enc.EncodeToString([]byte(prefix + value + suffix))
				firstValChar := (8 * len(prefix)) / 6                // first char carrying a value bit
				afterValChar := (8*(len(prefix)+len(value)) + 5) / 6 // first char carrying none
				want := blob[:firstValChar] + ph + blob[afterValChar:]
				msg := fmt.Sprintf("prefix=%q suffix=%q blob=%q", prefix, suffix, blob)
				assert.Equal(t, want, string(m.maskAll([]byte(blob))), "buffered, "+msg)
				assert.Equal(t, "<<"+want+">>", string(m.maskAll([]byte("<<"+blob+">>"))), "buffered embedded, "+msg)
				for _, size := range []int{1, 16, 4096} {
					r := chainMaskingReaders(&chunkReader{data: []byte(blob), size: size}, []*secretMatcher{m}, nil)
					got, err := io.ReadAll(r)
					require.NoError(t, err)
					assert.Equalf(t, want, string(got), "stream read=%d, %s", size, msg)
				}
			}
		}
	}
}

// A value ending or starting with "&" reflected as an HTML entity must be masked
// in full (across family boundaries), leaving no "#x26;" / "amp;" tail.
func TestSecretMatcher_CrossFamilyBoundaries(t *testing.T) {
	cases := []struct {
		name    string
		value   string
		reflect func(string) string
	}{
		{"trailing & as &#38;", "my-secret-&", func(s string) string { return strings.TrimSuffix(s, "&") + "&#38;" }},
		{"trailing & as &amp;", "my-secret-&", func(s string) string { return strings.TrimSuffix(s, "&") + "&amp;" }},
		{"leading & as &#x26;", "&-my-secret", func(s string) string { return "&#x26;" + strings.TrimPrefix(s, "&") }},
		{"trailing \\ as JSON \\\\", "my-secret-\\", func(s string) string { return strings.TrimSuffix(s, "\\") + "\\\\" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, ph := bodySecretEngine(t, tc.value, "POST /post")
			m := e.valueMatcher(tc.value, ph)
			require.NotNil(t, m)
			in := "PRE[" + tc.reflect(tc.value) + "]POST"
			out := string(m.maskAll([]byte(in)))
			assert.Equal(t, "PRE["+ph+"]POST", out, "reflected=%q", tc.reflect(tc.value))
		})
	}
}

func TestSecretMatcher_Base64AllAlignments(t *testing.T) {
	for _, value := range []string{"S3cr3tValue", "wörd-pass", `p&ss wörd"x`} {
		e, ph := bodySecretEngine(t, value, "POST /post")
		m := e.valueMatcher(value, ph)
		require.NotNil(t, m)
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
			for pre := 0; pre < 6; pre++ {
				for suf := 0; suf < 4; suf++ {
					whole := strings.Repeat("A", pre) + value + strings.Repeat("B", suf)
					blob := enc.WithPadding(base64.NoPadding).EncodeToString([]byte(whole))
					out := string(m.maskAll([]byte("lead " + blob + " tail")))
					assert.Containsf(t, out, ph, "value=%q pre=%d suf=%d blob=%q", value, pre, suf, blob)
				}
			}
		}
	}
}

func TestSecretMatcher_StreamingOneBytePerRead(t *testing.T) {
	cases := []struct {
		name  string
		value string
		enc   func(string) string
	}{
		{"url", `p&ss wörd"x`, refURL("-_.!~*'()", false)},
		{"json", `p&ss wörd"x`, refPyJSON},
		{"html", `p&ss wörd"x`, refReplacer("&", "&amp;", `"`, "&quot;", "'", "&#x27;", "<", "&lt;", ">", "&gt;")},
		{"json-in-json", `a"b\c ä`, func(s string) string { return refPyJSON(refOurInnerJSON(s)) }},
		{"latin1-raw", "wörd-secret-ö", refLatin1Raw},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, ph := bodySecretEngine(t, tc.value, "POST /post")
			m := e.valueMatcher(tc.value, ph)
			require.NotNil(t, m)
			full := "leading----" + tc.enc(tc.value) + "----trailing"
			r := chainMaskingReaders(&oneByteReader{data: []byte(full)}, []*secretMatcher{m}, nil)
			got, err := io.ReadAll(r)
			require.NoError(t, err)
			assert.Equal(t, "leading----"+ph+"----trailing", string(got))
		})
	}
}

func TestSecretMatcher_NoFalsePositiveOnNearMiss(t *testing.T) {
	e, _ := bodySecretEngine(t, "passwordZ9", "POST /post")
	m := e.valueMatcher("passwordZ9", e.GetPlaceholder("PW"))
	require.NotNil(t, m)
	clean := "the password field: pass, passwordZ, a password here, nearly passwordZx"
	require.NotContains(t, clean, "passwordZ9")
	assert.Equal(t, clean, string(m.maskAll([]byte(clean))), "a value-free text must be left byte-for-byte unchanged")
}

// Response trailers that reflect the secret are masked once the body is drained.
func TestSecretMatcher_TrailersMasked(t *testing.T) {
	value := "trailerSecretValue"
	e, ph := bodySecretEngine(t, value, "POST /post")
	body := "body-with-" + value + "-inside and chunked"
	resp := &http.Response{
		StatusCode:       200,
		ProtoMajor:       1,
		ProtoMinor:       1,
		Header:           http.Header{"Content-Type": {"text/plain"}},
		TransferEncoding: []string{"chunked"},
		Trailer:          http.Header{"X-Echo": {"echo " + value}},
		Body:             io.NopCloser(strings.NewReader(body)),
		ContentLength:    -1,
	}
	out, err := e.OnResponse(resp, nil, "app.guestoo.de")
	require.NoError(t, err)
	got, err := io.ReadAll(out.Body) // draining the body triggers trailer masking
	require.NoError(t, err)
	assert.NotContains(t, string(got), value)
	assert.Equal(t, "echo "+ph, out.Trailer.Get("X-Echo"), "trailer value masked after body drained")
}
