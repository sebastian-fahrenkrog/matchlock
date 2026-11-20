package policy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The fixtures under testdata/secretmask are the outputs of real runtimes
// (Python 3, PHP 8, Node) for a set of awkward values, recorded once so the
// tests need none of them installed. Each entry carries the encoded value ("in")
// and the same encoding of a token ("want"), both Base64, or a document
// ("plain") together with the encoded form of the value inside it ("form").

const fixtureToken = "PLACEHOLDERTOKEN"

type maskFixture struct {
	Name  string `json:"name"`
	Val   int    `json:"val"`
	In    string `json:"in"`
	Want  string `json:"want"`
	Plain string `json:"plain"`
	Form  string `json:"form"`
}

func fixtureValues(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "secretmask", "values.json"))
	require.NoError(t, err)
	var vals []string
	require.NoError(t, json.Unmarshal(raw, &vals))
	return vals
}

func fixtures(t *testing.T) []maskFixture {
	t.Helper()
	var all []maskFixture
	for _, f := range []string{"fx-py.json", "fx-php.json", "fx-js.json"} {
		raw, err := os.ReadFile(filepath.Join("testdata", "secretmask", f))
		require.NoError(t, err)
		var fx []maskFixture
		require.NoError(t, json.Unmarshal(raw, &fx))
		all = append(all, fx...)
	}
	require.NotEmpty(t, all)
	return all
}

func unb64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	require.NoError(t, err)
	return b
}

var streamReadSizes = []int{1, 16, 4096}

func maskStream(t *testing.T, m *secretMatcher, in []byte, readSize int) string {
	t.Helper()
	got, err := io.ReadAll(newMaskingReader(&chunkReader{data: in, size: readSize}, m, nil))
	require.NoError(t, err)
	return string(got)
}

// requireMasked asserts the exact masked output, buffered and at every stream
// read size.
func requireMasked(t *testing.T, m *secretMatcher, in, want, msg string) {
	t.Helper()
	require.Equalf(t, want, string(m.maskAll([]byte(in))), "buffered: %s in=%q", msg, in)
	for _, size := range streamReadSizes {
		require.Equalf(t, want, maskStream(t, m, []byte(in), size), "stream read=%d: %s in=%q", size, msg, in)
	}
}

func fixtureMatcher(t *testing.T, value string) (*secretMatcher, string) {
	t.Helper()
	e, ph := bodySecretEngine(t, value, "POST /post")
	m := e.valueMatcher(value, ph)
	require.NotNil(t, m)
	return m, ph
}

func TestSecretMask_RuntimeFixtures(t *testing.T) {
	vals := fixtureValues(t)
	n := 0
	for _, f := range fixtures(t) {
		if f.In == "" {
			continue
		}
		n++
		m, ph := fixtureMatcher(t, vals[f.Val])
		in := string(unb64(t, f.In))
		want := strings.ReplaceAll(string(unb64(t, f.Want)), fixtureToken, ph)
		requireMasked(t, m, in, want, fmt.Sprintf("%s v%d", f.Name, f.Val))
		if json.Valid([]byte(in)) {
			assert.Truef(t, json.Valid(m.maskAll([]byte(in))), "%s v%d: masked JSON must stay valid", f.Name, f.Val)
		}
	}
	require.Greater(t, n, 300, "fixture files look truncated")
}

// ---- hand-written encoders for forms no recorded runtime produces ----------

func handPct(leave string, plus bool, hexFn func(i int, b byte) string) func(string) string {
	return func(s string) string {
		var b strings.Builder
		for i, by := range []byte(s) {
			c := rune(by)
			switch {
			case by < 0x80 && ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || strings.ContainsRune(leave, c)):
				b.WriteByte(by)
			case by == ' ' && plus:
				b.WriteByte('+')
			default:
				b.WriteString(hexFn(i, by))
			}
		}
		return b.String()
	}
}

func hexMixed(i int, b byte) string {
	const lo, up = "0123456789abcdef", "0123456789ABCDEF"
	if i%2 == 0 {
		return "%" + string(lo[b>>4]) + string(up[b&15])
	}
	return "%" + string(up[b>>4]) + string(lo[b&15])
}

func hexLower(_ int, b byte) string { return fmt.Sprintf("%%%02x", b) }
func hexUpper(_ int, b byte) string { return fmt.Sprintf("%%%02X", b) }

func handLatin1(s string) string {
	out := make([]byte, 0, len(s))
	for _, r := range s {
		if r > 0xFF {
			return s
		}
		out = append(out, byte(r))
	}
	return string(out)
}

// jsonSwitches is a JSON string serializer with the switches real serializers
// differ in, each independent of the others.
type jsonSwitches struct {
	slash    bool   // "/" as "\/"
	ascii    bool   // non-ASCII as \uXXXX
	upper    bool   // upper-case hex
	escape   string // extra ASCII characters written as \u00XX
	quoteHex bool   // `"` as " instead of \"
}

func (sw jsonSwitches) String() string {
	return fmt.Sprintf("slash=%v ascii=%v upper=%v escape=%q quoteHex=%v", sw.slash, sw.ascii, sw.upper, sw.escape, sw.quoteHex)
}

func (sw jsonSwitches) encode(s string) string {
	var b strings.Builder
	f := `\u%04x`
	if sw.upper {
		f = `\u%04X`
	}
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == '"' && !sw.quoteHex:
			b.WriteString(`\"`)
		case r == '/' && sw.slash:
			b.WriteString(`\/`)
		case r == '"', strings.ContainsRune(sw.escape, r), r < 0x20, r >= 0x80 && sw.ascii:
			fmt.Fprintf(&b, f, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// nest serializes {"user":"bob","pw":s} and wraps the result depth-1 more times
// as a string member, like the recorded runtimes do.
func (sw jsonSwitches) nest(depth int) func(string) string {
	return func(s string) string {
		doc := `{"user":"bob","pw":"` + sw.encode(s) + `"}`
		for i := 1; i < depth; i++ {
			doc = `{"data":"` + sw.encode(doc) + `"}`
		}
		return doc
	}
}

func goJSONNest(depth int) func(string) string {
	return func(s string) string {
		var doc any = map[string]string{"user": "bob", "pw": s}
		for i := 0; i < depth-1; i++ {
			raw, _ := json.Marshal(doc)
			doc = map[string]string{"data": string(raw)}
		}
		raw, _ := json.Marshal(doc)
		return string(raw)
	}
}

type handCase struct {
	name string
	enc  func(string) string
}

func handCases() []handCase {
	repl := func(pairs ...string) func(string) string { return strings.NewReplacer(pairs...).Replace }
	dotnet := jsonSwitches{ascii: true, upper: true, escape: "&<>'+`", quoteHex: true}
	cases := []handCase{
		{"raw", func(s string) string { return s }},
		{"%XX mixed hex case", handPct("", false, hexMixed)},
		{"%XX mixed hex case, letters encoded too", func(s string) string {
			var b strings.Builder
			for i, by := range []byte(s) {
				b.WriteString(hexMixed(i, by))
			}
			return b.String()
		}},
		{"PathEscape lower-case hex", handPct("-_.~$&+:=@", false, hexLower)},
		{"go url.PathEscape", url.PathEscape},
		{"go url.QueryEscape", url.QueryEscape},
		{"go QueryEscape(QueryEscape())", func(s string) string { return url.QueryEscape(url.QueryEscape(s)) }},
		{"double URL lower-case (%252f)", func(s string) string {
			return handPct("-_.~", false, hexLower)(handPct("-_.~", false, hexLower)(s))
		}},
		{"latin-1 %F6", func(s string) string { return handPct("-_.~", false, hexUpper)(handLatin1(s)) }},
		{"latin-1 %f6", func(s string) string { return handPct("-_.~", false, hexLower)(handLatin1(s)) }},
		{"latin-1 raw bytes", handLatin1},
		{"go html.EscapeString (&#34; &#39;)", html.EscapeString},
		{".NET System.Text.Json", dotnet.encode},
		{"JSON \\u003C upper", jsonSwitches{upper: true, escape: "<>&"}.encode},
		{"JSON \\u003c lower + \\u00f6", jsonSwitches{ascii: true, escape: "<>&"}.encode},
		{"Gson HTML-safe (\\u003d \\u0027)", jsonSwitches{escape: "<>&='"}.encode},
		{"hex entities", repl("&", "&amp;", `"`, "&#x22;", "'", "&#x27;", "<", "&#x3C;", ">", "&#x3E;")},
		{"&#X3c; mixed", repl("&", "&#X26;", `"`, "&#X22;", "'", "&#X27;", "<", "&#X3c;", ">", "&#X3e;")},
		{"&apos; named", repl("&", "&amp;", "'", "&apos;", `"`, "&quot;", "<", "&lt;", ">", "&gt;")},
		{"decimal entities", repl("&", "&#38;", `"`, "&#34;", "'", "&#39;", "<", "&#60;", ">", "&#62;")},
		{"&ouml; + &amp;", repl("&", "&amp;", "ö", "&ouml;")},
		{"&#246;", repl("&", "&amp;", "ö", "&#246;")},
		{"JSON in a cookie (URL-encoded)", func(s string) string { return url.QueryEscape(jsonSwitches{}.nest(1)(s)) }},
		{"JSON in an HTML attribute", func(s string) string { return html.EscapeString(jsonSwitches{slash: true}.nest(1)(s)) }},
		{"URL in JSON", func(s string) string {
			return jsonSwitches{slash: true}.encode("https://x.test/?pw=" + url.QueryEscape(s))
		}},
		{"HTML in JSON", func(s string) string {
			return jsonSwitches{ascii: true}.encode("<input value=\"" + html.EscapeString(s) + "\">")
		}},
	}
	for d := 1; d <= 4; d++ {
		cases = append(cases, handCase{fmt.Sprintf("go json.Marshal depth %d", d), goJSONNest(d)})
		cases = append(cases, handCase{fmt.Sprintf(".NET depth %d", d), dotnet.nest(d)})
	}
	return cases
}

func TestSecretMask_HandEncoders(t *testing.T) {
	for vi, v := range fixtureValues(t) {
		m, ph := fixtureMatcher(t, v)
		for _, c := range handCases() {
			want := c.enc(fixtureToken)
			if !strings.Contains(want, fixtureToken) {
				want = fixtureToken // the encoder rewrites letters too
			}
			want = strings.ReplaceAll(want, fixtureToken, ph)
			requireMasked(t, m, "PRE["+c.enc(v)+"]POST", "PRE["+want+"]POST", fmt.Sprintf("%s v%d", c.name, vi))
		}
	}
}

// Requirement 3: nested JSON must not depend on a list of known serializers.
// Every combination of the independent switches is masked at every depth, also
// when the layers do not agree with each other.
func TestSecretMask_NestedJSONEverySwitchCombination(t *testing.T) {
	var all []jsonSwitches
	for bits := 0; bits < 32; bits++ {
		sw := jsonSwitches{slash: bits&1 != 0, ascii: bits&2 != 0, upper: bits&4 != 0, quoteHex: bits&16 != 0}
		if bits&8 != 0 {
			sw.escape = "<>&'+="
		}
		all = append(all, sw)
	}
	for vi, v := range fixtureValues(t)[:2] {
		m, ph := fixtureMatcher(t, v)
		for _, sw := range all {
			for depth := 1; depth <= 4; depth++ {
				in := sw.nest(depth)(v)
				want := strings.ReplaceAll(sw.nest(depth)(fixtureToken), fixtureToken, ph)
				require.Equalf(t, want, string(m.maskAll([]byte(in))), "v%d depth %d %s in=%q", vi, depth, sw, in)
				require.Equalf(t, want, maskStream(t, m, []byte(in), 1), "stream v%d depth %d %s", vi, depth, sw)
			}
		}
		// Layers that disagree: each layer picks its switches at random.
		rng := rand.New(rand.NewSource(int64(7 + vi)))
		for iter := 0; iter < 300; iter++ {
			depth := 2 + rng.Intn(3)
			enc := func(s string) string {
				doc := `{"pw":"` + all[rng.Intn(len(all))].encode(s) + `"}`
				for i := 1; i < depth; i++ {
					doc = `{"data":"` + all[rng.Intn(len(all))].encode(doc) + `"}`
				}
				return doc
			}
			state := rng.Int63()
			rng.Seed(state)
			in := enc(v)
			rng.Seed(state)
			want := strings.ReplaceAll(enc(fixtureToken), fixtureToken, ph)
			require.Equalf(t, want, string(m.maskAll([]byte(in))), "v%d mixed layers iter %d in=%q", vi, iter, in)
		}
	}
}

// Every entity name in the table must be one the HTML5 parser resolves to that
// very rune, so the table cannot drift into masking something else.
func TestHTMLNamedEntitiesResolve(t *testing.T) {
	for r, names := range htmlNamedEntities {
		for _, name := range names {
			got := html.UnescapeString("&" + name + ";")
			if r == ' ' && name == "nbsp" {
				continue // deliberate: a space some templates write as &nbsp;
			}
			assert.Equalf(t, string(r), got, "&%s; must resolve to %q", name, r)
		}
	}
	// PHP htmlentities(ENT_QUOTES|ENT_HTML5) names for ASCII punctuation.
	for r, name := range map[rune]string{
		'=': "equals", '+': "plus", '%': "percnt", '/': "sol", '\\': "bsol", '*': "ast", '!': "excl",
		'(': "lpar", ')': "rpar", ',': "comma", '.': "period", ':': "colon", ';': "semi", '?': "quest",
		'@': "commat", '[': "lbrack", ']': "rsqb", '^': "Hat", '_': "lowbar", '`': "grave", '{': "lbrace",
		'|': "vert", '}': "rbrace", '#': "num", '$': "dollar", '\'': "apos", '"': "quot", '&': "amp",
		'<': "lt", '>': "gt", '\t': "Tab", '\n': "NewLine",
	} {
		assert.Containsf(t, htmlNamedEntities[r], name, "missing &%s;", name)
	}
}

func TestSecretMask_HTML5NamedPunctuation(t *testing.T) {
	value := "a=b+c%d/e\\f*g!h(i)j,k.l:m;n?o@p[q]r^s_t`u{v|w}x#y$z"
	m, ph := fixtureMatcher(t, value)
	var b strings.Builder
	for _, r := range value {
		if names := htmlNamedEntities[r]; len(names) > 0 {
			b.WriteString("&" + names[len(names)-1] + ";")
			continue
		}
		b.WriteRune(r)
	}
	requireMasked(t, m, "<td>"+b.String()+"</td>", "<td>"+ph+"</td>", "HTML5 names")
}

// ---- Base64 ----------------------------------------------------------------

// wantBase64Masked is the exact expected output for a Base64 blob of a document
// that holds the value's form at byte offset pre: every character carrying a
// value bit is replaced, every other character is kept.
func wantBase64Masked(blob, ph string, pre, n int) string {
	firstVal := (8 * pre) / 6       // first char carrying a value bit
	afterVal := (8*(pre+n) + 5) / 6 // first char carrying none
	return blob[:firstVal] + ph + blob[afterVal:]
}

var base64Encodings = []struct {
	name string
	enc  *base64.Encoding
}{
	{"std", base64.StdEncoding}, {"url", base64.URLEncoding},
	{"std-nopad", base64.RawStdEncoding}, {"url-nopad", base64.RawURLEncoding},
}

func requireBase64Masked(t *testing.T, m *secretMatcher, ph string, plain, form []byte, msg string) {
	t.Helper()
	pre := bytes.Index(plain, form)
	require.GreaterOrEqualf(t, pre, 0, "%s: form not in document", msg)
	for _, enc := range base64Encodings {
		blob := enc.enc.EncodeToString(plain)
		want := wantBase64Masked(blob, ph, pre, len(form))
		// The blob as the whole body (so it starts the stream) and embedded.
		requireMasked(t, m, blob, want, msg+" ["+enc.name+"]")
		requireMasked(t, m, `{"auth":"Basic `+blob+`"}`, `{"auth":"Basic `+want+`"}`, msg+" ["+enc.name+"] embedded")
	}
}

func TestSecretMask_Base64PrefixSuffix(t *testing.T) {
	for vi, v := range fixtureValues(t) {
		m, ph := fixtureMatcher(t, v)
		for _, p := range []string{"", ":", "u:", "us:", "use:", "user:", "users:"} {
			for _, suf := range []string{"", "Z", "ZZ"} {
				requireBase64Masked(t, m, ph, []byte(p+v+suf), []byte(v),
					fmt.Sprintf("v%d prefix-len %d suffix-len %d", vi, len(p), len(suf)))
			}
		}
		goDoc, _ := json.Marshal(map[string]string{"user": "bob", "password": v})
		goForm, _ := json.Marshal(v)
		requireBase64Masked(t, m, ph, goDoc, goForm[1:len(goForm)-1], fmt.Sprintf("v%d go json doc", vi))
		plainDoc := `{"password":"` + jsonEscapeGo(v, false) + `","user":"bob"}`
		requireBase64Masked(t, m, ph, []byte(plainDoc), []byte(jsonEscapeGo(v, false)), fmt.Sprintf("v%d json doc, no HTML escape", vi))
		requireBase64Masked(t, m, ph, []byte("user=bob&password="+url.QueryEscape(v)+"&x=1"), []byte(url.QueryEscape(v)), fmt.Sprintf("v%d form body", vi))
	}
}

func TestSecretMask_Base64RuntimeFixtures(t *testing.T) {
	vals := fixtureValues(t)
	n := 0
	for _, f := range fixtures(t) {
		if f.Plain == "" {
			continue
		}
		n++
		m, ph := fixtureMatcher(t, vals[f.Val])
		requireBase64Masked(t, m, ph, unb64(t, f.Plain), unb64(t, f.Form), fmt.Sprintf("%s v%d", f.Name, f.Val))
	}
	require.Greater(t, n, 20)
}

// ---- headers and trailers --------------------------------------------------

func TestSecretMask_TrailerAndHeaderForms(t *testing.T) {
	v := fixtureValues(t)[0]
	forms := map[string]string{
		"raw":                v,
		"encodeURIComponent": handPct("-_.!~*'()", false, hexUpper)(v),
		"json":               jsonEscapeGo(v, true),
	}
	for name, form := range forms {
		for _, chunked := range []bool{true, false} {
			e, ph := bodySecretEngine(t, v, "POST /post")
			body := "hello body without the value"
			resp := &http.Response{
				StatusCode: 200, ProtoMajor: 1, ProtoMinor: 1,
				Header:        http.Header{"Content-Type": {"text/plain"}},
				Trailer:       http.Header{"X-Echo": {"echo " + form}},
				Body:          io.NopCloser(strings.NewReader(body)),
				ContentLength: int64(len(body)),
			}
			if chunked {
				resp.TransferEncoding = []string{"chunked"}
				resp.ContentLength = -1
			}
			out, err := e.OnResponse(resp, nil, "app.guestoo.de")
			require.NoError(t, err)
			got, err := io.ReadAll(out.Body)
			require.NoError(t, err)
			assert.Equal(t, body, string(got))
			assert.Equalf(t, "echo "+ph, out.Trailer.Get("X-Echo"), "%s chunked=%v", name, chunked)
		}
	}

	e, ph := bodySecretEngine(t, v, "POST /post")
	blob := base64.StdEncoding.EncodeToString([]byte("user:" + v))
	resp := &http.Response{StatusCode: 302, ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{
			"Location":   {"/login?pw=" + url.QueryEscape(v)},
			"Set-Cookie": {"pw=" + url.QueryEscape(v) + "; Path=/"},
			"X-Auth":     {"Basic " + blob},
		},
		Body: io.NopCloser(strings.NewReader("")), ContentLength: 0}
	out, err := e.OnResponse(resp, nil, "app.guestoo.de")
	require.NoError(t, err)
	assert.Equal(t, "/login?pw="+ph, out.Header.Get("Location"))
	assert.Equal(t, "pw="+ph+"; Path=/", out.Header.Get("Set-Cookie"))
	assert.Equal(t, "Basic "+wantBase64Masked(blob, ph, 5, len(v)), out.Header.Get("X-Auth"))
}

// ---- false positives -------------------------------------------------------

func TestSecretMask_NoFalsePositivesOnLargeText(t *testing.T) {
	if testing.Short() {
		t.Skip("large inputs")
	}
	const size = 1 << 20
	texts := []benchDataset{
		{"base64 alphabet", benchRandom(11, size, benchB64Alpha)},
		{"printable ASCII", benchRandom(12, size, benchPrintable)},
		{"random bytes", benchRandom(13, size, "")},
		{"value characters", benchRandom(14, size, "p&s w\"x='+%/~*!<y>rd\\;#u0123456789abcdef")},
		{"only & % \\", benchRandom(15, size, "&%\\")},
	}
	for _, sec := range []string{fixtureValues(t)[0], "Abcd1234", "password", "12345678", "aaaaaaab", "geheim-wert&"} {
		m, _ := fixtureMatcher(t, sec)
		for _, txt := range texts {
			if bytes.Contains(txt.data, []byte(sec)) {
				continue
			}
			assert.Truef(t, bytes.Equal(txt.data, m.maskAll(txt.data)), "buffered: %q changed %s", sec, txt.name)
			assert.Truef(t, txt.data != nil && maskStream(t, m, txt.data, 4096) == string(txt.data), "stream: %q changed %s", sec, txt.name)
		}
	}
}

// ---- buffered and streamed agree -------------------------------------------

// Random texts full of values, near misses and pattern starters must come out
// byte-identical whatever the read size.
func TestSecretMask_StreamEqualsBuffered(t *testing.T) {
	seeds := []int64{1, 2, 3, 4, 5}
	for vi, v := range fixtureValues(t) {
		m, ph := fixtureMatcher(t, v)
		forms := []string{
			v, v[:len(v)-1], v[1:], url.QueryEscape(v), url.QueryEscape(v)[:5], jsonEscapeGo(v, true),
			html.EscapeString(v), base64.StdEncoding.EncodeToString([]byte("u:" + v)),
			base64.StdEncoding.EncodeToString([]byte(v)), "&", "%", "\\", "&amp;", "%2", " ", "\n", "x", v + v,
		}
		for _, seed := range seeds {
			rng := rand.New(rand.NewSource(seed))
			var b strings.Builder
			for i := 0; i < 400; i++ {
				b.WriteString(forms[rng.Intn(len(forms))])
			}
			in := []byte(b.String())
			want := string(m.maskAll(in))
			require.Containsf(t, want, ph, "v%d seed %d: nothing masked", vi, seed)
			// Checked with the placeholders taken out: the generated placeholder
			// ends in a random hex digit, and "...a" followed by the value minus
			// its leading "a" would otherwise read as the value.
			require.NotContainsf(t, strings.ReplaceAll(want, ph, "\x00"), v, "v%d seed %d: raw value left", vi, seed)
			for _, size := range []int{1, 2, 3, 7, 16, 61, 4096} {
				require.Equalf(t, want, maskStream(t, m, in, size), "v%d seed %d read=%d", vi, seed, size)
			}
		}
	}
}

// A DFA table that keeps being dropped must not change the result.
func TestSecretMask_TableResetKeepsResult(t *testing.T) {
	v := fixtureValues(t)[0]
	ref, _ := fixtureMatcher(t, v)
	rng := rand.New(rand.NewSource(99))
	forms := []string{v, v[:9], url.QueryEscape(v), jsonEscapeGo(v, true), "&", "%", "\\u00", "&#x", " lorem ", v[3:]}
	var b strings.Builder
	for i := 0; i < 3000; i++ {
		b.WriteString(forms[rng.Intn(len(forms))])
	}
	in := []byte(b.String())
	want := string(ref.maskAll(in))

	// A pool of one cache with a budget far below a single state: every table
	// is at its minimum size and is dropped again and again. The pool belongs to
	// this test, so the reset count read at the end is the one these scans
	// produced.
	pool := useMaskPool(t, 1, 1)
	require.Equal(t, want, string(ref.maskAll(in)))
	for _, size := range []int{1, 16, 4096} {
		require.Equal(t, want, maskStream(t, ref, in, size))
	}
	c := pool.slots[0].c
	require.NotNil(t, c)
	assert.Greater(t, c.find.resets, 1, "the unanchored table must actually have been reset")
	assert.Greater(t, c.at.resets, 1, "the anchored table must actually have been reset")
}

// useMaskPool runs the rest of the test against a cache pool of its own.
func useMaskPool(t *testing.T, slots, budget int) *cachePool {
	t.Helper()
	old := maskPool
	pool := newCachePool(slots, budget)
	maskPool = pool
	t.Cleanup(func() { maskPool = old })
	return pool
}

// The scanner treats "unanchored DFA in its start state" as "no match pending";
// that is only true while no start state can be re-entered (see startIsolated).
func TestSecretMatcher_StartStatesAreNotReentered(t *testing.T) {
	vals := append(fixtureValues(t), "aaaaaaaa", "AAAAAAAAAAAA", "////////", `\\\\\\\\`, "&&&&&&&&", "%%%%%%%%", "wörd-pass-ö")
	for _, v := range vals {
		m := buildSecretMatcher(v, "SANDBOX_SECRET_x")
		assert.Truef(t, m.prog.startIsolated(), "value %q", v)
	}
}

// One matcher serves many responses at once; each scan takes its own tables.
func TestSecretMask_ConcurrentScansShareAMatcher(t *testing.T) {
	v := fixtureValues(t)[0]
	m, ph := fixtureMatcher(t, v)
	in := []byte(strings.Repeat("lorem & ipsum % "+url.QueryEscape(v)+" dolor \\ "+v[:10]+" ", 200))
	want := strings.ReplaceAll(string(in), url.QueryEscape(v), ph)
	done := make(chan string, 16)
	for g := 0; g < 16; g++ {
		go func(g int) {
			for i := 0; i < 20; i++ {
				got := string(m.maskAll(in))
				if g%2 == 1 {
					b, _ := io.ReadAll(newMaskingReader(&chunkReader{data: in, size: 7 + g}, m, nil))
					got = string(b)
				}
				if got != want {
					done <- got
					return
				}
			}
			done <- want
		}(g)
	}
	for g := 0; g < 16; g++ {
		require.Equal(t, want, <-done)
	}
}

// ---- property tests --------------------------------------------------------

// randSerialize spells s as one JSON serializer layer with a random choice per
// character among what jsonSerializerRune admits.
func randSerialize(s string, rng *rand.Rand) string {
	var b strings.Builder
	u := func(r rune) {
		f := `\u%04x`
		if rng.Intn(2) == 0 {
			f = `\u%04X`
		}
		fmt.Fprintf(&b, f, r)
	}
	for _, r := range s {
		alnum := r == ' ' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case alnum:
			b.WriteRune(r)
		case r == '"':
			if rng.Intn(2) == 0 {
				b.WriteString(`\"`)
			} else {
				u(r)
			}
		case r == '/' && rng.Intn(3) == 0:
			b.WriteString(`\/`)
		case rng.Intn(2) == 0 && r <= 0xFFFF:
			u(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func propertySeeds() []int64 {
	seeds := []int64{2, 3, 4, 5, 6, 7}
	if os.Getenv("MATCHLOCK_PROPERTY_SEEDS") == "many" {
		seeds = seeds[:0]
		for s := int64(2); s <= 41; s++ {
			seeds = append(seeds, s)
		}
	}
	return seeds
}

// Random values in random spellings, single layer and nested JSON, several
// seeds, buffered and streamed. MATCHLOCK_PROPERTY_SEEDS=many runs 40 seeds.
func TestSecretMask_PropertySeedsBufferedAndStreamed(t *testing.T) {
	alphabet := []rune(`abcXYZ0&=+%/~<>"' äöüß\;#`)
	const ph = "SANDBOX_SECRET_deadbeefcafef00d"
	total := 0
	for _, seed := range propertySeeds() {
		rng := rand.New(rand.NewSource(seed))
		randStr := func(n int) string {
			rs := make([]rune, n)
			for i := range rs {
				rs[i] = alphabet[rng.Intn(len(alphabet))]
			}
			return string(rs)
		}
		for iter := 0; iter < 250; iter++ {
			value := randStr(8 + rng.Intn(14))
			m := buildSecretMatcher(value, ph)
			var enc string
			kind := rng.Intn(5)
			switch kind {
			case 0, 1, 2:
				enc = randEncode(value, kind, rng)
			default: // nested JSON, depth 2..4
				enc = value
				for d := 1 + rng.Intn(3); d > 0; d-- {
					enc = randSerialize(enc, rng)
				}
				enc = randEncode(enc, 1, rng)
			}
			pre, post := randStr(rng.Intn(10)), randStr(rng.Intn(10))
			if strings.Contains(pre+post, value) {
				continue
			}
			total++
			in, want := pre+"["+enc+"]"+post, pre+"["+ph+"]"+post
			msg := fmt.Sprintf("seed=%d iter=%d kind=%d value=%q", seed, iter, kind, value)
			require.Equalf(t, want, string(m.maskAll([]byte(in))), "%s in=%q", msg, in)
			for _, size := range []int{1, 16} {
				require.Equalf(t, want, maskStream(t, m, []byte(in), size), "stream read=%d %s in=%q", size, msg, in)
			}
			ctrl := pre + "[]" + post
			require.Equalf(t, ctrl, string(m.maskAll([]byte(ctrl))), "control changed: %s", msg)
		}
	}
	require.Greater(t, total, 1000)
}

// ---- streaming latency (SSE) -----------------------------------------------

// scriptReader hands out one scripted chunk per Read and counts the calls; a
// Read past the script fails the test instead of blocking, so "the reader had to
// ask for more data" is observable without a clock.
type scriptReader struct {
	t      *testing.T
	chunks []string
	reads  int
}

func (s *scriptReader) Read(p []byte) (int, error) {
	if s.reads >= len(s.chunks) {
		return 0, io.EOF
	}
	n := copy(p, s.chunks[s.reads])
	require.Equal(s.t, len(s.chunks[s.reads]), n)
	s.reads++
	return n, nil
}

// An event that does not end in the beginning of a value is delivered at once
// and in full: one Read of the masked stream returns all of it without asking
// the source for more.
func TestMaskingReader_EventsPassWithoutFollowUpData(t *testing.T) {
	events := []string{
		"data: {\"msg\":\"hello\"}\n\n",
		"id: 7\n\n",
		"data: tick\n\n",
		"data: a&b 100%\n\n",
		"data: &amp; %20 \\u00f6 \\\\ &#x26;\n\n",
		"data: " + strings.Repeat("lorem ipsum dolor sit amet ", 150) + "\n\n",
		": keepalive\n\n",
	}
	for _, sec := range []string{fixtureValues(t)[0], "Abcd1234efgh", string(benchRandom(33, 64, "&%\\\"'<>+/= "))} {
		m, _ := fixtureMatcher(t, sec)
		for _, ev := range events {
			src := &scriptReader{t: t, chunks: []string{ev, "never read"}}
			r := newMaskingReader(src, m, nil)
			buf := make([]byte, 64*1024)
			n, err := r.Read(buf)
			require.NoError(t, err)
			assert.Equalf(t, ev, string(buf[:n]), "secret %q: event must arrive complete in one read", sec)
			assert.Equalf(t, 1, src.reads, "secret %q event %q: reader waited for follow-up data", sec, ev)
		}
	}
}

// An event that ends in a real beginning of the value is held from that
// beginning on -- and only from there -- until the following bytes decide.
func TestMaskingReader_HoldsOnlyALiveValuePrefix(t *testing.T) {
	const value = "Abcd1234efgh"
	m, ph := fixtureMatcher(t, value)
	read := func(r io.Reader) string {
		buf := make([]byte, 4096)
		n, err := r.Read(buf)
		require.NoError(t, err)
		return string(buf[:n])
	}

	t.Run("completed by the next chunk", func(t *testing.T) {
		src := &scriptReader{t: t, chunks: []string{"data: pw=Abcd12", "34efgh\n\n"}}
		r := newMaskingReader(src, m, nil)
		assert.Equal(t, "data: pw=", read(r), "everything before the value start is released")
		assert.Equal(t, 1, src.reads)
		assert.Equal(t, ph+"\n\n", read(r))
	})
	t.Run("turns out not to be the value", func(t *testing.T) {
		src := &scriptReader{t: t, chunks: []string{"data: pw=Abcd12", "99\n\n"}}
		r := newMaskingReader(src, m, nil)
		assert.Equal(t, "data: pw=", read(r))
		assert.Equal(t, "Abcd1299\n\n", read(r))
	})
	t.Run("encoded prefix across three chunks", func(t *testing.T) {
		src := &scriptReader{t: t, chunks: []string{"x=%41bc", "d123", "4efgh&y=1\n"}}
		r := newMaskingReader(src, m, nil)
		assert.Equal(t, "x=", read(r))
		// The second chunk extends the held prefix and releases nothing, so the
		// reader has to pull the third before it can answer.
		assert.Equal(t, ph+"&y=1\n", read(r))
		assert.Equal(t, 3, src.reads)
	})
	t.Run("a possible Base64 boundary character holds one byte", func(t *testing.T) {
		// Inside a Base64 blob the character before the value's own characters
		// shares bits with the value and is masked with it. Whether a trailing
		// "Q" is that character is only known from the next byte, so exactly this
		// one byte waits; a line end after it releases it.
		blob := base64.StdEncoding.EncodeToString([]byte(":" + value))
		lead := blob[1:2]
		src := &scriptReader{t: t, chunks: []string{"data: abc " + lead, "\n\n"}}
		r := newMaskingReader(src, m, nil)
		assert.Equal(t, "data: abc ", read(r))
		assert.Equal(t, 1, src.reads)
		assert.Equal(t, lead+"\n\n", read(r))
	})
	t.Run("stream ends inside the prefix", func(t *testing.T) {
		src := &scriptReader{t: t, chunks: []string{"tail Abcd1234efg"}}
		got, err := io.ReadAll(newMaskingReader(src, m, nil))
		require.NoError(t, err)
		assert.Equal(t, "tail Abcd1234efg", string(got))
	})
	t.Run("a pause never lets a split value through", func(t *testing.T) {
		// Whatever the split point, the value never reaches the reader in parts.
		for cut := 1; cut < len(value); cut++ {
			src := &scriptReader{t: t, chunks: []string{"a " + value[:cut], value[cut:] + " b"}}
			r := newMaskingReader(src, m, nil)
			first := read(r)
			assert.Equalf(t, "a ", first, "cut=%d", cut)
			rest, err := io.ReadAll(r)
			require.NoError(t, err)
			assert.Equalf(t, ph+" b", string(rest), "cut=%d", cut)
		}
	})
}

// The same through OnResponse with a real pipe: the event arrives while the
// upstream is still open and silent.
func TestOnResponse_SSEEventNotHeldBack(t *testing.T) {
	for _, sec := range []string{fixtureValues(t)[0], "Abcd1234efgh"} {
		for _, ev := range []string{"data: tick\n\n", "data: a&b 100%\n\n"} {
			e, _ := bodySecretEngine(t, sec, "POST /post")
			pr, pw := io.Pipe()
			resp := &http.Response{StatusCode: 200, ProtoMajor: 1, ProtoMinor: 1,
				Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: pr, ContentLength: -1}
			out, err := e.OnResponse(resp, nil, "app.guestoo.de")
			require.NoError(t, err)
			got := make(chan string, 1)
			go func() {
				buf := make([]byte, 4096)
				n, _ := io.ReadAtLeast(out.Body, buf, len(ev))
				got <- string(buf[:n])
			}()
			_, err = pw.Write([]byte(ev))
			require.NoError(t, err)
			select {
			case s := <-got:
				assert.Equal(t, ev, s)
			case <-time.After(5 * time.Second):
				t.Fatalf("secret %q: event %q still held back after 5 s with the upstream idle", sec, ev)
			}
			_ = pw.Close()
		}
	}
}

// responseMatcherForTest is responseMatcher with the lock taken.
func (e *Engine) responseMatcherForTest(host string) *secretMatcher {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.responseMatcher(host)
}
