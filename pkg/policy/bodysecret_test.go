package policy

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/jingkaihe/matchlock/pkg/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// bodySecretEngine builds an engine with a single body-replacement secret "PW"
// for app.guestoo.de and returns the engine and the generated placeholder.
func bodySecretEngine(t *testing.T, value string, targets ...string) (*Engine, string) {
	t.Helper()
	e := NewEngine(&api.NetworkConfig{
		Secrets: map[string]api.Secret{
			"PW": {
				Value:         value,
				Hosts:         []string{"app.guestoo.de"},
				ReplaceInBody: targets,
			},
		},
	})
	return e, e.GetPlaceholder("PW")
}

func bodyReq(method, path, contentType, body string) *http.Request {
	req := &http.Request{
		Method: method,
		URL:    &url.URL{Path: path},
		Header: http.Header{},
		Body:   io.NopCloser(strings.NewReader(body)),
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return req
}

func TestEngine_OnRequest_FormBodyReplacement_SpecialChars(t *testing.T) {
	value := "p&ss=wörd+ %x"
	e, ph := bodySecretEngine(t, value, "POST /auth")
	req := bodyReq("POST", "/auth/", "application/x-www-form-urlencoded",
		"_csrf=tok&username=admin&password="+ph)

	out, err := e.OnRequest(req, "app.guestoo.de")
	require.NoError(t, err)

	got, _ := io.ReadAll(out.Body)
	assert.NotContains(t, string(got), ph, "placeholder must be gone from body")

	vals, err := url.ParseQuery(string(got))
	require.NoError(t, err)
	assert.Equal(t, value, vals.Get("password"), "real value round-trips through form encoding")
	assert.Equal(t, "admin", vals.Get("username"))
	assert.Equal(t, "tok", vals.Get("_csrf"))
	assert.Equal(t, int64(len(got)), out.ContentLength, "Content-Length field updated")
	assert.Equal(t, strconv.Itoa(len(got)), out.Header.Get("Content-Length"), "Content-Length header updated")
}

func TestEngine_OnRequest_JSONBodyReplacement_SpecialChars(t *testing.T) {
	value := "a\"b\\c\n\t<d>&"
	e, ph := bodySecretEngine(t, value, "POST /auth")
	req := bodyReq("POST", "/auth/", "application/json", `{"user":"admin","password":"`+ph+`"}`)

	out, err := e.OnRequest(req, "app.guestoo.de")
	require.NoError(t, err)

	got, _ := io.ReadAll(out.Body)
	assert.NotContains(t, string(got), ph)

	var parsed struct {
		User     string `json:"user"`
		Password string `json:"password"`
	}
	require.NoError(t, json.Unmarshal(got, &parsed), "result must be valid JSON")
	assert.Equal(t, value, parsed.Password)
	assert.Equal(t, int64(len(got)), out.ContentLength)
}

func TestEngine_OnRequest_BodyLeak_WrongHost(t *testing.T) {
	e, ph := bodySecretEngine(t, "pw-secret-1", "POST /auth")
	req := bodyReq("POST", "/auth/", "application/x-www-form-urlencoded", "password="+ph)
	_, err := e.OnRequest(req, "evil.com")
	require.ErrorIs(t, err, api.ErrSecretLeak)
}

func TestEngine_OnRequest_BodyLeak_WrongMethod(t *testing.T) {
	e, ph := bodySecretEngine(t, "pw-secret-1", "POST /auth")
	req := bodyReq("GET", "/auth/", "application/x-www-form-urlencoded", "password="+ph)
	_, err := e.OnRequest(req, "app.guestoo.de")
	require.ErrorIs(t, err, api.ErrSecretLeak)
}

func TestEngine_OnRequest_BodyLeak_WrongPath(t *testing.T) {
	e, ph := bodySecretEngine(t, "pw-secret-1", "POST /auth")
	req := bodyReq("POST", "/other", "application/x-www-form-urlencoded", "password="+ph)
	_, err := e.OnRequest(req, "app.guestoo.de")
	require.ErrorIs(t, err, api.ErrSecretLeak)
}

// A secret WITHOUT ReplaceInBody keeps the legacy behaviour: the body is never
// touched and a body placeholder to an allowed host does not raise a leak error.
func TestEngine_OnRequest_NoOption_BodyUnchangedAndNoLeak(t *testing.T) {
	e := NewEngine(&api.NetworkConfig{
		Secrets: map[string]api.Secret{
			"PW": {Value: "realpw", Hosts: []string{"app.guestoo.de"}},
		},
	})
	ph := e.GetPlaceholder("PW")
	req := bodyReq("POST", "/auth/", "application/json", `{"password":"`+ph+`"}`)

	out, err := e.OnRequest(req, "app.guestoo.de")
	require.NoError(t, err)
	got, _ := io.ReadAll(out.Body)
	assert.Contains(t, string(got), ph, "placeholder stays for a secret without ReplaceInBody")
	assert.NotContains(t, string(got), "realpw")
}

func TestEngine_OnRequest_CompressedBodyRefused(t *testing.T) {
	e, ph := bodySecretEngine(t, "pw-secret-1", "POST /auth")
	req := bodyReq("POST", "/auth/", "application/json", `{"password":"`+ph+`"}`)
	req.Header.Set("Content-Encoding", "gzip")
	_, err := e.OnRequest(req, "app.guestoo.de")
	require.ErrorIs(t, err, api.ErrBodyReplace)
}

func TestEngine_OnRequest_OversizeBodyRefused(t *testing.T) {
	e, ph := bodySecretEngine(t, "pw-secret-1", "POST /auth")
	big := "password=" + ph + strings.Repeat("x", maxRequestBodyReplaceBytes+10)
	req := bodyReq("POST", "/auth/", "application/x-www-form-urlencoded", big)
	_, err := e.OnRequest(req, "app.guestoo.de")
	require.ErrorIs(t, err, api.ErrBodyReplace)
}

func TestEngine_OnRequest_ForcesIdentityAndStripsWSExtensions(t *testing.T) {
	e, ph := bodySecretEngine(t, "s3cr3tpassw0rd", "POST /auth")
	req := bodyReq("POST", "/auth/", "application/x-www-form-urlencoded", "password="+ph)
	req.Header.Set("Accept-Encoding", "gzip, br")
	req.Header.Set("Sec-WebSocket-Extensions", "permessage-deflate")
	out, err := e.OnRequest(req, "app.guestoo.de")
	require.NoError(t, err)
	assert.Equal(t, "identity", out.Header.Get("Accept-Encoding"))
	assert.Empty(t, out.Header.Get("Sec-WebSocket-Extensions"))
}

// A placeholder in a binary body to a matching target is failed closed: the
// content type cannot be re-encoded, so letting the placeholder ride out would
// silently break the login. (Before fail-closed this body passed through.)
func TestEngine_OnRequest_BinaryBodyOnTargetRejected(t *testing.T) {
	e, ph := bodySecretEngine(t, "pw-secret-1", "POST /auth")
	body := "binary " + ph + " payload"
	req := bodyReq("POST", "/auth/", "application/octet-stream", body)
	_, err := e.OnRequest(req, "app.guestoo.de")
	require.ErrorIs(t, err, api.ErrBodyReplace)
}

// text/plain with the placeholder on a matching target is failed closed.
func TestEngine_OnRequest_TextPlainOnTargetRejected(t *testing.T) {
	e, ph := bodySecretEngine(t, "pw-secret-1", "POST /auth")
	req := bodyReq("POST", "/auth/", "text/plain", "password is "+ph)
	_, err := e.OnRequest(req, "app.guestoo.de")
	require.ErrorIs(t, err, api.ErrBodyReplace)
}

// A missing Content-Type with the placeholder on a matching target is failed
// closed (we cannot tell how to encode it, so we refuse).
func TestEngine_OnRequest_MissingContentTypeOnTargetRejected(t *testing.T) {
	e, ph := bodySecretEngine(t, "pw-secret-1", "POST /auth")
	req := bodyReq("POST", "/auth/", "", "password="+ph)
	_, err := e.OnRequest(req, "app.guestoo.de")
	require.ErrorIs(t, err, api.ErrBodyReplace)
}

// multipart/form-data is not substituted into (rewriting field values and the
// boundary for the rare file-upload login is not worth the risk); a placeholder
// in one is failed closed.
func TestEngine_OnRequest_MultipartOnTargetRejected(t *testing.T) {
	e, ph := bodySecretEngine(t, "pw-secret-1", "POST /auth")
	body := "--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n" + ph + "\r\n--b--\r\n"
	req := bodyReq("POST", "/auth/", "multipart/form-data; boundary=b", body)
	_, err := e.OnRequest(req, "app.guestoo.de")
	require.ErrorIs(t, err, api.ErrBodyReplace)
}

// A non-form/json body to a body-secret host that does NOT carry the placeholder
// passes through untouched: fail-closed only fires on an actual placeholder.
func TestEngine_OnRequest_TextPlainWithoutPlaceholderPasses(t *testing.T) {
	e, _ := bodySecretEngine(t, "pw-secret-1", "POST /auth")
	body := "just some plain text, no secret here"
	req := bodyReq("POST", "/auth/", "text/plain", body)
	out, err := e.OnRequest(req, "app.guestoo.de")
	require.NoError(t, err)
	got, _ := io.ReadAll(out.Body)
	assert.Equal(t, body, string(got), "a non-secret body must pass through unchanged")
}

// A too-short inline body-secret value is refused at substitution time (so the
// real value never leaves), covering the case ValidateSecretBodyTargets catches
// at config time from the engine side as well.
func TestEngine_OnRequest_ShortInlineValueRefused(t *testing.T) {
	e, ph := bodySecretEngine(t, "short", "POST /auth") // 5 bytes < floor (8)
	req := bodyReq("POST", "/auth/", "application/x-www-form-urlencoded", "password="+ph)
	_, err := e.OnRequest(req, "app.guestoo.de")
	require.ErrorIs(t, err, api.ErrBodyReplace)
}

// A file-backed body-secret whose value is too short is refused at request time
// -- the floor holds for every source, not only inline values (which Validate
// checks).
func TestEngine_OnRequest_ShortFileValueRefused(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pw")
	require.NoError(t, os.WriteFile(path, []byte("tiny"), 0o600)) // 4 bytes < floor
	e := NewEngine(&api.NetworkConfig{
		Secrets: map[string]api.Secret{
			"PW": {ValueFile: path, Hosts: []string{"app.guestoo.de"}, ReplaceInBody: []string{"POST /auth"}},
		},
	})
	ph := e.GetPlaceholder("PW")
	req := bodyReq("POST", "/auth/", "application/x-www-form-urlencoded", "password="+ph)
	_, err := e.OnRequest(req, "app.guestoo.de")
	require.ErrorIs(t, err, api.ErrBodyReplace)
}

func TestEngine_OnResponse_MasksAllReflectedForms(t *testing.T) {
	value := "p&ss wörd"
	e, ph := bodySecretEngine(t, value, "POST /auth")

	bodyIn := "raw=" + value + "|url=" + url.QueryEscape(value) + "|json=" + jsonEscapeInner(value)
	resp := &http.Response{
		StatusCode:    200,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": {"text/plain"}, "X-Echo": {"echo " + value}},
		Body:          io.NopCloser(strings.NewReader(bodyIn)),
		ContentLength: int64(len(bodyIn)),
	}
	out, err := e.OnResponse(resp, nil, "app.guestoo.de")
	require.NoError(t, err)

	got, _ := io.ReadAll(out.Body)
	assert.NotContains(t, string(got), value, "no reflected value may reach the VM")
	assert.Equal(t, 3, strings.Count(string(got), ph), "raw, url- and json-encoded forms all masked")
	assert.Contains(t, out.Header.Get("X-Echo"), ph)
	assert.NotContains(t, out.Header.Get("X-Echo"), value)
	assert.Equal(t, int64(len(got)), out.ContentLength)
}

func TestEngine_OnResponse_MasksGzip(t *testing.T) {
	value := "sekret-value-42"
	e, ph := bodySecretEngine(t, value, "POST /auth")
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	_, _ = gw.Write([]byte("hello " + value + " world"))
	_ = gw.Close()
	resp := &http.Response{
		StatusCode:    200,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": {"text/plain"}, "Content-Encoding": {"gzip"}},
		Body:          io.NopCloser(bytes.NewReader(buf.Bytes())),
		ContentLength: int64(buf.Len()),
	}
	out, err := e.OnResponse(resp, nil, "app.guestoo.de")
	require.NoError(t, err)
	got, _ := io.ReadAll(out.Body)
	assert.NotContains(t, string(got), value)
	assert.Contains(t, string(got), ph)
	assert.Empty(t, out.Header.Get("Content-Encoding"), "decoded response is no longer gzip")
}

func TestEngine_OnResponse_MasksSSEAcrossBoundaries(t *testing.T) {
	value := "SUPERSECRETVALUE"
	e, ph := bodySecretEngine(t, value, "POST /auth")
	full := "data: before " + value + " after\n\n"
	resp := &http.Response{
		StatusCode:    200,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": {"text/event-stream"}},
		Body:          io.NopCloser(&oneByteReader{data: []byte(full)}),
		ContentLength: -1,
	}
	out, err := e.OnResponse(resp, nil, "app.guestoo.de")
	require.NoError(t, err)
	got, _ := io.ReadAll(out.Body)
	assert.NotContains(t, string(got), value, "boundary-spanning value must still be masked")
	assert.Contains(t, string(got), ph)
}

func TestEngine_OnResponse_UndecodableEncodingRefused(t *testing.T) {
	e, _ := bodySecretEngine(t, "sekretvalue", "POST /auth") // >= floor so masking is active
	resp := &http.Response{
		StatusCode:    200,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Encoding": {"br"}},
		Body:          io.NopCloser(strings.NewReader("whatever")),
		ContentLength: 8,
	}
	_, err := e.OnResponse(resp, nil, "app.guestoo.de")
	require.ErrorIs(t, err, api.ErrResponseMask)
}

// ResponseStreamMasker masks a plain byte stream. (The WebSocket tunnel uses
// WebSocketFrameMasker, which also keeps the frame lengths right; see
// secretws_test.go.)
func TestEngine_ResponseStreamMasker(t *testing.T) {
	value := "frame-secret"
	e, ph := bodySecretEngine(t, value, "POST /auth")

	mask := e.ResponseStreamMasker("app.guestoo.de")
	require.NotNil(t, mask, "a body-secret host gets a masker")
	got, _ := io.ReadAll(mask(&oneByteReader{data: []byte("hello " + value + "!")}))
	assert.Equal(t, "hello "+ph+"!", string(got))

	assert.Nil(t, e.ResponseStreamMasker("other.com"), "no masker for a non-body-secret host")
}

// pythonJSONString escapes s the way Python's json.dumps / Flask's jsonify does
// by default: quotes/backslashes/control characters escaped, NO HTML escaping,
// and every non-ASCII rune as a lower-case \uXXXX (ensure_ascii). It is written
// independently of the production escapers so the double-escape test is not
// tautological -- it reproduces what httpbin actually puts on the wire.
func pythonJSONString(s string) string {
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
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			switch {
			case r < 0x20:
				b.WriteString("\\u")
				b.WriteString(strings.ToLower(strconv.FormatInt(int64(r)+0x10000, 16)[1:]))
			case r < 0x80:
				b.WriteRune(r)
			case r > 0xFFFF:
				r1, r2 := utf16.EncodeRune(r)
				b.WriteString("\\u" + strings.ToLower(strconv.FormatInt(int64(r1)+0x10000, 16)[1:]))
				b.WriteString("\\u" + strings.ToLower(strconv.FormatInt(int64(r2)+0x10000, 16)[1:]))
			default:
				b.WriteString("\\u")
				b.WriteString(strings.ToLower(strconv.FormatInt(int64(r)+0x10000, 16)[1:]))
			}
		}
	}
	return b.String()
}

// TestEngine_OnResponse_HTTPBinDoubleEscapedData reproduces the failing httpbin
// case exactly: the VM sends a JSON login body, and httpbin reflects both the
// parsed value (field "json") and the raw request body as a string (field
// "data"). In "data" the value is JSON-escaped twice (once by us into the body,
// once by httpbin into the data string) and non-ASCII shows as \uXXXX. Without
// the extra forms the value in "data" reached the VM unmasked.
func TestEngine_OnResponse_HTTPBinDoubleEscapedData(t *testing.T) {
	value := `a"b\c ä & = + % x`
	e, ph := bodySecretEngine(t, value, "POST /post")

	// 1) Run the real request path to get the exact outgoing body.
	reqBody := `{"user":"admin","password":"` + ph + `"}`
	req := bodyReq("POST", "/post", "application/json", reqBody)
	out, err := e.OnRequest(req, "app.guestoo.de")
	require.NoError(t, err)
	sent, _ := io.ReadAll(out.Body)
	require.NotContains(t, string(sent), ph, "placeholder must be substituted out of the request body")

	// 2) Build httpbin's response: json.password = parsed value, data = the raw
	//    request body as a (re-escaped) JSON string -- the double-escaped form.
	respBody := `{"data": "` + pythonJSONString(string(sent)) + `", ` +
		`"json": {"password": "` + pythonJSONString(value) + `"}}`
	resp := &http.Response{
		StatusCode:    200,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": {"application/json"}},
		Body:          io.NopCloser(strings.NewReader(respBody)),
		ContentLength: int64(len(respBody)),
	}
	masked, err := e.OnResponse(resp, nil, "app.guestoo.de")
	require.NoError(t, err)
	got, _ := io.ReadAll(masked.Body)

	assert.NotContains(t, string(got), value, "raw value must not reach the VM")

	// Parse like the VM did: decode the outer response, then json.loads(data).
	var outer struct {
		Data string `json:"data"`
		JSON struct {
			Password string `json:"password"`
		} `json:"json"`
	}
	require.NoError(t, json.Unmarshal(got, &outer), "masked response is still valid JSON")
	assert.Equal(t, ph, outer.JSON.Password, "json.password is masked")

	var inner struct {
		Password string `json:"password"`
	}
	require.NoError(t, json.Unmarshal([]byte(outer.Data), &inner), "data is still a valid JSON document")
	assert.Equal(t, ph, inner.Password, "json.loads(data).password is masked, not the real value")
	assert.NotEqual(t, value, inner.Password)
}

// \uXXXX (ensure_ascii) rendering of a non-ASCII value is masked.
func TestEngine_OnResponse_MasksUnicodeEscapeForm(t *testing.T) {
	value := "pä§wörd"
	e, ph := bodySecretEngine(t, value, "POST /post")
	// ensure_ascii form, no surrounding quotes, as it would appear inside a body.
	body := "x=" + pythonJSONString(value) + "=y"
	require.Contains(t, body, "\\u00e4", "test input uses the \\uXXXX escape")
	require.NotContains(t, body, "ä", "test input is the escape, not the literal rune")
	resp := &http.Response{
		StatusCode:    200,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": {"text/plain"}},
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
	}
	masked, err := e.OnResponse(resp, nil, "app.guestoo.de")
	require.NoError(t, err)
	got, _ := io.ReadAll(masked.Body)
	assert.NotContains(t, string(got), "\\u00e4", "the \\uXXXX form must be masked")
	assert.Contains(t, string(got), ph)
}

// A value reflected into an HTML attribute with named/numeric entities is masked.
func TestEngine_OnResponse_MasksHTMLEntityForm(t *testing.T) {
	value := `a & b "c" <d> 'e'`
	e, ph := bodySecretEngine(t, value, "POST /post")
	// A login page echoing the password into value="..." with named entities.
	htmlEntity := strings.NewReplacer("&", "&amp;", `"`, "&quot;", "<", "&lt;", ">", "&gt;", "'", "&#39;").Replace(value)
	body := `<input name="password" value="` + htmlEntity + `">`
	resp := &http.Response{
		StatusCode:    200,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": {"text/html"}},
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
	}
	masked, err := e.OnResponse(resp, nil, "app.guestoo.de")
	require.NoError(t, err)
	got, _ := io.ReadAll(masked.Body)
	assert.NotContains(t, string(got), "&quot;c&quot;", "HTML-entity form must be masked")
	assert.Contains(t, string(got), ph)
}

// A long double-escaped form split one byte per read is still masked: the
// boundary-safe reader must hold back the full longest-pattern window.
func TestEngine_OnResponse_MasksNestedFormAcrossBoundaries(t *testing.T) {
	value := `a"b\c ä`
	e, ph := bodySecretEngine(t, value, "POST /post")
	nested := pythonJSONString(pythonJSONString(value)) // doubly escaped, as in data
	full := "lead " + nested + " trail"
	resp := &http.Response{
		StatusCode:    200,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": {"text/plain"}},
		Body:          io.NopCloser(&oneByteReader{data: []byte(full)}),
		ContentLength: -1, // streamed
	}
	masked, err := e.OnResponse(resp, nil, "app.guestoo.de")
	require.NoError(t, err)
	got, _ := io.ReadAll(masked.Body)
	assert.NotContains(t, string(got), nested, "boundary-spanning nested form must be masked")
	assert.Contains(t, string(got), ph)
}

// Query substitution must URL-encode the value, or special characters produce a
// malformed query (the observed 400). The server percent-decodes it back.
func TestEngine_OnRequest_QueryValueIsURLEncoded(t *testing.T) {
	value := `p&ss wörd"x=+%`
	e := NewEngine(&api.NetworkConfig{
		Secrets: map[string]api.Secret{
			"PW": {Value: value, Hosts: []string{"httpbin.org"}},
		},
	})
	ph := e.GetPlaceholder("PW")
	req := &http.Request{
		Method: "GET",
		Header: http.Header{},
		URL:    &url.URL{Path: "/get", RawQuery: "password=" + ph + "&k=v"},
	}
	out, err := e.OnRequest(req, "httpbin.org")
	require.NoError(t, err)

	assert.NotContains(t, out.URL.RawQuery, " ", "no raw space in the query")
	assert.NotContains(t, out.URL.RawQuery, `"`, "no raw quote in the query")
	vals, err := url.ParseQuery(out.URL.RawQuery)
	require.NoError(t, err, "query must still parse")
	assert.Equal(t, value, vals.Get("password"), "value round-trips through percent-decoding")
	assert.Equal(t, "v", vals.Get("k"))
}

// A token without special characters is left byte-for-byte unchanged in the
// query, so existing users are not affected.
func TestEngine_OnRequest_QueryPlainTokenUnchanged(t *testing.T) {
	value := "abcDEF123-._~token"
	e := NewEngine(&api.NetworkConfig{
		Secrets: map[string]api.Secret{
			"TOK": {Value: value, Hosts: []string{"httpbin.org"}},
		},
	})
	ph := e.GetPlaceholder("TOK")
	req := &http.Request{
		Method: "GET",
		Header: http.Header{},
		URL:    &url.URL{Path: "/get", RawQuery: "token=" + ph},
	}
	out, err := e.OnRequest(req, "httpbin.org")
	require.NoError(t, err)
	assert.Equal(t, "token="+value, out.URL.RawQuery, "a plain token is inserted verbatim")
}

// oneByteReader yields a single byte per Read to exercise streaming boundaries.
type oneByteReader struct {
	data []byte
	pos  int
}

func (b *oneByteReader) Read(p []byte) (int, error) {
	if b.pos >= len(b.data) {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	p[0] = b.data[b.pos]
	b.pos++
	return 1, nil
}
