package policy

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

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
	e, ph := bodySecretEngine(t, "pw", "POST /auth")
	req := bodyReq("POST", "/auth/", "application/x-www-form-urlencoded", "password="+ph)
	_, err := e.OnRequest(req, "evil.com")
	require.ErrorIs(t, err, api.ErrSecretLeak)
}

func TestEngine_OnRequest_BodyLeak_WrongMethod(t *testing.T) {
	e, ph := bodySecretEngine(t, "pw", "POST /auth")
	req := bodyReq("GET", "/auth/", "application/x-www-form-urlencoded", "password="+ph)
	_, err := e.OnRequest(req, "app.guestoo.de")
	require.ErrorIs(t, err, api.ErrSecretLeak)
}

func TestEngine_OnRequest_BodyLeak_WrongPath(t *testing.T) {
	e, ph := bodySecretEngine(t, "pw", "POST /auth")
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
	e, ph := bodySecretEngine(t, "pw", "POST /auth")
	req := bodyReq("POST", "/auth/", "application/json", `{"password":"`+ph+`"}`)
	req.Header.Set("Content-Encoding", "gzip")
	_, err := e.OnRequest(req, "app.guestoo.de")
	require.ErrorIs(t, err, api.ErrBodyReplace)
}

func TestEngine_OnRequest_OversizeBodyRefused(t *testing.T) {
	e, ph := bodySecretEngine(t, "pw", "POST /auth")
	big := "password=" + ph + strings.Repeat("x", maxRequestBodyReplaceBytes+10)
	req := bodyReq("POST", "/auth/", "application/x-www-form-urlencoded", big)
	_, err := e.OnRequest(req, "app.guestoo.de")
	require.ErrorIs(t, err, api.ErrBodyReplace)
}

func TestEngine_OnRequest_ForcesIdentityAndStripsWSExtensions(t *testing.T) {
	e, ph := bodySecretEngine(t, "pw", "POST /auth")
	req := bodyReq("POST", "/auth/", "application/x-www-form-urlencoded", "password="+ph)
	req.Header.Set("Accept-Encoding", "gzip, br")
	req.Header.Set("Sec-WebSocket-Extensions", "permessage-deflate")
	out, err := e.OnRequest(req, "app.guestoo.de")
	require.NoError(t, err)
	assert.Equal(t, "identity", out.Header.Get("Accept-Encoding"))
	assert.Empty(t, out.Header.Get("Sec-WebSocket-Extensions"))
}

func TestEngine_OnRequest_BinaryBodyUntouched(t *testing.T) {
	e, ph := bodySecretEngine(t, "pw", "POST /auth")
	body := "binary " + ph + " payload"
	req := bodyReq("POST", "/auth/", "application/octet-stream", body)
	out, err := e.OnRequest(req, "app.guestoo.de")
	require.NoError(t, err)
	got, _ := io.ReadAll(out.Body)
	assert.Equal(t, body, string(got), "non-form/json body must pass through unchanged")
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
	value := "sekret"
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
	e, _ := bodySecretEngine(t, "sekret", "POST /auth")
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

func TestEngine_ResponseStreamMasker_WebSocketDirection(t *testing.T) {
	value := "frame-secret"
	e, ph := bodySecretEngine(t, value, "POST /auth")

	mask := e.ResponseStreamMasker("app.guestoo.de")
	require.NotNil(t, mask, "a body-secret host gets a masker")
	framed := "\x81\x0chello " + value
	got, _ := io.ReadAll(mask(&oneByteReader{data: []byte(framed)}))
	assert.NotContains(t, string(got), value)
	assert.Contains(t, string(got), ph)

	assert.Nil(t, e.ResponseStreamMasker("other.com"), "no masker for a non-body-secret host")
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
