package policy

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jingkaihe/matchlock/pkg/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Ways a guest got the real value past the masking (review of 23 Dec 2026).

const bypassHost = "echo.example.com"

func bypassRequest(query, header, ctype, body string) *http.Request {
	h := http.Header{}
	if header != "" {
		h.Set("Cookie", header)
	}
	if ctype != "" {
		h.Set("Content-Type", ctype)
	}
	return &http.Request{Method: "POST", Host: bypassHost, Header: h, Body: io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)), URL: &url.URL{Scheme: "https", Host: bypassHost, Path: "/login", RawQuery: query}}
}

// openTails would swallow the first characters of a value behind them;
// closedTails are what an honest client writes.
var (
	openTails = []string{`%`, `%2`, `%252`, `a\`, `a\u`, `a\u00`, `a\u004`, `a\x`, `a\x4`, `a\0`, `a\\\u0`, `%5Cu00`, `%5C`, "&#", "&#x", "&#1", "\xc3", "%C3"}
	closed    = []string{``, `Bearer `, `t=`, `%20`, `%2520`, `"`, `\"`, `\n`, `\\`, `\u00e4`, `100 % `, `a&b=`, `ü`, `%C3%BC`, `C:\\dir\\`}
)

func TestMaskBypass_UnfinishedEscapeBeforeAPlaceholder(t *testing.T) {
	static := NewEngine(&api.NetworkConfig{Secrets: map[string]api.Secret{
		"TOK": {Value: "17-FAKEsecret-VALUE99", Hosts: []string{bypassHost}, ReplaceInBody: []string{"POST /login"}}}})
	dir := t.TempDir()
	registry := filepath.Join(dir, "registry.json")
	writeRegistry(t, registry, dynEntry{Placeholder: "SB_SECRET_1", Value: "17-FAKEsecret-VALUE99", Sources: []string{bypassHost}})
	dynamic := NewEngine(&api.NetworkConfig{DynamicMasking: &api.DynamicMasking{Registry: registry, Service: filepath.Join(dir, "s"), Hosts: []string{bypassHost}}})

	for name, c := range map[string]struct {
		e  *Engine
		ph string
	}{"secret": {static, static.GetPlaceholder("TOK")}, "runtime": {dynamic, "SB_SECRET_1"}} {
		for want, tails := range map[bool][]string{true: openTails, false: closed} {
			for _, tail := range tails {
				for place, req := range map[string]*http.Request{
					"query": bypassRequest("t="+tail+c.ph, "", "", ""), "cookie": bypassRequest("", "t="+tail+c.ph, "", ""),
					"form": bypassRequest("", "", "application/x-www-form-urlencoded", "t="+tail+c.ph),
					"json": bypassRequest("", "", "application/json", `{"t":"`+tail+c.ph+`"}`)} {
					_, err := c.e.OnRequest(req, bypassHost)
					if want {
						assert.ErrorIs(t, err, api.ErrSecretLeak, "%s %s %q", name, place, tail)
					} else {
						assert.NoError(t, err, "%s %s %q", name, place, tail)
					}
				}
			}
		}
	}
}

// DOMAIN\user:password is ordinary Basic auth.
func TestUnfinishedEscape_BasicCredentialsAreNotAffected(t *testing.T) {
	e, ph := plainSecretEngine(t)
	req := &http.Request{Method: "GET", Header: http.Header{}, URL: &url.URL{Path: "/"}}
	req.SetBasicAuth(`DOM\`+ph, "x")
	out, err := e.OnRequest(req, "tickets.example.com")
	require.NoError(t, err)
	user, _, _ := out.BasicAuth()
	assert.Equal(t, `DOM\`+plainValue, user)
}

func TestMaskBypass_TwoContentEncodingLines(t *testing.T) {
	e, ph := plainSecretEngine(t)
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	io.WriteString(zw, "echo "+plainValue)
	zw.Close()
	resp := plainResponse(zipped.String(), http.Header{"Content-Encoding": {"identity", "gzip"}})
	out, err := e.OnResponse(resp, nil, "tickets.example.com")
	require.NoError(t, err)
	got, _ := io.ReadAll(out.Body)
	assert.Equal(t, "echo "+ph, string(got))

	_, err = e.OnResponse(plainResponse("x", http.Header{"Content-Encoding": {"gzip", "br"}}), nil, "tickets.example.com")
	assert.ErrorIs(t, err, api.ErrResponseMask)
}

func TestMaskBypass_ValueFileChangesDuringTheRequest(t *testing.T) {
	file := filepath.Join(t.TempDir(), "tok")
	require.NoError(t, os.WriteFile(file, []byte("old-FAKE-value-1"), 0o600))
	e := NewEngine(&api.NetworkConfig{Secrets: map[string]api.Secret{"TOK": {ValueFile: file, Hosts: []string{bypassHost}}}})
	ph := e.GetPlaceholder("TOK")
	_, err := e.OnRequest(bypassRequest("t="+ph, "", "", ""), bypassHost)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(file, []byte("the-new-FAKE-value-2"), 0o600))
	out, err := e.OnResponse(plainResponse("old-FAKE-value-1 the-new-FAKE-value-2", nil), nil, bypassHost)
	require.NoError(t, err)
	got, _ := io.ReadAll(out.Body)
	assert.Equal(t, ph+" "+ph, string(got))
}

// The runtime masker scans bodies; a restored value can come back in a header.
func TestMaskBypass_RuntimeSecretInAHeader(t *testing.T) {
	sock, _ := fakeMasker(t)
	e, registry := dynEngine(t, sock)
	writeRegistry(t, registry, dynEntry{Placeholder: "SB_SECRET_1", Value: "17-FAKEsecret-VALUE99", Sources: []string{bypassHost}})
	out, err := e.OnResponse(&http.Response{StatusCode: 302, Header: http.Header{"Location": {"/x?t=17-FAKEsecret-VALUE99"}}, Body: http.NoBody}, nil, bypassHost)
	require.NoError(t, err)
	assert.Equal(t, "/x?t=SB_SECRET_1", out.Header.Get("Location"))
}
