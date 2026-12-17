package policy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jingkaihe/matchlock/pkg/api"
)

// fakeMasker answers like the bastion's masker: it replaces "Hunter2xyz" with
// SB_SECRET_1, reports bodies holding a NUL as binary, and fails on "FAIL".
func fakeMasker(t *testing.T) (string, *[]string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "dm")
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "m.sock")
	ln, err := net.Listen("unix", sock)
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })
	var seen []string
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				line, err := bufio.NewReader(c).ReadBytes('\n')
				if err != nil {
					return
				}
				var req struct{ Source, Data string }
				_ = json.Unmarshal(line, &req)
				data, _ := base64.StdEncoding.DecodeString(req.Data)
				seen = append(seen, req.Source)
				reply := map[string]any{}
				switch {
				case bytes.Contains(data, []byte("FAIL")):
					reply["error"] = "scan failed"
				case bytes.IndexByte(data, 0) >= 0:
					reply["binary"] = true
				default:
					n := strings.Count(string(data), "Hunter2xyz")
					out := strings.ReplaceAll(string(data), "Hunter2xyz", "SB_SECRET_1")
					reply["data"] = base64.StdEncoding.EncodeToString([]byte(out))
					reply["masked"] = n
				}
				out, _ := json.Marshal(reply)
				_, _ = c.Write(append(out, '\n'))
			}(conn)
		}
	}()
	return sock, &seen
}

func writeRegistry(t *testing.T, path string, entries ...dynEntry) {
	t.Helper()
	data, err := json.Marshal(map[string]any{"version": 1, "entries": entries})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, data, 0o600))
}

func dynEngine(t *testing.T, sock string) (*Engine, string) {
	t.Helper()
	reg := filepath.Join(t.TempDir(), "registry.json")
	writeRegistry(t, reg,
		dynEntry{Placeholder: "SB_SECRET_1", Value: "Hunter2xyz", Sources: []string{"kunde.example"}},
		dynEntry{Placeholder: "SB_SECRET_12", Value: "Twelve&12 x", Sources: []string{"kunde.example"}},
		dynEntry{Placeholder: "SB_SECRET_2", Value: "elsewhere99", Sources: []string{"other.example"}})
	cfg := &api.NetworkConfig{DynamicMasking: &api.DynamicMasking{
		Registry: reg, Service: sock, Hosts: []string{"kunde.example", "*.kunde.example"}}}
	require.NoError(t, cfg.Validate())
	return NewEngine(cfg), reg
}

func TestDynamicMaskingValidate(t *testing.T) {
	assert.Error(t, (&api.NetworkConfig{DynamicMasking: &api.DynamicMasking{Registry: "r"}}).Validate())
	assert.Error(t, (&api.NetworkConfig{DynamicMasking: &api.DynamicMasking{Registry: "r", Service: "s"}}).Validate())
	assert.NoError(t, (&api.NetworkConfig{DynamicMasking: &api.DynamicMasking{
		Registry: "r", Service: "s", Hosts: []string{"h"}}}).Validate())
}

func TestDynamicRestoreOnlyTowardsTheSource(t *testing.T) {
	e, _ := dynEngine(t, "/nonexistent")
	req, _ := http.NewRequest("GET", "https://kunde.example/api?key=SB_SECRET_12&b=SB_SECRET_2", nil)
	req.Header.Set("Authorization", "Bearer SB_SECRET_1")
	req.Header.Set("X-Other", "SB_SECRET_2 SB_SECRET_13")
	out, err := e.OnRequest(req, "kunde.example")
	require.NoError(t, err)
	assert.Equal(t, "Bearer Hunter2xyz", out.Header.Get("Authorization"))
	assert.Equal(t, "SB_SECRET_2 SB_SECRET_13", out.Header.Get("X-Other"))
	q, _ := url.ParseQuery(out.URL.RawQuery)
	assert.Equal(t, "Twelve&12 x", q.Get("key"))
	assert.Equal(t, "SB_SECRET_2", q.Get("b"))

	// Towards a host that is no source, every placeholder stays.
	req2, _ := http.NewRequest("GET", "https://api.anthropic.com/v1?x=SB_SECRET_1", nil)
	req2.Header.Set("Authorization", "Bearer SB_SECRET_1")
	out2, err := e.OnRequest(req2, "api.anthropic.com")
	require.NoError(t, err)
	assert.Equal(t, "Bearer SB_SECRET_1", out2.Header.Get("Authorization"))
	assert.Equal(t, "x=SB_SECRET_1", out2.URL.RawQuery)
}

func TestDynamicRestoreInBodiesEscapesPerType(t *testing.T) {
	e, _ := dynEngine(t, "/nonexistent")
	cases := []struct{ ctype, body, want string }{
		{"application/json", `{"pw":"SB_SECRET_12"}`, `{"pw":"Twelve\u002612 x"}`},
		{"application/x-www-form-urlencoded", "pw=SB_SECRET_12", "pw=Twelve%2612+x"},
		{"text/plain", "pw SB_SECRET_1", "pw Hunter2xyz"},
		{"multipart/form-data; boundary=x", "pw SB_SECRET_1", "pw SB_SECRET_1"},
	}
	for _, c := range cases {
		req, _ := http.NewRequest("POST", "https://kunde.example/login", strings.NewReader(c.body))
		req.Header.Set("Content-Type", c.ctype)
		out, err := e.OnRequest(req, "kunde.example")
		require.NoError(t, err)
		got, _ := io.ReadAll(out.Body)
		if c.ctype == "application/json" {
			// jsonEscapeInner may or may not escape '&'; both decode the same.
			var v map[string]string
			require.NoError(t, json.Unmarshal(got, &v))
			assert.Equal(t, "Twelve&12 x", v["pw"])
			continue
		}
		assert.Equal(t, c.want, string(got), c.ctype)
		assert.Equal(t, int64(len(got)), out.ContentLength)
	}
}

func TestDynamicRegistryIsReReadWhenItChanges(t *testing.T) {
	e, reg := dynEngine(t, "/nonexistent")
	restore := func() string {
		req, _ := http.NewRequest("GET", "https://kunde.example/", nil)
		req.Header.Set("X", "SB_SECRET_7")
		out, err := e.OnRequest(req, "kunde.example")
		require.NoError(t, err)
		return out.Header.Get("X")
	}
	assert.Equal(t, "SB_SECRET_7", restore())
	time.Sleep(10 * time.Millisecond) // a new mtime even on coarse clocks
	writeRegistry(t, reg, dynEntry{Placeholder: "SB_SECRET_7", Value: "new-value-77",
		Sources: []string{"kunde.example"}})
	assert.Equal(t, "new-value-77", restore())
}

func response(body []byte, ctype, enc string) *http.Response {
	h := http.Header{}
	h.Set("Content-Type", ctype)
	if enc != "" {
		h.Set("Content-Encoding", enc)
	}
	return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)), Request: &http.Request{Method: "GET"}}
}

func TestDynamicResponseIsMaskedByTheService(t *testing.T) {
	sock, seen := fakeMasker(t)
	e, _ := dynEngine(t, sock)
	resp, err := e.OnResponse(response([]byte(`{"db_password":"Hunter2xyz"}`), "application/json", ""),
		&http.Request{Method: "GET"}, "kunde.example")
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	assert.Equal(t, `{"db_password":"SB_SECRET_1"}`, string(body))
	assert.Equal(t, "1", resp.Header.Get(MaskedHeader))
	assert.Equal(t, int64(len(body)), resp.ContentLength)
	assert.Equal(t, []string{"kunde.example"}, *seen)
}

func TestDynamicResponseGzipIsDecodedAndMasked(t *testing.T) {
	sock, _ := fakeMasker(t)
	e, _ := dynEngine(t, sock)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte("pw=Hunter2xyz"))
	zw.Close()
	resp, err := e.OnResponse(response(buf.Bytes(), "text/plain", "gzip"), &http.Request{Method: "GET"}, "a.kunde.example")
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	assert.Equal(t, "pw=SB_SECRET_1", string(body))
	assert.Empty(t, resp.Header.Get("Content-Encoding"))
}

func TestDynamicResponseOtherHostsAreNotScanned(t *testing.T) {
	sock, seen := fakeMasker(t)
	e, _ := dynEngine(t, sock)
	resp, err := e.OnResponse(response([]byte("Hunter2xyz"), "text/plain", ""), &http.Request{Method: "GET"}, "api.anthropic.com")
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	assert.Equal(t, "Hunter2xyz", string(body))
	assert.Empty(t, *seen)
}

func TestDynamicResponseBinaryPassesUnscanned(t *testing.T) {
	sock, seen := fakeMasker(t)
	e, _ := dynEngine(t, sock)
	resp, err := e.OnResponse(response([]byte("PK\x03\x04Hunter2xyz"), "application/zip", ""), &http.Request{Method: "GET"}, "kunde.example")
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	assert.Equal(t, "PK\x03\x04Hunter2xyz", string(body))
	assert.Equal(t, "unscanned-binary", resp.Header.Get(MaskedHeader))
	assert.Empty(t, *seen) // not even held

	// A text-typed body the masker finds binary passes too, marked.
	resp, err = e.OnResponse(response([]byte("a\x00Hunter2xyz"), "text/plain", ""), &http.Request{Method: "GET"}, "kunde.example")
	require.NoError(t, err)
	body, _ = io.ReadAll(resp.Body)
	assert.Equal(t, "a\x00Hunter2xyz", string(body))
	assert.Equal(t, "unscanned-binary", resp.Header.Get(MaskedHeader))
}

func TestDynamicResponseFailsClosed(t *testing.T) {
	sock, _ := fakeMasker(t)
	e, _ := dynEngine(t, sock)
	_, err := e.OnResponse(response([]byte("FAIL Hunter2xyz"), "text/plain", ""), &http.Request{Method: "GET"}, "kunde.example")
	assert.ErrorContains(t, err, "scan failed")

	e.dyn.cfg.Limit = 8
	_, err = e.OnResponse(response([]byte("Hunter2xyz Hunter2xyz"), "text/plain", ""), &http.Request{Method: "GET"}, "kunde.example")
	assert.ErrorContains(t, err, "larger than")

	_, err = e.OnResponse(response([]byte("x"), "text/plain", "br"), &http.Request{Method: "GET"}, "kunde.example")
	assert.ErrorContains(t, err, "cannot be scanned")

	_, err = e.OnResponse(response([]byte("data: x\n\n"), "text/event-stream", ""), &http.Request{Method: "GET"}, "kunde.example")
	assert.ErrorContains(t, err, "event stream")

	gone, _ := dynEngine(t, "/nonexistent/socket")
	_, err = gone.OnResponse(response([]byte("x"), "text/plain", ""), &http.Request{Method: "GET"}, "kunde.example")
	assert.ErrorContains(t, err, "masker not reachable")
}

func TestDynamicScanHostsForceIdentityEncoding(t *testing.T) {
	e, _ := dynEngine(t, "/nonexistent")
	req, _ := http.NewRequest("GET", "https://kunde.example/", nil)
	req.Header.Set("Accept-Encoding", "gzip, br")
	out, err := e.OnRequest(req, "kunde.example")
	require.NoError(t, err)
	assert.Equal(t, "identity", out.Header.Get("Accept-Encoding"))
}

func TestDynamicValuesAreRedactedInTheRecording(t *testing.T) {
	e, _ := dynEngine(t, "/nonexistent")
	assert.Equal(t, `{"echo":"SB_SECRET_1","other":"SB_SECRET_2"}`,
		e.Redact(`{"echo":"Hunter2xyz","other":"elsewhere99"}`))
}

func TestDynamicRestoresEveryKindOfPlaceholder(t *testing.T) {
	e, reg := dynEngine(t, "/nonexistent")
	writeRegistry(t, reg,
		dynEntry{Placeholder: "SB_PERSON_3", Value: "Erika Mustermann", Sources: []string{"kunde.example"}},
		dynEntry{Placeholder: "SB_EMAIL_1", Value: "erika@kunde.example", Sources: []string{"kunde.example"}})
	req, _ := http.NewRequest("POST", "https://kunde.example/api", strings.NewReader(`{"q":"SB_PERSON_3 <SB_EMAIL_1>"}`))
	req.Header.Set("Content-Type", "application/json")
	out, err := e.OnRequest(req, "kunde.example")
	require.NoError(t, err)
	body, _ := io.ReadAll(out.Body)
	var v map[string]string
	require.NoError(t, json.Unmarshal(body, &v))
	assert.Equal(t, "Erika Mustermann <erika@kunde.example>", v["q"])
}
