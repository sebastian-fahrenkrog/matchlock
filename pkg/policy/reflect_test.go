package policy

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jingkaihe/matchlock/pkg/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const plainValue = "41-FAKEtokenValue+/=x"

// plainSecretEngine holds a secret without ReplaceInBody, as --secret makes it.
func plainSecretEngine(t *testing.T) (*Engine, string) {
	t.Helper()
	e := NewEngine(&api.NetworkConfig{Secrets: map[string]api.Secret{
		"TOK":   {Value: plainValue, Hosts: []string{"tickets.example.com"}},
		"SHORT": {Value: "abc", Hosts: []string{"short.example.com"}},
	}})
	return e, e.GetPlaceholder("TOK")
}

func plainResponse(body string, header http.Header) *http.Response {
	if header == nil {
		header = http.Header{}
	}
	return &http.Response{StatusCode: 404, Header: header, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}
}

func TestReflection_QueryTokenOnErrorPage(t *testing.T) {
	e, ph := plainSecretEngine(t)
	req := &http.Request{Method: "GET", Host: "tickets.example.com", Header: http.Header{"Accept-Encoding": {"gzip, br"}},
		URL: &url.URL{Scheme: "https", Host: "tickets.example.com", Path: "/api.php", RawQuery: "auth_api_token=" + ph}}
	out, err := e.OnRequest(req, "tickets.example.com")
	require.NoError(t, err)
	require.Equal(t, plainValue, out.URL.Query().Get("auth_api_token"), "the server must get the real value")
	assert.Equal(t, "identity", out.Header.Get("Accept-Encoding"))

	page := "<p>Not found: " + out.URL.String() + " / " + plainValue + "</p>"
	resp, err := e.OnResponse(plainResponse(page, http.Header{"Location": {out.URL.String()}, "X-Echo": {plainValue}}), out, "tickets.example.com")
	require.NoError(t, err)
	got, _ := io.ReadAll(resp.Body)
	for _, text := range []string{string(got), resp.Header.Get("Location"), resp.Header.Get("X-Echo")} {
		assert.Contains(t, text, ph)
		assert.NotContains(t, text, "FAKEtokenValue")
	}
	assert.Equal(t, int64(len(got)), resp.ContentLength)
}

func TestReflection_OtherHostsAreUntouched(t *testing.T) {
	e, _ := plainSecretEngine(t)
	for _, host := range []string{"other.example.com", "short.example.com"} {
		req := &http.Request{Method: "GET", Host: host, Header: http.Header{"Accept-Encoding": {"br"}}, URL: &url.URL{Host: host, Path: "/"}}
		out, err := e.OnRequest(req, host)
		require.NoError(t, err)
		assert.Equal(t, "br", out.Header.Get("Accept-Encoding"), host)
		resp, err := e.OnResponse(plainResponse("abc", http.Header{"Content-Encoding": {"br"}}), out, host)
		require.NoError(t, err)
		got, _ := io.ReadAll(resp.Body)
		assert.Equal(t, "abc", string(got))
	}
}

// Every event must be handed on when it arrives, not when the next one does.
func TestReflection_EventStreamIsNotHeldBack(t *testing.T) {
	e, _ := plainSecretEngine(t)
	pr, pw := io.Pipe()
	resp, err := e.OnResponse(&http.Response{StatusCode: 200, Body: pr, ContentLength: -1,
		Header: http.Header{"Content-Type": {"text/event-stream"}}}, nil, "tickets.example.com")
	require.NoError(t, err)
	event := "event: content_block_delta\ndata: {\"delta\":{\"text\":\"Hallo 41\"}}\n\n"
	for i := 0; i < 3; i++ {
		go func() { _, _ = pw.Write([]byte(event)) }()
		got := make(chan string, 1)
		go func() {
			buf := make([]byte, len(event))
			_, _ = io.ReadFull(resp.Body, buf)
			got <- string(buf)
		}()
		select {
		case text := <-got:
			assert.Equal(t, event, text)
		case <-time.After(2 * time.Second):
			t.Fatal("the event was held back")
		}
	}
}

func BenchmarkReflection_Stream(b *testing.B) {
	e := NewEngine(&api.NetworkConfig{Secrets: map[string]api.Secret{
		"A": {Value: "sk-ant-oat01-" + strings.Repeat("aB3_x-Z9", 12), Hosts: []string{"h"}},
	}})
	for name, body := range map[string]string{
		"json":   strings.Repeat(`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Ein Satz."}}`+"\n", 1<<16),
		"base64": strings.Repeat("aGVsbG8gd29ybGQgaGVsbG8gd29ybGQh", 1<<18),
	} {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			for i := 0; i < b.N; i++ {
				_, _ = io.Copy(io.Discard, e.ResponseStreamMasker("h")(strings.NewReader(body)))
			}
		})
	}
}
