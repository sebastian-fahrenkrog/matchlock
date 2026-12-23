package net

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jingkaihe/matchlock/pkg/api"
	"github.com/jingkaihe/matchlock/pkg/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Ways a guest got the real value past the masking (review of 23 Dec 2026).

const echoedTok = "17-FAKEsecret-VALUE99"

func echoEngine() *policy.Engine {
	return policy.NewEngine(&api.NetworkConfig{AllowedHosts: []string{"127.0.0.1"},
		Secrets: map[string]api.Secret{"TOK": {Value: echoedTok, Hosts: []string{"127.0.0.1"}}}})
}

// rawExchange sends raw bytes through the interceptor and returns all bytes
// that come back.
func rawExchange(t *testing.T, e *policy.Engine, port int, raw string) string {
	t.Helper()
	guest, proxySide := net.Pipe()
	defer guest.Close()
	go NewHTTPInterceptor(e, make(chan api.Event, 100), nil).HandleHTTP(proxySide, "127.0.0.1", port)
	guest.SetDeadline(time.Now().Add(3 * time.Second))
	go io.WriteString(guest, strings.ReplaceAll(raw, "TOK", e.GetPlaceholder("TOK")))
	got, _ := io.ReadAll(guest)
	return string(got)
}

func TestMaskBypass_WebSocketHandshakeHeadersAndReason(t *testing.T) {
	e := echoEngine()
	var proto string
	port := wsUpstream(t, func(r *http.Request) { proto = r.Header.Get("Sec-WebSocket-Protocol") }, func(conn net.Conn, _ *bufio.Reader) {
		io.WriteString(conn, "HTTP/1.1 101 Hi "+proto+"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Protocol: "+proto+"\r\n\r\n")
	})
	got := rawExchange(t, e, port, "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Protocol: TOK\r\n\r\n")
	require.Equal(t, echoedTok, proto)
	assert.Contains(t, got, "101 Switching Protocols")
	assert.Contains(t, got, e.GetPlaceholder("TOK"))
	assert.NotContains(t, got, "FAKEsecret")
}

func TestMaskBypass_ReasonPhrase(t *testing.T) {
	for _, method := range []string{"GET", "HEAD"} {
		e := echoEngine()
		port := wsUpstream(t, nil, func(conn net.Conn, _ *bufio.Reader) {
			io.WriteString(conn, "HTTP/1.1 404 No user "+echoedTok+"\r\nContent-Length: 0\r\n\r\n")
		})
		got := rawExchange(t, e, port, method+" /?t=TOK HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
		assert.Contains(t, got, "HTTP/1.1 404 Not Found\r\n", method)
		assert.NotContains(t, got, "FAKEsecret", method)
	}
}

func TestMaskBypass_Ranges(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "x.txt", time.Time{}, strings.NewReader("tok="+r.URL.Query().Get("t")))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	for _, rng := range []string{"bytes=0-13", "bytes=14-40", "bytes=0-9,10-30"} {
		got := rawExchange(t, echoEngine(), port, "GET /?t=TOK HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nRange: "+rng+"\r\n\r\n")
		assert.Contains(t, got, "HTTP/1.1 200 OK", rng)
		assert.NotContains(t, got, "FAKEs", rng)
		assert.NotContains(t, got, "VALUE99", rng)
	}
}

// An interim answer must not be taken for the final one: every later answer on
// the connection would belong to the request before it.
func TestInterimResponsesDoNotShiftAnswers(t *testing.T) {
	port := wsUpstream(t, nil, func(conn net.Conn, br *bufio.Reader) {
		io.WriteString(conn, "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none")
		if _, err := http.ReadRequest(br); err == nil {
			io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\ntwo")
		}
	})
	guest, proxySide := net.Pipe()
	defer guest.Close()
	go NewHTTPInterceptor(echoEngine(), nil, nil).HandleHTTP(proxySide, "127.0.0.1", port)
	guest.SetDeadline(time.Now().Add(3 * time.Second))
	r := bufio.NewReader(guest)
	for _, want := range []string{"one", "two"} {
		_, err := io.WriteString(guest, "GET /"+want+" HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
		require.NoError(t, err)
		resp, err := http.ReadResponse(r, nil)
		require.NoError(t, err)
		body, _ := io.ReadAll(resp.Body)
		assert.Equal(t, 200, resp.StatusCode)
		assert.Equal(t, want, string(body))
	}
}

func TestUpstreamFailureEventHoldsNoQuery(t *testing.T) {
	events := make(chan api.Event, 1)
	i := NewHTTPInterceptor(echoEngine(), events, nil)
	req, _ := http.NewRequest("GET", "http://127.0.0.1/a?t="+echoedTok, nil)
	i.emitUpstreamFailure(req, "127.0.0.1", io.EOF)
	assert.Equal(t, "http://127.0.0.1/a", (<-events).Network.URL)
}
