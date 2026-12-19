package net

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jingkaihe/matchlock/pkg/api"
	"github.com/jingkaihe/matchlock/pkg/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testProxyUser = "proxyuser-rotate"
	testProxyPass = "s3cret-proxy-pass"
)

// connectSeen is what the fake proxy got with one CONNECT.
type connectSeen struct {
	target string
	auth   string
}

// fakeProxy is a minimal CONNECT proxy on 127.0.0.1. Every CONNECT is
// reported on seen; with status 200 the tunnel goes to backend (whatever the
// requested target), otherwise the proxy answers status and closes.
type fakeProxy struct {
	addr  string
	seen  chan connectSeen
	conns atomic.Int32
}

func startFakeProxy(t *testing.T, status int, backend string) *fakeProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })
	p := &fakeProxy{addr: ln.Addr().String(), seen: make(chan connectSeen, 16)}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			p.conns.Add(1)
			go p.serve(conn, status, backend)
		}
	}()
	return p
}

func (p *fakeProxy) serve(conn net.Conn, status int, backend string) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil || req.Method != http.MethodConnect {
		return
	}
	p.seen <- connectSeen{target: req.Host, auth: req.Header.Get("Proxy-Authorization")}
	if status != http.StatusOK {
		io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
		return
	}
	up, err := net.Dial("tcp", backend)
	if err != nil {
		return
	}
	defer up.Close()
	io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
	go io.Copy(up, br)
	io.Copy(conn, up)
}

func writeAuthFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "proxy-auth")
	require.NoError(t, os.WriteFile(path, []byte(testProxyUser+":"+testProxyPass+"\n"), 0o600))
	return path
}

func wantBasic() string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(testProxyUser+":"+testProxyPass))
}

func proxiedEngine(t *testing.T, proxyAddr string, allowed []string, hosts ...string) *policy.Engine {
	t.Helper()
	return policy.NewEngine(&api.NetworkConfig{
		AllowedHosts: allowed,
		UpstreamProxies: []api.UpstreamProxy{{
			URL:      "http://" + proxyAddr,
			Hosts:    hosts,
			AuthFile: writeAuthFile(t),
		}},
	})
}

// backendRecorder is an HTTP handler that reports the headers it saw.
func backendRecorder(seen chan http.Header) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Clone()
		io.WriteString(w, "via-backend")
	}
}

func guestHTTP(t *testing.T, i *HTTPInterceptor, host string) *http.Response {
	t.Helper()
	guest, proxySide := net.Pipe()
	t.Cleanup(func() { guest.Close() })
	go i.HandleHTTP(proxySide, "203.0.113.7", 80)
	guest.SetDeadline(time.Now().Add(5 * time.Second))
	_, err := io.WriteString(guest, "GET /x HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(guest), nil)
	require.NoError(t, err)
	return resp
}

func TestUpstreamProxy_HTTPTunnelsWithAuthOnlyTowardsProxy(t *testing.T) {
	headers := make(chan http.Header, 1)
	backend := httptest.NewServer(backendRecorder(headers))
	defer backend.Close()
	proxy := startFakeProxy(t, http.StatusOK, backend.Listener.Addr().String())

	engine := proxiedEngine(t, proxy.addr, []string{"www.example.test"}, "*.example.test")
	resp := guestHTTP(t, NewHTTPInterceptor(engine, nil, nil), "www.example.test")
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "via-backend", string(body))
	seen := <-proxy.seen
	assert.Equal(t, "www.example.test:80", seen.target)
	assert.Equal(t, wantBasic(), seen.auth)
	got := <-headers
	assert.Empty(t, got.Get("Proxy-Authorization"), "the credential must not reach the target")
}

func TestUpstreamProxy_PoolKeepsRoutesApart(t *testing.T) {
	backend := httptest.NewServer(backendRecorder(make(chan http.Header, 8)))
	defer backend.Close()
	proxy := startFakeProxy(t, http.StatusOK, backend.Listener.Addr().String())

	engine := proxiedEngine(t, proxy.addr, []string{"www.example.test"}, "www.example.test")
	i := NewHTTPInterceptor(engine, nil, nil)

	route := engine.UpstreamRoute("www.example.test")
	require.NotNil(t, route)
	routeKey := upstreamPoolKey(route, "www.example.test:80")
	assert.NotEqual(t, upstreamPoolKey(nil, "www.example.test:80"), routeKey)

	for n := 0; n < 2; n++ {
		resp := guestHTTP(t, i, "www.example.test")
		io.ReadAll(resp.Body)
		resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		// The tunnel goes back to the pool after the answer is written, which
		// can be a moment after the guest has read it. Peek without taking it.
		require.Eventually(t, func() bool { return i.connPool.has(routeKey) },
			2*time.Second, 10*time.Millisecond, "the tunnel is pooled under its route")
	}
	// The second request reused the pooled tunnel: one CONNECT, one connection.
	assert.Len(t, proxy.seen, 1)
	assert.Equal(t, int32(1), proxy.conns.Load())
	assert.False(t, i.connPool.has("www.example.test:80"), "a tunnel is never pooled under the direct key")
}

func TestUpstreamProxy_DirectHostDoesNotTouchProxy(t *testing.T) {
	backend := httptest.NewServer(backendRecorder(make(chan http.Header, 1)))
	defer backend.Close()
	proxy := startFakeProxy(t, http.StatusOK, backend.Listener.Addr().String())
	_, port, _ := net.SplitHostPort(backend.Listener.Addr().String())

	engine := proxiedEngine(t, proxy.addr, []string{"127.0.0.1"}, "*.example.test")
	i := NewHTTPInterceptor(engine, nil, nil)
	guest, proxySide := net.Pipe()
	defer guest.Close()
	p, err := strconv.Atoi(port)
	require.NoError(t, err)
	go i.HandleHTTP(proxySide, "127.0.0.1", p)
	guest.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = io.WriteString(guest, "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(guest), nil)
	require.NoError(t, err)
	resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, int32(0), proxy.conns.Load())
}

func TestUpstreamProxy_RefusedConnectIs502WithoutCredential(t *testing.T) {
	proxy := startFakeProxy(t, http.StatusProxyAuthRequired, "")
	engine := proxiedEngine(t, proxy.addr, []string{"www.example.test"}, "www.example.test")
	events := make(chan api.Event, 4)
	resp := guestHTTP(t, NewHTTPInterceptor(engine, events, nil), "www.example.test")
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	assert.Equal(t, http.StatusBadGateway, resp.StatusCode)
	assert.Contains(t, string(body), "407")
	assert.NotContains(t, string(body), testProxyPass)
	assert.NotContains(t, string(body), proxy.addr, "the guest is not told the proxy")
	ev := <-events
	assert.Contains(t, ev.Network.BlockReason, proxy.addr, "the audit names the proxy")
	assert.False(t, ev.Network.Blocked)
	assert.Equal(t, http.StatusBadGateway, ev.Network.StatusCode)
	assert.Contains(t, ev.Network.BlockReason, "407")
	assert.NotContains(t, ev.Network.BlockReason, testProxyPass)
	assert.NotContains(t, ev.Network.BlockReason, base64.StdEncoding.EncodeToString([]byte(testProxyUser+":"+testProxyPass)))
}

func TestUpstreamProxy_AllowlistStillDecides(t *testing.T) {
	proxy := startFakeProxy(t, http.StatusOK, "127.0.0.1:1")
	// Routed, but not allowed: the route never widens the allowlist.
	engine := proxiedEngine(t, proxy.addr, []string{"other.test"}, "www.example.test")
	resp := guestHTTP(t, NewHTTPInterceptor(engine, nil, nil), "www.example.test")
	resp.Body.Close()

	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Equal(t, int32(0), proxy.conns.Load())
}

func TestUpstreamProxy_HTTPSTunnelsAndVerifiesTarget(t *testing.T) {
	headers := make(chan http.Header, 1)
	backend := httptest.NewTLSServer(backendRecorder(headers))
	defer backend.Close()
	proxy := startFakeProxy(t, http.StatusOK, backend.Listener.Addr().String())

	targetRoots := x509.NewCertPool()
	targetRoots.AddCert(backend.Certificate())
	upstreamRootCAs = targetRoots
	t.Cleanup(func() { upstreamRootCAs = nil })

	pool, err := NewCAPool()
	require.NoError(t, err)
	// httptest's certificate is valid for example.com.
	engine := proxiedEngine(t, proxy.addr, []string{"example.com"}, "example.com")
	interceptor := NewHTTPInterceptor(engine, nil, pool)

	guest, proxySide := net.Pipe()
	defer guest.Close()
	go interceptor.HandleHTTPS(proxySide, "203.0.113.7", 443)

	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pool.CACertPEM())
	client := tls.Client(guest, &tls.Config{ServerName: "example.com", RootCAs: roots})
	client.SetDeadline(time.Now().Add(5 * time.Second))
	require.NoError(t, client.Handshake())
	_, err = io.WriteString(client, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	require.NoError(t, err)

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "via-backend", string(body))
	seen := <-proxy.seen
	assert.Equal(t, "example.com:443", seen.target)
	assert.Equal(t, wantBasic(), seen.auth)
	assert.Empty(t, (<-headers).Get("Proxy-Authorization"))
}

func TestUpstreamProxy_HTTPSRefusedAnswers502(t *testing.T) {
	proxy := startFakeProxy(t, http.StatusProxyAuthRequired, "")
	pool, err := NewCAPool()
	require.NoError(t, err)
	engine := proxiedEngine(t, proxy.addr, []string{"example.com"}, "example.com")
	interceptor := NewHTTPInterceptor(engine, nil, pool)

	guest, proxySide := net.Pipe()
	defer guest.Close()
	go interceptor.HandleHTTPS(proxySide, "203.0.113.7", 443)

	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pool.CACertPEM())
	client := tls.Client(guest, &tls.Config{ServerName: "example.com", RootCAs: roots})
	client.SetDeadline(time.Now().Add(5 * time.Second))
	require.NoError(t, client.Handshake())
	_, err = io.WriteString(client, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	require.NoError(t, err)

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	assert.Equal(t, http.StatusBadGateway, resp.StatusCode)
	assert.Contains(t, string(body), "407")
	assert.NotContains(t, string(body), testProxyPass)
	assert.NotContains(t, string(body), proxy.addr, "the guest is not told the proxy")
	assert.Equal(t, "example.com:443", (<-proxy.seen).target)
}

func TestUpstreamProxy_WebSocketThroughTunnel(t *testing.T) {
	port := wsUpstream(t, nil, func(conn net.Conn, br *bufio.Reader) {
		io.WriteString(conn, wsUpgradeAccept)
		io.Copy(conn, br)
	})
	proxy := startFakeProxy(t, http.StatusOK, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	engine := proxiedEngine(t, proxy.addr, []string{"ws.example.test"}, "ws.example.test")
	i := NewHTTPInterceptor(engine, nil, nil)

	guest, proxySide := net.Pipe()
	defer guest.Close()
	go i.HandleHTTP(proxySide, "203.0.113.7", 80)
	guest.SetDeadline(time.Now().Add(5 * time.Second))
	_, err := io.WriteString(guest, "GET /chat HTTP/1.1\r\nHost: ws.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	require.NoError(t, err)

	br := bufio.NewReader(guest)
	resp, err := http.ReadResponse(br, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode)
	_, err = io.WriteString(guest, "ping")
	require.NoError(t, err)
	echoed := make([]byte, 4)
	_, err = io.ReadFull(br, echoed)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(echoed))
	assert.Equal(t, "ws.example.test:80", (<-proxy.seen).target)
}

// has reports whether the pool holds an idle connection for key, without
// taking it out (test helper).
func (p *upstreamConnPool) has(key string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.conns[key]) > 0
}
