package net

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jingkaihe/matchlock/pkg/api"
	"github.com/jingkaihe/matchlock/pkg/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Streamed responses (a masked body above 1 MiB, chunked upstream bodies, any
// body of unknown length) must keep a frame the guest can check: a response
// that the upstream breaks off has to arrive as an error, not as a short body
// that looks complete.

const streamTestValue = "geheim-wert-1234"

type streamRoute struct {
	head string // status line and headers, without the blank line
	body []byte // raw bytes after the head (already chunk-encoded if chunked)
	cut  int    // > 0: send only this many body bytes, then close
}

func streamUpstream(t *testing.T, routes map[string]streamRoute) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				for {
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					_, _ = io.Copy(io.Discard, req.Body)
					r, ok := routes[req.URL.Path]
					if !ok {
						_, _ = io.WriteString(c, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
						continue
					}
					_, _ = io.WriteString(c, r.head+"\r\n\r\n")
					if req.Method == http.MethodHead {
						continue
					}
					if r.cut > 0 {
						_, _ = c.Write(r.body[:r.cut])
						return
					}
					_, _ = c.Write(r.body)
					if strings.HasPrefix(r.head, "HTTP/1.0") {
						return // the body ends with the connection
					}
				}
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func streamProxy(t *testing.T, e *policy.Engine, upstream int) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })
	i := NewHTTPInterceptor(e, nil, nil)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go i.HandleHTTP(c, "127.0.0.1", upstream)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func streamFill(n int, values ...int) []byte {
	unit := []byte("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.\n")
	b := bytes.Repeat(unit, n/len(unit)+1)[:n]
	for _, off := range values {
		copy(b[off:], streamTestValue)
	}
	return b
}

// chunkEncode frames b as chunks of size n plus the terminating chunk.
func chunkEncode(b []byte, n int) []byte {
	var out bytes.Buffer
	for len(b) > 0 {
		k := min(n, len(b))
		fmt.Fprintf(&out, "%x\r\n", k)
		out.Write(b[:k])
		out.WriteString("\r\n")
		b = b[k:]
	}
	out.WriteString("0\r\n\r\n")
	return out.Bytes()
}

type rawResult struct {
	head string
	body []byte
	err  error // what ended the read: io.EOF for an orderly close
}

// rawRequest sends one request on a fresh connection and reads until the
// proxy closes it (or nothing arrives for a while).
func rawRequest(t *testing.T, port int, method, path, proto string) rawResult {
	t.Helper()

	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	require.NoError(t, err)
	defer c.Close()
	fmt.Fprintf(c, "%s %s %s\r\nHost: 127.0.0.1\r\n\r\n", method, path, proto)
	var all []byte
	buf := make([]byte, 64<<10)
	var res rawResult
	for {
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := c.Read(buf)
		all = append(all, buf[:n]...)
		if err != nil {
			res.err = err
			break
		}
	}
	if i := bytes.Index(all, []byte("\r\n\r\n")); i >= 0 {
		res.head, res.body = string(all[:i]), all[i+4:]
	} else {
		res.head = string(all)
	}
	return res
}

// dechunk decodes a chunked body and reports whether the terminating chunk
// arrived.
func dechunk(b []byte) ([]byte, bool) {
	var out []byte
	for {
		i := bytes.Index(b, []byte("\r\n"))
		if i < 0 {
			return out, false
		}
		var n int
		if _, err := fmt.Sscanf(string(b[:i]), "%x", &n); err != nil {
			return out, false
		}
		b = b[i+2:]
		if n == 0 {
			return out, bytes.HasPrefix(b, []byte("\r\n")) || bytes.Contains(b, []byte("\r\n\r\n"))
		}
		if len(b) < n+2 {
			return append(out, b[:min(n, len(b))]...), false
		}
		out = append(out, b[:n]...)
		b = b[n+2:]
	}
}

func goClientGet(port int, path string) ([]byte, error) {
	tr := &http.Transport{DisableCompression: true}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 20 * time.Second}).Get(fmt.Sprintf("http://127.0.0.1:%d%s", port, path))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

func curlGet(t *testing.T, port int, path string, args ...string) (int, []byte) {
	t.Helper()
	defer func(st time.Time) { t.Logf("TIMING curl %s %v", path, time.Since(st)) }(time.Now())
	f, err := os.CreateTemp(t.TempDir(), "curl")
	require.NoError(t, err)
	f.Close()
	a := append([]string{"-sS", "--max-time", "20", "-o", f.Name()}, args...)
	a = append(a, fmt.Sprintf("http://127.0.0.1:%d%s", port, path))
	err = exec.Command("curl", a...).Run()
	exit := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		exit = ee.ExitCode()
	} else {
		require.NoError(t, err)
	}
	body, _ := os.ReadFile(f.Name())
	return exit, body
}

func TestHandleHTTP_StreamedResponsesKeepAFrame(t *testing.T) {
	_, haveCurl := exec.LookPath("curl")
	const big = 2 << 20
	full := streamFill(big, 0, 700000, (1<<20)-8, big-len(streamTestValue))
	cl := func(n int) string {
		return fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d", n)
	}
	const chunkedHead = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked"
	chunked := chunkEncode(full, 10000)
	routes := map[string]streamRoute{
		"/full":          {head: cl(big), body: full},
		"/trunc":         {head: cl(big), body: full, cut: 1500000},
		"/chunked":       {head: chunkedHead, body: chunked},
		"/chunked-trunc": {head: chunkedHead, body: chunked, cut: 1500000 + 5}, // inside a chunk
		"/http10":        {head: "HTTP/1.0 200 OK\r\nContent-Type: text/plain", body: full},
	}
	up := streamUpstream(t, routes)

	masked := policy.NewEngine(&api.NetworkConfig{
		AllowedHosts: []string{"127.0.0.1"},
		Secrets: map[string]api.Secret{
			"TOKEN": {Value: streamTestValue, Hosts: []string{"127.0.0.1"}, ReplaceInBody: []string{"POST /login"}},
		},
	})
	ph := masked.GetPlaceholder("TOKEN")
	plain := policy.NewEngine(&api.NetworkConfig{AllowedHosts: []string{"127.0.0.1"}})

	for _, tc := range []struct {
		name   string
		engine *policy.Engine
		want   []byte
		paths  []string // complete responses
		broken []string // responses the upstream breaks off
	}{
		{"body secret", masked, bytes.ReplaceAll(full, []byte(streamTestValue), []byte(ph)),
			[]string{"/full", "/chunked", "/http10"}, []string{"/trunc", "/chunked-trunc"}},
		{"no body secret", plain, full,
			[]string{"/chunked", "/http10"}, []string{"/chunked-trunc"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			port := streamProxy(t, tc.engine, up)
			for _, p := range tc.paths {
				raw := rawRequest(t, port, "GET", p, "HTTP/1.1")
				require.Containsf(t, strings.ToLower(raw.head), "transfer-encoding: chunked", "%s: head %q", p, raw.head)
				body, complete := dechunk(raw.body)
				assert.Truef(t, complete, "%s: terminating chunk missing", p)
				assert.Truef(t, bytes.Equal(tc.want, body), "%s: raw client body differs (len %d, want %d)", p, len(body), len(tc.want))

				got, err := goClientGet(port, p)
				require.NoErrorf(t, err, "%s: Go client", p)
				assert.Truef(t, bytes.Equal(tc.want, got), "%s: Go client body differs", p)

				if haveCurl == nil {
					exit, cb := curlGet(t, port, p)
					assert.Equalf(t, 0, exit, "%s: curl exit", p)
					assert.Truef(t, bytes.Equal(tc.want, cb), "%s: curl body differs", p)
				}
			}
			for _, p := range tc.broken {
				raw := rawRequest(t, port, "GET", p, "HTTP/1.1")
				require.Containsf(t, strings.ToLower(raw.head), "transfer-encoding: chunked", "%s: head %q", p, raw.head)
				_, complete := dechunk(raw.body)
				assert.Falsef(t, complete, "%s: a broken-off body ends with the terminating chunk", p)
				if tc.engine == masked {
					assert.NotContainsf(t, string(raw.body), streamTestValue, "%s: value leaked", p)
				}

				_, err := goClientGet(port, p)
				assert.Errorf(t, err, "%s: Go client took a broken-off body as complete", p)

				if haveCurl == nil {
					exit, _ := curlGet(t, port, p)
					assert.NotEqualf(t, 0, exit, "%s: curl took a broken-off body as complete", p)
				}

				// An HTTP/1.0 client cannot be sent chunks: the body ends with the
				// connection, so a broken-off one is ended with a reset rather
				// than an orderly close.
				raw = rawRequest(t, port, "GET", p, "HTTP/1.0")
				assert.NotContainsf(t, strings.ToLower(raw.head), "transfer-encoding", "%s: chunks sent to an HTTP/1.0 client", p)
				assert.Truef(t, errors.Is(raw.err, syscall.ECONNRESET), "%s: HTTP/1.0 client saw %v, want a reset", p, raw.err)
			}
			// A complete body to an HTTP/1.0 client ends with an orderly close.
			raw := rawRequest(t, port, "GET", "/chunked", "HTTP/1.0")
			assert.ErrorIs(t, raw.err, io.EOF)
			assert.True(t, bytes.Equal(tc.want, raw.body), "HTTP/1.0 client body differs")
		})
	}
}

// HEAD to a host with a body secret: the upstream Content-Length is passed on
// and the connection stays usable, above and below the buffering limit.
func TestHandleHTTP_HeadKeepsContentLength(t *testing.T) {
	routes := map[string]streamRoute{
		"/big":   {head: "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Echo: " + streamTestValue + "\r\nContent-Length: 2097152"},
		"/small": {head: "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4096"},
		"/body":  {head: "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 20", body: []byte("abc " + streamTestValue)},
	}
	up := streamUpstream(t, routes)
	e := policy.NewEngine(&api.NetworkConfig{
		AllowedHosts: []string{"127.0.0.1"},
		Secrets: map[string]api.Secret{
			"TOKEN": {Value: streamTestValue, Hosts: []string{"127.0.0.1"}, ReplaceInBody: []string{"POST /login"}},
		},
	})
	ph := e.GetPlaceholder("TOKEN")
	port := streamProxy(t, e, up)

	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	require.NoError(t, err)
	defer c.Close()
	br := bufio.NewReader(c)
	send := func(method, path string) *http.Response {
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", method, path)
		req, _ := http.NewRequest(method, "http://127.0.0.1"+path, nil)
		resp, err := http.ReadResponse(br, req)
		require.NoErrorf(t, err, "%s %s", method, path)
		return resp
	}

	resp := send("HEAD", "/big")
	assert.Equal(t, int64(2097152), resp.ContentLength)
	assert.Equal(t, "2097152", resp.Header.Get("Content-Length"))
	assert.Equal(t, ph, resp.Header.Get("X-Echo"))
	assert.False(t, resp.Close)

	resp = send("HEAD", "/small")
	assert.Equal(t, int64(4096), resp.ContentLength)

	// The same connection still carries a normal request.
	resp = send("GET", "/body")
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, "abc "+ph, string(b))
}
