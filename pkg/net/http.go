package net

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/jingkaihe/matchlock/pkg/api"
	"github.com/jingkaihe/matchlock/pkg/audit"
	"github.com/jingkaihe/matchlock/pkg/policy"
)

type HTTPInterceptor struct {
	policy   *policy.Engine
	events   chan api.Event
	caPool   *CAPool
	connPool *upstreamConnPool
	recorder *audit.Recorder
}

// SetRecorder schaltet den vollständigen Mitschnitt ein. Aufzeichnet wird der
// Request, wie der Gast ihn gesendet hat — also mit Platzhaltern statt echter
// Credentials, weil die Substitution erst danach greift.
func (i *HTTPInterceptor) SetRecorder(r *audit.Recorder) {
	i.recorder = r
	if r != nil && i.policy != nil {
		r.SetRedactor(i.policy.Redact)
	}
}

func NewHTTPInterceptor(pol *policy.Engine, events chan api.Event, caPool *CAPool) *HTTPInterceptor {
	return &HTTPInterceptor{
		policy:   pol,
		events:   events,
		caPool:   caPool,
		connPool: newUpstreamConnPool(),
	}
}

func (i *HTTPInterceptor) HandleHTTP(guestConn net.Conn, dstIP string, dstPort int) {
	defer guestConn.Close()

	guestReader := bufio.NewReader(guestConn)

	for {
		req, err := http.ReadRequest(guestReader)
		if err != nil {
			return
		}

		start := time.Now()

		host := req.Host
		if host == "" {
			host = dstIP
		}

		hostOnly := stripPort(host)
		if reason := i.policy.EndpointRefusal(hostOnly, dstPort); reason != "" {
			i.emitBlockedEvent(req, host, reason)
			i.writeRecord(audit.Blocked(i.record(req, host), reason))
			writeBlocked(guestConn, host, reason)
			return
		}

		exchange := i.record(req, host)

		modifiedReq, err := i.policy.OnRequest(req, host)
		if err != nil {
			i.emitBlockedEvent(req, host, err.Error())
			i.writeRecord(audit.Blocked(exchange, err.Error()))
			writeBlocked(guestConn, host, err.Error())
			return
		}

		targetHost := net.JoinHostPort(host, fmt.Sprintf("%d", dstPort))

		// A host routed through an upstream proxy (patch 14) is reached by a
		// CONNECT tunnel; the pool keeps tunnelled and direct connections apart.
		route := i.policy.UpstreamRoute(hostOnly)
		poolKey := upstreamPoolKey(route, targetHost)

		// Try to reuse an existing upstream connection from the pool.
		pc := i.connPool.get(poolKey)
		if pc == nil {
			var realConn net.Conn
			if route != nil {
				realConn, err = dialViaProxy(route, net.JoinHostPort(hostOnly, fmt.Sprintf("%d", dstPort)), upstreamDialTimeout)
				if err != nil {
					i.emitUpstreamFailure(modifiedReq, host, err)
					writeHTTPError(guestConn, http.StatusBadGateway, guestUpstreamReason(err))
					return
				}
			} else {
				dialAddr, err := i.policy.DialAddress(context.Background(), hostOnly, dstPort)
				if err != nil {
					i.refuseResolved(guestConn, exchange, modifiedReq, host, err)
					return
				}
				realConn, err = dialTimeout("tcp", dialAddr, upstreamDialTimeout)
				if err != nil {
					writeHTTPError(guestConn, http.StatusBadGateway, "Failed to connect")
					return
				}
			}
			pc = &pooledConn{
				conn:   realConn,
				reader: bufio.NewReader(realConn),
			}
		}

		if err := modifiedReq.Write(pc.conn); err != nil {
			pc.conn.Close()
			writeHTTPError(guestConn, http.StatusBadGateway, "Failed to write request")
			return
		}

		resp, err := readFinalResponse(pc.reader, modifiedReq)
		if err != nil {
			pc.conn.Close()
			return
		}

		// A 101 to an upgrade request switches the connection to a raw
		// bidirectional tunnel. Policy and secret substitution already ran on
		// the upgrade request above; the pooled connection is consumed by the
		// tunnel and never returned to the pool.
		if resp.StatusCode == http.StatusSwitchingProtocols && isWebSocketUpgrade(modifiedReq) {
			i.tunnelWebSocket(guestConn, guestReader, pc.conn, pc.reader, resp, exchange, host, modifiedReq, false, start)
			return
		}

		modifiedResp, err := i.policy.OnResponse(resp, modifiedReq, host)
		if err != nil {
			i.emitBlockedEvent(modifiedReq, host, err.Error())
			writeBlocked(guestConn, host, err.Error())
			resp.Body.Close()
			pc.conn.Close()
			return
		}

		if isStreamingResponse(modifiedResp) {
			audit.CaptureResponse(exchange, modifiedResp, true, time.Since(start))
			i.writeRecord(exchange)
			i.emitEvent(modifiedReq, modifiedResp, host, time.Since(start))
			err := writeResponseHeadersAndStreamBody(guestConn, modifiedResp, req)
			resp.Body.Close()
			pc.conn.Close()
			if err != nil {
				endBrokenStream(guestConn, modifiedResp, req)
			}
			return
		}

		duration := time.Since(start)
		audit.CaptureResponse(exchange, modifiedResp, false, duration)
		i.writeRecord(exchange)
		i.emitEvent(modifiedReq, modifiedResp, host, duration)

		if err := writeResponse(guestConn, modifiedResp); err != nil {
			resp.Body.Close()
			pc.conn.Close()
			return
		}

		resp.Body.Close()

		// Return the connection to the pool if neither side requested close.
		if modifiedReq.Close || modifiedResp.Close {
			pc.conn.Close()
		} else {
			i.connPool.put(poolKey, pc)
		}

		if modifiedReq.Close || modifiedResp.Close {
			return
		}
	}
}

func (i *HTTPInterceptor) HandleHTTPS(guestConn net.Conn, dstIP string, dstPort int) {
	defer guestConn.Close()

	tlsConn := tls.Server(guestConn, &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return i.caPool.GetCertificate(hello.ServerName)
		},
		InsecureSkipVerify: true,
	})

	if err := tlsConn.Handshake(); err != nil {
		return
	}
	defer tlsConn.Close()

	serverName := tlsConn.ConnectionState().ServerName
	if serverName == "" {
		serverName = dstIP
	}

	if reason := i.policy.EndpointRefusal(serverName, dstPort); reason != "" {
		i.emitBlockedEvent(nil, serverName, reason)
		i.writeRecord(audit.Blocked(&audit.Exchange{Host: serverName}, reason))
		answerBlockedTLS(tlsConn, serverName, reason)
		return
	}

	realConn, ok := i.dialTLSUpstream(tlsConn, serverName, dstPort)
	if !ok {
		return
	}
	defer realConn.Close()

	guestReader := bufio.NewReader(tlsConn)
	serverReader := bufio.NewReader(realConn)

	for {
		req, err := http.ReadRequest(guestReader)
		if err != nil {
			return
		}

		start := time.Now()

		// The allowlist admitted the TLS server name; a request inside that
		// connection naming another host would let a CDN that serves many
		// sites on one address route it to a site never allowed, with the
		// secrets released for the server name riding along (patch 10). An
		// empty Host is left to the server; a port is ignored.
		if h := stripPort(req.Host); !hostMatchesServerName(h, serverName) {
			reason := fmt.Sprintf("%s: %q inside a connection to %q", api.ErrHostMismatch, h, serverName)
			i.emitBlockedEvent(req, serverName, reason)
			i.writeRecord(audit.Blocked(i.record(req, serverName), reason))
			writeBlocked(tlsConn, serverName, reason)
			return
		}

		// Vor der Substitution mitschneiden: im Log stehen dann Platzhalter.
		exchange := i.record(req, serverName)

		modifiedReq, err := i.policy.OnRequest(req, serverName)
		if err != nil {
			i.emitBlockedEvent(req, serverName, err.Error())
			i.writeRecord(audit.Blocked(exchange, err.Error()))
			writeBlocked(tlsConn, serverName, err.Error())
			return
		}

		if err := modifiedReq.Write(realConn); err != nil {
			return
		}

		resp, err := readFinalResponse(serverReader, modifiedReq)
		if err != nil {
			return
		}

		// Upgrade to a raw tunnel on 101; see HandleHTTP for the rationale.
		if resp.StatusCode == http.StatusSwitchingProtocols && isWebSocketUpgrade(modifiedReq) {
			i.tunnelWebSocket(tlsConn, guestReader, realConn, serverReader, resp, exchange, serverName, modifiedReq, true, start)
			return
		}

		modifiedResp, err := i.policy.OnResponse(resp, modifiedReq, serverName)
		if err != nil {
			i.emitBlockedEvent(modifiedReq, serverName, err.Error())
			writeBlocked(tlsConn, serverName, err.Error())
			resp.Body.Close()
			return
		}

		if isStreamingResponse(modifiedResp) {
			audit.CaptureResponse(exchange, modifiedResp, true, time.Since(start))
			i.writeRecord(exchange)
			i.emitEvent(modifiedReq, modifiedResp, serverName, time.Since(start))
			if err := writeResponseHeadersAndStreamBody(tlsConn, modifiedResp, req); err != nil {
				resp.Body.Close()
				endBrokenStream(guestConn, modifiedResp, req)
				return
			}
			resp.Body.Close()
			return
		}

		duration := time.Since(start)
		audit.CaptureResponse(exchange, modifiedResp, false, duration)
		i.writeRecord(exchange)
		i.emitEvent(modifiedReq, modifiedResp, serverName, duration)

		if err := writeResponse(tlsConn, modifiedResp); err != nil {
			resp.Body.Close()
			return
		}

		resp.Body.Close()

		if modifiedReq.Close || modifiedResp.Close {
			return
		}
	}
}

func (i *HTTPInterceptor) emitEvent(req *http.Request, resp *http.Response, host string, duration time.Duration) {
	if i.events == nil {
		return
	}

	var reqBytes, respBytes int64
	if req.ContentLength > 0 {
		reqBytes = req.ContentLength
	}
	if resp.ContentLength > 0 {
		respBytes = resp.ContentLength
	}

	scheme := "http"
	if req.TLS != nil {
		scheme = "https"
	}

	select {
	case i.events <- api.Event{
		Type:      "network",
		Timestamp: time.Now().Unix(),
		Network: &api.NetworkEvent{
			Method:        req.Method,
			URL:           fmt.Sprintf("%s://%s%s", scheme, host, req.URL.Path),
			Host:          host,
			StatusCode:    resp.StatusCode,
			RequestBytes:  reqBytes,
			ResponseBytes: respBytes,
			DurationMS:    duration.Milliseconds(),
			Blocked:       false,
		},
	}:
	default:
	}
}

// urlForEvent is a request's URL without the query, like emitEvent: a request
// that fails late already holds the real secrets there.
func urlForEvent(req *http.Request) string {
	shown := *req.URL
	shown.RawQuery, shown.ForceQuery, shown.User = "", false, nil
	return shown.String()
}

// readFinalResponse reads the answer to req, past interim ones (100, 102, 103).
// Taking an interim answer for the final one shifts every later answer on the
// connection by one. 101 is final: it ends HTTP on this connection.
func readFinalResponse(r *bufio.Reader, req *http.Request) (*http.Response, error) {
	for range 16 {
		resp, err := http.ReadResponse(r, req)
		if err != nil || resp.StatusCode < 100 || resp.StatusCode >= 200 || resp.StatusCode == http.StatusSwitchingProtocols {
			return resp, err
		}
	}
	return nil, errors.New("too many interim responses")
}

func (i *HTTPInterceptor) emitBlockedEvent(req *http.Request, host, reason string) {
	if i.events == nil {
		return
	}

	event := api.Event{
		Type:      "network",
		Timestamp: time.Now().Unix(),
		Network: &api.NetworkEvent{
			Host:        host,
			Blocked:     true,
			BlockReason: reason,
		},
	}

	if req != nil {
		event.Network.Method = req.Method
		event.Network.URL = urlForEvent(req)
	}

	select {
	case i.events <- event:
	default:
	}
}

func (i *HTTPInterceptor) record(req *http.Request, host string) *audit.Exchange {
	if i.recorder == nil {
		return nil
	}
	return audit.CaptureRequest(req, host)
}

func (i *HTTPInterceptor) writeRecord(ex *audit.Exchange) {
	if i.recorder == nil || ex == nil {
		return
	}
	i.recorder.Write(ex)
}

// refuseResolved answers a failed DialAddress on the plain HTTP path: a denied
// resolution is a policy refusal and says so, anything else is a gateway error.
func (i *HTTPInterceptor) refuseResolved(guestConn net.Conn, exchange *audit.Exchange, req *http.Request, host string, err error) {
	if !errors.Is(err, policy.ErrResolvedAddressDenied) {
		writeHTTPError(guestConn, http.StatusBadGateway, "Failed to connect")
		return
	}
	i.emitBlockedEvent(req, host, err.Error())
	i.writeRecord(audit.Blocked(exchange, err.Error()))
	writeBlocked(guestConn, host, err.Error())
}

// stripPort drops a ":port" suffix from a Host header value.
// hostMatchesServerName says whether a request's Host (port already
// stripped) may travel inside a TLS connection whose SNI is serverName. An
// empty Host is left to the server; case and a trailing dot do not count.
func hostMatchesServerName(host, serverName string) bool {
	if host == "" {
		return true
	}
	return strings.EqualFold(strings.TrimSuffix(host, "."), strings.TrimSuffix(serverName, "."))
}

func stripPort(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

// blockedHeader carries the reason for a policy refusal in machine-readable form.
const blockedHeader = "X-Matchlock-Blocked"

// writeBlocked answers a refused request with 403 and says why.
//
// A bare "Blocked by policy" leaves an agent inside the sandbox guessing: it
// cannot tell a missing allowlist entry from a secret sent to the wrong host
// or a server-side error, and tends to retry or to probe other routes. The
// reason in the body and in a header lets it stop and ask for the right change
// instead.
func writeBlocked(conn net.Conn, host, reason string) {
	body := fmt.Sprintf("matchlock: request to %q blocked by sandbox policy: %s\n", host, reason)
	resp := fmt.Sprintf("HTTP/1.1 %d %s\r\n%s: %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		http.StatusForbidden, http.StatusText(http.StatusForbidden), blockedHeader, reason, len(body), body)
	io.WriteString(conn, resp)
}

// answerBlockedTLS turns a refusal after the TLS handshake into a readable 403.
//
// The SNI check runs once the handshake with the guest has completed, so the
// channel is already decrypted. Closing it silently shows up inside the VM as
// "connection reset" or "empty reply", indistinguishable from a network fault.
// Reading the first request and answering it costs one round trip and tells
// the client what happened. A client that sends nothing within the deadline
// gets the plain close as before.
func answerBlockedTLS(tlsConn *tls.Conn, host, reason string) {
	tlsConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := http.ReadRequest(bufio.NewReader(tlsConn)); err != nil {
		return
	}
	writeBlocked(tlsConn, host, reason)
}

func writeHTTPError(conn net.Conn, status int, message string) {
	resp := fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(message), message)
	io.WriteString(conn, resp)
}

func writeResponse(conn net.Conn, resp *http.Response) error {
	bw := bufio.NewWriterSize(conn, 64*1024)
	if err := resp.Write(bw); err != nil {
		return err
	}
	return bw.Flush()
}

// isWebSocketUpgrade reports whether a request asks to switch to the WebSocket
// protocol: "Connection: Upgrade" (a comma-separated, case-insensitive token
// list) together with "Upgrade: websocket".
func isWebSocketUpgrade(req *http.Request) bool {
	if !headerHasToken(req.Header, "Connection", "upgrade") {
		return false
	}
	return headerHasToken(req.Header, "Upgrade", "websocket")
}

// headerHasToken reports whether a header value contains token as one of its
// comma-separated, case-insensitive entries.
func headerHasToken(h http.Header, key, token string) bool {
	for _, value := range h.Values(key) {
		for _, part := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

// tunnelWebSocket relays an accepted WebSocket upgrade. The 101 response is
// handed back to the guest, then bytes flow raw in both directions until either
// side closes. The policy already ran on the upgrade request (headers and query
// get secret substitution like any request), but frames exchanged AFTER the
// upgrade are opaque: a placeholder that first appears inside a frame is NOT
// substituted. Two audit entries record the connection — one at open (status
// 101, no bytes yet) and one at close (byte counts per direction) — never frame
// contents.
//
// guestReader and upstreamReader are the buffered readers used to parse the
// handshake; they may already hold the first frames, so the copy drains them
// before touching the raw connections.
func (i *HTTPInterceptor) tunnelWebSocket(guestConn net.Conn, guestReader *bufio.Reader, upstreamConn net.Conn, upstreamReader *bufio.Reader, resp *http.Response, exchange *audit.Exchange, host string, req *http.Request, secure bool, start time.Time) {
	i.policy.MaskUpgradeResponse(resp, host)
	// Relay the 101 before any frame is forwarded.
	if err := writeResponseHead(guestConn, resp); err != nil {
		upstreamConn.Close()
		return
	}

	// Record the handshake like a streamed exchange: placeholders, no body.
	audit.CaptureResponse(exchange, resp, true, time.Since(start))
	i.writeRecord(exchange)

	// Audit the connection the moment it opens. An RC WebSocket is long-lived:
	// the byte counts below are only known when it closes, and a tunnel that is
	// still open -- or torn down when the VM ends, after the event consumer has
	// already stopped -- would otherwise leave no audit trace at all. The close
	// emits a second entry carrying the per-direction byte counts.
	i.emitWebSocketEvent(req, host, secure, 0, 0, time.Since(start))

	// A host that gets a secret could reflect the real secret in a server->guest
	// frame. OnResponse never runs on a tunnel, so mask that direction here,
	// frame by frame (a masked payload changes length, so the frame headers are
	// rewritten); WebSocket compression was stripped on the upgrade, so frames
	// are cleartext. The guest->upstream direction carries only placeholders.
	var upstreamSrc io.Reader = upstreamReader
	if mask := i.policy.WebSocketFrameMasker(host); mask != nil {
		upstreamSrc = mask(upstreamReader)
	}

	var toUpstream, toGuest int64
	done := make(chan struct{}, 2)
	go func() {
		toUpstream, _ = io.Copy(upstreamConn, guestReader)
		done <- struct{}{}
	}()
	go func() {
		toGuest, _ = io.Copy(guestConn, upstreamSrc)
		done <- struct{}{}
	}()

	// When one direction ends, tear both connections down so the other
	// io.Copy returns; then wait for it to keep the byte counts well-defined.
	<-done
	guestConn.Close()
	upstreamConn.Close()
	<-done

	i.emitWebSocketEvent(req, host, secure, toUpstream, toGuest, time.Since(start))
}

// emitWebSocketEvent records a WebSocket connection: method "WS", status 101,
// and the byte count for each direction. It is emitted once at open (zero
// bytes) and once at close (the per-direction totals). Frame contents are never
// logged.
func (i *HTTPInterceptor) emitWebSocketEvent(req *http.Request, host string, secure bool, toUpstream, toGuest int64, duration time.Duration) {
	if i.events == nil {
		return
	}

	scheme := "ws"
	if secure {
		scheme = "wss"
	}

	select {
	case i.events <- api.Event{
		Type:      "network",
		Timestamp: time.Now().Unix(),
		Network: &api.NetworkEvent{
			Method:        "WS",
			URL:           fmt.Sprintf("%s://%s%s", scheme, host, req.URL.Path),
			Host:          host,
			StatusCode:    http.StatusSwitchingProtocols,
			RequestBytes:  toUpstream,
			ResponseBytes: toGuest,
			DurationMS:    duration.Milliseconds(),
			Blocked:       false,
		},
	}:
	default:
	}
}

// writeResponseHead writes a response's status line and headers with no body,
// used to hand a 101 Switching Protocols back to the guest before the raw
// tunnel takes over the connection.
func writeResponseHead(conn net.Conn, resp *http.Response) error {
	bw := bufio.NewWriter(conn)
	statusLine := fmt.Sprintf("HTTP/%d.%d %d %s\r\n", resp.ProtoMajor, resp.ProtoMinor, resp.StatusCode, http.StatusText(resp.StatusCode))
	if _, err := bw.WriteString(statusLine); err != nil {
		return err
	}
	if err := resp.Header.Write(bw); err != nil {
		return err
	}
	if _, err := bw.WriteString("\r\n"); err != nil {
		return err
	}
	return bw.Flush()
}

// isStreamingResponse reports whether a response body is relayed as it
// arrives instead of through http.Response.Write: event streams, chunked
// bodies and every body whose length is not known up front (a masked body
// above the buffering limit is one). A response that cannot have a body (HEAD,
// 1xx, 204, 304) never is: it has nothing to stream and keeps its headers as
// they are.
func isStreamingResponse(resp *http.Response) bool {
	if policy.ResponseHasNoBody(resp) {
		return false
	}
	ct := resp.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "text/event-stream") {
		return true
	}
	for _, te := range resp.TransferEncoding {
		if te == "chunked" {
			return true
		}
	}
	return resp.ContentLength < 0
}

// writeResponseHeadersAndStreamBody relays a response whose body is passed on
// as it arrives. The proxy closes the connection afterwards and says so.
//
// The guest must be able to tell a complete body from one the upstream broke
// off. A body of known length keeps its Content-Length. Any other body goes to
// an HTTP/1.1 client chunked: only a clean end of the upstream body writes the
// terminating chunk (and the trailers, masked by then), so a broken-off one
// ends without it and every client reports the truncation. An HTTP/1.0 client
// cannot take chunks; its body ends with the connection, so on an error the
// connection is reset instead of closed in order (endBrokenStream).
//
// It returns an error when the body did not end cleanly; the caller then ends
// the connection with endBrokenStream.
func writeResponseHeadersAndStreamBody(conn net.Conn, resp *http.Response, guestReq *http.Request) error {
	chunked := resp.ContentLength < 0 && guestReq != nil && guestReq.ProtoAtLeast(1, 1)
	header := resp.Header.Clone()
	if header == nil {
		header = http.Header{}
	}
	major, minor := resp.ProtoMajor, resp.ProtoMinor
	if resp.ContentLength < 0 {
		header.Del("Content-Length")
	}
	if chunked {
		header.Set("Transfer-Encoding", "chunked")
		major, minor = 1, 1 // chunks need an HTTP/1.1 response
	}
	header.Set("Connection", "close")

	bw := bufio.NewWriterSize(conn, 32*1024)
	statusLine := fmt.Sprintf("HTTP/%d.%d %d %s\r\n", major, minor, resp.StatusCode, http.StatusText(resp.StatusCode))
	if _, err := bw.WriteString(statusLine); err != nil {
		return err
	}
	if err := header.Write(bw); err != nil {
		return err
	}
	if _, err := bw.WriteString("\r\n"); err != nil {
		return err
	}
	if err := bw.Flush(); err != nil {
		return err
	}

	buf := make([]byte, 32*1024)
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if err := writeStreamPiece(bw, buf[:n], chunked); err != nil {
				return err
			}
		}
		if readErr == nil {
			continue
		}
		if readErr != io.EOF {
			return readErr
		}
		if chunked {
			// The trailers are complete (and masked) only now.
			if _, err := bw.WriteString("0\r\n"); err != nil {
				return err
			}
			if err := resp.Trailer.Write(bw); err != nil {
				return err
			}
			if _, err := bw.WriteString("\r\n"); err != nil {
				return err
			}
		}
		return bw.Flush()
	}
}

// writeStreamPiece writes p, as one chunk if chunked, and flushes so an event
// stream is not held back.
func writeStreamPiece(bw *bufio.Writer, p []byte, chunked bool) error {
	if chunked {
		if _, err := fmt.Fprintf(bw, "%x\r\n", len(p)); err != nil {
			return err
		}
	}
	if _, err := bw.Write(p); err != nil {
		return err
	}
	if chunked {
		if _, err := bw.WriteString("\r\n"); err != nil {
			return err
		}
	}
	return bw.Flush()
}

// endBrokenStream ends the guest connection after a streamed body broke off.
// rawConn is the connection beneath any TLS layer. A chunked body lacks its
// terminating chunk and a Content-Length body its remaining bytes, so an
// orderly close already reads as truncated. A body framed only by the end of
// the connection (HTTP/1.0 client) needs a reset; over TLS the missing
// close_notify alone would be enough for a careful client, the reset makes it
// unmistakable for all of them.
func endBrokenStream(rawConn net.Conn, resp *http.Response, guestReq *http.Request) {
	if resp.ContentLength < 0 && (guestReq == nil || !guestReq.ProtoAtLeast(1, 1)) {
		abortConn(rawConn)
		return
	}
	_ = rawConn.Close()
}
