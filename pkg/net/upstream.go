package net

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/jingkaihe/matchlock/pkg/api"
	"github.com/jingkaihe/matchlock/pkg/audit"
	"github.com/jingkaihe/matchlock/pkg/policy"
)

// upstreamDialTimeout bounds connecting to a target, directly or through an
// upstream proxy (CONNECT and, for HTTPS, the TLS handshake included).
const upstreamDialTimeout = 30 * time.Second

// upstreamRootCAs verifies targets reached through an upstream proxy; nil
// means the system roots, as on the direct path. Tests set it.
var upstreamRootCAs *x509.CertPool

// dialViaProxy opens a tunnel to target (host:port) through the route's
// upstream proxy (patch 14): TCP to the proxy, "CONNECT target" with the
// Proxy-Authorization the host holds, and a 200 back. What runs inside the
// tunnel -- plain HTTP or TLS to the target -- is the caller's business.
//
// The credential is only ever written to the proxy connection. Errors name
// the proxy and its status line, never the header.
func dialViaProxy(route *policy.UpstreamRoute, target string, timeout time.Duration) (net.Conn, error) {
	auth, err := route.ProxyAuthorization()
	if err != nil {
		return nil, fmt.Errorf("upstream proxy %s: %w", route.Proxy, err)
	}
	conn, err := dialTimeout("tcp", route.Proxy, timeout)
	if err != nil {
		return nil, fmt.Errorf("upstream proxy %s: %w", route.Proxy, err)
	}
	conn.SetDeadline(time.Now().Add(timeout))

	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: target},
		Host:   target,
		Header: make(http.Header),
	}
	if auth != "" {
		req.Header.Set("Proxy-Authorization", auth)
	}
	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, fmt.Errorf("upstream proxy %s: write CONNECT: %w", route.Proxy, err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("upstream proxy %s: read CONNECT answer: %w", route.Proxy, err)
	}
	// The body of a refusal is not needed; a 200 has none to read.
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, &connectRefusedError{proxy: route.Proxy, target: target, status: resp.Status}
	}
	conn.SetDeadline(time.Time{})

	// Bytes the target sent right behind the proxy's answer are already in
	// br; reading through it keeps them.
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

// connectRefusedError is a CONNECT the upstream proxy answered with anything
// but 200.
type connectRefusedError struct {
	proxy, target, status string
}

func (e *connectRefusedError) Error() string {
	return fmt.Sprintf("upstream proxy %s refused CONNECT %s: %s", e.proxy, e.target, e.status)
}

// guestUpstreamReason is what the guest learns about a failed upstream route:
// the proxy's status line at most, never the proxy's address -- the VM is not
// told a proxy exists (patch 14). The audit keeps the full error.
func guestUpstreamReason(err error) string {
	var refused *connectRefusedError
	if errors.As(err, &refused) {
		return "Failed to connect: upstream refused: " + refused.status
	}
	return "Failed to connect"
}

// dialTLSViaProxy opens TLS to serverName through the route's proxy. The
// certificate is verified against serverName, as on the direct path.
func dialTLSViaProxy(route *policy.UpstreamRoute, serverName string, port int, timeout time.Duration) (*tls.Conn, error) {
	raw, err := dialViaProxy(route, net.JoinHostPort(serverName, strconv.Itoa(port)), timeout)
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(raw, &tls.Config{ServerName: serverName, RootCAs: upstreamRootCAs})
	tlsConn.SetDeadline(time.Now().Add(timeout))
	if err := tlsConn.Handshake(); err != nil {
		raw.Close()
		return nil, fmt.Errorf("TLS to %s via upstream proxy %s: %w", serverName, route.Proxy, err)
	}
	tlsConn.SetDeadline(time.Time{})
	return tlsConn, nil
}

// upstreamPoolKey keys the HTTP connection pool by route and target, so a
// connection tunnelled through a proxy is only reused for the same proxy and
// target, and a direct one never for a proxied host.
func upstreamPoolKey(route *policy.UpstreamRoute, target string) string {
	if route == nil {
		return target
	}
	return "via " + route.Proxy + " " + target
}

// bufferedConn reads through a bufio.Reader that may already hold data.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// dialTLSUpstream opens the TLS connection to the target for HandleHTTPS:
// through the upstream proxy when the server name has a route, otherwise
// directly to the address DialAddress checked. On failure it has already
// answered the guest where there is something to say, and ok is false.
func (i *HTTPInterceptor) dialTLSUpstream(guest *tls.Conn, serverName string, dstPort int) (*tls.Conn, bool) {
	if route := i.policy.UpstreamRoute(serverName); route != nil {
		realConn, err := dialTLSViaProxy(route, serverName, dstPort, upstreamDialTimeout)
		if err != nil {
			i.emitUpstreamFailure(nil, serverName, err)
			answerUpstreamErrorTLS(guest, err)
			return nil, false
		}
		return realConn, true
	}

	dialAddr, err := i.policy.DialAddress(context.Background(), serverName, dstPort)
	if err != nil {
		if errors.Is(err, policy.ErrResolvedAddressDenied) {
			i.emitBlockedEvent(nil, serverName, err.Error())
			i.writeRecord(audit.Blocked(&audit.Exchange{Host: serverName}, err.Error()))
			answerBlockedTLS(guest, serverName, err.Error())
		}
		return nil, false
	}

	// Dial the checked address; the certificate is still verified against
	// the name the guest asked for.
	realConn, err := tls.DialWithDialer(newDialer(upstreamDialTimeout), "tcp", dialAddr, &tls.Config{
		ServerName: serverName,
	})
	if err != nil {
		return nil, false
	}
	return realConn, true
}

// emitUpstreamFailure puts a failed connection through an upstream proxy into
// the event stream (and so the audit) as a 502 with its reason, not as a
// policy block: a refused CONNECT (407 on a wrong credential, 403 from the
// proxy) is otherwise invisible after the run.
func (i *HTTPInterceptor) emitUpstreamFailure(req *http.Request, host string, err error) {
	if i.events == nil {
		return
	}
	event := api.Event{
		Type:      "network",
		Timestamp: time.Now().Unix(),
		Network: &api.NetworkEvent{
			Host:        host,
			StatusCode:  http.StatusBadGateway,
			BlockReason: err.Error(),
		},
	}
	if req != nil {
		event.Network.Method = req.Method
		event.Network.URL = req.URL.String()
	}
	select {
	case i.events <- event:
	default:
	}
}

// answerUpstreamErrorTLS answers the guest's first request inside the already
// decrypted channel with 502 and the reason, like answerBlockedTLS does for a
// refusal; a client that sends nothing gets the plain close.
func answerUpstreamErrorTLS(tlsConn *tls.Conn, err error) {
	tlsConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, rerr := http.ReadRequest(bufio.NewReader(tlsConn)); rerr != nil {
		return
	}
	writeHTTPError(tlsConn, http.StatusBadGateway, guestUpstreamReason(err))
}
