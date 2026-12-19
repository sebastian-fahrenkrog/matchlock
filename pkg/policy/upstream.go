package policy

import (
	"encoding/base64"
	"strings"
	"sync"

	"github.com/jingkaihe/matchlock/pkg/api"
)

// UpstreamRoute is the way out for a host listed in an upstream proxy (patch
// 14): the proxy's own connection to the target is tunnelled through Proxy
// with CONNECT instead of being dialled directly.
type UpstreamRoute struct {
	// Proxy is the proxy's host:port. It is also the route's identity: pooled
	// connections are keyed by it, so a tunnelled connection is never handed
	// to a request that should go direct, or the other way round.
	Proxy string

	hosts    []string
	authFile string

	mu       sync.Mutex
	lastAuth string
}

// compileUpstreamRoutes turns the configured proxies into routes. Entries that
// do not validate are skipped; NetworkConfig.Validate refuses them up front.
func compileUpstreamRoutes(proxies []api.UpstreamProxy) []*UpstreamRoute {
	var routes []*UpstreamRoute
	for _, p := range proxies {
		addr, err := p.Address()
		if err != nil {
			continue
		}
		hosts := make([]string, 0, len(p.Hosts))
		for _, h := range p.Hosts {
			hosts = append(hosts, strings.ToLower(h))
		}
		routes = append(routes, &UpstreamRoute{Proxy: addr, hosts: hosts, authFile: p.AuthFile})
	}
	return routes
}

// UpstreamRoute returns the route for a target host, or nil when the host is
// dialled directly. Matching uses the allowlist's globs; a trailing dot and
// case do not count. The route never admits a host by itself -- the allowlist
// check runs before it.
func (e *Engine) UpstreamRoute(host string) *UpstreamRoute {
	if len(e.upstream) == 0 {
		return nil
	}
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	for _, r := range e.upstream {
		for _, pattern := range r.hosts {
			if matchGlob(pattern, host) {
				return r
			}
		}
	}
	return nil
}

// ProxyAuthorization returns the value for the Proxy-Authorization header
// ("Basic <base64(user:password)>"), or "" when the proxy takes none. The
// file is read on every call, so a rotated credential takes effect with the
// next connection; when it is briefly unreadable the last good value stays in
// use, as for --secret-from-file. The value only ever travels to the proxy.
func (r *UpstreamRoute) ProxyAuthorization() (string, error) {
	if r.authFile == "" {
		return "", nil
	}
	value, err := api.ReadProxyAuthFile(r.authFile)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		if r.lastAuth != "" {
			return r.lastAuth, nil
		}
		return "", err
	}
	r.lastAuth = "Basic " + base64.StdEncoding.EncodeToString([]byte(value))
	return r.lastAuth, nil
}
