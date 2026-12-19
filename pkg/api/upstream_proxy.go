package api

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/jingkaihe/matchlock/internal/errx"
)

// UpstreamProxy routes the proxy's own upstream connections for some hosts
// through an HTTP proxy (patch 14). The guest never sees it: the MITM still
// terminates the guest's connection, runs allowlist, secret substitution,
// masking and audit as before, and only the dial towards the target changes --
// a CONNECT to the proxy instead of a direct TCP connection.
type UpstreamProxy struct {
	// URL is the proxy, http://host[:port] (port 80 when omitted). It must not
	// carry credentials: they would end up in argv, in logs and in the run's
	// configuration. Credentials go into AuthFile.
	URL string `json:"url"`
	// Hosts are the target names routed through this proxy, exact or globs as
	// in AllowedHosts ("youtube.com", "*.youtube.com"). A host must also be
	// admitted by the allowlist; the route never widens it.
	Hosts []string `json:"hosts"`
	// AuthFile holds "user:password" for Proxy-Authorization: Basic. It is read
	// on the host when a connection to the proxy is opened (so a rotated value
	// takes effect), never sent to the guest, the audit or the record.
	AuthFile string `json:"auth_file,omitempty"`
}

// Address returns the proxy's host:port.
func (p UpstreamProxy) Address() (string, error) {
	u, err := url.Parse(p.URL)
	if err != nil {
		return "", errx.With(ErrInvalidConfig, ": upstream proxy %q: %v", p.URL, err)
	}
	if u.Scheme != "http" {
		return "", errx.With(ErrInvalidConfig, ": upstream proxy %q: only http:// proxies are supported", p.URL)
	}
	if u.User != nil {
		return "", errx.With(ErrInvalidConfig, ": upstream proxy %q: credentials in the URL are refused, use an auth file", redactURLUser(u))
	}
	if u.Hostname() == "" {
		return "", errx.With(ErrInvalidConfig, ": upstream proxy %q: missing host", p.URL)
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", errx.With(ErrInvalidConfig, ": upstream proxy %q: path, query and fragment are not allowed", p.URL)
	}
	port := u.Port()
	if port == "" {
		port = "80"
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port), nil
}

// redactURLUser renders a URL with its user info masked, so a refusal never
// echoes a password.
func redactURLUser(u *url.URL) string {
	c := *u
	c.User = url.User("REDACTED")
	return c.String()
}

// ParseUpstreamProxy parses "http://proxy:port@host1,host2".
func ParseUpstreamProxy(spec string) (UpstreamProxy, error) {
	atIdx := strings.LastIndex(spec, "@")
	if atIdx == -1 {
		return UpstreamProxy{}, errx.With(ErrInvalidConfig, ": upstream proxy: missing @hosts (format: http://proxy:port@host1,host2)")
	}
	rawURL := strings.TrimSpace(spec[:atIdx])
	if strings.Contains(rawURL, "@") {
		return UpstreamProxy{}, errx.With(ErrInvalidConfig, ": upstream proxy: credentials in the URL are refused, use --upstream-proxy-auth-file")
	}
	var hosts []string
	for _, h := range strings.Split(spec[atIdx+1:], ",") {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			return UpstreamProxy{}, errx.With(ErrInvalidConfig, ": upstream proxy %q: empty host", rawURL)
		}
		hosts = append(hosts, h)
	}
	p := UpstreamProxy{URL: rawURL, Hosts: hosts}
	if _, err := p.Address(); err != nil {
		return UpstreamProxy{}, err
	}
	return p, nil
}

// ParseUpstreamProxies builds the proxy list from --upstream-proxy specs and
// --upstream-proxy-auth-file specs ("proxyhost:port=/path"). Each auth spec
// must name a configured proxy; the file must exist and hold "user:password".
func ParseUpstreamProxies(specs, authSpecs []string) ([]UpstreamProxy, error) {
	if len(specs) == 0 && len(authSpecs) == 0 {
		return nil, nil
	}
	proxies := make([]UpstreamProxy, 0, len(specs))
	index := make(map[string]int, len(specs))
	for _, spec := range specs {
		p, err := ParseUpstreamProxy(spec)
		if err != nil {
			return nil, err
		}
		addr, _ := p.Address()
		if _, dup := index[addr]; dup {
			return nil, errx.With(ErrInvalidConfig, ": upstream proxy %s given twice; list all its hosts in one --upstream-proxy", addr)
		}
		index[addr] = len(proxies)
		proxies = append(proxies, p)
	}
	for _, spec := range authSpecs {
		eq := strings.Index(spec, "=")
		if eq == -1 {
			return nil, errx.With(ErrInvalidConfig, ": --upstream-proxy-auth-file %q: expected PROXYHOST:PORT=/path", spec)
		}
		key, path := strings.ToLower(strings.TrimSpace(spec[:eq])), strings.TrimSpace(spec[eq+1:])
		i, ok := index[key]
		if !ok {
			return nil, errx.With(ErrInvalidConfig, ": --upstream-proxy-auth-file %q: no --upstream-proxy with address %s", spec, key)
		}
		if proxies[i].AuthFile != "" {
			return nil, errx.With(ErrInvalidConfig, ": --upstream-proxy-auth-file for %s given twice", key)
		}
		abs, err := filepath.Abs(path)
		if err != nil || path == "" {
			return nil, errx.With(ErrInvalidConfig, ": --upstream-proxy-auth-file for %s: bad path %q", key, path)
		}
		proxies[i].AuthFile = abs
	}
	return proxies, ValidateUpstreamProxies(proxies)
}

// ValidateUpstreamProxies checks every entry: a usable proxy URL, at least one
// host, no host routed through two proxies, and a readable auth file that
// holds "user:password". The file's content never appears in an error.
func ValidateUpstreamProxies(proxies []UpstreamProxy) error {
	owner := make(map[string]string)
	for _, p := range proxies {
		addr, err := p.Address()
		if err != nil {
			return err
		}
		if len(p.Hosts) == 0 {
			return errx.With(ErrInvalidConfig, ": upstream proxy %s: no hosts", addr)
		}
		for _, h := range p.Hosts {
			if h == "" {
				return errx.With(ErrInvalidConfig, ": upstream proxy %s: empty host", addr)
			}
			key := strings.ToLower(h)
			if first, dup := owner[key]; dup {
				return errx.With(ErrInvalidConfig, ": host %q is routed through both %s and %s", h, first, addr)
			}
			owner[key] = addr
		}
		if p.AuthFile != "" {
			if err := checkProxyAuthFile(p.AuthFile); err != nil {
				return errx.With(ErrInvalidConfig, ": upstream proxy %s: %v", addr, err)
			}
		}
	}
	return nil
}

// ReadProxyAuthFile returns the trimmed "user:password" from an auth file.
func ReadProxyAuthFile(path string) (string, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(string(content))
	if value == "" {
		return "", fmt.Errorf("auth file %q is empty", path)
	}
	if !strings.Contains(value, ":") || strings.ContainsAny(value, "\r\n") {
		return "", fmt.Errorf("auth file %q must hold one line user:password", path)
	}
	return value, nil
}

func checkProxyAuthFile(path string) error {
	_, err := ReadProxyAuthFile(path)
	return err
}
