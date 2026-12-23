package policy

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jingkaihe/matchlock/internal/errx"
	"github.com/jingkaihe/matchlock/pkg/api"
)

type Engine struct {
	mu           sync.RWMutex
	config       *api.NetworkConfig
	placeholders map[string]string
	networkRules []compiledNetworkRule
	networkHook  networkHookInvoker
	denyRequests []denyRequestRule
	// allowRequests is patch 17; a host one of them names takes nothing else.
	allowRequests []allowRule
	// bodyTargets holds the compiled ReplaceInBody targets per secret name.
	// A secret absent here (or with an empty slice) never gets body
	// substitution and never tightens the body leak check.
	bodyTargets map[string][]bodyTarget

	// Eigener Mutex, weil OnRequest e.mu bereits als RLock hält.
	fileMu    sync.Mutex
	fileCache map[string]cachedSecret

	// maskMatchers caches the compiled response-masking matcher per
	// value+placeholder. The matcher is fixed for a given value, so it is built
	// once (rebuilt only when a file-backed value rotates to a new string).
	// Guarded by its own mutex so it can be filled while e.mu is held as RLock.
	maskMu       sync.Mutex
	maskMatchers map[string]*secretMatcher

	// configErr is a configuration the Engine cannot apply safely (two
	// secrets sharing one placeholder). NetworkConfig.Validate refuses it up
	// front; an Engine built without validation refuses every request instead
	// of guessing which secret was meant.
	configErr error

	// dyn is patch 12 (secrets found at runtime); nil when not configured.
	dyn *dynamicMasker

	// upstream are the routes through upstream proxies (patch 14); fixed
	// after NewEngine, so read without e.mu.
	upstream []*UpstreamRoute
}

// cachedSecret vermeidet, bei jedem Request die Platte anzufassen; die Datei
// wird nur neu gelesen, wenn sich mtime oder Größe geändert haben.
type cachedSecret struct {
	value    string
	previous string // the value before the last change, still masked
	modTime  time.Time
	size     int64
}

func NewEngine(config *api.NetworkConfig) *Engine {
	if config == nil {
		config = &api.NetworkConfig{}
	}

	e := &Engine{
		config:        config,
		placeholders:  make(map[string]string),
		networkRules:  compileNetworkRules(config.Interception),
		networkHook:   newNetworkHookInvoker(config),
		denyRequests:  compileDenyRequests(config.DenyRequests),
		allowRequests: compileAllowRequests(config.AllowRequests),
		bodyTargets:   make(map[string][]bodyTarget),
		fileCache:     make(map[string]cachedSecret),
		maskMatchers:  make(map[string]*secretMatcher),
		dyn:           newDynamicMasker(config.DynamicMasking),
		upstream:      compileUpstreamRoutes(config.UpstreamProxies),
	}

	e.configErr = duplicatePlaceholderError(config.Secrets)

	for name, secret := range config.Secrets {
		if secret.Placeholder == "" {
			// Set only the placeholder; copying field-by-field here silently
			// drops any field added to api.Secret later (ReplaceInBody did).
			secret.Placeholder = generatePlaceholder()
			config.Secrets[name] = secret
		}
		e.placeholders[name] = config.Secrets[name].Placeholder
		if targets := compileBodyTargets(config.Secrets[name].ReplaceInBody); len(targets) > 0 {
			e.bodyTargets[name] = targets
		}
	}

	return e
}

// duplicatePlaceholderError reports two secrets that were given the same
// placeholder, or nil. Only explicit placeholders can collide; generated ones
// are random.
func duplicatePlaceholderError(secrets map[string]api.Secret) error {
	names := make([]string, 0, len(secrets))
	for name := range secrets {
		names = append(names, name)
	}
	sort.Strings(names)
	owner := make(map[string]string, len(names))
	for _, name := range names {
		ph := secrets[name].Placeholder
		if ph == "" {
			continue
		}
		if first, dup := owner[ph]; dup {
			return errx.With(api.ErrInvalidConfig, ": secrets %q and %q share the placeholder %q", first, name, ph)
		}
		owner[ph] = name
	}
	return nil
}

// SetNetworkHookInvoker overrides the SDK-local network hook invoker.
// This is primarily intended for testing.
func (e *Engine) SetNetworkHookInvoker(invoker networkHookInvoker) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.networkHook = invoker
}

func generatePlaceholder() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return api.GeneratedSecretPlaceholderPrefix + hex.EncodeToString(b)
}

func (e *Engine) GetPlaceholder(name string) string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.placeholders[name]
}

func (e *Engine) GetPlaceholders() map[string]string {
	e.mu.RLock()
	defer e.mu.RUnlock()

	result := make(map[string]string)
	for k, v := range e.placeholders {
		result[k] = v
	}
	return result
}

func (e *Engine) AddAllowedHosts(hosts ...string) []string {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.config == nil {
		e.config = &api.NetworkConfig{}
	}

	existing := make(map[string]struct{}, len(e.config.AllowedHosts))
	for _, host := range e.config.AllowedHosts {
		host = strings.TrimSpace(host)
		if host == "" {
			continue
		}
		existing[host] = struct{}{}
	}

	added := make([]string, 0, len(hosts))
	for _, host := range hosts {
		host = strings.TrimSpace(host)
		if host == "" {
			continue
		}
		if _, ok := existing[host]; ok {
			continue
		}
		e.config.AllowedHosts = append(e.config.AllowedHosts, host)
		existing[host] = struct{}{}
		added = append(added, host)
	}

	return added
}

func (e *Engine) RemoveAllowedHosts(hosts ...string) []string {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.config == nil || len(e.config.AllowedHosts) == 0 {
		return nil
	}

	toRemove := make(map[string]struct{}, len(hosts))
	for _, host := range hosts {
		host = strings.TrimSpace(host)
		if host == "" {
			continue
		}
		toRemove[host] = struct{}{}
	}
	if len(toRemove) == 0 {
		return nil
	}

	next := make([]string, 0, len(e.config.AllowedHosts))
	removed := make([]string, 0, len(toRemove))
	removedSet := make(map[string]struct{}, len(toRemove))
	for _, host := range e.config.AllowedHosts {
		host = strings.TrimSpace(host)
		if host == "" {
			continue
		}
		if _, ok := toRemove[host]; ok {
			if _, seen := removedSet[host]; !seen {
				removed = append(removed, host)
				removedSet[host] = struct{}{}
			}
			continue
		}
		next = append(next, host)
	}
	e.config.AllowedHosts = next
	return removed
}

func (e *Engine) AllowedHosts() []string {
	e.mu.RLock()
	defer e.mu.RUnlock()

	if e.config == nil || len(e.config.AllowedHosts) == 0 {
		return nil
	}
	hosts := make([]string, 0, len(e.config.AllowedHosts))
	for _, host := range e.config.AllowedHosts {
		host = strings.TrimSpace(host)
		if host == "" {
			continue
		}
		hosts = append(hosts, host)
	}
	return hosts
}

// IsHostAllowed checks a "host" or "host:port" string against the allowlist.
// Without a port only entries without a port can match; see IsEndpointAllowed.
func (e *Engine) IsHostAllowed(hostport string) bool {
	host, port := splitHostPort(hostport)
	return e.IsEndpointAllowed(host, port)
}

// IsEndpointAllowed checks host and destination port against the allowlist.
//
// An entry without a port ("api.example.com", "10.0.0.5") matches any port, as
// it always did. An entry with one ("10.0.0.5:2201") matches that port only,
// so a single service on an address can be opened without the rest of it.
// port 0 means "unknown" and matches port-less entries only.
//
// A wildcard entry never admits a protected IP literal (patch 11); see
// EndpointRefusal.
func (e *Engine) IsEndpointAllowed(host string, port int) bool {
	return e.EndpointRefusal(host, port) == ""
}

// EndpointRefusal is IsEndpointAllowed with a reason: "" when host:port is
// allowed, otherwise the refusal reason for the 403 and the audit.
//
// A wildcard entry ("*", "*.example.com", "example.*") does not match an IP
// literal in a protected class -- loopback and the other denied classes, the
// host's own addresses and private/internal ranges (patch 11). Only an exact
// literal entry opens such an address, so "*" in a learn-mode run cannot reach
// every service on the host or every device on the LAN.
func (e *Engine) EndpointRefusal(host string, port int) string {
	e.mu.RLock()
	defer e.mu.RUnlock()

	host = strings.Trim(host, "[]")

	if e.config.BlockPrivateIPs {
		if isPrivateIP(host) {
			return ReasonNotAllowed
		}
	}

	if len(e.config.AllowedHosts) == 0 {
		return ""
	}

	ip := net.ParseIP(host)
	protectedChecked, protected := false, false
	wildcardSkipped := false
	for _, entry := range e.config.AllowedHosts {
		pattern, entryPort := splitPatternPort(entry)
		if entryPort != 0 && entryPort != port {
			continue
		}
		if !matchGlob(pattern, host) {
			continue
		}
		if ip == nil || !isWildcardPattern(pattern) {
			return ""
		}
		if !protectedChecked {
			local := append(localAddresses(), parseHostAddresses(e.config.HostAddresses)...)
			protected = protectedClass(ip, local) != ""
			protectedChecked = true
		}
		if !protected {
			return ""
		}
		wildcardSkipped = true
	}

	if wildcardSkipped {
		return ReasonWildcardProtected
	}
	return ReasonNotAllowed
}

func (e *Engine) OnRequest(req *http.Request, host string) (*http.Request, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	host = strings.Split(host, ":")[0]

	if e.configErr != nil {
		return nil, e.configErr
	}

	// A denied request is refused before any secret goes in (patch 10): the
	// placeholder stays a placeholder, and the reason names the rule so the
	// agent asks for the right thing instead of probing.
	if rule := e.deniedRequest(req, host); rule != nil {
		return nil, errx.With(api.ErrRequestDenied, ": %s %s %s (rule %q)", req.Method, host, cleanRequestPath(req), rule.raw)
	}

	if why := e.notAllowedRequest(req, host, func(name string) string { return e.placeholders[name] }); why != "" {
		return nil, errx.With(api.ErrRequestDenied, ": %s %s %s (allow_requests: %s)", req.Method, host, cleanRequestPath(req), why)
	}

	if err := e.applyBeforeNetworkRules(req, host); err != nil {
		return nil, err
	}

	// A host that gets a secret must send responses the proxy can
	// read and mask: force identity encoding and drop WebSocket compression so a
	// reflected secret can be masked on the way back (see maskSecretsInResponse).
	if e.responseMatcher(host) != nil || e.dyn.scans(host) || e.dyn.isAPIHost(host) {
		prepareBodySecretRequest(req)
	}

	// Buffer the request body only when a secret opts into body substitution;
	// the default path never touches the body (keeps streaming uploads intact).
	pending, err := e.bufferRequestBody(req)
	if err != nil {
		return nil, err
	}

	// Secrets are visited in a fixed order (see secretOrder) and every check
	// below reads the request as the guest sent it: the replacements are only
	// collected here and applied in one pass at the end. Substituting secret by
	// secret in map order would make the outcome depend on that order whenever
	// one placeholder or value contains another.
	var headerPairs []string
	for _, name := range e.secretOrder() {
		secret := e.config.Secrets[name]
		if !e.isSecretAllowedForHost(name, host) {
			if e.requestContainsPlaceholder(req, secret.Placeholder) {
				return nil, api.ErrSecretLeak
			}
			// Body leak check, scoped to opted-in secrets so existing behaviour
			// (a body placeholder to an allowed host passes through) is unchanged
			// for secrets without ReplaceInBody.
			if len(e.bodyTargets[name]) > 0 && pending.containsPlaceholder(secret.Placeholder) {
				return nil, api.ErrSecretLeak
			}
			continue
		}
		value := e.resolveValue(name, secret)
		if value == "" {
			// Lieber den Platzhalter rausgehen lassen und ein 401 kassieren als
			// still ein leeres Credential einzusetzen.
			continue
		}
		if requestSplitsEscape(req, secret.Placeholder) ||
			len(e.bodyTargets[name]) > 0 && pending.containsPlaceholder(secret.Placeholder) && splitsEscape(string(pending.raw), secret.Placeholder) {
			return nil, errx.With(api.ErrSecretLeak, ": secret %q %s", name, splitEscapeReason)
		}
		headerPairs = append(headerPairs, secret.Placeholder, value)

		if len(e.bodyTargets[name]) == 0 {
			continue
		}
		if e.bodyTargetMatches(name, req) {
			switch {
			case pending.compressed:
				// A target admits substitution here, but a compressed body cannot
				// be read to place the value or even to check for the placeholder:
				// refuse rather than let the login endpoint receive an unvetted
				// body.
				return nil, errx.With(api.ErrBodyReplace, ": compressed body to %s %s cannot be vetted for secret %q",
					req.Method, cleanRequestPath(req), name)
			case pending.substitutable():
				if !pending.containsPlaceholder(secret.Placeholder) {
					break // nothing to substitute; leave the body untouched
				}
				if len(value) < api.MinBodySecretValueLen {
					// Too short for response masking to be safe (it would match
					// unrelated bytes in the reply). Refuse to put it in the body so
					// the real value never leaves -- the floor thus holds for every
					// source, including a file-backed value read at request time.
					return nil, errx.With(api.ErrBodyReplace, ": secret %q value is shorter than %d bytes; too short to mask safely in responses",
						name, api.MinBodySecretValueLen)
				}
				if err := pending.substitute(secret.Placeholder, value); err != nil {
					return nil, err
				}
			case pending.containsPlaceholder(secret.Placeholder):
				// Target admits substitution, but the body's content type is not
				// one we can safely re-encode into (text/plain, multipart, binary,
				// missing Content-Type). Fail closed: the placeholder would ride
				// out unreplaced and the login would silently fail, so refuse with
				// a clear reason instead.
				return nil, errx.With(api.ErrBodyReplace, ": secret %q placeholder in a %s body to %s %s, which is neither form nor JSON",
					name, pending.describeType(), req.Method, cleanRequestPath(req))
			}
		} else if pending.containsPlaceholder(secret.Placeholder) {
			// Allowed host, but no body target admits this method/path. Name the
			// real reason instead of the generic "unauthorized host".
			return nil, errx.With(api.ErrSecretLeak, ": host %q allows secret %q but no body target admits %s %s",
				host, name, req.Method, cleanRequestPath(req))
		}
	}

	e.replaceInRequest(req, headerPairs)
	pending.finalize(req)

	// Patch 12: placeholders of values found at runtime, towards their source.
	if err := e.dyn.restoreRequest(req, host); err != nil {
		return nil, err
	}
	// Patch 13: a model request leaves masked.
	if err := e.dyn.maskAPIRequest(req, host); err != nil {
		return nil, err
	}
	// Patch 17 again, on what really goes out: hooks, secrets and restored
	// placeholders may have changed it. From here on req holds real values, so
	// the reason stays out of the message.
	if why := e.notAllowedRequest(req, host, func(name string) string { return e.resolveValue(name, e.config.Secrets[name]) }); why != "" {
		// Not even a name: a value with ";" or "=" in it reads as one.
		return nil, errx.With(api.ErrRequestDenied, ": %s %s (allow_requests: with the real values filled in it is no longer on the list)", req.Method, host)
	}

	return req, nil
}

// secretOrder returns the secret names with the longest placeholder first, ties
// by name. Longest first means that where one placeholder is the beginning of
// another, the longer one is the one recognised. The caller holds e.mu.
func (e *Engine) secretOrder() []string {
	names := make([]string, 0, len(e.config.Secrets))
	for name := range e.config.Secrets {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		pi, pj := e.config.Secrets[names[i]].Placeholder, e.config.Secrets[names[j]].Placeholder
		if len(pi) != len(pj) {
			return len(pi) > len(pj)
		}
		return names[i] < names[j]
	})
	return names
}

func (e *Engine) OnResponse(resp *http.Response, req *http.Request, host string) (*http.Response, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	host = strings.Split(host, ":")[0]
	resp, err := e.applyAfterNetworkRules(resp, req, host)
	if err != nil {
		return nil, err
	}
	resp, err = e.maskSecretsInResponse(resp, host)
	if err != nil {
		return nil, err
	}
	// Patch 12: scan what the configured hosts send, after the static masking.
	resp, err = e.dyn.maskResponse(resp, host)
	if err != nil {
		return nil, err
	}
	// Patch 13: the guest's own values back into the model's answer.
	return e.dyn.restoreAPIResponse(resp, req, host)
}

// resolveValue liefert den aktuellen Wert eines Secrets. Bei dateibasierten
// Secrets wird die Datei neu gelesen, sobald sie sich geändert hat — ein
// rotiertes Credential wirkt damit ohne Neustart der VM. Wird die Datei
// unlesbar, bleibt der zuletzt gelesene Wert stehen: ein kurzzeitig fehlender
// Pfad soll keinen laufenden Agenten abschiessen.
func (e *Engine) resolveValue(name string, secret api.Secret) string {
	if secret.ValueFile == "" {
		return secret.Value
	}

	e.fileMu.Lock()
	defer e.fileMu.Unlock()

	cached, hasCached := e.fileCache[name]

	info, err := os.Stat(secret.ValueFile)
	if err != nil {
		return cached.value
	}
	if hasCached && cached.modTime.Equal(info.ModTime()) && cached.size == info.Size() {
		return cached.value
	}

	content, err := os.ReadFile(secret.ValueFile)
	if err != nil {
		return cached.value
	}
	value := strings.TrimSpace(string(content))
	if value == "" {
		return cached.value
	}

	previous := cached.previous
	if hasCached && cached.value != value {
		previous = cached.value
	}
	e.fileCache[name] = cachedSecret{value: value, previous: previous, modTime: info.ModTime(), size: info.Size()}
	return value
}

// previousValue is the value a file-backed secret had before its last change. A
// request sent just before the change is still answered with it.
func (e *Engine) previousValue(name string) string {
	e.fileMu.Lock()
	defer e.fileMu.Unlock()
	return e.fileCache[name].previous
}

// Redact ersetzt jeden echten Secret-Wert durch seinen Platzhalter.
//
// Nötig für Mitschnitte: der Request geht mit dem echten Wert raus, und manche
// Antworten spiegeln ihn zurück (httpbin tut es, Fehlermeldungen tun es, Echo-
// Endpunkte sowieso). Ohne diesen Schritt wäre der Mitschnitt genau die Stelle,
// an der die Credentials doch auf der Platte landen.
func (e *Engine) Redact(s string) string {
	if s == "" {
		return s
	}

	e.mu.RLock()
	defer e.mu.RUnlock()

	// One automaton over all values, the same kind the response side uses:
	// leftmost-longest over every secret at once, overlapping occurrences
	// masked as one stretch. Replacing values one after the other (or even
	// longest first in one pass) leaves the rest of a value whose beginning
	// overlaps the end of another in the log. Encoded reflections (URL, JSON,
	// HTML, Base64) are caught as well.
	names := make([]string, 0, len(e.config.Secrets))
	for name := range e.config.Secrets {
		names = append(names, name)
	}
	sort.Strings(names)
	var pats []secretPattern
	for _, name := range names {
		secret := e.config.Secrets[name]
		if secret.Placeholder == "" {
			continue
		}
		value := secret.Value
		if secret.ValueFile != "" {
			// Der aktuelle Wert steht in der Datei; ohne ihn wüssten wir nicht,
			// wonach wir suchen.
			if data, err := os.ReadFile(secret.ValueFile); err == nil {
				value = strings.TrimSpace(string(data))
			}
		}
		if value == "" {
			continue
		}
		pats = append(pats, secretPattern{value: value, placeholder: secret.Placeholder})
	}
	// Patch 12: values found at runtime go out restored towards their source,
	// and an echo would put them in the recording just the same.
	pats = append(pats, e.dyn.redactPatterns()...)
	if len(pats) == 0 {
		return s
	}
	m := e.matcherFor(pats)
	if m == nil {
		return s
	}
	return string(m.maskAll([]byte(s)))
}

func (e *Engine) isSecretAllowedForHost(secretName, host string) bool {
	secret, ok := e.config.Secrets[secretName]
	if !ok {
		return false
	}

	if len(secret.Hosts) == 0 {
		return true
	}

	for _, pattern := range secret.Hosts {
		if matchGlob(pattern, host) {
			return true
		}
	}

	return false
}

func (e *Engine) requestContainsPlaceholder(req *http.Request, placeholder string) bool {
	for _, values := range req.Header {
		for _, v := range values {
			if strings.Contains(v, placeholder) {
				return true
			}
			if basicValueContainsPlaceholder(v, placeholder) {
				return true
			}
		}
	}

	if req.URL != nil {
		if strings.Contains(req.URL.String(), placeholder) {
			return true
		}
	}

	return false
}

// replaceInRequest substitutes the placeholder with the real secret in headers
// and URL query params only. We intentionally skip the request body because the
// body is processed by the remote server's application layer, which may log or
// echo it back in responses — leaking the real secret into the VM.
// replaceInRequest substitutes placeholders in headers and query. pairs lists
// placeholder, value, placeholder, value, ... with the longest placeholder
// first; all of them are replaced in one pass, so a value is never searched
// for another secret's placeholder.
func (e *Engine) replaceInRequest(req *http.Request, pairs []string) {
	if len(pairs) == 0 {
		return
	}
	plain := strings.NewReplacer(pairs...)
	for key, values := range req.Header {
		for i, v := range values {
			if replaced := plain.Replace(v); replaced != v {
				req.Header[key][i] = replaced
				continue
			}
			if replaced, ok := replaceBasicAuthPlaceholder(v, plain); ok {
				req.Header[key][i] = replaced
			}
		}
	}

	if req.URL != nil && req.URL.RawQuery != "" {
		// RawQuery is percent-encoded text: the real value must be URL-encoded
		// as a query component, or a value with spaces/quotes/& etc. produces a
		// malformed query (the observed 400). url.QueryEscape is a no-op for a
		// token of unreserved characters, so existing tokens are unaffected,
		// and the server percent-decodes the component back to the real value.
		escaped := make([]string, len(pairs))
		for i, p := range pairs {
			escaped[i] = p
			if i%2 == 1 {
				escaped[i] = url.QueryEscape(p)
			}
		}
		req.URL.RawQuery = strings.NewReplacer(escaped...).Replace(req.URL.RawQuery)
	}
}

func basicValueContainsPlaceholder(value, placeholder string) bool {
	decoded, ok := decodeBasicAuthHeader(value)
	if !ok {
		return false
	}
	return strings.Contains(decoded, placeholder)
}

func replaceBasicAuthPlaceholder(value string, pairs *strings.Replacer) (string, bool) {
	decoded, ok := decodeBasicAuthHeader(value)
	if !ok {
		return "", false
	}
	replaced := pairs.Replace(decoded)
	if replaced == decoded {
		return "", false
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(replaced))
	return "Basic " + encoded, true
}

func decodeBasicAuthHeader(value string) (string, bool) {
	prefix, encoded, ok := strings.Cut(value, " ")
	if !ok || !strings.EqualFold(strings.TrimSpace(prefix), "Basic") {
		return "", false
	}
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(encoded)
	}
	if err != nil {
		return "", false
	}
	return string(decoded), true
}

func matchGlob(pattern, str string) bool {
	if pattern == "*" {
		return true
	}

	// Simple prefix wildcard: *.example.com
	if strings.HasPrefix(pattern, "*.") && !strings.Contains(pattern[2:], "*") {
		suffix := pattern[1:]
		return strings.HasSuffix(str, suffix)
	}

	// Simple suffix wildcard: example.*
	if strings.HasSuffix(pattern, ".*") && !strings.Contains(pattern[:len(pattern)-2], "*") {
		prefix := pattern[:len(pattern)-2]
		return strings.HasPrefix(str, prefix+".")
	}

	// General glob matching with * as wildcard
	if strings.Contains(pattern, "*") {
		return matchWildcard(pattern, str)
	}

	return pattern == str
}

// matchWildcard handles patterns with * wildcards anywhere
func matchWildcard(pattern, str string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == str
	}

	// Check prefix (before first *)
	if parts[0] != "" && !strings.HasPrefix(str, parts[0]) {
		return false
	}
	str = str[len(parts[0]):]

	// Check suffix (after last *)
	lastPart := parts[len(parts)-1]
	if lastPart != "" && !strings.HasSuffix(str, lastPart) {
		return false
	}
	if lastPart != "" {
		str = str[:len(str)-len(lastPart)]
	}

	// Check middle parts in order
	for i := 1; i < len(parts)-1; i++ {
		if parts[i] == "" {
			continue
		}
		idx := strings.Index(str, parts[i])
		if idx < 0 {
			return false
		}
		str = str[idx+len(parts[i]):]
	}

	return true
}

func isPrivateIP(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		ips, err := net.LookupIP(host)
		if err != nil || len(ips) == 0 {
			return false
		}
		ip = ips[0]
	}

	privateRanges := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"::1/128",
		"fc00::/7",
		"fe80::/10",
	}

	for _, cidr := range privateRanges {
		_, network, _ := net.ParseCIDR(cidr)
		if network.Contains(ip) {
			return true
		}
	}

	return false
}
