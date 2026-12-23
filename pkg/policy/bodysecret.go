package policy

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/jingkaihe/matchlock/internal/errx"
	"github.com/jingkaihe/matchlock/pkg/api"
)

// maxRequestBodyReplaceBytes caps how much of a request body is buffered for
// secret substitution. Login forms are tiny; anything past this cannot be vetted
// in full, so a body over the cap is refused rather than passed on with a secret
// possibly beyond the horizon. The cap applies to every request body sent to a
// host that has a body-replacement secret, whatever its content type, so the
// leak check can see the whole body.
const maxRequestBodyReplaceBytes = 10 * 1024 * 1024

// bodyTarget is one compiled Secret.ReplaceInBody entry: the method/path a
// secret is allowed to be substituted into (the host is fixed by Secret.Hosts).
type bodyTarget struct {
	method string // upper-case, or "*" for any
	path   *regexp.Regexp
}

// compileBodyTargets turns a secret's ReplaceInBody entries into matchers. An
// entry that does not parse is skipped (NetworkConfig.Validate rejects it up
// front); skipping is the safe side here -- a broken target must never widen
// where a secret is injected.
func compileBodyTargets(entries []string) []bodyTarget {
	targets := make([]bodyTarget, 0, len(entries))
	for _, entry := range entries {
		method, re, err := api.ParseBodyTarget(entry)
		if err != nil {
			continue
		}
		targets = append(targets, bodyTarget{method: method, path: re})
	}
	return targets
}

func (t bodyTarget) matches(method, cleanPath string) bool {
	if t.method != "*" && t.method != strings.ToUpper(method) {
		return false
	}
	return t.path.MatchString(cleanPath)
}

// bodyTargetMatches reports whether any of the secret's compiled targets admits
// this request's method and (cleaned, lower-cased) path. The caller holds e.mu.
func (e *Engine) bodyTargetMatches(name string, req *http.Request) bool {
	cleanPath := cleanRequestPath(req)
	for _, t := range e.bodyTargets[name] {
		if t.matches(req.Method, cleanPath) {
			return true
		}
	}
	return false
}

// prepareBodySecretRequest makes a request to a host with a secret answerable in a
// form the proxy can mask: identity content coding (so a reflected secret is not
// hidden inside gzip/br) and no WebSocket compression (so post-upgrade frames
// stay cleartext). Both are the "safe side" called for in the task.
func prepareBodySecretRequest(req *http.Request) {
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Del("Sec-WebSocket-Extensions")
	// Two ranges could each carry half of a reflected value, which neither
	// answer shows as a match. Without the header the server sends the whole.
	req.Header.Del("Range")
	req.Header.Del("If-Range")
}

// contentCoding is the body's coding over all Content-Encoding lines, "" for
// none. Several codings come back as a list, which no caller accepts.
func contentCoding(h http.Header) string {
	var codings []string
	for _, c := range strings.Split(strings.ToLower(strings.Join(h.Values("Content-Encoding"), ",")), ",") {
		if c = strings.TrimSpace(c); c != "" && c != "identity" {
			codings = append(codings, c)
		}
	}
	return strings.Join(codings, ", ")
}

// pendingBody is a request body buffered for substitution and the body leak
// check. A nil-safe zero value (present=false) means "nothing to do", so every
// method tolerates a nil receiver and the OnRequest path needs no branching.
type pendingBody struct {
	raw         []byte
	present     bool
	isForm      bool
	isJSON      bool
	compressed  bool
	modified    bool
	contentType string
	// pairs collects placeholder, encoded value, ... for finalize, which
	// applies them in one pass.
	pairs []string
}

// bufferRequestBody reads the request body into memory when any secret opts into
// body substitution. The whole body is buffered regardless of content type --
// form/json so it can be substituted into, every other type so the leak check
// can see a placeholder that must not ride out unreplaced, and so a placeholder
// in a body to a wrong host is still caught. When no secret opts into body
// substitution the body is left completely untouched (streaming uploads stay
// intact). A body past the cap is refused (ErrBodyReplace). The caller holds
// e.mu.
func (e *Engine) bufferRequestBody(req *http.Request) (*pendingBody, error) {
	if len(e.bodyTargets) == 0 || req == nil || req.Body == nil {
		return &pendingBody{}, nil
	}

	contentType := req.Header.Get("Content-Type")
	isForm, isJSON := contentTypeKind(contentType)

	limited := io.LimitReader(req.Body, maxRequestBodyReplaceBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		req.Body = io.NopCloser(bytes.NewReader(data))
		return nil, errx.Wrap(api.ErrBodyReplace, err)
	}
	if len(data) > maxRequestBodyReplaceBytes {
		return nil, errx.With(api.ErrBodyReplace, ": request body exceeds %d bytes", maxRequestBodyReplaceBytes)
	}

	enc := contentCoding(req.Header)
	return &pendingBody{
		raw:         data,
		present:     true,
		isForm:      isForm,
		isJSON:      isJSON,
		compressed:  enc != "" && enc != "identity",
		contentType: contentType,
	}, nil
}

// substitutable reports whether the buffered body is a content type we can
// re-encode a secret into (x-www-form-urlencoded or JSON). Anything else
// (text/plain, multipart, binary, missing Content-Type) is not: the request is
// failed closed rather than letting a placeholder through unreplaced.
func (p *pendingBody) substitutable() bool {
	return p != nil && p.present && (p.isForm || p.isJSON)
}

// containsPlaceholder reports whether the buffered body holds the placeholder.
// A compressed body cannot be searched literally, so it reports false.
func (p *pendingBody) containsPlaceholder(placeholder string) bool {
	if p == nil || !p.present || p.compressed || placeholder == "" {
		return false
	}
	return bytes.Contains(p.raw, []byte(placeholder))
}

// describeType returns the body's Content-Type for error messages, or a marker
// when none was set.
func (p *pendingBody) describeType() string {
	if p == nil || strings.TrimSpace(p.contentType) == "" {
		return "(no Content-Type)"
	}
	return p.contentType
}

// substitute schedules the placeholder to be replaced with the correctly encoded
// real value in the buffered body; finalize applies all scheduled replacements
// in one pass. A compressed body is refused (ErrBodyReplace) because the
// substitution would have to happen inside the compressed stream.
func (p *pendingBody) substitute(placeholder, value string) error {
	if p == nil || !p.present || placeholder == "" {
		return nil
	}
	if !bytes.Contains(p.raw, []byte(placeholder)) {
		return nil
	}
	if p.compressed {
		return errx.With(api.ErrBodyReplace, ": compressed request body (Content-Encoding)")
	}

	var encoded string
	switch {
	case p.isForm:
		encoded = url.QueryEscape(value)
	case p.isJSON:
		encoded = jsonEscapeInner(value)
	default:
		return nil
	}
	p.pairs = append(p.pairs, placeholder, encoded)
	return nil
}

// finalize restores the (possibly rewritten) body onto the request. When the
// body was rewritten the length changed, so Content-Length is reset and any
// chunked transfer encoding dropped in favour of a definite length.
func (p *pendingBody) finalize(req *http.Request) {
	if p == nil || !p.present || req == nil {
		return
	}
	if len(p.pairs) > 0 {
		p.raw = []byte(strings.NewReplacer(p.pairs...).Replace(string(p.raw)))
		p.modified = true
	}
	req.Body = io.NopCloser(bytes.NewReader(p.raw))
	if !p.modified {
		return
	}
	req.ContentLength = int64(len(p.raw))
	req.Header.Set("Content-Length", strconv.Itoa(len(p.raw)))
	req.TransferEncoding = nil
	req.Header.Del("Transfer-Encoding")
}

// contentTypeKind classifies a Content-Type header as form, JSON or neither.
// JSON covers application/json and the +json structured-suffix convention.
func contentTypeKind(contentType string) (isForm, isJSON bool) {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		mediaType = strings.TrimSpace(strings.ToLower(contentType))
	}
	switch {
	case mediaType == "application/x-www-form-urlencoded":
		return true, false
	case mediaType == "application/json" || strings.HasSuffix(mediaType, "+json"):
		return false, true
	default:
		return false, false
	}
}

// jsonEscapeGo escapes s as the inside of a JSON string literal using the
// standard-library encoder, with HTML escaping either on (<, >, & become
// escaped) or off (they stay literal). Non-ASCII stays as literal UTF-8. The
// surrounding quotes are trimmed so the result drops into a raw JSON body in
// place of a placeholder.
func jsonEscapeGo(s string, escapeHTML bool) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(escapeHTML)
	if err := enc.Encode(s); err != nil {
		return s
	}
	out := strings.TrimRight(buf.String(), "\n")
	out = strings.TrimPrefix(out, "\"")
	out = strings.TrimSuffix(out, "\"")
	return out
}

// jsonEscapeInner is the exact encoding used to substitute a secret into a JSON
// request body: HTML escaping off, non-ASCII literal.
func jsonEscapeInner(s string) string {
	return jsonEscapeGo(s, false)
}

// asciiFold rewrites every non-ASCII rune of an already-JSON-escaped string as a
// \uXXXX escape (surrogate pairs for astral runes), turning the literal-UTF-8
// form into the "ensure_ascii" form that httpbin, Python's json.dumps and many
// other servers emit (lower-case hex, which is their default). Used only to
// build the canonical forms whose Base64 is searched for; the structural matcher
// handles hex case and the HTML-escaped variants itself.
func asciiFold(s string, upper bool) string {
	hasNonASCII := false
	for _, r := range s {
		if r >= 0x80 {
			hasNonASCII = true
			break
		}
	}
	if !hasNonASCII {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if r < 0x80 {
			b.WriteRune(r)
			continue
		}
		writeU := func(cu uint16) {
			const hexdigits = "0123456789abcdef"
			const hexupper = "0123456789ABCDEF"
			digits := hexdigits
			if upper {
				digits = hexupper
			}
			b.WriteString("\\u")
			b.WriteByte(digits[(cu>>12)&0xF])
			b.WriteByte(digits[(cu>>8)&0xF])
			b.WriteByte(digits[(cu>>4)&0xF])
			b.WriteByte(digits[cu&0xF])
		}
		if r > 0xFFFF {
			r1, r2 := utf16.EncodeRune(r)
			writeU(uint16(r1))
			writeU(uint16(r2))
			continue
		}
		writeU(uint16(r))
	}
	return b.String()
}

// multiCloseReader pairs a reader with the closers that must run when the body
// is done (a gzip reader over the upstream body, plus the upstream body itself).
type multiCloseReader struct {
	r       io.Reader
	closers []io.Closer
}

func (m *multiCloseReader) Read(p []byte) (int, error) { return m.r.Read(p) }

func (m *multiCloseReader) Close() error {
	var err error
	for i := len(m.closers) - 1; i >= 0; i-- {
		if cerr := m.closers[i].Close(); cerr != nil && err == nil {
			err = cerr
		}
	}
	return err
}

// ResponseHasNoBody reports whether resp cannot carry a body by definition
// (RFC 9112 section 6.3): the answer to a HEAD request, or status 1xx, 204 or
// 304.
func ResponseHasNoBody(resp *http.Response) bool {
	if resp.Request != nil && resp.Request.Method == http.MethodHead {
		return true
	}
	s := resp.StatusCode
	return (s >= 100 && s < 200) || s == http.StatusNoContent || s == http.StatusNotModified
}

// maxBufferedMaskBody is the largest Content-Length response that is read into
// memory to be masked, which lets it keep a definite length. A longer one is
// masked as a stream instead, so what one response can hold in memory does not
// grow with its size.
const maxBufferedMaskBody = 1 << 20

// responsePatterns lists every secret whose hosts admit this response's host. Not only those with ReplaceInBody:
// a value put into a header or the query comes back just as well, in an error
// page that shows the URL for one (patch 16). All of a host's secrets go
// into ONE automaton, in name order: masking them one after the other would
// let a secret that is a prefix of another be replaced first and leave the
// rest of the longer one standing. The caller holds e.mu.
func (e *Engine) responsePatterns(host string, extra ...secretPattern) []secretPattern {
	names := make([]string, 0, len(e.config.Secrets))
	for name := range e.config.Secrets {
		if e.isSecretAllowedForHost(name, host) {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	var pats []secretPattern
	for _, name := range names {
		secret, ok := e.config.Secrets[name]
		if !ok || secret.Placeholder == "" {
			continue
		}
		value := e.resolveValue(name, secret)
		// Too short to mask safely: skip rather than corrupt responses. OnRequest
		// refuses to put such a value into a body; in a header or the query it is
		// sent, and a reflection of it stays visible.
		if len(value) < api.MinBodySecretValueLen {
			continue
		}
		pats = append(pats, secretPattern{value: value, placeholder: secret.Placeholder})
		if old := e.previousValue(name); len(old) >= api.MinBodySecretValueLen {
			pats = append(pats, secretPattern{value: old, placeholder: secret.Placeholder})
		}
	}
	return append(pats, extra...)
}

// responseMatcher is the matcher for a host's bodies; headMatcher the one for
// everything the runtime masker (patch 12) does not see: status line, headers,
// trailers and WebSocket frames. The latter also knows the runtime secrets that
// are restored towards this host. Both are nil when there is nothing to mask.
func (e *Engine) responseMatcher(host string) *secretMatcher {
	return e.matcherOrNil(e.responsePatterns(host))
}

func (e *Engine) headMatcher(host string) *secretMatcher {
	return e.matcherOrNil(e.responsePatterns(host, e.dyn.secretPatternsFor(host)...))
}

func (e *Engine) matcherOrNil(pats []secretPattern) *secretMatcher {
	if len(pats) == 0 {
		return nil
	}
	return e.matcherFor(pats)
}

// ResponseStreamMasker returns a wrapper that masks reflected secret values
// from host with their placeholders in a plain byte stream, or nil when host
// has no secret to mask. This is a public entry point and takes e.mu itself.
func (e *Engine) ResponseStreamMasker(host string) func(io.Reader) io.Reader {
	e.mu.RLock()
	defer e.mu.RUnlock()

	m := e.responseMatcher(strings.Split(host, ":")[0])
	if m == nil {
		return nil
	}
	return func(r io.Reader) io.Reader {
		return newMaskingReader(r, m, nil)
	}
}

// WebSocketFrameMasker returns a wrapper for the server->guest half of a
// WebSocket tunnel to host, or nil when host has no secret to mask. The tunnel
// bypasses OnResponse, so this is where a reflected secret is masked there. It
// parses the frames and rewrites their lengths (see wsMaskingReader); masking
// the raw byte stream would change a payload without changing its length
// header and desynchronise the client. This is a public entry point and takes
// e.mu itself.
func (e *Engine) WebSocketFrameMasker(host string) func(io.Reader) io.Reader {
	e.mu.RLock()
	defer e.mu.RUnlock()

	m := e.headMatcher(strings.Split(host, ":")[0])
	if m == nil {
		return nil
	}
	return func(r io.Reader) io.Reader {
		return newWSMaskingReader(r, m)
	}
}

// maskResponseHead masks the headers and drops the server's own reason phrase,
// which is free text ("404 No user <token>") no client needs. Returns the
// matcher for the trailers, nil when there is nothing to mask.
func (e *Engine) maskResponseHead(resp *http.Response, host string) *secretMatcher {
	head := e.headMatcher(host)
	if head == nil {
		return nil
	}
	maskHTTPHeader(resp.Header, head)
	resp.Status = strconv.Itoa(resp.StatusCode) + " " + http.StatusText(resp.StatusCode)
	return head
}

// MaskUpgradeResponse masks the 101 answer of a WebSocket handshake, which goes
// to the guest without OnResponse. A server confirms the subprotocol by sending
// it back, and some clients put a token there. Takes e.mu itself.
func (e *Engine) MaskUpgradeResponse(resp *http.Response, host string) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	e.maskResponseHead(resp, strings.Split(host, ":")[0])
}

// maskSecretsInResponse replaces any reflected real secret value with its
// placeholder in response headers, body and trailers, before the response
// reaches the VM. It applies to every response from a secret's hosts. The caller holds e.mu.
func (e *Engine) maskSecretsInResponse(resp *http.Response, host string) (*http.Response, error) {
	if resp == nil {
		return resp, nil
	}
	head := e.maskResponseHead(resp, host)
	matcher := e.responseMatcher(host)
	if matcher == nil {
		return resp, nil
	}

	// A response to HEAD, and a 1xx/204/304, has no body whatever its headers
	// say. Its Content-Length describes the resource, not bytes that follow, so
	// it is passed on unchanged: there is nothing to mask, and dropping it would
	// make the proxy close the connection for no reason.
	if resp.Body == nil || ResponseHasNoBody(resp) {
		maskHTTPHeader(resp.Trailer, head)
		return resp, nil
	}

	// Decode content coding so a reflected secret is actually visible. Accept-
	// Encoding was forced to identity on the request; a server that compresses
	// anyway is handled for gzip and refused otherwise (the safe side).
	enc := contentCoding(resp.Header)
	closers := []io.Closer{resp.Body}
	var src io.Reader = resp.Body
	switch enc {
	case "", "identity":
	case "gzip", "x-gzip":
		gz, err := gzip.NewReader(resp.Body)
		if err != nil {
			return nil, errx.Wrap(api.ErrResponseMask, err)
		}
		closers = append(closers, gz)
		src = gz
		resp.Header.Del("Content-Encoding")
	default:
		_ = resp.Body.Close()
		return nil, errx.With(api.ErrResponseMask, ": content-encoding %q", enc)
	}

	chunked := false
	for _, te := range resp.TransferEncoding {
		if te == "chunked" {
			chunked = true
		}
	}

	// Stream (rather than buffer) when the length is open-ended, the payload is
	// event-stream/gzip, or the body is larger than maxBufferedMaskBody, so SSE
	// keeps flowing and nothing unbounded is held in memory; mask on the fly
	// with the boundary-safe reader. Trailers are masked once the body is
	// drained (their values are only populated then).
	stream := len(closers) > 1 || chunked || resp.ContentLength < 0 || resp.ContentLength > maxBufferedMaskBody ||
		isSSEContentType(resp.Header.Get("Content-Type"))
	if !stream {
		// One byte past the cap tells a body that fits from one that does not
		// (a hand-built response may carry more than it declares).
		raw, err := io.ReadAll(io.LimitReader(src, maxBufferedMaskBody+1))
		if err != nil {
			_ = resp.Body.Close()
			return nil, errx.Wrap(api.ErrResponseMask, err)
		}
		if len(raw) <= maxBufferedMaskBody {
			_ = resp.Body.Close()
			raw = matcher.maskAll(raw)
			// The body is fully read, so trailer values (if any) are now populated.
			maskHTTPHeader(resp.Trailer, head)
			resp.Body = io.NopCloser(bytes.NewReader(raw))
			resp.ContentLength = int64(len(raw))
			resp.Header.Set("Content-Length", strconv.Itoa(len(raw)))
			resp.TransferEncoding = nil
			resp.Header.Del("Transfer-Encoding")
			return resp, nil
		}
		src = io.MultiReader(bytes.NewReader(raw), src)
	}

	onEOF := func() { maskHTTPHeader(resp.Trailer, head) }
	masked := newMaskingReader(src, matcher, onEOF)
	resp.Body = &multiCloseReader{r: masked, closers: closers}
	resp.ContentLength = -1
	resp.Header.Del("Content-Length")
	resp.TransferEncoding = nil
	resp.Header.Del("Transfer-Encoding")
	return resp, nil
}
