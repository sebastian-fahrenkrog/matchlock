package policy

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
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

// hostHasBodySecret reports whether any secret with ReplaceInBody targets is
// allowed for host. The caller holds e.mu.
func (e *Engine) hostHasBodySecret(host string) bool {
	for name := range e.bodyTargets {
		if e.isSecretAllowedForHost(name, host) {
			return true
		}
	}
	return false
}

// prepareBodySecretRequest makes a request to a body-secret host answerable in a
// form the proxy can mask: identity content coding (so a reflected secret is not
// hidden inside gzip/br) and no WebSocket compression (so post-upgrade frames
// stay cleartext). Both are the "safe side" called for in the task.
func prepareBodySecretRequest(req *http.Request) {
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Del("Sec-WebSocket-Extensions")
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

	enc := strings.ToLower(strings.TrimSpace(req.Header.Get("Content-Encoding")))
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

// substitute replaces the placeholder with the correctly encoded real value in
// the buffered body. A compressed body is refused (ErrBodyReplace) because the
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
	p.raw = bytes.ReplaceAll(p.raw, []byte(placeholder), []byte(encoded))
	p.modified = true
	return nil
}

// finalize restores the (possibly rewritten) body onto the request. When the
// body was rewritten the length changed, so Content-Length is reset and any
// chunked transfer encoding dropped in favour of a definite length.
func (p *pendingBody) finalize(req *http.Request) {
	if p == nil || !p.present || req == nil {
		return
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
// <, >, &) or off (they stay literal). Non-ASCII stays as
// literal UTF-8. The surrounding quotes are trimmed so the result drops into a
// raw JSON body in place of a placeholder.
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
// request body: HTML escaping off, non-ASCII literal. Response masking looks for
// this form (and many others) on the way back.
func jsonEscapeInner(s string) string {
	return jsonEscapeGo(s, false)
}

// asciiFold rewrites every non-ASCII rune of an already-JSON-escaped string as a
// \uXXXX escape (surrogate pairs for astral runes), turning the literal-UTF-8
// form into the "ensure_ascii" form that httpbin, Python's json.dumps and many
// other servers emit. upper selects upper-case hex digits (ä) over the
// lower-case default (ä); servers differ, so both forms are generated.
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
	format := `\u%04x`
	if upper {
		format = `\u%04X`
	}
	var b strings.Builder
	for _, r := range s {
		if r < 0x80 {
			b.WriteRune(r)
			continue
		}
		if r > 0xFFFF {
			r1, r2 := utf16.EncodeRune(r)
			fmt.Fprintf(&b, format, r1)
			fmt.Fprintf(&b, format, r2)
			continue
		}
		fmt.Fprintf(&b, format, r)
	}
	return b.String()
}

// shiftHex converts a single hex digit's case; non-hex bytes pass through.
func shiftHex(c byte, toUpper bool) byte {
	if toUpper {
		if c >= 'a' && c <= 'f' {
			return c - ('a' - 'A')
		}
		return c
	}
	if c >= 'A' && c <= 'F' {
		return c + ('a' - 'A')
	}
	return c
}

// shiftPercentHexCase rewrites the two hex digits after every '%' to the given
// case, so %C3%A4 and %c3%a4 are both generated (servers emit either).
func shiftPercentHexCase(s string, toUpper bool) string {
	b := []byte(s)
	for i := 0; i+2 < len(b); i++ {
		if b[i] != '%' {
			continue
		}
		b[i+1] = shiftHex(b[i+1], toUpper)
		b[i+2] = shiftHex(b[i+2], toUpper)
		i += 2
	}
	return string(b)
}

// htmlEscapeNamed encodes the HTML metacharacters with named entities, the form
// a templating engine typically writes a reflected value into an attribute as
// (&quot;, &#39;). Go's html.EscapeString (used alongside this) emits the
// numeric &#34;/&#39; variants; both are generated so either reflection matches.
var htmlNamedReplacer = strings.NewReplacer(
	"&", "&amp;",
	"<", "&lt;",
	">", "&gt;",
	`"`, "&quot;",
	"'", "&#39;",
)

func htmlEscapeNamed(s string) string {
	return htmlNamedReplacer.Replace(s)
}

// primaryForms lists the direct encodings a server might reflect a raw secret
// value in: raw, URL-encoded (both space forms and both hex cases), JSON-string
// escaped (HTML on/off, non-ASCII literal and \uXXXX in both hex cases), HTML
// entities (named and numeric) and Base64 (standard and URL-safe, padded and
// unpadded). The nested (reflected-again) forms are built from these by
// secretValueForms.
func primaryForms(value string) []string {
	query := url.QueryEscape(value)                     // space -> '+', upper-case hex
	querySpace := strings.ReplaceAll(query, "+", "%20") // space -> '%20'
	jsonPlain := jsonEscapeGo(value, false)
	jsonHTML := jsonEscapeGo(value, true)

	return []string{
		value,

		query,
		querySpace,
		shiftPercentHexCase(query, false),
		shiftPercentHexCase(querySpace, false),
		url.PathEscape(value),

		jsonPlain,
		jsonHTML,
		asciiFold(jsonPlain, false),
		asciiFold(jsonHTML, false),
		asciiFold(jsonPlain, true),
		asciiFold(jsonHTML, true),

		htmlEscapeNamed(value),
		html.EscapeString(value),

		base64.StdEncoding.EncodeToString([]byte(value)),
		base64.RawStdEncoding.EncodeToString([]byte(value)),
		base64.URLEncoding.EncodeToString([]byte(value)),
		base64.RawURLEncoding.EncodeToString([]byte(value)),
	}
}

// jsonWrapVariants returns s escaped once more as a JSON string, in the four
// combinations of HTML-escaping on/off and ensure_ascii on/off. This is the
// "reflected again inside a JSON string" step: httpbin's `data` field is the raw
// request body re-escaped exactly this way.
func jsonWrapVariants(s string) []string {
	plain := jsonEscapeGo(s, false)
	withHTML := jsonEscapeGo(s, true)
	return []string{
		plain,
		withHTML,
		asciiFold(plain, false),
		asciiFold(withHTML, false),
	}
}

// maxResponseMaskNesting is how many extra JSON-string-escape layers are wrapped
// around each primary form. One layer already catches httpbin's `data` field
// (the value is JSON-escaped once into the request body, then the whole body is
// JSON-escaped again into `data`); two covers a body that itself embeds a JSON
// document reflected once more (`data`-of-`data`). Beyond that the shapes stop
// being realistic and the request side fails closed, so the line is drawn here.
const maxResponseMaskNesting = 2

// secretValueForms returns every encoded form of value the response masker
// searches for, de-duplicated. It is computed once per distinct value (cached by
// the Engine) because the set is fixed for a given secret value. Forms that
// collapse to an already-seen string (e.g. Base64 or a URL-escaped form has no
// JSON metacharacters, so wrapping it changes nothing) are dropped, which keeps
// the set small for values without special characters.
func secretValueForms(value string) [][]byte {
	if value == "" {
		return nil
	}

	seen := make(map[string]struct{})
	var out [][]byte
	add := func(s string) bool {
		if s == "" {
			return false
		}
		if _, ok := seen[s]; ok {
			return false
		}
		seen[s] = struct{}{}
		out = append(out, []byte(s))
		return true
	}

	var frontier []string
	for _, f := range primaryForms(value) {
		if add(f) {
			frontier = append(frontier, f)
		}
	}

	for depth := 0; depth < maxResponseMaskNesting && len(frontier) > 0; depth++ {
		var next []string
		for _, f := range frontier {
			for _, wrapped := range jsonWrapVariants(f) {
				if add(wrapped) {
					next = append(next, wrapped)
				}
			}
		}
		frontier = next
	}

	return out
}

// replacement is one literal byte substitution applied to a body or header.
type replacement struct {
	from []byte
	to   []byte
}

// orderReplacements sorts replacements by descending from-length and drops
// duplicates and empties, so a longer pattern is tried before a shorter one it
// contains.
func orderReplacements(reps []replacement) []replacement {
	out := make([]replacement, 0, len(reps))
	seen := make(map[string]struct{}, len(reps))
	for _, r := range reps {
		if len(r.from) == 0 {
			continue
		}
		key := string(r.from)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, r)
	}
	// Insertion sort by descending from-length: the list is small and this keeps
	// the ordering stable and dependency-free.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && len(out[j].from) > len(out[j-1].from); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func maxFromLen(reps []replacement) int {
	m := 0
	for _, r := range reps {
		if len(r.from) > m {
			m = len(r.from)
		}
	}
	return m
}

// replMatcher indexes replacements by their first byte so a position in the
// input is tested only against the patterns that could start there. With many
// encoded forms per secret this keeps the per-byte cost small while preserving
// longest-match-first (orderReplacements sorts, and the per-byte buckets keep
// that order). maxFrom is the longest pattern, the boundary window the streaming
// reader must hold back.
type replMatcher struct {
	byFirst [256][]replacement
	maxFrom int
}

func newReplMatcher(reps []replacement) *replMatcher {
	ordered := orderReplacements(reps)
	m := &replMatcher{maxFrom: maxFromLen(ordered)}
	for _, r := range ordered {
		first := r.from[0]
		m.byFirst[first] = append(m.byFirst[first], r)
	}
	return m
}

// matchAt returns the longest replacement whose from matches buf at i, or false.
func (m *replMatcher) matchAt(buf []byte, i int) (replacement, bool) {
	for _, r := range m.byFirst[buf[i]] {
		if i+len(r.from) <= len(buf) && bytes.Equal(buf[i:i+len(r.from)], r.from) {
			return r, true
		}
	}
	return replacement{}, false
}

// applyReplacements masks every occurrence of each from with its to, longest
// pattern first. Used for buffered bodies and header values.
func applyReplacements(buf []byte, reps []replacement) []byte {
	for _, r := range orderReplacements(reps) {
		buf = bytes.ReplaceAll(buf, r.from, r.to)
	}
	return buf
}

// replacingReader masks occurrences of any from with its to while streaming. It
// holds back up to (maxFrom-1) bytes between reads so a pattern straddling a
// read boundary is still caught; at EOF the held-back tail is flushed.
type replacingReader struct {
	src     io.Reader
	matcher *replMatcher
	buf     []byte
	out     []byte
	eof     bool
}

func newReplacingReader(src io.Reader, reps []replacement) *replacingReader {
	return &replacingReader{src: src, matcher: newReplMatcher(reps)}
}

func (r *replacingReader) Read(p []byte) (int, error) {
	for len(r.out) == 0 {
		if r.eof && len(r.buf) == 0 {
			return 0, io.EOF
		}
		if !r.eof {
			tmp := make([]byte, 32*1024)
			n, err := r.src.Read(tmp)
			if n > 0 {
				r.buf = append(r.buf, tmp[:n]...)
			}
			if err == io.EOF {
				r.eof = true
			} else if err != nil {
				return 0, err
			}
		}
		r.process()
	}
	n := copy(p, r.out)
	r.out = r.out[n:]
	return n, nil
}

// process consumes r.buf, appending masked output to r.out. While more input may
// still arrive it stops short of the last (maxFrom-1) bytes, which could be the
// start of a pattern completed by the next read.
func (r *replacingReader) process() {
	i := 0
	for i < len(r.buf) {
		if rep, ok := r.matcher.matchAt(r.buf, i); ok {
			r.out = append(r.out, rep.to...)
			i += len(rep.from)
			continue
		}
		// Not at EOF and too close to the end to rule out a longer match that
		// spans into the next read: keep the tail for later.
		if !r.eof && len(r.buf)-i < r.matcher.maxFrom {
			break
		}
		r.out = append(r.out, r.buf[i])
		i++
	}
	r.buf = r.buf[i:]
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

// valueForms returns the cached set of encoded search forms for value,
// computing it once per distinct value. Guarded by maskMu so it is safe to fill
// while e.mu is held as RLock.
func (e *Engine) valueForms(value string) [][]byte {
	e.maskMu.Lock()
	defer e.maskMu.Unlock()
	if forms, ok := e.maskForms[value]; ok {
		return forms
	}
	forms := secretValueForms(value)
	e.maskForms[value] = forms
	return forms
}

// responseReplacements builds the value->placeholder substitutions for every
// body-secret whose hosts admit this response's host, covering every encoded
// form in secretValueForms. The caller holds e.mu.
func (e *Engine) responseReplacements(host string) []replacement {
	var reps []replacement
	for name := range e.bodyTargets {
		if !e.isSecretAllowedForHost(name, host) {
			continue
		}
		secret, ok := e.config.Secrets[name]
		if !ok || secret.Placeholder == "" {
			continue
		}
		value := e.resolveValue(name, secret)
		if value == "" {
			continue
		}
		placeholder := []byte(secret.Placeholder)
		for _, form := range e.valueForms(value) {
			reps = append(reps, replacement{from: form, to: placeholder})
		}
	}
	return reps
}

// ResponseStreamMasker returns a wrapper that masks a reflected secret value
// from host with its placeholder, or nil when host has no body-secret. The
// WebSocket tunnel bypasses OnResponse, so it masks the server->guest direction
// with this. WebSocket compression is stripped on the upgrade request
// (prepareBodySecretRequest), so server frames are cleartext here. This is a
// public entry point and takes e.mu itself.
func (e *Engine) ResponseStreamMasker(host string) func(io.Reader) io.Reader {
	e.mu.RLock()
	defer e.mu.RUnlock()

	host = strings.Split(host, ":")[0]
	reps := e.responseReplacements(host)
	if len(reps) == 0 {
		return nil
	}
	return func(r io.Reader) io.Reader {
		return newReplacingReader(r, reps)
	}
}

// maskSecretsInResponse replaces any reflected real secret value with its
// placeholder in response headers and body, before the response reaches the VM.
// It applies to every response from a body-secret's hosts, not just the login
// response. The caller holds e.mu.
func (e *Engine) maskSecretsInResponse(resp *http.Response, host string) (*http.Response, error) {
	if resp == nil {
		return resp, nil
	}
	reps := e.responseReplacements(host)
	if len(reps) == 0 {
		return resp, nil
	}

	for key, values := range resp.Header {
		for i, v := range values {
			resp.Header[key][i] = string(applyReplacements([]byte(v), reps))
		}
	}

	if resp.Body == nil {
		return resp, nil
	}

	// Decode content coding so a reflected secret is actually visible. Accept-
	// Encoding was forced to identity on the request; a server that compresses
	// anyway is handled for gzip and refused otherwise (the safe side).
	enc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	closers := []io.Closer{resp.Body}
	var src io.Reader = resp.Body
	switch enc {
	case "", "identity":
	case "gzip":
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

	// Stream (rather than buffer) when the length is open-ended or the payload
	// is event-stream/gzip, so SSE keeps flowing and nothing unbounded is held
	// in memory; mask on the fly with the boundary-safe reader.
	if enc == "gzip" || chunked || resp.ContentLength < 0 || isSSEContentType(resp.Header.Get("Content-Type")) {
		resp.Body = &multiCloseReader{r: newReplacingReader(src, reps), closers: closers}
		resp.ContentLength = -1
		resp.Header.Del("Content-Length")
		resp.TransferEncoding = nil
		resp.Header.Del("Transfer-Encoding")
		return resp, nil
	}

	raw, err := io.ReadAll(src)
	_ = resp.Body.Close()
	if err != nil {
		return nil, errx.Wrap(api.ErrResponseMask, err)
	}
	raw = applyReplacements(raw, reps)
	resp.Body = io.NopCloser(bytes.NewReader(raw))
	resp.ContentLength = int64(len(raw))
	resp.Header.Set("Content-Length", strconv.Itoa(len(raw)))
	resp.TransferEncoding = nil
	resp.Header.Del("Transfer-Encoding")
	return resp, nil
}
