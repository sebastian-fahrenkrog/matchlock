package policy

// Patch 12: secrets found at runtime (sandburg's secretMasking).
//
// The static secrets of this package are known before the VM starts. A secret
// the agent reads from a customer host -- a password in an API answer, a token
// in a config file served over HTTP -- is not. sandburg's bastion detects such
// values, keeps them in a registry (value, placeholder SB_SECRET_<n>, the hosts
// it came from) and masks SSH and SQL output itself. This file does the same
// for HTTP:
//
//   - Responses from the configured hosts are held, sent to the bastion's masker
//     over a unix socket, and replaced by what it returns: every secret becomes
//     its placeholder before the guest sees the body. Binary bodies pass
//     unscanned (marked in a header); a text body above the limit, a failed
//     scan or an unreadable encoding is refused -- nothing unscanned leaves.
//   - A placeholder in a request to a host the value came from is put back:
//     headers, query and a form/JSON/text body (escaped for each). Towards any
//     other host it stays a placeholder -- the guest never held the value, so
//     there is nothing to leak and nothing to refuse.
//
// The registry is re-read when its size or modification time changes, the same
// way file-backed secrets are (resolveValue).

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jingkaihe/matchlock/internal/errx"
	"github.com/jingkaihe/matchlock/pkg/api"
)

// dynPlaceholderRE is a registry placeholder, SB_<KIND>_<n>: SB_SECRET_4 for a
// secret, SB_PERSON_2, SB_EMAIL_1 ... for personal data (sandburg's piiMasking).
// [0-9]+ is greedy, so SB_SECRET_12 is read whole, never as SB_SECRET_1 + "2".
var dynPlaceholderRE = regexp.MustCompile(`SB_[A-Z]+_[0-9]+`)

// dynServiceTimeout bounds one scan; the bastion's own Betterleaks run is
// bounded at 60 s, so this leaves it room to answer with an error itself.
const dynServiceTimeout = 90 * time.Second

// MaskedHeader tells the guest how many values a response had replaced, or
// that it passed unscanned.
const MaskedHeader = "X-Sandburg-Masked"

type dynEntry struct {
	Placeholder string   `json:"placeholder"`
	Value       string   `json:"value"`
	Sources     []string `json:"sources"`
}

type dynamicMasker struct {
	cfg api.DynamicMasking

	mu      sync.Mutex
	modTime time.Time
	size    int64
	loaded  bool
	entries map[string]dynEntry // placeholder -> entry
}

func newDynamicMasker(cfg *api.DynamicMasking) *dynamicMasker {
	if cfg == nil {
		return nil
	}
	c := *cfg
	if c.Limit <= 0 {
		c.Limit = api.DefaultDynamicMaskLimit
	}
	return &dynamicMasker{cfg: c, entries: map[string]dynEntry{}}
}

// registry returns the current entries, re-reading the file when it changed.
// A file that cannot be read keeps the last good state: a moment without the
// file (the bastion replaces it atomically) must not drop every restore.
func (d *dynamicMasker) registry() map[string]dynEntry {
	d.mu.Lock()
	defer d.mu.Unlock()
	info, err := os.Stat(d.cfg.Registry)
	if err != nil {
		return d.entries
	}
	if d.loaded && info.ModTime().Equal(d.modTime) && info.Size() == d.size {
		return d.entries
	}
	data, err := os.ReadFile(d.cfg.Registry)
	if err != nil {
		return d.entries
	}
	var raw struct {
		Entries []dynEntry `json:"entries"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return d.entries
	}
	entries := make(map[string]dynEntry, len(raw.Entries))
	for _, entry := range raw.Entries {
		if entry.Placeholder != "" && entry.Value != "" {
			entries[entry.Placeholder] = entry
		}
	}
	d.entries, d.modTime, d.size, d.loaded = entries, info.ModTime(), info.Size(), true
	return entries
}

// scans reports whether responses from host are sent to the masker.
func (d *dynamicMasker) scans(host string) bool {
	if d == nil {
		return false
	}
	host = strings.ToLower(host)
	for _, pattern := range d.cfg.Hosts {
		pattern = strings.ToLower(pattern)
		if pattern == host {
			return true
		}
		if ok, _ := path.Match(pattern, host); ok {
			return true
		}
	}
	return false
}

// restore replaces every placeholder bound to host; escape encodes the value
// for its place (query, form, JSON). Returns the text and how many it replaced.
func (d *dynamicMasker) restore(text, host string, escape func(string) string) (string, int) {
	if d == nil || !strings.Contains(text, "SB_") {
		return text, 0
	}
	entries := d.registry()
	count := 0
	out := dynPlaceholderRE.ReplaceAllStringFunc(text, func(ph string) string {
		entry, ok := entries[ph]
		if !ok || !containsHost(entry.Sources, host) {
			return ph
		}
		count++
		if escape != nil {
			return escape(entry.Value)
		}
		return entry.Value
	})
	return out, count
}

// redactPatterns are the registry's values for the recording's redaction, in
// placeholder order so the matcher cache key stays stable.
func (d *dynamicMasker) redactPatterns() []secretPattern {
	if d == nil {
		return nil
	}
	entries := d.registry()
	keys := make([]string, 0, len(entries))
	for ph := range entries {
		keys = append(keys, ph)
	}
	sort.Strings(keys)
	pats := make([]secretPattern, 0, len(keys))
	for _, ph := range keys {
		pats = append(pats, secretPattern{value: entries[ph].Value, placeholder: ph})
	}
	return pats
}

// secretPatternsFor are the runtime secrets that are restored towards host, for
// the parts of a response the masker does not scan. Only SB_SECRET_ values of
// a safe length: a first name would be found in unrelated headers.
func (d *dynamicMasker) secretPatternsFor(host string) []secretPattern {
	if d == nil {
		return nil
	}
	entries := d.registry()
	var pats []secretPattern
	for _, p := range d.redactPatterns() {
		if strings.HasPrefix(p.placeholder, "SB_SECRET_") && len(p.value) >= api.MinBodySecretValueLen &&
			containsHost(entries[p.placeholder].Sources, host) {
			pats = append(pats, p)
		}
	}
	return pats
}

// splitsEscape is the check of the same name for the placeholders restore
// would replace.
func (d *dynamicMasker) splitsEscape(text, host string) bool {
	if !strings.Contains(text, "SB_") {
		return false
	}
	entries := d.registry()
	for _, at := range dynPlaceholderRE.FindAllStringIndex(text, -1) {
		if entry, ok := entries[text[at[0]:at[1]]]; ok && containsHost(entry.Sources, host) && endsInOpenEscape(text[:at[0]]) {
			return true
		}
	}
	return false
}

func containsHost(hosts []string, host string) bool {
	for _, h := range hosts {
		if strings.EqualFold(h, host) {
			return true
		}
	}
	return false
}

// restoreRequest puts real values back into a request to one of their source
// hosts. The body is read only when the registry has something for this host.
func (d *dynamicMasker) restoreRequest(req *http.Request, host string) error {
	if d == nil || req == nil {
		return nil
	}
	if !d.hasEntriesFor(host) {
		return nil
	}
	for key, values := range req.Header {
		for i, v := range values {
			if d.splitsEscape(v, host) {
				return errx.With(api.ErrSecretLeak, ": a masked value %s", splitEscapeReason)
			}
			if out, n := d.restore(v, host, nil); n > 0 {
				req.Header[key][i] = out
			}
		}
	}
	if req.URL != nil && req.URL.RawQuery != "" {
		if d.splitsEscape(req.URL.RawQuery, host) {
			return errx.With(api.ErrSecretLeak, ": a masked value %s", splitEscapeReason)
		}
		if out, n := d.restore(req.URL.RawQuery, host, url.QueryEscape); n > 0 {
			req.URL.RawQuery = out
		}
	}
	return d.restoreBody(req, host)
}

func (d *dynamicMasker) hasEntriesFor(host string) bool {
	for _, entry := range d.registry() {
		if containsHost(entry.Sources, host) {
			return true
		}
	}
	return false
}

func (d *dynamicMasker) restoreBody(req *http.Request, host string) error {
	if req.Body == nil || req.Body == http.NoBody {
		return nil
	}
	if contentCoding(req.Header) != "" {
		return nil // cannot read it; the placeholder rides out as it is
	}
	escape, ok := bodyEscaper(req.Header.Get("Content-Type"))
	if !ok {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(req.Body, maxRequestBodyReplaceBytes+1))
	if err != nil {
		return errx.Wrap(api.ErrBodyReplace, err)
	}
	if len(data) > maxRequestBodyReplaceBytes {
		// Too large to hold: send it on as it came, with the placeholders.
		req.Body = io.NopCloser(io.MultiReader(bytes.NewReader(data), req.Body))
		return nil
	}
	if d.splitsEscape(string(data), host) {
		return errx.With(api.ErrSecretLeak, ": a masked value %s", splitEscapeReason)
	}
	out, n := d.restore(string(data), host, escape)
	if n == 0 {
		req.Body = io.NopCloser(bytes.NewReader(data))
		return nil
	}
	req.Body = io.NopCloser(strings.NewReader(out))
	req.ContentLength = int64(len(out))
	req.Header.Set("Content-Length", strconv.Itoa(len(out)))
	req.TransferEncoding = nil
	req.Header.Del("Transfer-Encoding")
	return nil
}

// bodyEscaper returns how a value is encoded into a body of this type: form
// and JSON escaped, plain text as is. Multipart and binary bodies are left alone.
func bodyEscaper(contentType string) (func(string) string, bool) {
	isForm, isJSON := contentTypeKind(contentType)
	switch {
	case isForm:
		return url.QueryEscape, true
	case isJSON:
		return jsonEscapeInner, true
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		mediaType = strings.ToLower(strings.TrimSpace(contentType))
	}
	if strings.HasPrefix(mediaType, "text/") || strings.HasSuffix(mediaType, "+xml") ||
		mediaType == "application/xml" {
		return nil, true
	}
	return nil, false
}

func isEventStream(contentType string) bool {
	mediaType, _, _ := mime.ParseMediaType(contentType)
	return mediaType == "text/event-stream"
}

// binaryMediaType names bodies that are passed on unscanned without being held.
func binaryMediaType(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		mediaType = strings.ToLower(strings.TrimSpace(contentType))
	}
	for _, prefix := range []string{"image/", "audio/", "video/", "font/"} {
		if strings.HasPrefix(mediaType, prefix) {
			return true
		}
	}
	switch mediaType {
	case "application/octet-stream", "application/zip", "application/gzip",
		"application/x-gzip", "application/x-tar", "application/pdf",
		"application/x-7z-compressed", "application/x-bzip2", "application/x-xz",
		"application/zstd", "application/wasm":
		return true
	}
	return false
}

type dynServiceReply struct {
	Data   string `json:"data"`
	Masked int    `json:"masked"`
	Binary bool   `json:"binary"`
	Error  string `json:"error"`
}

// maskResponse holds a response body from a scanned host, has the masker
// replace every secret, and puts the result in place.
func (d *dynamicMasker) maskResponse(resp *http.Response, host string) (*http.Response, error) {
	if d == nil || resp == nil || !d.scans(host) || d.isAPIHost(host) || resp.Body == nil || ResponseHasNoBody(resp) {
		return resp, nil
	}
	if binaryMediaType(resp.Header.Get("Content-Type")) {
		resp.Header.Set(MaskedHeader, "unscanned-binary")
		return resp, nil
	}
	if isEventStream(resp.Header.Get("Content-Type")) {
		// A stream never ends, so it cannot be held whole to be scanned; passing
		// it unscanned would be the one hole. Refuse with the reason instead.
		resp.Body.Close()
		return nil, errx.With(api.ErrBodyReplace, ": secretMasking: %s sent an event stream, which cannot be held to be scanned; it is not passed on", host)
	}
	var src io.Reader = resp.Body
	enc := contentCoding(resp.Header)
	switch enc {
	case "", "identity":
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(resp.Body)
		if err != nil {
			return nil, errx.With(api.ErrBodyReplace, ": secretMasking: unreadable gzip body from %s: %v", host, err)
		}
		src = zr
	default:
		return nil, errx.With(api.ErrBodyReplace, ": secretMasking: %s response from %s cannot be scanned (Content-Encoding %q)", host, host, enc)
	}
	data, err := io.ReadAll(io.LimitReader(src, d.cfg.Limit+1))
	resp.Body.Close()
	if err != nil {
		return nil, errx.With(api.ErrBodyReplace, ": secretMasking: reading the response from %s: %v", host, err)
	}
	if int64(len(data)) > d.cfg.Limit {
		return nil, errx.With(api.ErrBodyReplace, ": secretMasking: response from %s is larger than %d MiB; it is held whole to be scanned, so it is not passed on -- ask for less (a filter, a page)", host, d.cfg.Limit>>20)
	}
	reply, err := d.ask(host, data)
	if err != nil {
		return nil, errx.With(api.ErrBodyReplace, ": secretMasking: the scan of the response from %s failed, withheld: %v", host, err)
	}
	body := data
	switch {
	case reply.Binary:
		resp.Header.Set(MaskedHeader, "unscanned-binary")
	default:
		decoded, err := base64.StdEncoding.DecodeString(reply.Data)
		if err != nil {
			return nil, errx.With(api.ErrBodyReplace, ": secretMasking: unreadable masker reply: %v", err)
		}
		body = decoded
		if reply.Masked > 0 {
			resp.Header.Set(MaskedHeader, strconv.Itoa(reply.Masked))
		}
	}
	resp.Header.Del("Content-Encoding")
	resp.Header.Del("Transfer-Encoding")
	resp.TransferEncoding = nil
	resp.Uncompressed = enc != "" && enc != "identity"
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return resp, nil
}

// ask sends one response body to the masker and returns its answer.
func (d *dynamicMasker) ask(host string, data []byte) (*dynServiceReply, error) {
	return d.askMode("", host, data)
}

// askMode sends one body to the masker; mode "api" is a model request (patch 13).
func (d *dynamicMasker) askMode(mode, host string, data []byte) (*dynServiceReply, error) {
	conn, err := net.DialTimeout("unix", d.cfg.Service, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("masker not reachable: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(dynServiceTimeout))
	fields := map[string]string{"source": host, "data": base64.StdEncoding.EncodeToString(data)}
	if mode != "" {
		fields["mode"] = mode
	}
	request, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(append(request, '\n')); err != nil {
		return nil, fmt.Errorf("writing to the masker: %w", err)
	}
	line, err := bufio.NewReaderSize(conn, 64<<10).ReadBytes('\n')
	if err != nil {
		return nil, fmt.Errorf("reading the masker's answer: %w", err)
	}
	var reply dynServiceReply
	if err := json.Unmarshal(line, &reply); err != nil {
		return nil, fmt.Errorf("unreadable masker answer: %w", err)
	}
	if reply.Error != "" {
		return nil, fmt.Errorf("%s", reply.Error)
	}
	return &reply, nil
}
