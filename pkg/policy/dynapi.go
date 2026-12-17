package policy

// Patch 13: model requests masked (sandburg's apiMasking).
//
// Patch 12 keeps what a customer host answers away from the guest. This file
// keeps what the guest holds away from the model: the body of a Messages API
// request (POST .../v1/messages, also count_tokens) to a configured model
// endpoint is held, sent to the bastion's masker ({"mode": "api"}), and sent
// on as it comes back -- every secret and piece of personal data replaced by
// its registry placeholder. A failed scan refuses the request: nothing
// unscanned reaches the model.
//
// The model then answers in placeholders. Those of values the guest itself
// sent (registry source api.DynamicMaskGuestSource) are put back in the answer
// before the guest sees it, so a tool call writes the real value, not
// SB_PERSON_3. A placeholder of a value found on a host stays a placeholder:
// the guest never held that value. Streamed answers (text/event-stream) are
// rewritten event by event; a placeholder split across two deltas is held back
// until it is whole. Thinking blocks are left alone in both directions: they
// are signed, and the model wrote them in placeholders anyway.
//
// Restoring is the only thing done to an answer, so an answer that cannot be
// read (another Content-Encoding) passes unchanged -- with placeholders, which
// is safe, only less convenient.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/jingkaihe/matchlock/internal/errx"
	"github.com/jingkaihe/matchlock/pkg/api"
)

// apiPathRE is the Messages API, also behind a gateway prefix (/anthropic/v1/messages).
var apiPathRE = regexp.MustCompile(`(^|/)v1/messages(/count_tokens)?/?$`)

// placeholderTailRE is the end of a text that may still grow into a placeholder:
// "S", "SB", "SB_PER", "SB_PERSON_", "SB_PERSON_1" (more digits may follow).
var placeholderTailRE = regexp.MustCompile(`S(B(_([A-Z]+(_[0-9]*)?)?)?)?$`)

// maxPlaceholderLen bounds how far back a partial placeholder is looked for.
const maxPlaceholderLen = 48

func (d *dynamicMasker) isAPIHost(host string) bool {
	if d == nil {
		return false
	}
	host = strings.ToLower(host)
	for _, pattern := range d.cfg.APIHosts {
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

func isAPIRequest(req *http.Request) bool {
	return req != nil && req.Method == http.MethodPost && req.URL != nil && apiPathRE.MatchString(req.URL.Path)
}

// maskAPIRequest has the masker replace every finding in a model request body.
func (d *dynamicMasker) maskAPIRequest(req *http.Request, host string) error {
	if !d.isAPIHost(host) || !isAPIRequest(req) || req.Body == nil || req.Body == http.NoBody {
		return nil
	}
	if enc := strings.ToLower(strings.TrimSpace(req.Header.Get("Content-Encoding"))); enc != "" && enc != "identity" {
		return errx.With(api.ErrBodyReplace, ": apiMasking: a %s-encoded request to %s cannot be masked; it is not sent", enc, host)
	}
	data, err := io.ReadAll(io.LimitReader(req.Body, api.DynamicMaskAPILimit+1))
	req.Body.Close()
	if err != nil {
		return errx.With(api.ErrBodyReplace, ": apiMasking: reading the request to %s: %v", host, err)
	}
	if len(data) > api.DynamicMaskAPILimit {
		return errx.With(api.ErrBodyReplace, ": apiMasking: request to %s is larger than %d MiB; it is not sent", host, api.DynamicMaskAPILimit>>20)
	}
	reply, err := d.askMode("api", host, data)
	if err != nil {
		return errx.With(api.ErrBodyReplace, ": apiMasking: the scan of the request to %s failed, not sent: %v", host, err)
	}
	body, err := base64.StdEncoding.DecodeString(reply.Data)
	if err != nil {
		return errx.With(api.ErrBodyReplace, ": apiMasking: unreadable masker reply: %v", err)
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	req.Header.Set("Content-Length", strconv.Itoa(len(body)))
	req.TransferEncoding = nil
	req.Header.Del("Transfer-Encoding")
	return nil
}

// guestEntries are placeholder -> value for what the guest sent itself.
func (d *dynamicMasker) guestEntries() map[string]string {
	out := map[string]string{}
	for ph, entry := range d.registry() {
		if containsHost(entry.Sources, api.DynamicMaskGuestSource) {
			out[ph] = entry.Value
		}
	}
	return out
}

func restoreWith(text string, entries map[string]string, escape func(string) string) string {
	if !strings.Contains(text, "SB_") {
		return text
	}
	return dynPlaceholderRE.ReplaceAllStringFunc(text, func(ph string) string {
		value, ok := entries[ph]
		if !ok {
			return ph
		}
		if escape != nil {
			return escape(value)
		}
		return value
	})
}

// restoreAPIResponse puts the guest's own values back into the model's answer.
func (d *dynamicMasker) restoreAPIResponse(resp *http.Response, req *http.Request, host string) (*http.Response, error) {
	if resp == nil || !d.isAPIHost(host) || !isAPIRequest(req) || resp.Body == nil || ResponseHasNoBody(resp) {
		return resp, nil
	}
	if enc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding"))); enc != "" && enc != "identity" {
		return resp, nil
	}
	entries := d.guestEntries()
	if len(entries) == 0 {
		return resp, nil
	}
	if isEventStream(resp.Header.Get("Content-Type")) {
		resp.Body = &sseRestorer{src: resp.Body, entries: entries, tails: map[int]*deltaTail{}}
		resp.ContentLength = -1
		resp.Header.Del("Content-Length")
		return resp, nil
	}
	if _, isJSON := contentTypeKind(resp.Header.Get("Content-Type")); !isJSON {
		return resp, nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, api.DynamicMaskAPILimit+1))
	resp.Body.Close()
	if err != nil {
		return nil, errx.With(api.ErrBodyReplace, ": apiMasking: reading the answer from %s: %v", host, err)
	}
	body := restoreMessageJSON(data, entries)
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return resp, nil
}

// restoreMessageJSON restores text and tool_use input of a non-streamed message;
// anything it cannot read is returned as it came.
func restoreMessageJSON(data []byte, entries map[string]string) []byte {
	if !bytes.Contains(data, []byte("SB_")) {
		return data
	}
	var msg map[string]any
	if err := json.Unmarshal(data, &msg); err != nil {
		return data
	}
	blocks, _ := msg["content"].([]any)
	for _, raw := range blocks {
		block, _ := raw.(map[string]any)
		switch block["type"] {
		case "text":
			if text, ok := block["text"].(string); ok {
				block["text"] = restoreWith(text, entries, nil)
			}
		case "tool_use":
			block["input"] = restoreStrings(block["input"], entries)
		}
	}
	out, err := marshalNoEscape(msg)
	if err != nil {
		return data
	}
	return out
}

func restoreStrings(v any, entries map[string]string) any {
	switch t := v.(type) {
	case string:
		return restoreWith(t, entries, nil)
	case []any:
		for i := range t {
			t[i] = restoreStrings(t[i], entries)
		}
	case map[string]any:
		for k := range t {
			t[k] = restoreStrings(t[k], entries)
		}
	}
	return v
}

func marshalNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// deltaTail is the end of a content block's text held back because it may be
// the start of a placeholder that the next delta completes.
type deltaTail struct {
	kind string // "text_delta" or "input_json_delta"
	text string
}

// deltaField is where a delta of this kind carries its text.
func deltaField(kind string) string {
	if kind == "input_json_delta" {
		return "partial_json"
	}
	return "text"
}

// sseRestorer rewrites a Messages API event stream as it passes.
type sseRestorer struct {
	src     io.ReadCloser
	entries map[string]string
	tails   map[int]*deltaTail
	in      []byte
	out     bytes.Buffer
	eof     bool
}

func (s *sseRestorer) Close() error { return s.src.Close() }

func (s *sseRestorer) Read(p []byte) (int, error) {
	buf := make([]byte, 32<<10)
	for s.out.Len() == 0 {
		if s.eof {
			return 0, io.EOF
		}
		n, err := s.src.Read(buf)
		s.in = append(s.in, buf[:n]...)
		s.drain(false)
		if err == io.EOF {
			s.eof = true
			s.drain(true)
		} else if err != nil {
			if s.out.Len() > 0 {
				break
			}
			return 0, err
		}
	}
	return s.out.Read(p)
}

// drain handles every complete event in s.in; at the end also the rest.
func (s *sseRestorer) drain(final bool) {
	for {
		end, sep := eventBoundary(s.in)
		if end < 0 {
			break
		}
		s.event(s.in[:end], s.in[end:end+sep])
		s.in = s.in[end+sep:]
	}
	if final && len(s.in) > 0 {
		s.event(s.in, nil)
		s.in = nil
	}
}

func eventBoundary(b []byte) (int, int) {
	lf := bytes.Index(b, []byte("\n\n"))
	crlf := bytes.Index(b, []byte("\r\n\r\n"))
	switch {
	case crlf >= 0 && (lf < 0 || crlf < lf):
		return crlf, 4
	case lf >= 0:
		return lf, 2
	}
	return -1, 0
}

// event writes one event, rewritten where it carries a text or JSON delta.
func (s *sseRestorer) event(raw, sep []byte) {
	if sep == nil {
		sep = []byte("\n\n")
	}
	lines := strings.Split(string(raw), "\n")
	dataAt := -1
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimRight(line, "\r"), "data:") {
			if dataAt >= 0 { // several data lines: leave the event alone
				dataAt = -1
				break
			}
			dataAt = i
		}
	}
	if dataAt < 0 {
		s.out.Write(raw)
		s.out.Write(sep)
		return
	}
	payload := strings.TrimSpace(strings.TrimPrefix(strings.TrimRight(lines[dataAt], "\r"), "data:"))
	var ev map[string]any
	if json.Unmarshal([]byte(payload), &ev) != nil {
		s.out.Write(raw)
		s.out.Write(sep)
		return
	}
	index := -1
	if f, ok := ev["index"].(float64); ok {
		index = int(f)
	}
	switch ev["type"] {
	case "content_block_delta":
		delta, _ := ev["delta"].(map[string]any)
		kind, _ := delta["type"].(string)
		if kind != "text_delta" && kind != "input_json_delta" {
			break
		}
		text, _ := delta[deltaField(kind)].(string)
		emit := s.take(index, kind, text)
		if emit == "" {
			return // all of it held back; the next delta or the block's end sends it
		}
		delta[deltaField(kind)] = emit
		if out, err := marshalNoEscape(ev); err == nil {
			lines[dataAt] = "data: " + string(out)
			s.out.WriteString(strings.Join(lines, "\n"))
			s.out.Write(sep)
			return
		}
	case "content_block_stop":
		if tail := s.tails[index]; tail != nil && tail.text != "" {
			s.writeDelta(index, tail.kind, s.restore(tail.kind, tail.text), sep)
		}
		delete(s.tails, index)
	}
	s.out.Write(raw)
	s.out.Write(sep)
}

// take adds a delta to its block's held tail and returns what can go out now.
func (s *sseRestorer) take(index int, kind, text string) string {
	tail := s.tails[index]
	if tail == nil {
		tail = &deltaTail{kind: kind}
		s.tails[index] = tail
	}
	combined := tail.text + text
	hold := holdFrom(combined)
	tail.text = combined[hold:]
	return s.restore(kind, combined[:hold])
}

func (s *sseRestorer) restore(kind, text string) string {
	var escape func(string) string
	if kind == "input_json_delta" {
		escape = jsonEscapeInner
	}
	return restoreWith(text, s.entries, escape)
}

func (s *sseRestorer) writeDelta(index int, kind, text string, sep []byte) {
	ev := map[string]any{"type": "content_block_delta", "index": index,
		"delta": map[string]any{"type": kind, deltaField(kind): text}}
	out, err := marshalNoEscape(ev)
	if err != nil {
		return
	}
	s.out.WriteString("event: content_block_delta\ndata: ")
	s.out.Write(out)
	s.out.Write(sep)
}

// holdFrom is where a possible unfinished placeholder starts at the end of
// text (len(text) when there is none).
func holdFrom(text string) int {
	start := len(text) - maxPlaceholderLen
	if start < 0 {
		start = 0
	}
	for i := start; i < len(text); i++ {
		if text[i] == 'S' && placeholderTailRE.MatchString(text[i:]) &&
			placeholderTailRE.FindStringIndex(text[i:])[0] == 0 {
			return i
		}
	}
	return len(text)
}
