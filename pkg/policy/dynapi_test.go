package policy

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jingkaihe/matchlock/pkg/api"
)

// fakeAPIMasker replaces "Erika Mustermann" with SB_PERSON_1 and records each
// request's mode; "FAIL" in a body makes the scan fail.
func fakeAPIMasker(t *testing.T) (string, *[]string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "da")
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "m.sock")
	ln, err := net.Listen("unix", sock)
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })
	var modes []string
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				line, err := bufio.NewReader(c).ReadBytes('\n')
				if err != nil {
					return
				}
				var req struct{ Mode, Source, Data string }
				_ = json.Unmarshal(line, &req)
				modes = append(modes, req.Mode)
				data, _ := base64.StdEncoding.DecodeString(req.Data)
				reply := map[string]any{}
				if bytes.Contains(data, []byte("FAIL")) {
					reply["error"] = "scan failed"
				} else {
					out := strings.ReplaceAll(string(data), "Erika Mustermann", "SB_PERSON_1")
					reply["data"] = base64.StdEncoding.EncodeToString([]byte(out))
				}
				out, _ := json.Marshal(reply)
				_, _ = c.Write(append(out, '\n'))
			}(conn)
		}
	}()
	return sock, &modes
}

func apiEngine(t *testing.T, sock string) *Engine {
	t.Helper()
	reg := filepath.Join(t.TempDir(), "registry.json")
	writeRegistry(t, reg,
		dynEntry{Placeholder: "SB_PERSON_1", Value: "Erika Mustermann", Sources: []string{api.DynamicMaskGuestSource}},
		dynEntry{Placeholder: "SB_PERSON_12", Value: `Hans "Q" Huber`, Sources: []string{api.DynamicMaskGuestSource, "kunde.example"}},
		dynEntry{Placeholder: "SB_SECRET_1", Value: "Hunter2xyz", Sources: []string{"kunde.example"}})
	cfg := &api.NetworkConfig{DynamicMasking: &api.DynamicMasking{
		Registry: reg, Service: sock, APIHosts: []string{"api.anthropic.com"}}}
	require.NoError(t, cfg.Validate())
	return NewEngine(cfg)
}

func apiRequest(t *testing.T, path, body string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "https://api.anthropic.com"+path, strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	return req
}

func TestAPIMaskingValidateAcceptsAPIHostsAlone(t *testing.T) {
	cfg := &api.DynamicMasking{Registry: "r", Service: "s", APIHosts: []string{"api.anthropic.com"}}
	require.NoError(t, cfg.Validate())
}

func TestAPIRequestIsMaskedBeforeItLeaves(t *testing.T) {
	sock, modes := fakeAPIMasker(t)
	e := apiEngine(t, sock)
	req := apiRequest(t, "/v1/messages?beta=true", `{"messages":[{"role":"user","content":"Erika Mustermann"}]}`)
	out, err := e.OnRequest(req, "api.anthropic.com")
	require.NoError(t, err)
	body, _ := io.ReadAll(out.Body)
	assert.Equal(t, `{"messages":[{"role":"user","content":"SB_PERSON_1"}]}`, string(body))
	assert.Equal(t, int64(len(body)), out.ContentLength)
	assert.Equal(t, []string{"api"}, *modes)
	assert.Equal(t, "identity", out.Header.Get("Accept-Encoding"))
}

func TestAPIOnlyMessagesRequestsAreMasked(t *testing.T) {
	sock, modes := fakeAPIMasker(t)
	e := apiEngine(t, sock)
	for _, path := range []string{"/v1/models", "/api/oauth/profile"} {
		req := apiRequest(t, path, `Erika Mustermann`)
		out, err := e.OnRequest(req, "api.anthropic.com")
		require.NoError(t, err)
		body, _ := io.ReadAll(out.Body)
		assert.Equal(t, "Erika Mustermann", string(body), path)
	}
	for _, path := range []string{"/v1/messages/count_tokens", "/anthropic/v1/messages"} {
		req := apiRequest(t, path, `Erika Mustermann`)
		out, err := e.OnRequest(req, "api.anthropic.com")
		require.NoError(t, err)
		body, _ := io.ReadAll(out.Body)
		assert.Equal(t, "SB_PERSON_1", string(body), path)
	}
	assert.Len(t, *modes, 2)
}

func TestAPIRequestFailsClosed(t *testing.T) {
	sock, _ := fakeAPIMasker(t)
	e := apiEngine(t, sock)
	_, err := e.OnRequest(apiRequest(t, "/v1/messages", `FAIL`), "api.anthropic.com")
	require.ErrorIs(t, err, api.ErrBodyReplace)

	req := apiRequest(t, "/v1/messages", `x`)
	req.Header.Set("Content-Encoding", "gzip")
	_, err = e.OnRequest(req, "api.anthropic.com")
	require.ErrorIs(t, err, api.ErrBodyReplace)

	e2 := apiEngine(t, filepath.Join(t.TempDir(), "gone.sock"))
	_, err = e2.OnRequest(apiRequest(t, "/v1/messages", `x`), "api.anthropic.com")
	require.ErrorIs(t, err, api.ErrBodyReplace)
}

func sseEvent(t *testing.T, index int, kind, text string) string {
	field := "text"
	if kind == "input_json_delta" {
		field = "partial_json"
	}
	data, err := json.Marshal(map[string]any{"type": "content_block_delta", "index": index,
		"delta": map[string]any{"type": kind, field: text}})
	require.NoError(t, err)
	return "event: content_block_delta\ndata: " + string(data) + "\n\n"
}

// collect reads a restored stream and joins each block's text back together.
func collect(t *testing.T, r io.Reader) (map[int]string, string) {
	raw, err := io.ReadAll(r)
	require.NoError(t, err)
	texts := map[int]string{}
	for _, ev := range strings.Split(string(raw), "\n\n") {
		for _, line := range strings.Split(ev, "\n") {
			if !strings.HasPrefix(line, "data: ") {
				continue
			}
			var m struct {
				Type  string
				Index int
				Delta map[string]string
			}
			require.NoError(t, json.Unmarshal([]byte(line[6:]), &m), line)
			if m.Type == "content_block_delta" {
				texts[m.Index] += m.Delta["text"] + m.Delta["partial_json"] + m.Delta["thinking"]
			}
		}
	}
	return texts, string(raw)
}

func streamResponse(body string) *http.Response {
	resp := response([]byte(body), "text/event-stream", "")
	return resp
}

func TestAPIStreamRestoresTheGuestsValuesEvenWhenSplit(t *testing.T) {
	sock, _ := fakeAPIMasker(t)
	e := apiEngine(t, sock)
	stream := "event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
		sseEvent(t, 0, "thinking_delta", "about SB_PERSON_1") +
		sseEvent(t, 1, "text_delta", "Hallo SB_PER") +
		sseEvent(t, 1, "text_delta", "SON_1") +
		sseEvent(t, 1, "text_delta", "2 und SB_PERSON_1, SB_SECRET_1, SB_PERSON_9") +
		"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n" +
		sseEvent(t, 2, "input_json_delta", `{"name": "SB_PERSON_1`) +
		sseEvent(t, 2, "input_json_delta", `2"}`) +
		"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":2}\n\n" +
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	req := apiRequest(t, "/v1/messages", "{}")
	resp, err := e.OnResponse(streamResponse(stream), req, "api.anthropic.com")
	require.NoError(t, err)
	// One byte at a time: the restorer must not depend on how reads are cut.
	texts, raw := collect(t, iotest.OneByteReader(resp.Body))
	assert.Equal(t, "about SB_PERSON_1", texts[0], "thinking is signed and left alone")
	assert.Equal(t, `Hallo Hans "Q" Huber und Erika Mustermann, SB_SECRET_1, SB_PERSON_9`, texts[1])
	assert.Equal(t, `{"name": "Hans \"Q\" Huber"}`, texts[2], "JSON-escaped inside tool input")
	var input map[string]string
	require.NoError(t, json.Unmarshal([]byte(texts[2]), &input))
	assert.Contains(t, raw, "message_stop")
	assert.NotContains(t, raw, "Hunter2xyz")
}

func TestAPIStreamTailIsFlushedAtTheEnd(t *testing.T) {
	sock, _ := fakeAPIMasker(t)
	e := apiEngine(t, sock)
	stream := sseEvent(t, 0, "text_delta", "Ende S") +
		"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n"
	resp, err := e.OnResponse(streamResponse(stream), apiRequest(t, "/v1/messages", "{}"), "api.anthropic.com")
	require.NoError(t, err)
	texts, raw := collect(t, resp.Body)
	assert.Equal(t, "Ende S", texts[0])
	assert.Less(t, strings.Index(raw, `"Ende "`), strings.Index(raw, `"S"`), "held tail goes before the stop")
	assert.Less(t, strings.Index(raw, `"S"`), strings.Index(raw, "content_block_stop"))
}

func TestAPIJSONAnswerRestoresTextAndToolInputOnly(t *testing.T) {
	sock, _ := fakeAPIMasker(t)
	e := apiEngine(t, sock)
	body := `{"content":[{"type":"thinking","thinking":"SB_PERSON_1","signature":"x"},` +
		`{"type":"text","text":"Hi SB_PERSON_1"},{"type":"tool_use","input":{"cmd":["echo","SB_PERSON_12"]}}]}`
	resp, err := e.OnResponse(response([]byte(body), "application/json", ""), apiRequest(t, "/v1/messages", "{}"), "api.anthropic.com")
	require.NoError(t, err)
	out, _ := io.ReadAll(resp.Body)
	var msg struct {
		Content []map[string]any
	}
	require.NoError(t, json.Unmarshal(out, &msg))
	assert.Equal(t, "SB_PERSON_1", msg.Content[0]["thinking"])
	assert.Equal(t, "Hi Erika Mustermann", msg.Content[1]["text"])
	assert.Equal(t, []any{"echo", `Hans "Q" Huber`}, msg.Content[2]["input"].(map[string]any)["cmd"])
	assert.Equal(t, int64(len(out)), resp.ContentLength)
}

func TestAPIAnswersOfOtherHostsAndPathsAreUntouched(t *testing.T) {
	sock, _ := fakeAPIMasker(t)
	e := apiEngine(t, sock)
	body := sseEvent(t, 0, "text_delta", "SB_PERSON_1")
	resp, err := e.OnResponse(streamResponse(body), apiRequest(t, "/v1/models", "{}"), "api.anthropic.com")
	require.NoError(t, err)
	out, _ := io.ReadAll(resp.Body)
	assert.Equal(t, body, string(out))

	req := &http.Request{Method: http.MethodPost, URL: &url.URL{Path: "/v1/messages"}}
	resp, err = e.OnResponse(streamResponse(body), req, "other.example")
	require.NoError(t, err)
	out, _ = io.ReadAll(resp.Body)
	assert.Equal(t, body, string(out))
}

func TestHoldFrom(t *testing.T) {
	for text, want := range map[string]int{
		"abc": 3, "abc S": 4, "abc SB_": 4, "abc SB_PERSON_1": 4, "SB_PERSON_1 x": 13,
		"abc SB_person": 13, "SB_PERSON_1 SB_P": 12, "": 0,
	} {
		assert.Equal(t, want, holdFrom(text), text)
	}
}
