package net

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jingkaihe/matchlock/pkg/api"
	"github.com/jingkaihe/matchlock/pkg/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const allowTok = "17-FAKE&tok+en=%/x"

const allowRule = `{"host":"localhost","methods":["GET","HEAD"],"path":"/api\\.php",
 "query":{"path_info":"projects(/[0-9]+(/tasks)?)?","auth_api_token":{"secret":"TOK"},"format?":"json","page?":"[0-9]{1,4}","note?":".*"}}`

// guarded sends one raw request through the interceptor and returns the
// guest's status and reason, what reached the server, and the audit events.
type guarded struct {
	t      *testing.T
	engine *policy.Engine
	port   int
	mu     sync.Mutex
	seen   []*http.Request
	events chan api.Event
	cfg    *api.NetworkConfig
	value  string
}

// rebuild makes the engine anew with another secret value.
func (g *guarded) rebuild() {
	g.cfg.Secrets["TOK"] = api.Secret{Value: g.value, Hosts: []string{"localhost"}}
	g.engine = policy.NewEngine(g.cfg)
}

func newGuarded(t *testing.T, rules ...string) *guarded {
	t.Helper()
	g := &guarded{t: t, events: make(chan api.Event, 1000)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.seen = append(g.seen, r)
		g.mu.Unlock()
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	g.port, _ = strconv.Atoi(u.Port())
	cfg := &api.NetworkConfig{AllowedHosts: []string{"localhost"},
		Secrets: map[string]api.Secret{"TOK": {Value: allowTok, Hosts: []string{"localhost"}}}}
	for _, raw := range rules {
		rule, err := api.ParseAllowRequest(raw)
		require.NoError(t, err)
		cfg.AllowRequests = append(cfg.AllowRequests, rule)
	}
	require.NoError(t, cfg.Validate())
	g.cfg = cfg
	g.engine = policy.NewEngine(cfg)
	return g
}

func (g *guarded) send(raw string) (int, string, *http.Request) {
	g.t.Helper()
	raw = strings.ReplaceAll(raw, "TOK", g.engine.GetPlaceholder("TOK"))
	guest, proxySide := net.Pipe()
	defer guest.Close()
	go NewHTTPInterceptor(g.engine, g.events, nil).HandleHTTP(proxySide, "127.0.0.1", g.port)
	guest.SetDeadline(time.Now().Add(5 * time.Second))
	g.mu.Lock()
	before := len(g.seen)
	g.mu.Unlock()
	go io.WriteString(guest, raw)
	method, _, _ := strings.Cut(raw, " ")
	resp, err := http.ReadResponse(bufio.NewReader(guest), &http.Request{Method: method})
	if err != nil {
		return 0, err.Error(), nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	g.mu.Lock()
	defer g.mu.Unlock()
	var got *http.Request
	if len(g.seen) > before {
		got = g.seen[len(g.seen)-1]
	}
	return resp.StatusCode, resp.Header.Get(blockedHeader) + "\n" + string(body), got
}

func get(target string, headers ...string) string {
	return line("GET", target, headers...)
}

func line(method, target string, headers ...string) string {
	return method + " " + target + " HTTP/1.1\r\nHost: localhost\r\nAccept: */*\r\n" + strings.Join(append(headers, ""), "\r\n") + "\r\n"
}

const allowBase = "/api.php?path_info=projects/12/tasks&auth_api_token=TOK"

func TestAllowRequest_ListedRequestsPass(t *testing.T) {
	g := newGuarded(t, allowRule)
	for _, raw := range []string{
		get(allowBase),
		line("HEAD", allowBase),
		get(allowBase + "&format=json&page=3"),
		get("/api.php?auth_api_token=TOK&path_info=projects%2F12"),
		get("/%61pi.php?p%61th_info=projects&auth_api_token=TOK"),
		get(allowBase+"&note=a+b%26async%3D1", "Authorization: Bearer x", "Content-Length: 0"),
	} {
		status, reason, got := g.send(raw)
		require.Equal(t, 200, status, "%s: %s", raw, reason)
		require.NotNil(t, got)
		assert.Equal(t, allowTok, got.URL.Query().Get("auth_api_token"))
		assert.False(t, got.URL.Query().Has("async"))
	}
}

func TestAllowRequest_EverythingElseIsRefused(t *testing.T) {
	g := newGuarded(t, allowRule)
	refused := map[string]string{
		"unknown parameter":   get(allowBase + "&async=1"),
		"without value":       get(allowBase + "&async"),
		"empty value":         get(allowBase + "&async="),
		"array":               get(allowBase + "&async[]=1"),
		"array encoded":       get(allowBase + "&async%5B%5D=1"),
		"name encoded":        get(allowBase + "&%61sync=1"),
		"name encoded twice":  get(allowBase + "&%2561sync=1"),
		"upper case":          get(allowBase + "&ASYNC=1"),
		"leading plus":        get(allowBase + "&+async=1"),
		"leading %20":         get(allowBase + "&%20async=1"),
		"NUL in name":         get(allowBase + "&async%00=1"),
		"semicolon":           get(allowBase + ";async=1"),
		"semicolon in value":  get("/api.php?auth_api_token=TOK&path_info=projects;async=1"),
		"async first":         get("/api.php?async=1&path_info=projects&auth_api_token=TOK"),
		"parameter twice":     get(allowBase + "&path_info=projects/12/archive"),
		"twice, encoded":      get(allowBase + "&path%5Finfo=projects"),
		"PHP dot alias":       get(allowBase + "&path.info=projects/12/archive"),
		"PHP space alias":     get(allowBase + "&path+info=projects/12/archive"),
		"PHP bracket alias":   get(allowBase + "&path[info=projects/12/archive"),
		"array of a known":    get(allowBase + "&path_info[]=x"),
		"other action":        get("/api.php?path_info=projects/12/archive&auth_api_token=TOK"),
		"action upper case":   get("/api.php?path_info=PROJECTS&auth_api_token=TOK"),
		"action with slashes": get("/api.php?path_info=projects//12&auth_api_token=TOK"),
		"action plus newline": get("/api.php?path_info=projects%0A&auth_api_token=TOK"),
		"nested query":        get("/api.php?path_info=projects/12?async=1&auth_api_token=TOK"),
		"value encoded twice": get(allowBase + "&note=%2526async%253D1"),
		"broken escape":       get(allowBase + "&note=%zz"),
		"invalid UTF-8":       get(allowBase + "&note=%ff"),
		"overlong UTF-8":      get(allowBase + "&note=%c0%a6async%3D1"),
		"empty name":          get(allowBase + "&=1"),
		"empty segment":       get(allowBase + "&&note=x"),
		"hash":                get(allowBase + "#&async=1"),
		"missing parameter":   get("/api.php?auth_api_token=TOK"),
		"missing token":       get("/api.php?path_info=projects"),
		"wrong token":         get("/api.php?path_info=projects&auth_api_token=1-abc"),
		"token plus":          get("/api.php?path_info=projects&auth_api_token=TOKx"),
		"token encoded":       get("/api.php?path_info=projects&auth_api_token=%53ANDBOX_SECRET_x"),
		"no query":            get("/api.php"),
		"other path":          get("/index.php?path_info=projects&auth_api_token=TOK"),
		"path info":           get("/api.php/x?path_info=projects&auth_api_token=TOK"),
		"path upper case":     get("/API.php?path_info=projects&auth_api_token=TOK"),
		"double slash":        get("//api.php?path_info=projects&auth_api_token=TOK"),
		"dot segment":         get("/x/../api.php?path_info=projects&auth_api_token=TOK"),
		"encoded slash":       get("/%2fapi.php?path_info=projects&auth_api_token=TOK"),
		"path encoded twice":  get("/%2561pi.php?path_info=projects&auth_api_token=TOK"),
		"encoded question":    get("/api.php%3Fasync=1?path_info=projects&auth_api_token=TOK"),
		"path parameter":      get("/api.php;async=1?path_info=projects&auth_api_token=TOK"),
		"absolute URL":        get("http://localhost" + allowBase),
		"absolute other host": get("http://localhost/api.php?async=1"),
		"POST":                line("POST", allowBase, "Content-Length: 0"),
		"PROPFIND":            line("PROPFIND", allowBase),
		"lower-case method":   line("get", allowBase),
		"method override":     get(allowBase, "X-HTTP-Method-Override: DELETE"),
		"override underscore": get(allowBase, "X_HTTP_METHOD_OVERRIDE: DELETE"),
		"ajax header":         get(allowBase, "X-Requested-With: XMLHttpRequest"),
		"other URL header":    get(allowBase, "X-Original-URL: /api.php?async=1"),
		"cookie":              get(allowBase, "Cookie: async=1"),
		"cookie lower case":   get(allowBase, "cookie: a=b; async=1"),
		"body":                get(allowBase, "Content-Length: 7", "Content-Type: application/x-www-form-urlencoded") + "async=1",
		"chunked body":        get(allowBase, "Transfer-Encoding: chunked") + "7\r\nasync=1\r\n0\r\n\r\n",
		"upgrade":             get(allowBase, "Connection: Upgrade", "Upgrade: websocket"),
		"connection list":     get(allowBase, "Connection: Authorization"),
	}
	for name, raw := range refused {
		status, reason, got := g.send(raw)
		assert.Equal(t, http.StatusForbidden, status, "%s: %s", name, reason)
		assert.Nil(t, got, "%s reached the server", name)
		assert.NotContains(t, reason, "17-FAKE", name)
		assert.NotContains(t, reason, g.engine.GetPlaceholder("TOK"), name)
	}
	assert.Empty(t, g.seen)
	close(g.events)
	n := 0
	for ev := range g.events {
		n++
		assert.True(t, ev.Network.Blocked)
		for _, text := range []string{ev.Network.URL, ev.Network.BlockReason} {
			assert.NotContains(t, text, "auth_api_token=")
			assert.NotContains(t, text, "17-FAKE")
			assert.NotContains(t, text, g.engine.GetPlaceholder("TOK"))
		}
	}
	assert.Equal(t, len(refused), n)
}

func TestAllowRequest_ExplicitExtras(t *testing.T) {
	g := newGuarded(t, `{"host":"LOCALHOST","methods":["POST"],"path":"/search","headers":["x-api-version"],"cookies":["sid"],"body":true}`)
	ok := line("POST", "/search", "X-Api-Version: 2", "Cookie: sid=1", "Content-Length: 1") + "x"
	status, reason, _ := g.send(ok)
	require.Equal(t, 200, status, reason)
	for _, extra := range []string{"Cookie: sid=1; async=1", "Cookie: sid=1, async=1", "Cookie: sid=1; sid=2", "Cookie: sid"} {
		status, _, _ = g.send(line("POST", "/search", extra))
		assert.Equal(t, 403, status, extra)
	}
}

// Trailers turn into headers on some servers, after the header list was read.
func TestAllowRequest_RefusesTrailers(t *testing.T) {
	g := newGuarded(t, `{"host":"localhost","methods":["POST"],"path":"/x","headers":["trailer"],"body":true}`)
	status, reason, _ := g.send(line("POST", "/x", "Transfer-Encoding: chunked", "Trailer: X-Requested-With") + "1\r\nx\r\n0\r\nX-Requested-With: XMLHttpRequest\r\n\r\n")
	assert.Equal(t, 403, status)
	assert.Contains(t, reason, "trailers")
	status, reason, got := g.send(line("POST", "/x", "Transfer-Encoding: chunked") + "1\r\nx\r\n0\r\nX-Requested-With: XMLHttpRequest\r\n\r\n")
	require.Equal(t, 200, status, reason)
	assert.Empty(t, got.Trailer)
	assert.Empty(t, got.Header.Get("X-Requested-With"))
}

// A secret with "%2F" in it is no double encoding of the guest's.
func TestAllowRequest_SecretThatLooksEncoded(t *testing.T) {
	g := newGuarded(t, `{"host":"localhost","methods":["GET"],"path":"/x","query":{"t":{"secret":"TOK"}}}`)
	g.value = "ab%2Fcd-FAKE"
	g.rebuild()
	status, reason, got := g.send(get("/x?t=TOK"))
	require.Equal(t, 200, status, reason)
	assert.Equal(t, g.value, got.URL.Query().Get("t"))
}

// The value a guest smuggles in through a secret must be judged as sent.
func TestAllowRequest_ChecksWhatGoesOut(t *testing.T) {
	g := newGuarded(t, `{"host":"localhost","methods":["GET"],"path":"/x","query":{"q":"[A-Za-z0-9_]*"}}`)
	status, reason, got := g.send(get("/x?q=TOK"))
	assert.Equal(t, 403, status)
	assert.Nil(t, got)
	assert.Contains(t, reason, "with the real values")
	assert.NotContains(t, reason, "17-FAKE")
	ev := <-g.events
	assert.NotContains(t, ev.Network.URL+ev.Network.BlockReason, "17-FAKE")
	assert.NotContains(t, ev.Network.URL+ev.Network.BlockReason, url.QueryEscape(allowTok))
}

func TestAllowRequest_OtherHostsAndOldConfigsUnchanged(t *testing.T) {
	odd := line("POST", "/a//b;c?async=1&async=2;x", "X-Requested-With: x", "Cookie: async=1", "Content-Length: 1") + "x"
	for _, rules := range [][]string{nil, {`{"host":"other.example","methods":["GET"],"path":"/"}`}} {
		status, reason, got := newGuarded(t, rules...).send(odd)
		require.Equal(t, 200, status, reason)
		assert.Equal(t, "async=1&async=2;x", got.URL.RawQuery)
	}
}

func TestAllowRequest_RefusesAnUnclearRule(t *testing.T) {
	for _, bad := range []string{
		`{}`, `[]`, `{"host":"h","methods":["GET"]}`, `{"host":"h","path":"/","methods":[]}`,
		`{"host":"h","path":"/","methods":["*"]}`, `{"host":"h","path":"/","methods":["get"]}`,
		`{"host":"pm?example","path":"/","methods":["GET"]}`, `{"host":"müller.example","path":"/","methods":["GET"]}`,
		`{"host":"h:443","path":"/","methods":["GET"]}`, `{"host":"h","path":"/)|(x","methods":["GET"]}`,
		`{"host":"h","path":"/","methods":["GET"],"querry":{}}`,
		`{"host":"h","path":"/","methods":["GET"],"query":{"a.b":"x"}}`,
		`{"host":"h","path":"/","methods":["GET"],"query":{"a":"x","a?":"x"}}`,
		`{"host":"h","path":"/","methods":["GET"],"query":{"a":{"secret":""}}}`,
		`{"host":"h","path":"/","methods":["GET"],"query":{"a":{"secret":"X","regex":"y"}}}`,
		`{"host":"h","path":"/","methods":["GET"],"query":{"a":null}}`,
		`{"host":"h","path":"/","methods":["GET"]} {}`,
	} {
		_, err := api.ParseAllowRequest(bad)
		assert.Error(t, err, bad)
	}
	rule, err := api.ParseAllowRequest(allowRule)
	require.NoError(t, err)
	require.Error(t, (&api.NetworkConfig{AllowRequests: []api.AllowRequest{rule}}).Validate(), "unknown secret")
}

func TestAllowRequest_BrokenRuleRefusesEverything(t *testing.T) {
	e := policy.NewEngine(&api.NetworkConfig{AllowRequests: []api.AllowRequest{{Host: "h", Path: "("}}})
	_, err := e.OnRequest(&http.Request{Method: "GET", URL: &url.URL{Path: "/"}, Header: http.Header{}}, "any.example")
	require.ErrorIs(t, err, api.ErrRequestDenied)
}
