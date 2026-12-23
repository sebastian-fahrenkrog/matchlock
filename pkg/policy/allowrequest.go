package policy

import (
	"fmt"
	"net/http"
	"net/textproto"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jingkaihe/matchlock/pkg/api"
)

// allowRule is one compiled AllowRequests entry (patch 17).
type allowRule struct {
	host    string
	methods []string
	path    *regexp.Regexp
	query   map[string]allowParam
	headers map[string]bool
	cookies map[string]bool
	body    bool
}

type allowParam struct {
	value    *regexp.Regexp
	secret   string
	required bool
}

// harmlessHeaders may accompany any allowed request. Whatever is missing here
// may change what a server does: X-Original-Url (another path),
// X-Http-Method-Override, X-Requested-With (ActiveCollab and others take it for
// an async call), Upgrade (a tunnel nobody judges any more), Cookie.
var harmlessHeaders = headerSet(
	"Accept", "Accept-Charset", "Accept-Encoding", "Accept-Language", "Authorization",
	"Cache-Control", "Connection", "Content-Length", "Content-Type", "Dnt", "Host",
	"If-Match", "If-Modified-Since", "If-None-Match", "If-Range", "If-Unmodified-Since",
	"Keep-Alive", "Origin", "Pragma", "Priority", "Proxy-Connection", "Range", "Referer",
	"Sec-Ch-Ua", "Sec-Ch-Ua-Mobile", "Sec-Ch-Ua-Platform", "Sec-Fetch-Dest", "Sec-Fetch-Mode",
	"Sec-Fetch-Site", "Sec-Fetch-User", "Upgrade-Insecure-Requests", "User-Agent",
)

func headerSet(names ...string) map[string]bool {
	set := make(map[string]bool, len(names))
	for _, name := range names {
		set[textproto.CanonicalMIMEHeaderKey(name)] = true
	}
	return set
}

// compileAllowRequests turns the entries into rules. One that does not compile
// guards every host and admits nothing: a broken allowlist must never read as
// none. Validate reports such entries up front.
func compileAllowRequests(entries []api.AllowRequest) []allowRule {
	rules := make([]allowRule, 0, len(entries))
	for _, entry := range entries {
		if entry.Validate() != nil {
			rules = append(rules, allowRule{host: "*"})
			continue
		}
		path, _ := api.WholeRegexp(entry.Path)
		rule := allowRule{
			host: normalHost(entry.Host), methods: entry.Methods, path: path, body: entry.Body,
			query: map[string]allowParam{}, headers: headerSet(entry.Headers...), cookies: map[string]bool{},
		}
		for name, q := range entry.Query {
			value, _ := api.WholeRegexp(q.Regexp)
			bare, optional := strings.CutSuffix(name, "?")
			rule.query[bare] = allowParam{value: value, secret: q.Secret, required: !optional}
		}
		for _, name := range entry.Cookies {
			rule.cookies[name] = true
		}
		rules = append(rules, rule)
	}
	return rules
}

func normalHost(host string) string {
	return strings.TrimRight(strings.ToLower(host), ".")
}

// notAllowedRequest says why no AllowRequests entry admits req, or "" when one
// does or the host has none. secretValue gives what a secret parameter must
// hold: the placeholder in the request the guest sent, the real value in the
// one that goes out. The reason names parameters and headers, never a value.
func (e *Engine) notAllowedRequest(req *http.Request, host string, secretValue func(name string) string) string {
	host = normalHost(host)
	reason, furthest := "", -1
	var parsed *plainRequest
	for i := range e.allowRequests {
		rule := &e.allowRequests[i]
		if !matchGlob(rule.host, host) {
			continue
		}
		if parsed == nil {
			var bad string
			if parsed, bad = parsePlainRequest(req); bad != "" {
				return bad
			}
		}
		why, stage := rule.refusal(parsed, secretValue)
		if why == "" {
			return ""
		}
		// Of several rules the one that got furthest explains best.
		if stage > furthest {
			reason, furthest = why, stage
		}
	}
	return reason
}

// plainRequest is a request in the one reading every server shares.
type plainRequest struct {
	method  string
	path    string
	params  [][2]string
	headers []string
	cookies []string
	body    bool
}

func (r *allowRule) refusal(req *plainRequest, secretValue func(string) string) (string, int) {
	if !slices.Contains(r.methods, req.method) {
		return "method not on the list", 0
	}
	if !r.path.MatchString(req.path) {
		return "path not on the list", 1
	}
	for _, param := range req.params {
		name, value := param[0], param[1]
		want, ok := r.query[name]
		switch {
		case !ok:
			return "query parameter " + printableName(name) + " not on the list", 2
		case want.secret != "":
			if expected := secretValue(want.secret); expected == "" || value != expected {
				return "query parameter " + printableName(name) + " must be the secret's placeholder", 2
			}
		// Only here: an exact secret may well contain "%2F".
		case encodedTwice.MatchString(value):
			return "query parameter " + printableName(name) + " is encoded twice", 2
		case !want.value.MatchString(value):
			return "value of query parameter " + printableName(name) + " not on the list", 2
		}
	}
	for name, want := range r.query {
		if want.required && !slices.ContainsFunc(req.params, func(p [2]string) bool { return p[0] == name }) {
			return "query parameter " + printableName(name) + " is missing", 2
		}
	}
	for _, name := range req.headers {
		if !harmlessHeaders[name] && !r.headers[name] {
			return "header " + printableName(name) + " not on the list", 3
		}
	}
	for _, name := range req.cookies {
		if !r.cookies[name] {
			return "cookie " + printableName(name) + " not on the list", 3
		}
	}
	if req.body && !r.body {
		return "a request body is not allowed", 3
	}
	return "", 4
}

// parsePlainRequest reads the request line as it goes out, and refuses whatever
// two servers could read differently instead of guessing which one is behind
// the host.
func parsePlainRequest(req *http.Request) (*plainRequest, string) {
	if req.URL == nil || req.URL.Opaque != "" {
		return nil, "unusual request target"
	}
	// Trailers become headers on some servers, after the header list was read.
	if len(req.Trailer) > 0 {
		return nil, "request trailers are not allowed"
	}
	wire := req.URL.RequestURI() // what http.Request.Write sends
	if !strings.HasPrefix(wire, "/") || (req.RequestURI != "" && !strings.HasPrefix(req.RequestURI, "/")) {
		return nil, "the request target must be a plain path, not a full URL"
	}
	rawPath, rawQuery, _ := strings.Cut(wire, "?")
	path, bad := plainPath(rawPath)
	if bad != "" {
		return nil, bad
	}
	params, bad := plainQuery(rawQuery)
	if bad != "" {
		return nil, bad
	}
	out := &plainRequest{method: req.Method, path: path, params: params,
		body: req.ContentLength != 0 || len(req.TransferEncoding) > 0}
	for name, values := range req.Header {
		switch textproto.CanonicalMIMEHeaderKey(name) {
		case "Cookie":
			if out.cookies, bad = plainCookies(values); bad != "" {
				return nil, bad
			}
			continue
		case "Connection", "Proxy-Connection":
			for _, token := range strings.Split(strings.Join(values, ","), ",") {
				if t := strings.ToLower(strings.TrimSpace(token)); t != "keep-alive" && t != "close" {
					return nil, "Connection header names more than keep-alive or close"
				}
			}
		}
		out.headers = append(out.headers, textproto.CanonicalMIMEHeaderKey(name))
	}
	slices.Sort(out.headers)
	return out, ""
}

func plainPath(raw string) (string, string) {
	path, err := url.PathUnescape(raw)
	switch {
	case err != nil || !plainText(path):
		return "", "path is not plain text"
	case strings.ContainsAny(path, `%\;?#`) || strings.Contains(strings.ToLower(raw), "%2f"):
		return "", "path holds an encoded or ambiguous character"
	case strings.Contains(path, "//"):
		return "", "path holds an empty segment"
	}
	for _, segment := range strings.Split(path, "/") {
		if segment == "." || segment == ".." {
			return "", "path holds a dot segment"
		}
	}
	return path, ""
}

// plainQuery splits the query at "&" only and decodes each part once.
func plainQuery(raw string) ([][2]string, string) {
	if raw == "" {
		return nil, ""
	}
	if strings.ContainsAny(raw, ";#") {
		return nil, "query holds an unencoded ; or #"
	}
	var params [][2]string
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, "&") {
		rawName, rawValue, _ := strings.Cut(part, "=")
		name, err1 := url.QueryUnescape(rawName)
		value, err2 := url.QueryUnescape(rawValue)
		switch {
		case err1 != nil || err2 != nil || !plainText(name) || !plainText(value):
			return nil, "query is not plain text"
		case name == "":
			return nil, "query holds a parameter without a name"
		case seen[name]:
			return nil, "query parameter " + printableName(name) + " is given twice"
		case strings.Contains(name, "%"):
			return nil, "query parameter " + printableName(name) + " is encoded twice"
		}
		seen[name] = true
		params = append(params, [2]string{name, value})
	}
	return params, ""
}

var encodedTwice = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

func plainCookies(values []string) ([]string, string) {
	var names []string
	for _, part := range strings.Split(strings.Join(values, ";"), ";") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		name, value, ok := strings.Cut(part, "=")
		// A comma separates cookies too for some servers.
		if !ok || strings.Contains(value, ",") || slices.Contains(names, name) {
			return nil, "Cookie header is ambiguous"
		}
		names = append(names, name)
	}
	return names, ""
}

// plainText refuses control characters and invalid UTF-8.
func plainText(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

// printableName quotes a name from the guest for a message, cut short.
func printableName(name string) string {
	if len(name) > 40 || strings.Contains(name, "SANDBOX_SECRET_") {
		return "(unusual name)"
	}
	return fmt.Sprintf("%q", name)
}
