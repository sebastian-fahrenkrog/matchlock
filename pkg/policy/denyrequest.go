package policy

import (
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/jingkaihe/matchlock/pkg/api"
)

// denyRequestRule is one compiled DenyRequests entry (patch 10): a request on
// an allowed host that is refused before any secret is put in.
type denyRequestRule struct {
	method string // upper-case, "*" for any, "!GET,HEAD" for all but those
	host   string // glob, as in the allowlist
	path   *regexp.Regexp
	raw    string
}

// compileDenyRequests turns the config's entries into rules. An entry that
// does not parse becomes a rule that refuses every request on every host: a
// broken deny must never read as no deny. Validate reports such entries up
// front, so this is the belt to that suspender.
func compileDenyRequests(entries []string) []denyRequestRule {
	rules := make([]denyRequestRule, 0, len(entries))
	for _, entry := range entries {
		method, host, re, err := api.ParseDenyRequest(entry)
		if err != nil {
			rules = append(rules, denyRequestRule{method: "*", host: "*", path: regexp.MustCompile(".*"), raw: entry + " (unparsable, refusing everything)"})
			continue
		}
		rules = append(rules, denyRequestRule{method: method, host: host, path: re, raw: entry})
	}
	return rules
}

// cleanRequestPath normalises the request path for matching: no query,
// dot segments resolved, lower-cased (GitHub's paths are case-insensitive, so
// /User/Keys must not slip past a rule for /user/keys).
func cleanRequestPath(req *http.Request) string {
	p := ""
	if req.URL != nil {
		p = req.URL.Path
	}
	if p == "" {
		p = "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return strings.ToLower(path.Clean(p))
}

// methodOverrideHeaders make some servers treat a request as another method.
var methodOverrideHeaders = []string{"X-Http-Method-Override", "X-Http-Method", "X-Method-Override"}

func (r denyRequestRule) matchesMethod(req *http.Request) bool {
	allowed, negated := strings.CutPrefix(r.method, "!")
	if !negated {
		return r.method == "*" || r.method == strings.ToUpper(req.Method)
	}
	names := strings.Split(allowed, ",")
	if !slices.Contains(names, strings.ToUpper(req.Method)) {
		return true
	}
	for _, header := range methodOverrideHeaders {
		for _, value := range req.Header.Values(header) {
			if !slices.Contains(names, strings.ToUpper(strings.TrimSpace(value))) {
				return true
			}
		}
	}
	return false
}

func (r denyRequestRule) matches(req *http.Request, host, cleanPath string) bool {
	if !r.matchesMethod(req) {
		return false
	}
	if !matchGlob(r.host, host) {
		return false
	}
	return r.path.MatchString(cleanPath)
}

// deniedRequest returns the first rule that refuses req to host, or nil.
func (e *Engine) deniedRequest(req *http.Request, host string) *denyRequestRule {
	if len(e.denyRequests) == 0 {
		return nil
	}
	cleanPath := cleanRequestPath(req)
	for i := range e.denyRequests {
		if e.denyRequests[i].matches(req, host, cleanPath) {
			return &e.denyRequests[i]
		}
	}
	return nil
}
