package api

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"strings"

	"github.com/jingkaihe/matchlock/internal/errx"
)

// AllowRequest is one entry of NetworkConfig.AllowRequests (patch 17): a
// request shape that is let through to a host. A host named by any entry takes
// nothing else; every other host is unaffected.
//
// Everything is an allowlist. A query parameter, header or cookie that is not
// named refuses the request, because a server may act on it: ActiveCollab 4
// archives on a plain GET as soon as the query holds async=1.
type AllowRequest struct {
	// Host is a glob, as in AllowedHosts.
	Host string `json:"host"`
	// Methods are upper-case names. There is no wildcard.
	Methods []string `json:"methods"`
	// Path is a regexp that has to match the WHOLE decoded path, case included.
	Path string `json:"path"`
	// Query maps parameter names to what their value must be. A name is
	// required unless it ends in "?".
	Query map[string]QueryRule `json:"query,omitempty"`
	// Headers are names allowed on top of the harmless standard ones.
	Headers []string `json:"headers,omitempty"`
	// Cookies are cookie names that may be sent; none by default.
	Cookies []string `json:"cookies,omitempty"`
	// Body permits a request body, whose content is not judged.
	Body bool `json:"body,omitempty"`
}

// QueryRule says what a query parameter may hold: a value the regexp matches as
// a whole, or exactly the placeholder of a secret. In JSON it is "REGEXP" or
// {"secret": "NAME"}.
type QueryRule struct {
	Regexp string
	Secret string
}

type querySecret struct {
	Secret string `json:"secret"`
}

func (q QueryRule) MarshalJSON() ([]byte, error) {
	if q.Secret != "" {
		return json.Marshal(querySecret{q.Secret})
	}
	return json.Marshal(q.Regexp)
}

func (q *QueryRule) UnmarshalJSON(data []byte) error {
	if data = bytes.TrimSpace(data); len(data) > 0 && data[0] == '"' {
		return json.Unmarshal(data, &q.Regexp)
	}
	var s querySecret
	if err := strictJSON(data, &s); err != nil {
		return err
	}
	if s.Secret == "" {
		return errx.With(ErrInvalidConfig, `: a query rule is "REGEXP" or {"secret": "NAME"}`)
	}
	q.Secret = s.Secret
	return nil
}

// strictJSON decodes one value and refuses unknown fields: a mistyped key must
// not read as a rule without it.
func strictJSON(data []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errx.With(ErrInvalidConfig, ": more than one JSON value")
	}
	return nil
}

// ParseAllowRequest reads one --allow-request argument, a JSON object.
func ParseAllowRequest(entry string) (AllowRequest, error) {
	var rule AllowRequest
	if err := strictJSON([]byte(entry), &rule); err != nil {
		return rule, errx.With(ErrInvalidConfig, ": allow_requests entry %q: %v", entry, err)
	}
	return rule, rule.Validate()
}

var (
	allowHostRE   = regexp.MustCompile(`^[A-Za-z0-9.*_-]+$`)
	allowMethodRE = regexp.MustCompile(`^[A-Z]+$`)
	// No dot, space or lone bracket: PHP rewrites those to "_", so two names
	// that differ here would be one parameter there.
	allowParamRE = regexp.MustCompile(`^[A-Za-z0-9_-]+(\[[A-Za-z0-9_-]*\])*$`)
	allowTokenRE = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

// WholeRegexp compiles expr so that it has to match the entire text.
func WholeRegexp(expr string) (*regexp.Regexp, error) {
	if _, err := regexp.Compile(expr); err != nil {
		return nil, err // before wrapping, where "a)|(b" would become valid
	}
	return regexp.Compile(`\A(?:` + expr + `)\z`)
}

// Validate reports the first thing wrong with the rule.
func (r AllowRequest) Validate() error {
	fail := func(format string, args ...any) error {
		return errx.With(ErrInvalidConfig, ": allow_requests entry for host %q"+format, append([]any{r.Host}, args...)...)
	}
	if !allowHostRE.MatchString(r.Host) {
		return fail(": host must be a name or a glob with *, without port (an umlaut domain in its xn-- form)")
	}
	if len(r.Methods) == 0 {
		return fail(": methods is missing")
	}
	for _, m := range r.Methods {
		if !allowMethodRE.MatchString(m) {
			return fail(": method %q must be an upper-case name", m)
		}
	}
	if r.Path == "" {
		return fail(": path is missing")
	}
	if _, err := WholeRegexp(r.Path); err != nil {
		return fail(": path: %v", err)
	}
	for name, rule := range r.Query {
		bare := strings.TrimSuffix(name, "?")
		if !allowParamRE.MatchString(bare) {
			return fail(": query parameter %q: letters, digits, _ and -, optionally with [..]", name)
		}
		if _, both := r.Query[bare+"?"]; both && name == bare {
			return fail(": query parameter %q is listed as required and as optional", bare)
		}
		if _, err := WholeRegexp(rule.Regexp); err != nil {
			return fail(": query parameter %q: %v", name, err)
		}
	}
	for _, list := range [][]string{r.Headers, r.Cookies} {
		for _, name := range list {
			if !allowTokenRE.MatchString(name) {
				return fail(": header or cookie name %q", name)
			}
		}
	}
	return nil
}

// ValidateAllowRequests checks every entry, and that a secret it names exists.
func ValidateAllowRequests(rules []AllowRequest, secrets map[string]Secret) error {
	for _, rule := range rules {
		if err := rule.Validate(); err != nil {
			return err
		}
		for name, q := range rule.Query {
			if _, ok := secrets[q.Secret]; q.Secret != "" && !ok {
				return errx.With(ErrInvalidConfig, ": allow_requests entry for host %q: query parameter %q names the unknown secret %q", rule.Host, name, q.Secret)
			}
		}
	}
	return nil
}
