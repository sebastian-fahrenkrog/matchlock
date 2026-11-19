# Network Interception

Network interception is the host-side HTTP(S) control plane for Matchlock.
It powers:

- outbound host allow-list enforcement
- secret placeholder replacement (real secret never enters the VM)
- request/response hook rules (block or mutate)
- runtime allow-list updates for running sandboxes

## When It Is Enabled

Interception is enabled when policy requires it, or when forced:

- allow-list is configured (`--allow-host`, `.AllowHost(...)`)
- secrets are configured (`--secret`, `.AddSecret(...)`)
- hook rules are configured (`.WithNetworkInterception(&cfg)`)
- interception is forced (`--network-intercept`, `.WithNetworkInterception()` with no args)

Notes:

- `--network-intercept` forces interception even with an empty allow-list.
- `--no-network` cannot be combined with allow-list, secrets, or interception.
- Hook rules are currently configured through the Go SDK (or wire API), not via dedicated CLI rule flags.
- In the Go SDK, use `sdk.New(...).WithNetworkInterception(...)` plus context-aware client methods (`Launch`, `AllowListAdd`, `AllowListDelete`).

## Runtime Allow-List Mutation

Use this when you want to start a VM and evolve egress policy while it runs.

CLI example:

```bash
# Start a long-lived VM with interception enabled.
matchlock run --image alpine:latest --rm=false --network-intercept

# Add or remove hosts at runtime (comma-separated values accepted).
matchlock allow-list add <vm-id> api.openai.com,api.anthropic.com
matchlock allow-list delete <vm-id> api.openai.com
```

Go SDK example:

```go
client, _ := sdk.NewClient(sdk.DefaultConfig())
defer client.Close(0)
defer client.Remove()

vm := sdk.New("alpine:latest").WithNetworkInterception()
_, _ = client.Launch(vm)

ctx := context.Background()
added, _ := client.AllowListAdd(ctx, "api.openai.com", "api.anthropic.com")
removed, _ := client.AllowListDelete(ctx, "api.openai.com")

_ = added
_ = removed
```

Behavior:

- add/delete input is normalized (comma-splitting, trim, de-dup)
- empty allow-list means "allow all hosts"
- for CLI usage, a running VM with an available exec relay socket is required (`--rm=false` is the practical mode)

## Rule Model

Rules live under `network.interception.rules` (wire API) or `sdk.NetworkInterceptionConfig` (Go SDK).

Each rule has:

- `phase`: `before` or `after`
- `action`: `allow`, `block`, or `mutate`
- optional matchers: `hosts`, `methods`, `path`

Matcher semantics:

- `hosts`: glob patterns (`*.example.com`), empty means all hosts
- `methods`: HTTP methods, empty means all methods
- `path`: URL path glob, empty means all paths

Defaults:

- omitted `phase` defaults to `before`
- omitted `action` defaults to `allow`

If mutation fields are present and `action` is `allow`, the rule is treated as mutate.

## SDK Callback Hooks

SDK rules can attach a local callback for dynamic mutation.

- Static filters (`phase`, `hosts`, `methods`, `path`) are evaluated first.
- Only matching traffic invokes the callback.
- Callback hooks are SDK-local and run in the SDK process (not inside the VM).
- For callback rules, keep `action` empty or `allow`; return the effective action from the callback.
- `timeout_ms` bounds callback execution time.
- Callback can return dynamic action/mutations:
  - request edits (`Request.Headers`, `Request.Query`, `Request.Path`)
  - response edits (`Response.Headers`, `Response.BodyReplacements`)
  - full response body replacement (`Response.SetBody`)
- For callback object fields, `Headers`/`Query` are full replacements when set (non-nil).

## Traffic Scope

- Hook rules apply to HTTP and HTTPS traffic handled by Matchlock interception.
- HTTPS hooks run on decrypted traffic inside the host MITM path.
- Non-HTTP protocols are not mutated by hook rules.

## Before-Phase Request Controls

For `phase=before`, you can mutate the outbound request with:

- `set_headers`
- `delete_headers`
- `set_query`
- `delete_query`
- `rewrite_path`

You can also block outright with `action=block`.

## After-Phase Response Controls

For `phase=after`, you can mutate the inbound response with:

- `set_response_headers`
- `delete_response_headers`
- `body_replacements` (literal find/replace)

You can also block at response time with `action=block`.

### SSE Behavior

For `text/event-stream` responses, `body_replacements` are applied only to each `data:` line payload, preserving SSE framing.

For non-SSE responses, replacements are applied to the full response body.

## Secret Replacement Scope

Secret placeholders are replaced in:

- request headers (including HTTP Basic auth)
- URL/query string
- the request body, only for secrets that explicitly opt in (see below)

### Why the body is off by default

A request body is handed to the remote server's application layer, which may log
it or echo it back in a response. Replacing a placeholder with the real secret in
every body would therefore risk the real value coming straight back into the VM
in a response — the one thing the sandbox exists to prevent. So the body is left
untouched unless a secret opts in, and opting in also turns on **response masking**
(below) so a reflected value is caught on the way back.

### Body replacement (opt-in, for login forms)

A secret opts into body substitution with one or more targets, each written as
`METHOD PATH-REGEX` — the same notation as `deny_requests` without the host (the
host is already fixed by the secret's `hosts`):

- `METHOD` is upper-case, or `*` for any method.
- `PATH-REGEX` is matched against the **cleaned, lower-cased** request path with
  the query stripped — exactly like `deny_requests`. `path.Clean` removes a
  trailing slash, so a login at `POST /auth/` is matched by the regex `/auth`
  (write `/auth/?` if you want to pin the optional slash, or `^/auth/?$` to anchor).

Substitution happens only when host **and** method **and** path all match, and
only for `application/x-www-form-urlencoded` and `application/json` bodies:

- **Form:** the placeholder (a form field value) is replaced with the real value,
  URL-encoded (`&`, `=`, `+`, `%`, spaces, umlauts handled).
- **JSON:** the placeholder is replaced with the real value, escaped as a JSON
  string (quotes, backslashes, control characters).
- `Content-Length` is recomputed; a `chunked` request body is converted to a
  definite length.
- Other content types (multipart, binary) are **not** substituted.
- A compressed (`Content-Encoding`) request body, or a form/JSON body past the
  10 MiB buffer cap, is refused (`ErrBodyReplace`) rather than sent unvetted.

Opting in also **tightens the leak check**: if an opted-in secret's placeholder
appears in a form/JSON body of a request that no target admits (wrong host,
method or path), the request is refused with `ErrSecretLeak`, just as a header
leak is. Secrets **without** the option are unchanged: their placeholder in a
body still passes through to an allowed host as before (the tightening is scoped
to opted-in secrets so existing behaviour does not break).

Configure it with:

- CLI: `--secret-body-target 'NAME=METHOD PATH-REGEX'` (repeatable), e.g.
  `--secret GUESTOO_PW=s3cr3t@app.guestoo.de --secret-body-target 'GUESTOO_PW=POST /auth'`
- `--secret-file` / config JSON: a `"replace_in_body": ["POST /auth"]` array on the secret.
- Go SDK: `AddSecretWithBodyReplacement("GUESTOO_PW", value, []string{"POST /auth"}, "app.guestoo.de")`.

### Response masking

For every response from a host that has a body-replacement secret (not just the
login response), the real value is replaced with the placeholder before the
response reaches the VM, in response headers and body, in raw, URL-encoded and
JSON-escaped forms. To make masking reliable the proxy, on requests to these
hosts, forces `Accept-Encoding: identity` and strips `Sec-WebSocket-Extensions`
(so WebSocket frames stay uncompressed). Handling by response shape:

- **Buffered, identity/gzip:** fully masked (gzip is decoded first, then the
  `Content-Encoding` is dropped).
- **Streamed / SSE / chunked / unknown-length:** masked on the fly by a reader
  that holds back a short boundary window, so a value spanning a chunk boundary
  is still caught; the stream keeps flowing.
- **Any other content coding** (e.g. brotli) that survives the forced identity
  is refused (`ErrResponseMask`) rather than passed through unmasked — the safe
  side.
- **WebSocket:** the server→guest direction is masked with the same streaming
  reader (frames are uncompressed because the extension was stripped). Limit:
  masking is byte-level, so a reflected value inside a binary/opaque frame
  payload that is not contiguous cleartext is not guaranteed to be masked. The
  guest never holds the real value, so a leak still requires the server to
  reflect the credential in a frame.

Audit records keep the placeholder, never the real value: the request body is
recorded before substitution, and `Redact` replaces any real value with its
placeholder before anything is written.

## Go SDK Example With Hooks

```go
sandbox := sdk.New("alpine:latest").
	AllowHost("httpbin.org").
	WithNetworkInterception(&sdk.NetworkInterceptionConfig{
		Rules: []sdk.NetworkHookRule{
			{
				Phase: sdk.NetworkHookPhaseAfter,
				Hosts: []string{"httpbin.org"},
				Path:  "/response-headers",
				Hook: func(ctx context.Context, req sdk.NetworkHookRequest) (*sdk.NetworkHookResult, error) {
					if req.StatusCode != 200 {
						return nil, nil
					}
					return &sdk.NetworkHookResult{
						Action: sdk.NetworkHookActionMutate,
						Response: &sdk.NetworkHookResponseMutation{
							Headers: map[string][]string{
								"X-Intercepted": []string{"callback"},
							},
							SetBody: []byte(`{"msg":"from-callback"}`),
						},
					}, nil
				},
			},
		},
	})
```

## Current Scope

- Static and callback-based hook-rule APIs are available in the Go SDK and wire API.
- Python and TypeScript SDK builders now support typed static network hook-rule builders.
- Callback hook execution (SDK-local hook functions) is available in Go, Python, and TypeScript SDKs.

See runnable examples:
- [`examples/go/network_interception/main.go`](../examples/go/network_interception/main.go)
- [`examples/python/network_interception/main.py`](../examples/python/network_interception/main.py)
- [`examples/typescript/network_interception/main.ts`](../examples/typescript/network_interception/main.ts)
