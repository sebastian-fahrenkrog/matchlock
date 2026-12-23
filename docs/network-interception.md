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
- URL/query string — the real value is inserted **URL-encoded** as a query
  component (`url.QueryEscape`), so a value with spaces, quotes, `&`, `=`, `+`
  or `%` produces a valid query instead of a malformed one (the server
  percent-decodes it back). A token of unreserved characters is inserted
  verbatim, so existing users are unaffected.

  **Behaviour change:** before, the raw value was spliced into the query
  unencoded (which produced a 400 for values with special characters). It is now
  percent-encoded. A secret whose value is **already** percent-encoded in its
  source would therefore be encoded a second time (`%` → `%25`) and reach the
  server double-encoded. Store the decoded value, not a pre-encoded one.
- the request body, only for secrets that explicitly opt in (see below)

### Allowing only listed requests

`--allow-request` (config: `allow_requests`) narrows a host to listed request shapes, for servers
that change data on a `GET`. A host that no rule names is unaffected.

```json
{"host": "tickets.example.com", "methods": ["GET", "HEAD"], "path": "/api\\.php",
 "query": {"path_info": "projects(/[0-9]+)?", "token": {"secret": "TICKET_TOKEN"}, "page?": "[0-9]{1,4}"}}
```

`path` and the query regexps must match the whole decoded text. A query parameter is required
unless its name ends in `?`; `{"secret": NAME}` accepts exactly that secret's placeholder.
Anything unnamed refuses the request: other parameters, headers beyond the usual harmless ones
(add with `headers`), cookies (`cookies`), a body (`"body": true`). Ambiguous spellings (double
encoding, repeated parameters, `;`, `//`, `..`) are refused rather than interpreted. The check runs
on the guest's request and again on what goes out.

### Why the body is off by default

A request body is handed to the remote server's application layer, which may log
it or echo it back in a response. Replacing a placeholder with the real secret in
every body would therefore risk the real value coming straight back into the VM
in a response — the one thing the sandbox exists to prevent. So the body is left
untouched unless a secret opts in. Either way **response masking** (below) catches a
reflected value on the way back; it covers every secret, also one that only goes into
headers or the query.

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
- A compressed (`Content-Encoding`) request body, or any body past the 10 MiB
  buffer cap, is refused (`ErrBodyReplace`) rather than sent unvetted. The cap
  applies to every request body once any secret opts into body substitution,
  because the whole body has to be buffered to scan it for a placeholder.

#### Fail closed on other content types

Other content types are **not** substituted into: `text/plain`, `multipart/
form-data`, binary payloads and a body with **no** `Content-Type`. If a
body-replacement secret's placeholder appears in such a body **on a request a
target admits** (host, method and path all match), the request is **refused**
(`ErrBodyReplace`) instead of being passed on with the placeholder unreplaced —
which would silently break the login (the placeholder, not the credential,
would reach the server). `multipart/form-data` is refused rather than rewritten:
parsing the parts and recomputing the boundary for the rare file-upload login is
not worth the risk, and login forms almost never use it.

Opting in also **tightens the leak check**: if an opted-in secret's placeholder
appears in a body of a request that no target admits (wrong host, method or
path), the request is refused with `ErrSecretLeak`, just as a header leak is —
now for every content type, not only form/JSON. Secrets **without** the option
are unchanged: their placeholder in a body still passes through to an allowed
host as before (the tightening is scoped to opted-in secrets so existing
behaviour does not break).

Configure it with:

- CLI: `--secret-body-target 'NAME=METHOD PATH-REGEX'` (repeatable), e.g.
  `--secret GUESTOO_PW=s3cr3t-pass@app.guestoo.de --secret-body-target 'GUESTOO_PW=POST /auth'`
  (the value must be at least 8 bytes, see below)
- `--secret-file` / config JSON: a `"replace_in_body": ["POST /auth"]` array on the secret.
- Go SDK: `AddSecretWithBodyReplacement("GUESTOO_PW", value, []string{"POST /auth"}, "app.guestoo.de")`.

### Response masking

It applies to every host that a secret names, whether or not the secret has
`replace_in_body`. A value shorter than 8 bytes is not masked: it would match
unrelated text.

For every response from such a host (not just the
login response), the real value is replaced with the placeholder before the
response reaches the VM, in response headers, body and trailers.

Masking is **structural**, not a list of encoded strings. Per encoding family,
every character of the value may independently appear in any of that family's
legal spellings. That is one small alternation per character; all forms together
are compiled into a single byte automaton and run as a DFA (one table lookup per
response byte, no backtracking):

- **URL** — each byte literal or `%XX` in either hex case; a space also as `+`;
  the UTF-8 bytes of a non-ASCII rune, and, where it fits in a byte, its Latin-1
  form (`%F6`, or the raw `0xF6` byte for a legacy-charset response).
- **JSON string** — each character literal, a short escape (`\"` `\\` `\/` `\n`
  …) or `\uXXXX` in either hex case (surrogate pairs for astral runes).
- **HTML** — each character literal, a named entity, a decimal entity with
  leading zeros (`&#039;`), or a hex entity (`&#x27;`, `&#X27;`) with leading
  zeros. Named entities cover every HTML5 name of the ASCII punctuation
  characters (`&amp;` `&quot;` `&apos;` `&lt;` `&gt;`, and what PHP's
  `htmlentities` writes with `ENT_HTML5`: `&equals;` `&plus;` `&percnt;` `&sol;`
  `&bsol;` `&excl;` `&ast;` `&lpar;` `&lbrack;` `&rsqb;` …), the whole Latin-1
  block (`&ouml;` `&szlig;` `&half;` …) and common typographic characters
  (`&euro;` `&ndash;` `&rsquo;` …), including aliases. Other runes are matched in
  their numeric forms.

Because each character varies independently, mixed forms (e.g. `%C3%b6`, a
half-escaped JSON string) and the quirks of every framework (PHP `json_encode`'s
`\/`, `.NET`'s `+`, PHP `htmlspecialchars`' `&#039;`, `encodeURIComponent`
leaving `!~*'()`, Java's `%7E`, Python `quote` leaving `/`, …) are covered by
construction — none is enumerated.

Layers compose, with per-character freedom in **both** layers: a value
URL-encoded then reflected inside JSON, an HTML-escaped value inside JSON, JSON
inside an HTML attribute, a URL inside HTML, double URL-encoding (`%2526`), JSON
URL-encoded into a query string or cookie, and JSON nested up to **four** layers
deep (the httpbin `data` field is depth 2: the request body JSON-escaped a second
time).

Nested JSON does not depend on a list of known serializers. Every inner layer is
"whatever a JSON serializer can emit", chosen independently per character and per
layer: `/` literal or `\/`, non-ASCII literal or `\uXXXX`, any punctuation
character literal or `\u00XX` (the HTML-safe modes of Go, .NET, Gson, Jinja and
PHP's `JSON_HEX_*`), `"` as `\"` or `\u0022`, either hex case. So every
combination of those switches is covered at every depth — PHP's
`JSON_UNESCAPED_UNICODE` (`\/` together with literal non-ASCII), Python
`ensure_ascii`, .NET, layers produced by different serializers — without one
pattern per combination. What an inner layer leaves out is what no serializer
does (a backslash is always `\\`, a letter or digit is never escaped); the
outermost, server-controlled layer has the full freedom of the list above.

Base64 of the value **and of its JSON/URL forms** (standard and URL-safe
alphabets, padded or not, at all three byte alignments) is matched, so it is
caught inside a larger Base64 blob such as `base64("user:secret")`. The two
boundary characters that share bits with the neighbouring bytes are part of the
match and masked too, so no partial value bits leak. Buffered and streamed
responses are masked by the same scanner and come out byte-identical.

**Several secrets on one host** are masked together, in one pass by one
automaton that holds all of their values — never one after the other. Masking
them in turn made the result depend on the (random) order: with `geheim-wert`
and `geheim-wert-lang99` on the same host, the shorter one was usually replaced
first and `-lang99` stayed visible. Now the leftmost match wins and, at that
position, the longest one over all secrets; a tie (the same value under two
names) goes to the secret whose name sorts first. This holds for body, headers
and trailers alike. Occurrences that overlap in the text are masked as one
stretch: with `abcdefgh12` and `gh12ijklmn`, the text `abcdefgh12ijklmn` becomes
the two placeholders with nothing left over, and a value that overlaps itself
(`abababab` in `ababababab`) leaves no tail either. Values back to back each get
their placeholder; within one overlapping stretch a secret's placeholder appears
once.

The same order question exists on the request side (placeholder → value) and
in the redaction of the audit log (value → placeholder). The request side
replaces all placeholders in a single pass, longest first. Two secrets with the
**same placeholder** cannot both be meant: the configuration is refused
(`ErrInvalidConfig`, at config time and, for an engine built without
validation, on every request), instead of the first name silently winning.
Redaction of the audit log runs the same automaton as response masking, over all
secrets at once: when the end of one value is the beginning of another
(`erstes-geheim` and `geheim-zweites` in `erstes-geheim-zweites`) the stretch
becomes both placeholders with no remainder (a longest-first replacement left
`<A>-zweites`), and encoded reflections of a value are redacted as well.

A short value would match unrelated bytes and corrupt responses, so a
body-replacement value must be at least 8 **bytes** — bytes of the value as
stored (UTF-8), not characters: `wörd-ab` is 7 characters but 8 bytes and is
accepted, `abcdefg` is not. Inline values are rejected at config time
(`ErrInvalidConfig`), and so is a file-backed value (`value_file`,
`--secret-from-file`) whose file can be read at start. A file that only appears
or changes later is checked when it is used: the substitution is refused
(`ErrBodyReplace`, so the real value never leaves). The floor therefore holds for
every source. A high-entropy value well above 8 bytes is recommended: 8 bytes of
base64-like entropy keeps the expected false matches in 1 MiB of random text
below ~10⁻⁶ (a 3-byte value hit ~4 times in 1 MiB in testing).

**Cost:** the automaton is built once per set of secret values (1–4 ms per
value) and cached. Its DFA tables are built lazily, only for the states a
response actually reaches, and reused by later responses. The cost per byte does
not depend on the content. Measured with the in-repo benchmarks on an Apple M4
Pro (macOS 26.5, Go 1.25.5), time per **10 MiB**
(`go test -run '^$' -bench BenchmarkMask -benchtime 3x ./pkg/policy/`):

| body | buffered | streamed, 4 KiB reads | streamed, 1-byte reads |
|---|---|---|---|
| realistic HTML / JSON | 0.02 s | 0.02 s | 0.23 s |
| random printable ASCII / random Base64 | 0.04 s | 0.04 s | 0.25 s |
| only `&`, `%`, `\` (repeated or random) | 0.02 s | 0.03 s | 0.30 s |
| the value itself repeated (every hit masked) | 0.04 s | 0.04 s | 0.20 s |
| the value minus its last character, repeated (raw or URL-encoded) | 0.02 s | 0.02 s | 0.19 s |

That is 250–500 MB/s buffered and with 4 KiB reads, 35–50 MB/s at 1-byte reads
(the per-`Read` overhead dominates there; borrowing a cache from the pool for
every `Read` costs about 5 ns of it). Values of 64 printable or 64 special
characters measure the same. The first response through a fresh matcher also
pays for building the tables: 3–5 ms for 1 MiB. Before the DFA, the bodies made
of pattern-starter bytes took 9–14 s per 10 MiB (the regexp engine ran at every
candidate position).

**Memory is bounded, for one response and for all of them together.** The DFA
tables live in a process-wide pool of 4 caches. A cache may own at most 24 MiB,
and that counts everything it holds — transitions, state sets and index, not
just the transition table (an earlier version capped only that one and a cache
grew to 20–90 MiB on hostile content). A table that would outgrow its share is
dropped and rebuilt. A scan borrows a cache only while it is working on bytes it
already has — one `Read`, one buffered body, one header value — and never while
it waits for the network. So:

- table memory is at most 4 × 24 MiB = 96 MiB however many responses, hosts or
  sandboxes are active; ordinary responses use a few hundred KiB of it;
- when all four caches are busy a scan **waits** for one; it never runs without
  masking and no response is dropped. Waiters are served **in the order they
  arrived** (a released cache goes straight to the oldest waiter), and a long
  scan gives its cache back every 5 ms of work while others wait, then queues up
  again. A new small response next to 24–50 hostile ones waits a few
  milliseconds (measured up to 55 ms; before, up to 8.7 s, because a scan that
  kept coming back could overtake a waiting one, and a 1 MiB hostile body held
  its cache for a second);
- a free cache is picked by **affinity**: the one already built for this
  secret set, else the least recently used. Two responses with different
  secrets that read in turn therefore keep a cache each (before, both took the
  same one and rebuilt it on every read: 6 s instead of 0.1 s per 10 MiB at
  16-byte reads);
- a slow or never-ending response (SSE, a stalled download) holds no cache while
  it is idle, so it cannot block the others;
- besides the tables a streamed response needs its 32 KiB read buffer plus what
  it holds back, which is at most the longest possible match (a few KiB).

Measured: 50 hostile 4 MiB responses masked at the same time add 45–120 MiB of
heap (before: 2.1–4.5 GB, one unbounded cache per response); the unit test
asserts less than 300 MiB.

The price is paid where the memory used to go: content built to reach as many
automaton states as possible. For most values that still runs at 0.1–0.3 s per
10 MiB, as fast as before or faster. For values that resemble themselves and
thus keep many partial matches alive at once it is slower than before the cap:
0.5–1.1 s per 10 MiB for a value of twelve `&`, `%` or `\` (0.3–0.4 s before),
and about 6 s per 10 MiB for `aaaa…ab` (63 × `a` and a `b`; 3.5 s before, with
91 MiB of tables). Only four such scans run at a
time, so this slows hostile responses down, not the others' memory. Ordinary
content is not affected, whatever the value.

A value that resembles itself used to be slow in a second way: in a stream made
of its repeated character every held candidate dies with the next byte and a new
one has to be found (1.0–1.7 s per 10 MiB for `aaaa…ab` in a run of `a`). The
search for the oldest live candidate now runs on an account of two steps per
byte read; when that is overdrawn the reader holds from the first candidate it
has not yet ruled out. Such streams are down to 0.01–0.4 s per 10 MiB at every
read size. The output is the same; only in that situation the reader may hold
back more than the exact live beginning (still at most the longest possible
match).

The streaming reader holds back only what can still turn into a match: the
longest suffix of the data that is the beginning of some form of the value (the
live state of the automaton). There is no fixed window and no timeout — a timeout
that released held bytes unchecked would let a value through across a pause.
Consequences:

- An event or chunk that does not end in the beginning of a value is passed on at
  once and in full. SSE events end in a blank line, so they are never held.
- A chunk that ends in a real beginning (`…pw=Abcd12` for the value
  `Abcd1234efgh`, or `%41bc`) is held from that beginning on until the next bytes
  decide; everything before it is released.
- A chunk whose last byte could be the Base64 boundary character in front of the
  value (roughly a third of the letters and digits, depending on the value) holds
  back that one byte until the next byte arrives or the stream ends. This is the
  price of masking the boundary character identically in a stream and in a
  buffered body.

To make masking reliable the proxy, on requests to these hosts, forces
`Accept-Encoding: identity` and strips `Sec-WebSocket-Extensions` (so WebSocket
frames stay uncompressed). Handling by response shape:

- **`Content-Length` up to 1 MiB, identity:** the body is read into memory in
  full, masked, and sent with its new `Content-Length`. The guest therefore
  gets such a response in one piece once the upstream has finished sending it,
  not as it trickles in.
- **`Content-Length` above 1 MiB:** masked as a stream, so the size of a
  response does not decide how much memory masking needs. The masked length is
  not known in advance: the response reaches the guest **without
  `Content-Length`**, as `Transfer-Encoding: chunked` (see "unknown length"
  below).
- **Status line**: the server's reason phrase is replaced by the standard one.
- **`Range`/`If-Range`** are removed from requests to these hosts: two ranges could each
  carry half a value. A resumed download starts over there.
- **An unfinished escape before a placeholder** (`%`, `%2`, `\`, `\u00`, `&#`) refuses the
  request: it would swallow the value's first character, and the echo would match nothing.
- **Interim responses** (100, 103) are dropped; the 101 of a WebSocket handshake is masked.
- **No body by definition** (`HEAD`, 1xx, 204, 304): only the headers are
  masked; the upstream `Content-Length` is passed on unchanged and the
  connection stays open for the next request.
- **gzip:** decoded, then masked as a stream. The guest receives the
  **decompressed** body, **without `Content-Encoding`** and without
  `Content-Length`, whatever the upstream sent. (The request already asked for
  `identity`; this is for servers that compress anyway.)
- **Streamed / SSE / chunked / unknown-length:** masked on the fly by a reader
  that holds back only a live beginning of the value (see above), so a value
  spanning a chunk boundary is still caught and the stream keeps flowing.
- **A response that breaks off:** what was received is still masked and passed
  on, including what was held back; then the guest sees the error. Every body
  whose length is not known up front (a masked body above 1 MiB, a chunked or
  connection-delimited upstream body, with or without a body secret) goes to an
  HTTP/1.1 client **chunked** with `Connection: close`; only a clean end of the
  upstream body writes the terminating `0` chunk (followed by the trailers,
  masked), so a body the upstream breaks off ends without it and curl (exit 18)
  and Go's client (`unexpected EOF`) report the truncation instead of a short,
  seemingly complete body. An HTTP/1.0 client cannot take chunks; its body ends
  with the connection, so after a break-off the proxy **resets** the connection
  (TCP RST, once what it wrote has been acknowledged — a reset that overtakes
  queued data is lost by macOS about every second time) rather than closing it
  in order. Over TLS the connection is torn down beneath TLS, without
  `close_notify`.
- **Any other content coding** (e.g. brotli) that survives the forced identity
  is refused (`ErrResponseMask`) rather than passed through unmasked — the safe
  side.
- **WebSocket:** the server→guest direction is masked **frame by frame**. The
  proxy parses the frames, masks the payload of text and binary frames and
  writes each frame with a length header that fits the masked payload. (Masking
  the tunnel as a plain byte stream changed the payload but not the header —
  header 27, payload 58 — and the client lost frame synchronisation.)
  - The fragments of one message are one stream to the scanner: a value split
    across fragments is masked whole. Bytes that may be the beginning of a value
    wait for the next fragment.
  - At the end of a message nothing is held back, because the client is waiting
    for it and the next message may never come. The scanner keeps its context
    across messages, though: of a value that begins in one message and ends in
    the next, the second part is replaced by the placeholder. The first part has
    already been delivered — this is the one case in which a piece of a value
    passes; the whole value never does.
  - Control frames (ping, pong, close) pass in place, also between the
    fragments of a message. Their payload is masked on its own and cut to the
    125 bytes a control frame may carry.
  - A frame of up to 64 KiB leaves as one frame. A larger one leaves as several
    fragments of the same message, which RFC 6455 §5.4 allows an intermediary to
    do when no extension is negotiated (the proxy strips
    `Sec-WebSocket-Extensions` from the upgrade request).
  - What cannot be read is not passed on: a frame with a reserved bit set
    (compression or another extension the server uses although none was
    negotiated), a masked frame from the server, an unknown opcode or a broken
    fragment sequence ends the tunnel (`ErrResponseMask`).
  - The guest→server direction is not rewritten; a placeholder inside a frame
    is not substituted (unchanged).
- **Trailers:** masked once the body is drained (their values are only populated
  then). Headers (including `1xx` informational responses, which carry no body)
  go through the same header masking.

Other response-to-guest paths were checked for masking gaps: the proxy speaks
HTTP/1.1 to the upstream and to the guest, so there is **no HTTP/2 server push**
to the guest. The proxy's own error pages (a blocked/denied request) quote only
the method, host, path and secret **name** — never the request body or the real
value, which is why a 403 cannot leak the credential.

#### What structural masking cannot catch

Each encoding family is covered in full, but masking is still a search over the
bytes, so some reflections stay out of reach. The request-side fail-closed
behaviour is the backstop — the guest only ever holds the placeholder, so a leak
always requires the server to reflect the real value in a shape below:

- **Deeper than four JSON layers / exotic cross-family nesting** beyond the
  compositions listed above.
- **Values the server transforms**: a hash, HMAC, encryption, a truncation, a
  case change, or compression applied *inside* the body — the bytes no longer
  derive from the value by a reversible per-character encoding.
- **Binary / opaque formats**: protobuf, an image or PDF the value was rendered
  into, a gzip member nested inside an otherwise identity response.
- **Split reflections**: a value broken across non-contiguous bytes
  (interleaved with markup, or sent in pieces by the server on purpose). Split
  across the fragments of one WebSocket message it is masked; split across two
  messages only its second part is.
- **An inner JSON layer no serializer would write**: inside a nest (depth 2 to
  4) a letter or digit spelled as `\u0061`, or a backslash as `\u005c`, is not
  matched; at depth 1 both are. Nests more than four deep are not matched.
- **Base64 of an unusual encoded form**: Base64 needs concrete bytes, so it is
  searched for the raw value and a fixed set of its forms (JSON as Go, Python and
  PHP write it, URL as Go's query and path escaping write it). Base64 of, say,
  an HTML-escaped value is matched only where that form equals one of these.

These are inherent to masking reflected bytes. The design leans on them being
unusual for a login flow and on the value never being in the VM to begin with.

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
