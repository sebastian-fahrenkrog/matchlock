package policy

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jingkaihe/matchlock/pkg/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mapOrderRuns is how often an order-sensitive case is repeated with a fresh
// engine. Go randomises map iteration, so a result that depends on the order
// secrets are visited in shows up within a handful of runs; 200 makes a miss
// practically impossible.
const mapOrderRuns = 200

func twoSecretEngine(a, b string) (e *Engine, pa, pb string) {
	e = NewEngine(&api.NetworkConfig{Secrets: map[string]api.Secret{
		"A": {Value: a, Hosts: []string{"app.guestoo.de"}, ReplaceInBody: []string{"POST /post"}},
		"B": {Value: b, Hosts: []string{"app.guestoo.de"}, ReplaceInBody: []string{"POST /post"}},
	}})
	return e, e.GetPlaceholder("A"), e.GetPlaceholder("B")
}

// Several body-secrets on one host are masked in one pass: whatever their
// relation -- prefix, suffix, one inside the other, the same value twice,
// overlapping in the text -- every occurrence is replaced whole, and the result
// does not depend on map order. Body (buffered and streamed), headers and
// trailers go through the same matcher.
func TestSecretMask_SeveralSecretsOneHost(t *testing.T) {
	cases := []struct {
		name string
		a, b string
		// in and want use {A} and {B} for the values resp. placeholders.
		in, want string
	}{
		{"A is a prefix of B", "geheim-wert", "geheim-wert-lang99", "x={B};y={A};{B}{A}", "x={B};y={A};{B}{A}"},
		{"A is a suffix of B", "wert-lang99", "geheim-wert-lang99", "x={B};y={A};{A}{B}", "x={B};y={A};{A}{B}"},
		{"A lies inside B", "heim-wert-la", "geheim-wert-lang99", "x={B};y={A};{B}", "x={B};y={A};{B}"},
		{"same value under two names", "geheim-wert-1", "geheim-wert-1", "x={A};y={B};", "x={A};y={A};"},
		{"apart and adjacent", "abcdefgh12", "gh12ijklmn", "{A} {B} {A}{B}", "{A} {B} {A}{B}"},
		// The end of A is the beginning of B: the text holds both, overlapping.
		{"overlapping in the text", "abcdefgh12", "gh12ijklmn", "x=abcdefgh12ijklmn;", "x={A}{B};"},
		{"overlapping the other way", "gh12ijklmn", "abcdefgh12", "x=abcdefgh12ijklmn;", "x={B}{A};"},
		{"prefix, encoded forms", "p&ss wort", "p&ss wort+lang/9", "u={Burl}&j={Bjson}&a={Aurl}", "u={B}&j={B}&a={A}"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := strings.NewReplacer(
				"{Aurl}", url.QueryEscape(tc.a), "{Burl}", url.QueryEscape(tc.b),
				"{Bjson}", jsonEscapeGo(tc.b, true), "{A}", tc.a, "{B}", tc.b).Replace(tc.in)
			for i := 0; i < mapOrderRuns; i++ {
				e, pa, pb := twoSecretEngine(tc.a, tc.b)
				want := strings.NewReplacer("{A}", pa, "{B}", pb).Replace(tc.want)

				require.Equalf(t, want, maskResponseBody(t, e, "app.guestoo.de", in), "buffered, run %d", i)
				mask := e.ResponseStreamMasker("app.guestoo.de")
				require.NotNil(t, mask)
				for _, size := range []int{1, 3, 4096} {
					got, err := io.ReadAll(mask(&chunkReader{data: []byte(in), size: size}))
					require.NoError(t, err)
					require.Equalf(t, want, string(got), "stream read=%d, run %d", size, i)
				}

				resp := &http.Response{
					StatusCode: 200, ProtoMajor: 1, ProtoMinor: 1,
					Header:           http.Header{"X-Echo": {in}},
					Trailer:          http.Header{"X-Trail": {in}},
					Body:             io.NopCloser(strings.NewReader("body")),
					ContentLength:    -1,
					TransferEncoding: []string{"chunked"},
				}
				out, err := e.OnResponse(resp, nil, "app.guestoo.de")
				require.NoError(t, err)
				_, err = io.ReadAll(out.Body)
				require.NoError(t, err)
				require.Equalf(t, want, out.Header.Get("X-Echo"), "header, run %d", i)
				require.Equalf(t, want, out.Trailer.Get("X-Trail"), "trailer, run %d", i)
			}
		})
	}
}

// Occurrences of one value that overlap themselves are masked as one stretch;
// before, the first was replaced and the tail of the second stayed.
func TestSecretMask_SelfOverlapLeavesNoRemainder(t *testing.T) {
	cases := []struct{ v, in, want string }{
		{"abababab", "ababababab", "P"},
		{"abababab", "xababababababababx", "xPPx"},
		{"aaaaaaaa", strings.Repeat("a", 16), "PP"},
		{"aaaaaaaa", strings.Repeat("a", 20), "PP"},
		{"abcabcabd", "abcabcabcabcabcabdabcabcab", "abcabcabcPabcabcab"},
		{"abcabcabd", "abcabcabdabcabcabd", "PP"},
		{"abcabcabd", "xabcabcabcabdx", "xabcPx"},
		{"geheim-wert&", "geheim-wert&geheim-wert&amp;geheim-wert&#38;", "PPP"},
	}
	for _, tc := range cases {
		m := buildSecretMatcher(tc.v, "P")
		requireMasked(t, m, tc.in, tc.want, tc.v)
	}
}

// The request side substitutes placeholder -> value. Where one placeholder is
// the beginning of another, or a value contains another secret's placeholder,
// replacing secret by secret in map order gave different requests from run to
// run. (ValidateSecretPlaceholders rejects such placeholders in a config; the
// engine must still be deterministic when it is handed one.)
func TestEngine_OnRequest_IndependentOfSecretOrder(t *testing.T) {
	for i := 0; i < mapOrderRuns; i++ {
		e := NewEngine(&api.NetworkConfig{Secrets: map[string]api.Secret{
			"SHORT": {Value: "value-short", Placeholder: "TOKEN", Hosts: []string{"api.example.com"}, ReplaceInBody: []string{"POST /login"}},
			"LONG":  {Value: "value-long", Placeholder: "TOKEN_LONG", Hosts: []string{"api.example.com"}, ReplaceInBody: []string{"POST /login"}},
			"OUTER": {Value: "pre-TOKEN-post", Placeholder: "WRAPPED", Hosts: []string{"api.example.com"}, ReplaceInBody: []string{"POST /login"}},
		}})
		req := bodyReq("POST", "/login", "application/x-www-form-urlencoded", "a=TOKEN_LONG&b=TOKEN&c=WRAPPED")
		req.URL.RawQuery = "a=TOKEN_LONG&b=TOKEN&c=WRAPPED"
		req.Header.Set("X-Auth", "TOKEN_LONG TOKEN WRAPPED")
		out, err := e.OnRequest(req, "api.example.com")
		require.NoError(t, err)
		body, err := io.ReadAll(out.Body)
		require.NoError(t, err)
		require.Equalf(t, "value-long value-short pre-TOKEN-post", out.Header.Get("X-Auth"), "header, run %d", i)
		require.Equalf(t, "a=value-long&b=value-short&c=pre-TOKEN-post", out.URL.RawQuery, "query, run %d", i)
		require.Equalf(t, "a=value-long&b=value-short&c=pre-TOKEN-post", string(body), "body, run %d", i)
	}
}

// Redact (value -> placeholder, for the audit log) must not replace a value
// that is the beginning of a longer one first.
func TestEngine_Redact_IndependentOfSecretOrder(t *testing.T) {
	for i := 0; i < mapOrderRuns; i++ {
		e := NewEngine(&api.NetworkConfig{Secrets: map[string]api.Secret{
			"A": {Value: "geheim-wert"},
			"B": {Value: "geheim-wert-lang99"},
			"C": {Value: "wert-lang99"},
		}})
		pa, pb, pc := e.GetPlaceholder("A"), e.GetPlaceholder("B"), e.GetPlaceholder("C")
		got := e.Redact("x=geheim-wert-lang99;y=geheim-wert;z=wert-lang99;")
		require.Equalf(t, "x="+pb+";y="+pa+";z="+pc+";", got, "run %d", i)
	}
}

// Redact runs the same one-pass automaton as the response side: when the end of
// one value is the beginning of another, neither leaves a remainder in the log.
// Encoded reflections (URL, JSON) are redacted too.
func TestEngine_Redact_OverlappingValuesLeaveNoRemainder(t *testing.T) {
	for i := 0; i < mapOrderRuns; i++ {
		e := NewEngine(&api.NetworkConfig{Secrets: map[string]api.Secret{
			"A": {Value: "erstes-geheim"},
			"B": {Value: "geheim-zweites"},
		}})
		pa, pb := e.GetPlaceholder("A"), e.GetPlaceholder("B")
		got := e.Redact("x=erstes-geheim-zweites;y=geheim-zweites-erstes-geheim;z=%22erstes-geheim%22;")
		for _, part := range []string{"erstes", "zweites", "geheim"} {
			require.NotContainsf(t, got, part, "run %d: %q", i, got)
		}
		require.Equalf(t, "x="+pa+pb+";y="+pb+"-"+pa+";z=%22"+pa+"%22;", got, "run %d", i)
	}
}

// Two secrets with one placeholder cannot both be substituted: whichever name
// came first would win. The configuration is refused, and an Engine built
// without validation fails closed instead of guessing.
func TestEngine_IdenticalPlaceholdersAreRefused(t *testing.T) {
	secrets := func() map[string]api.Secret {
		return map[string]api.Secret{
			"A": {Value: "wert-A-12345", Placeholder: "PH_SAME", Hosts: []string{"api.example.com"}},
			"B": {Value: "wert-B-67890", Placeholder: "PH_SAME", Hosts: []string{"api.example.com"}},
		}
	}
	cfg := &api.NetworkConfig{Secrets: secrets()}
	err := cfg.Validate()
	require.Error(t, err)
	assert.ErrorIs(t, err, api.ErrInvalidConfig)

	for i := 0; i < 20; i++ {
		e := NewEngine(&api.NetworkConfig{Secrets: secrets()})
		req := bodyReq("GET", "/x", "", "")
		req.Header.Set("Authorization", "Bearer PH_SAME")
		_, err := e.OnRequest(req, "api.example.com")
		require.Errorf(t, err, "run %d", i)
		assert.ErrorIs(t, err, api.ErrInvalidConfig)
	}
}

// ---- memory ------------------------------------------------------------------

// hostileBody builds content that drives the automaton into as many states as
// possible: every encoding of the value and of short runs of it, cut off at
// random places.
func hostileBody(v string, n int, seed int64) []byte {
	rng := rand.New(rand.NewSource(seed))
	rs := []rune(v)
	var b bytes.Buffer
	for b.Len() < n {
		src := v
		if rng.Intn(4) == 0 {
			i := rng.Intn(len(rs))
			j := min(i+1+rng.Intn(3), len(rs))
			src = string(rs[i:j])
		}
		var enc string
		switch rng.Intn(8) {
		case 0, 1, 2:
			enc = randEncode(src, rng.Intn(3), rng)
		case 3:
			enc = randEncode(randEncode(src, 0, rng), 0, rng)
		case 4:
			enc = randEncode(randEncode(src, 2, rng), 1, rng)
		case 5:
			enc = randEncode(randEncode(src, 0, rng), 2, rng)
		default:
			enc = src
			for d := 1 + rng.Intn(3); d > 0; d-- {
				enc = randSerialize(enc, rng)
			}
			enc = randEncode(enc, 1, rng)
		}
		if rng.Intn(10) != 0 && len(enc) > 1 {
			enc = enc[:1+rng.Intn(len(enc)-1)]
		}
		b.WriteString(enc)
	}
	return b.Bytes()[:n]
}

var hostileValues = []string{
	"p&ss wörd\"x='+%/~*!<y>",
	strings.Repeat(`&"\ <%'>/=+`, 7)[:64], // 64 special characters
}

// One cache stays inside its budget whatever the content: transitions, state
// sets and index all count. (Before, only the transition table was capped and a
// cache grew to 20-90 MiB.)
func TestSecretMask_CacheStaysWithinBudget(t *testing.T) {
	size := 8 << 20
	if raceEnabled || testing.Short() {
		size = 512 << 10
	}
	for _, v := range hostileValues {
		pool := useMaskPool(t, 1, maskCacheBudget)
		m := buildSecretMatcher(v, "SANDBOX_SECRET_x")
		in := hostileBody(v, size, 7)
		_ = m.maskAll(in)
		_, _ = io.Copy(io.Discard, newMaskingReader(&chunkReader{data: in, size: 4096}, m, nil))

		c := pool.slots[0].c
		require.NotNil(t, c)
		tables := c.find.memBytes() + c.at.memBytes()
		t.Logf("%d-byte value: tables %d KiB of %d KiB, resets find=%d at=%d, scratch %d KiB",
			len(v), tables>>10, maskCacheBudget>>10, c.find.resets-1, c.at.resets-1, (c.memBytes()-tables)>>10)
		assert.LessOrEqual(t, tables, maskCacheBudget, "both tables together must stay inside the cache budget")
		assert.LessOrEqual(t, c.memBytes(), maskCacheBudget+16*len(m.prog.op), "scratch space is bounded by the size of the automaton")
	}
}

func heapInuse() uint64 {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms.HeapInuse
}

// 50 hostile responses masked at the same time must not add up: the tables come
// from a process-wide pool, and a response borrows one only while it scans.
// (Before, every response had its own cache: 1.8-4.4 GB of heap.)
func TestSecretMask_ConcurrentResponsesShareBoundedMemory(t *testing.T) {
	const responses = 50
	const limit = 300 << 20
	size := 4 << 20
	if raceEnabled || testing.Short() {
		size = 128 << 10
	}
	for _, v := range hostileValues {
		useMaskPool(t, maskCacheSlots, maskCacheBudget)
		e, ph := bodySecretEngine(t, v, "POST /post")
		in := hostileBody(v, size, 5)
		for off := 500; off+len(v)+2 < len(in); off += 32 << 10 {
			copy(in[off:], "\n"+v+"\n")
		}
		want := e.responseMatcherForTest("app.guestoo.de").maskAll(in)
		require.NotContains(t, string(want), "\n"+v+"\n")
		require.Contains(t, string(want), ph)
		wantSum := sha256.Sum256(want)
		want = nil

		runtime.GC()
		base := heapInuse()
		var peak atomic.Uint64
		stop := make(chan struct{})
		sampled := make(chan struct{})
		go func() {
			defer close(sampled)
			for {
				select {
				case <-stop:
					return
				case <-time.After(5 * time.Millisecond):
					if h := heapInuse(); h > peak.Load() {
						peak.Store(h)
					}
				}
			}
		}()

		var wg sync.WaitGroup
		errs := make(chan string, responses)
		start := time.Now()
		for g := 0; g < responses; g++ {
			wg.Add(1)
			go func(g int) {
				defer wg.Done()
				resp := &http.Response{
					StatusCode: 200, ProtoMajor: 1, ProtoMinor: 1,
					Header:           http.Header{"Content-Type": {"text/plain"}},
					ContentLength:    -1,
					TransferEncoding: []string{"chunked"},
					Body:             io.NopCloser(&chunkReader{data: in, size: 1000 + 37*g}),
				}
				out, err := e.OnResponse(resp, nil, "app.guestoo.de")
				if err != nil {
					errs <- err.Error()
					return
				}
				h := sha256.New()
				if _, err := io.Copy(h, out.Body); err != nil {
					errs <- err.Error()
					return
				}
				if !bytes.Equal(h.Sum(nil), wantSum[:]) {
					errs <- fmt.Sprintf("response %d differs from the buffered mask", g)
				}
			}(g)
		}
		wg.Wait()
		close(stop)
		<-sampled
		close(errs)
		for msg := range errs {
			t.Error(msg)
		}

		extra := int64(peak.Load()) - int64(base)
		t.Logf("%d-byte value: %d x %d KiB hostile in %.1fs, peak heap +%d MiB (limit %d MiB), pool tables %d MiB",
			len(v), responses, size>>10, time.Since(start).Seconds(), extra>>20, limit>>20, maskPool.memBytes()>>20)
		assert.Less(t, extra, int64(limit), "additional heap while 50 responses are masked")
		assert.LessOrEqual(t, maskPool.memBytes(), maskCacheSlots*(maskCacheBudget+1<<20))
	}
}

// A scan waits for a cache instead of running without one, and a stream that
// is idle between reads holds none: more open streams than caches, each fed a
// byte at a time in turn, all finish and all are masked.
func TestSecretMask_IdleStreamsDoNotStarveOthers(t *testing.T) {
	useMaskPool(t, 2, maskCacheBudget)
	v := "geheim-wert-1234"
	m := buildSecretMatcher(v, "P")
	const streams = 16
	in := []byte("lorem " + v + " ipsum " + v[:7])
	want := "lorem P ipsum " + v[:7]

	readers := make([]io.Reader, streams)
	sources := make([]*chunkReader, streams)
	outs := make([][]byte, streams)
	for i := range readers {
		sources[i] = &chunkReader{data: in, size: 1}
		readers[i] = newMaskingReader(sources[i], m, nil)
	}
	// Round robin: every stream is mid-value while the others advance.
	p := make([]byte, 64)
	for open := streams; open > 0; {
		open = 0
		for i, r := range readers {
			if r == nil {
				continue
			}
			n, err := r.Read(p)
			outs[i] = append(outs[i], p[:n]...)
			if err != nil {
				require.Equal(t, io.EOF, err)
				readers[i] = nil
				continue
			}
			open++
		}
	}
	for i := range outs {
		require.Equalf(t, want, string(outs[i]), "stream %d", i)
	}

	// And truly concurrent, far more scans than caches.
	var wg sync.WaitGroup
	for g := 0; g < 64; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			got, err := io.ReadAll(newMaskingReader(&chunkReader{data: in, size: 1 + g%5}, m, nil))
			assert.NoError(t, err)
			assert.Equal(t, want, string(got))
		}(g)
	}
	wg.Wait()
}

// ---- reader contract ---------------------------------------------------------

type scriptedReader struct {
	steps []scriptedRead
	i     int
}

type scriptedRead struct {
	data string
	err  error
}

func (s *scriptedReader) Read(p []byte) (int, error) {
	if s.i >= len(s.steps) {
		return 0, io.EOF
	}
	st := s.steps[s.i]
	s.i++
	return copy(p, st.data), st.err
}

// A Read that returns data together with an error other than io.EOF: the data
// is checked and delivered -- with what was held back -- and then the error.
// Before, both were dropped.
func TestMaskingReader_DataWithNonEOFError(t *testing.T) {
	v := "geheim-wert&"
	m := buildSecretMatcher(v, "P")
	boom := errors.New("boom")
	cases := []struct {
		name  string
		steps []scriptedRead
		want  string
	}{
		{"plain data", []scriptedRead{{"hello ", nil}, {"world", boom}}, "hello world"},
		{"held prefix is released", []scriptedRead{{"abc gehe", nil}, {"im-w", boom}}, "abc geheim-w"},
		{"value completed by the failing read is masked", []scriptedRead{{"abc gehe", nil}, {"im-wert& x", boom}}, "abc P x"},
		{"error without data", []scriptedRead{{"abc geheim-we", nil}, {"", boom}}, "abc geheim-we"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eofCalled := false
			r := newMaskingReader(&scriptedReader{steps: tc.steps}, m, func() { eofCalled = true })
			got, err := io.ReadAll(r)
			assert.Equal(t, tc.want, string(got))
			assert.ErrorIs(t, err, boom)
			assert.False(t, eofCalled, "the end-of-body hook is for a complete body only")
			_, err = r.Read(make([]byte, 8))
			assert.ErrorIs(t, err, boom, "the error is sticky")
		})
	}
}

// A Content-Length response larger than maxBufferedMaskBody is masked as a
// stream, so its size does not decide how much memory masking needs.
func TestMaskSecretsInResponse_LargeContentLengthIsStreamed(t *testing.T) {
	v := "geheim-wert-1234"
	e, ph := bodySecretEngine(t, v, "POST /post")
	mk := func(n int) (*http.Response, string) {
		body := strings.Repeat("x", n-len(v)-1) + v + "!"
		return &http.Response{
			StatusCode: 200, ProtoMajor: 1, ProtoMinor: 1,
			Header:        http.Header{"Content-Type": {"text/plain"}, "Content-Length": {fmt.Sprint(n)}},
			Body:          io.NopCloser(strings.NewReader(body)),
			ContentLength: int64(n),
		}, strings.Repeat("x", n-len(v)-1) + ph + "!"
	}

	resp, want := mk(maxBufferedMaskBody)
	out, err := e.OnResponse(resp, nil, "app.guestoo.de")
	require.NoError(t, err)
	got, err := io.ReadAll(out.Body)
	require.NoError(t, err)
	assert.Equal(t, want, string(got))
	assert.Equal(t, int64(len(want)), out.ContentLength, "a body within the cap keeps a definite length")

	resp, want = mk(maxBufferedMaskBody + 1)
	out, err = e.OnResponse(resp, nil, "app.guestoo.de")
	require.NoError(t, err)
	assert.Equal(t, int64(-1), out.ContentLength, "a larger body is streamed")
	assert.Empty(t, out.Header.Get("Content-Length"))
	got, err = io.ReadAll(out.Body)
	require.NoError(t, err)
	assert.Equal(t, want, string(got))

	// A hand-built response that carries more than it declares is still masked.
	resp, want = mk(maxBufferedMaskBody + 4096)
	resp.ContentLength = 10
	out, err = e.OnResponse(resp, nil, "app.guestoo.de")
	require.NoError(t, err)
	got, err = io.ReadAll(out.Body)
	require.NoError(t, err)
	assert.Equal(t, want, string(got))
}

// Differential test for several secrets that overlap themselves and each other,
// over a tiny alphabet so that overlaps are the rule: the streamed result equals
// the buffered one at every read size, also when the tables are dropped all the
// time, and no value is left in the output.
func TestSecretMask_OverlappingSecretsStreamEqualsBuffered(t *testing.T) {
	sets := [][]secretPattern{
		{{"abababab", "<1>"}, {"babababa", "<2>"}},
		{{"aaaaaaaa", "<1>"}, {"aaaabaaaa", "<2>"}, {"baaaaaaaab", "<3>"}},
		{{"abcabcabd", "<1>"}, {"cabcabda", "<2>"}, {"abcabcab", "<3>"}},
		{{"aabbaabb", "<1>"}, {"bbaabbaab", "<2>"}, {"abbaabba", "<3>"}, {"aabbaabbaabb", "<4>"}},
	}
	seeds := 150
	if raceEnabled {
		seeds = 10
	}
	check := func(m *secretMatcher, pats []secretPattern, in []byte, what string) {
		want := string(m.maskAll(in))
		for _, p := range pats {
			require.NotContainsf(t, want, p.value, "%s: value left in %q -> %q", what, in, want)
		}
		for _, size := range []int{1, 2, 3, 7, 64} {
			require.Equalf(t, want, maskStream(t, m, in, size), "%s: stream read=%d in=%q", what, size, in)
		}
	}
	for si, pats := range sets {
		m := buildMultiMatcher(pats)
		for seed := 0; seed < seeds; seed++ {
			rng := rand.New(rand.NewSource(int64(1000*si + seed)))
			var b strings.Builder
			for b.Len() < 300 {
				switch rng.Intn(4) {
				case 0:
					b.WriteString(pats[rng.Intn(len(pats))].value)
				case 1:
					v := pats[rng.Intn(len(pats))].value
					b.WriteString(v[rng.Intn(len(v)):])
				default:
					b.WriteByte("abcd x"[rng.Intn(6)])
				}
			}
			in := []byte(b.String())
			check(m, pats, in, fmt.Sprintf("set %d seed %d", si, seed))
			want := string(m.maskAll(in))
			func() {
				old := maskPool
				maskPool = newCachePool(1, 1)
				defer func() { maskPool = old }()
				require.Equal(t, want, string(m.maskAll(in)), "tiny budget, buffered")
				for _, size := range []int{1, 5} {
					require.Equal(t, want, maskStream(t, m, in, size), "tiny budget, stream")
				}
			}()
		}
	}
}

// A response that has no body by definition -- to HEAD, or 1xx/204/304 -- keeps
// its Content-Length: it describes the resource, not bytes on this connection,
// and there is nothing to mask in a body. Only the headers are masked. Before,
// a HEAD above 1 MiB lost its Content-Length (the proxy then had to close the
// connection) and one below got "Content-Length: 0".
func TestMaskSecretsInResponse_BodylessKeepsContentLength(t *testing.T) {
	v := "geheim-wert-1234"
	e, ph := bodySecretEngine(t, v, "POST /post")
	for _, tc := range []struct {
		method string
		status int
		length int64
	}{
		{"HEAD", 200, 2 << 20},
		{"HEAD", 200, 4096},
		{"HEAD", 200, 1 << 20},
		{"GET", 304, 2 << 20},
		{"GET", 204, 0},
	} {
		t.Run(fmt.Sprintf("%s %d %d", tc.method, tc.status, tc.length), func(t *testing.T) {
			req, err := http.NewRequest(tc.method, "https://app.guestoo.de/x", nil)
			require.NoError(t, err)
			resp := &http.Response{
				StatusCode: tc.status, ProtoMajor: 1, ProtoMinor: 1, Request: req,
				Header:        http.Header{"X-Echo": {v}},
				ContentLength: tc.length,
				Body:          http.NoBody,
			}
			if tc.length > 0 {
				resp.Header.Set("Content-Length", strconv.FormatInt(tc.length, 10))
			}
			out, err := e.OnResponse(resp, req, "app.guestoo.de")
			require.NoError(t, err)
			assert.Equal(t, tc.length, out.ContentLength)
			if tc.length > 0 {
				assert.Equal(t, strconv.FormatInt(tc.length, 10), out.Header.Get("Content-Length"))
			}
			assert.Equal(t, ph, out.Header.Get("X-Echo"))
			b, err := io.ReadAll(out.Body)
			require.NoError(t, err)
			assert.Empty(t, b)
		})
	}
}
