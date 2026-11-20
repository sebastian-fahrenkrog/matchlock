package policy

import (
	"fmt"
	"io"
	"math/rand"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Benchmarks for response masking. Every data set is 10 MiB, so ns/op reads
// directly as "time per 10 MiB". Run with:
//
//	go test -run '^$' -bench BenchmarkMask -benchtime 3x ./pkg/policy/

// chunkReader yields the data in fixed-size reads, to drive the streaming masker
// with small reads.
type chunkReader struct {
	data []byte
	pos  int
	size int
}

func (c *chunkReader) Read(p []byte) (int, error) {
	if c.pos >= len(c.data) {
		return 0, io.EOF
	}
	n := c.size
	if n > len(p) {
		n = len(p)
	}
	if c.pos+n > len(c.data) {
		n = len(c.data) - c.pos
	}
	copy(p, c.data[c.pos:c.pos+n])
	c.pos += n
	return n, nil
}

const (
	benchAlnum     = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	benchB64Alpha  = benchAlnum + "+/"
	benchPrintable = " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~"
	benchValue     = `p&ss wörd"x='+%/~*!<y>`
	benchSize      = 10 << 20
)

func benchFill(unit string, n int) []byte {
	return []byte(strings.Repeat(unit, n/len(unit)+1)[:n])
}

// benchRandom returns n pseudo-random bytes drawn from alphabet (all byte values
// when alphabet is empty), reproducible by seed.
func benchRandom(seed int64, n int, alphabet string) []byte {
	rng := rand.New(rand.NewSource(seed))
	out := make([]byte, n)
	if alphabet == "" {
		rng.Read(out)
		return out
	}
	for i := range out {
		out[i] = alphabet[rng.Intn(len(alphabet))]
	}
	return out
}

type benchDataset struct {
	name string
	data []byte
}

// benchDatasets are the bodies the native review measured: realistic ones, random
// ones and the hostile ones (only pattern-starter bytes, only the value's own
// characters, the value minus its last character over and over).
func benchDatasets(n int) []benchDataset {
	nearMiss := benchValue[:len(benchValue)-1]
	return []benchDataset{
		{"html", benchFill(`<div class="row"><label>Username</label><input value=""> <p>Welcome back, please sign in.</p></div>`, n)},
		{"json", benchFill(`{"id":12345,"name":"Example","status":"active","tags":["a","b"],"created_at":"2026-01-02T03:04:05Z"},`, n)},
		{"random-printable", benchRandom(41, n, benchPrintable)},
		{"random-base64", benchRandom(42, n, benchB64Alpha)},
		{"random-bytes", benchRandom(44, n, "")},
		{"amp-pct-bslash", benchFill(`&%\`, n)},
		{"amp-pct-bslash-random", benchRandom(43, n, `&%\`)},
		{"value-repeated", benchFill(benchValue, n)},
		{"value-chars-random", benchRandom(45, n, benchValue+`\;#u0123456789abcdef`)},
		{"near-miss", benchFill(nearMiss+" ", n)},
		{"near-miss-urlencoded", benchFill(url.QueryEscape(nearMiss)+"_", n)},
	}
}

type benchSecret struct {
	name  string
	value string
}

func benchSecrets() []benchSecret {
	return []benchSecret{
		{"v22", benchValue},
		{"printable64", string(benchRandom(32, 64, benchPrintable))},
		{"special64", string(benchRandom(33, 64, "&%\\\"'<>+/= "))},
	}
}

func benchMatcher(tb testing.TB, value string) *secretMatcher {
	tb.Helper()
	m := buildSecretMatcher(value, "SANDBOX_SECRET_deadbeefcafef00d")
	if m == nil {
		tb.Fatal("nil matcher")
	}
	return m
}

func BenchmarkMaskBuffered(b *testing.B) {
	datasets := benchDatasets(benchSize)
	for _, sec := range benchSecrets() {
		m := benchMatcher(b, sec.value)
		for _, ds := range datasets {
			b.Run(sec.name+"/"+ds.name, func(b *testing.B) {
				b.SetBytes(int64(len(ds.data)))
				for i := 0; i < b.N; i++ {
					_ = m.maskAll(ds.data)
				}
			})
		}
	}
}

func BenchmarkMaskStreaming(b *testing.B) {
	datasets := benchDatasets(benchSize)
	m := benchMatcher(b, benchValue)
	for _, ds := range datasets {
		for _, readSize := range []int{1, 16, 4096} {
			b.Run(fmt.Sprintf("v22/%s/read-%d", ds.name, readSize), func(b *testing.B) {
				b.SetBytes(int64(len(ds.data)))
				for i := 0; i < b.N; i++ {
					r := newMaskingReader(&chunkReader{data: ds.data, size: readSize}, m, nil)
					_, _ = io.Copy(io.Discard, r)
				}
			})
		}
	}
}

// BenchmarkMaskCold measures one response through a matcher whose DFA tables are
// empty, i.e. the first response after a secret is (re)loaded.
func BenchmarkMaskCold(b *testing.B) {
	datasets := benchDatasets(1 << 20)
	for _, ds := range datasets {
		b.Run("v22/"+ds.name, func(b *testing.B) {
			b.SetBytes(int64(len(ds.data)))
			for i := 0; i < b.N; i++ {
				m := benchMatcher(b, benchValue)
				_ = m.maskAll(ds.data)
			}
		})
	}
}

func BenchmarkBuildMatcher(b *testing.B) {
	for _, sec := range benchSecrets() {
		b.Run(sec.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				_ = benchMatcher(b, sec.value)
			}
		})
	}
}

// TestMaskWorstCaseBudget keeps the hostile bodies from regressing into the
// seconds-per-MiB range again: 1 MiB of each must stay far below what 2 s per
// 10 MiB allows, with a wide margin for slow CI machines.
func TestMaskWorstCaseBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test")
	}
	budget := 2 * time.Second // per 1 MiB; the target is 2 s per 10 MiB
	if raceEnabled {
		// The race detector multiplies the cost of every Read call (each one
		// borrows a cache from the pool through instrumented atomics): 1 MiB in
		// 1-byte reads takes 1.3-2.5 s there, with outliers on a busy machine.
		// The check then only guards against falling back by an order of
		// magnitude.
		budget = 16 * time.Second
	}
	for _, sec := range benchSecrets() {
		m := benchMatcher(t, sec.value)
		for _, ds := range benchDatasets(1 << 20) {
			start := time.Now()
			_ = m.maskAll(ds.data)
			if d := time.Since(start); d > budget {
				t.Errorf("%s/%s buffered: 1 MiB took %v", sec.name, ds.name, d)
			}
			start = time.Now()
			r := newMaskingReader(&chunkReader{data: ds.data, size: 1}, m, nil)
			_, _ = io.Copy(io.Discard, r)
			if d := time.Since(start); d > budget {
				t.Errorf("%s/%s streamed at 1-byte reads: 1 MiB took %v", sec.name, ds.name, d)
			}
		}
	}
}
