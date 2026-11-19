package policy

import (
	"io"
	"strings"
	"testing"
)

// benchChunkReader yields the data in fixed-size reads, to measure the streaming
// masker under small reads (the unfavourable case the review flagged).
type benchChunkReader struct {
	data []byte
	pos  int
	size int
}

func (c *benchChunkReader) Read(p []byte) (int, error) {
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

func benchFill(unit string, n int) []byte {
	var b strings.Builder
	for b.Len() < n {
		b.WriteString(unit)
	}
	return []byte(b.String()[:n])
}

func benchMatcher(tb testing.TB) *secretMatcher {
	tb.Helper()
	m := buildSecretMatcher(`S3cr3t-P@ssw0rd!wörd"x`, "SANDBOX_SECRET_deadbeefcafef00d")
	if m == nil {
		tb.Fatal("nil matcher")
	}
	return m
}

func BenchmarkMaskBuffered(b *testing.B) {
	const sz = 1 << 20
	cases := []struct {
		name string
		data []byte
	}{
		{"realistic-html", benchFill(`<div class="row"><label>Username</label><input value=""> <p>Welcome back, please sign in.</p></div>`, sz)},
		{"realistic-json", benchFill(`{"id":12345,"name":"Example","status":"active","tags":["a","b"],"created_at":"2026-01-02T03:04:05Z"},`, sz)},
		{"adversarial-mixed", benchFill(`line content &amp; %20 ä abc/def `, sz)},
		{"value-chars", benchFill(`S3cr3t-P@ssw0rd!wörd"x`, sz)},
		{"amp-pct-bslash", benchFill(`&%\`, sz)},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			m := benchMatcher(b)
			b.SetBytes(int64(len(tc.data)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = m.maskAll(tc.data)
			}
		})
	}
}

func BenchmarkMaskStreaming(b *testing.B) {
	const sz = 1 << 20
	data := benchFill(`<div class="row"><label>Username</label><input value=""> <p>Welcome back, please sign in.</p></div>`, sz)
	for _, readSize := range []int{1, 16, 4096} {
		b.Run("html-read-"+itoa(readSize), func(b *testing.B) {
			m := benchMatcher(b)
			b.SetBytes(int64(len(data)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				r := chainMaskingReaders(&benchChunkReader{data: data, size: readSize}, []*secretMatcher{m}, nil)
				_, _ = io.Copy(io.Discard, r)
			}
		})
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
