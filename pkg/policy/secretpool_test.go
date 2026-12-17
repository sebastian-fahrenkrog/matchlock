package policy

import (
	"bytes"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Two matchers read in turn while every cache has already been handed out to
// other matchers. Each must get its own warm cache back instead of both taking
// the same one and rebuilding it on every Read.
func TestCachePool_AlternatingMatchersKeepTheirCaches(t *testing.T) {
	pool := useMaskPool(t, 4, maskCacheBudget)
	for i := 0; i < 4; i++ {
		m := buildSecretMatcher(fmt.Sprintf("other-secret-%04d-xyz", i), "PH_OTHER")
		_ = m.maskAll([]byte("warm up " + fmt.Sprintf("other-secret-%04d-xyz", i)))
	}
	require.EqualValues(t, 4, pool.builds.Load())

	unit := `{"id":12345,"name":"Example","status":"active","tags":["a","b"]},`
	data := bytes.Repeat([]byte(unit), (256<<10)/len(unit))
	va, vb := "geheim-wert-aaaa-xyz", "geheim-wert-bbbb-xyz"
	inA := append(append([]byte{}, data...), va...)
	inB := append(append([]byte{}, data...), vb...)
	ma, mb := buildSecretMatcher(va, "PH_A"), buildSecretMatcher(vb, "PH_B")
	ra := newMaskingReader(&chunkReader{data: inA, size: 16}, ma, nil)
	rb := newMaskingReader(&chunkReader{data: inB, size: 16}, mb, nil)

	var outA, outB bytes.Buffer
	buf := make([]byte, 64<<10)
	for doneA, doneB := false, false; !doneA || !doneB; {
		if !doneA {
			n, err := ra.Read(buf)
			outA.Write(buf[:n])
			doneA = err != nil
		}
		if !doneB {
			n, err := rb.Read(buf)
			outB.Write(buf[:n])
			doneB = err != nil
		}
	}
	assert.Equal(t, string(data)+"PH_A", outA.String())
	assert.Equal(t, string(data)+"PH_B", outB.String())
	// One build each for A and B; anything more is the ping-pong.
	assert.LessOrEqual(t, pool.builds.Load()-4, int64(2), "caches rebuilt while two matchers alternate")
}

// A slot a scanner used last but that now belongs to another program is no
// shortcut: the hint must not take a cache away from its owner.
func TestCachePool_HintDoesNotStealAnotherOwnersCache(t *testing.T) {
	pool := useMaskPool(t, 2, maskCacheBudget)
	ma := buildSecretMatcher("geheim-wert-aaaa-xyz", "PH_A")
	mb := buildSecretMatcher("geheim-wert-bbbb-xyz", "PH_B")
	_, ia := pool.acquire(ma.prog, -1)
	pool.release(ia)
	_, ib := pool.acquire(mb.prog, ia) // hint points at A's cache
	pool.release(ib)
	assert.NotEqual(t, ia, ib, "B took A's warm cache although another one was free")
}

// Waiters are served in the order they arrived: a response that starts waiting
// after others is not served before them, and one that waits first is not
// overtaken by a stream that keeps coming back for more.
func TestCachePool_WaitersAreServedInOrder(t *testing.T) {
	pool := useMaskPool(t, 1, maskCacheBudget)
	m := buildSecretMatcher("geheim-wert-aaaa-xyz", "PH_A")
	_, held := pool.acquire(m.prog, -1)

	var mu sync.Mutex
	var order []int
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, s := pool.acquire(m.prog, -1)
			mu.Lock()
			order = append(order, i)
			mu.Unlock()
			pool.release(s)
		}(i)
		// Let goroutine i queue up before the next one starts.
		require.Eventually(t, func() bool { return pool.queued() == i+1 }, 2*time.Second, time.Millisecond)
	}
	pool.release(held)
	wg.Wait()
	assert.Equal(t, []int{0, 1, 2, 3, 4, 5, 6, 7}, order)
}

// A new small response next to many hostile ones (a self-similar secret, the
// worst case for the matcher) waits for a cache only briefly: waiters are served
// in order, and a long scan gives its cache back between slices of work.
func TestCachePool_NewResponseWaitsBrieflyUnderHostileLoad(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test")
	}
	v := strings.Repeat("a", 63) + "b"
	e, ph := bodySecretEngine(t, v, "POST /post")
	m := e.valueMatcher(v, ph)
	require.NotNil(t, m)
	useMaskPool(t, maskCacheSlots, maskCacheBudget)

	size, loaders := 512<<10, 24
	if raceEnabled {
		// The race detector slows every step down tenfold; the ordering and
		// time slicing are checked just as well with less load.
		size, loaders = 128<<10, 8
	}
	hostile := hostileBody(v, size, 1)
	for _, mode := range []string{"buffered", "stream"} {
		t.Run(mode, func(t *testing.T) {
			stop := make(chan struct{})
			probes := make(chan []time.Duration, 1)
			go func() {
				var ds []time.Duration
				small := []byte("some small response with " + v + " inside")
				want := "some small response with " + ph + " inside"
				for {
					select {
					case <-stop:
						probes <- ds
						return
					default:
					}
					st := time.Now()
					got := string(m.maskAll(small))
					ds = append(ds, time.Since(st))
					if got != want {
						t.Errorf("probe not masked: %q", got)
					}
					time.Sleep(2 * time.Millisecond)
				}
			}()
			var wg sync.WaitGroup
			for g := 0; g < loaders; g++ {
				wg.Add(1)
				go func(g int) {
					defer wg.Done()
					if mode == "buffered" {
						_ = m.maskAll(hostile)
						return
					}
					r := newMaskingReader(&chunkReader{data: hostile, size: 1000 + 37*g}, m, nil)
					_, _ = io.Copy(io.Discard, r)
				}(g)
			}
			wg.Wait()
			close(stop)
			ds := <-probes
			require.NotEmpty(t, ds)
			sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
			worst := ds[len(ds)-1]
			t.Logf("%s: %d probes, median %v, max %v", mode, len(ds), ds[len(ds)/2], worst)
			limit := 300 * time.Millisecond
			if raceEnabled {
				limit = 3 * time.Second
			}
			assert.Less(t, worst, limit, "a new response waited too long for a cache")
		})
	}
}
