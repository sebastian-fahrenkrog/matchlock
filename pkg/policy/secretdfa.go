package policy

import (
	"math/bits"
	"slices"
	"sync"
	"sync/atomic"
	"unicode/utf8"
)

// This file turns the encoding AST of secretmatch.go into a byte-level automaton
// and runs it as a lazily built DFA.
//
// Why not regexp: the standard library has no DFA, so every candidate position
// cost a full NFA simulation over the longest possible match, and a body made of
// pattern-starter bytes (& % \) took ~1 s per MiB. A DFA costs one table lookup
// per input byte whatever the content; the price is memory for the state table,
// which is why it is built lazily (only states the input actually reaches) and
// capped (the table is dropped and rebuilt when it outgrows its budget, so a
// hostile body degrades to NFA speed instead of exhausting memory). The budget
// counts everything a table owns -- transitions, state sets, index -- and the
// tables themselves live in a small process-wide pool (cachePool), so neither
// one hostile response nor many of them at once can grow the heap past
// maskCacheSlots * maskCacheBudget.
//
// One automaton holds every secret of a host: each secret is one pattern with
// its own accepting state, so a single pass decides which secret matched and
// the result cannot depend on the order secrets are visited in.
//
// The same automaton also answers the streaming question exactly: the DFA state
// after the last byte says whether any suffix of the data can still grow into a
// match, so the reader holds back precisely that suffix and nothing else.

// ---------------------------------------------------------------------------
// Byte NFA.
// ---------------------------------------------------------------------------

const (
	opMatch uint8 = iota // accepting state of pattern out
	opByte               // consume byte b, continue at out
	opSplit              // epsilon to edges[out : out+n]
)

// nfaProg is a Thompson-style NFA over bytes with one accepting state per
// pattern. It is immutable once built and shared by every scan of a matcher.
type nfaProg struct {
	op    []uint8
	b     []byte
	out   []int32
	n     []int32
	edges []int32
	start int32

	classOf  [256]uint16 // byte -> class; class 0 = byte no state consumes
	classRep []byte      // class -> its byte (index 0 unused)
	ncls     int
	nbyte    int // number of opByte states: the largest set a DFA state can hold
}

func (p *nfaProg) add(op uint8, b byte, out, n int32) int32 {
	p.op = append(p.op, op)
	p.b = append(p.b, b)
	p.out = append(p.out, out)
	p.n = append(p.n, n)
	return int32(len(p.op) - 1)
}

func (p *nfaProg) addBytes(bs []byte, next int32) int32 {
	for i := len(bs) - 1; i >= 0; i-- {
		next = p.add(opByte, bs[i], next, 0)
	}
	return next
}

func (p *nfaProg) addSplit(targets []int32) int32 {
	if len(targets) == 1 {
		return targets[0]
	}
	off := int32(len(p.edges))
	p.edges = append(p.edges, targets...)
	return p.add(opSplit, 0, off, int32(len(targets)))
}

// compile emits the states matching n followed by the continuation next and
// returns the entry state. Passing the continuation down (instead of patching
// fragments together afterwards) keeps shared tails shared.
func (p *nfaProg) compile(n *mnode, next int32) int32 {
	switch n.kind {
	case nChars:
		targets := make([]int32, 0, len(n.set))
		var enc [utf8.UTFMax]byte
		for _, r := range n.set {
			k := utf8.EncodeRune(enc[:], r)
			targets = append(targets, p.addBytes(enc[:k], next))
		}
		return p.addSplit(targets)
	case nBytes:
		return p.addBytes(n.raw, next)
	case nSeq:
		for i := len(n.kids) - 1; i >= 0; i-- {
			next = p.compile(n.kids[i], next)
		}
		return next
	case nAlt:
		targets := make([]int32, 0, len(n.kids))
		for _, k := range n.kids {
			targets = append(targets, p.compile(k, next))
		}
		return p.addSplit(targets)
	case nStar:
		t := next
		for i := 0; i < n.hi-n.lo; i++ { // optional copies, nested
			t = p.addSplit([]int32{p.compile(n.kids[0], t), next})
		}
		for i := 0; i < n.lo; i++ { // mandatory copies
			t = p.compile(n.kids[0], t)
		}
		return t
	}
	return next
}

// compileNFA builds the automaton for the patterns in roots (pattern i accepts
// with id i) and its byte classes: every byte some state consumes gets its own
// class, all others share class 0. That keeps a DFA row as wide as the patterns'
// alphabet rather than 256 entries.
func compileNFA(roots ...*mnode) *nfaProg {
	p := &nfaProg{}
	starts := make([]int32, 0, len(roots))
	for i, root := range roots {
		acc := p.add(opMatch, 0, int32(i), 0)
		starts = append(starts, p.compile(root, acc))
	}
	p.start = p.addSplit(starts)

	var used [256]bool
	for i, op := range p.op {
		if op == opByte {
			used[p.b[i]] = true
		}
	}
	p.classRep = []byte{0}
	for b := 0; b < 256; b++ {
		if used[b] {
			p.classOf[b] = uint16(len(p.classRep))
			p.classRep = append(p.classRep, byte(b))
		}
	}
	p.ncls = len(p.classRep)
	for _, op := range p.op {
		if op == opByte {
			p.nbyte++
		}
	}
	return p
}

// startIsolated reports whether no state of the start closure can be entered
// again after a byte has been consumed. The scanner relies on it: only then does
// "the unanchored DFA is in its start state" mean that no match is pending. It
// holds as long as no branch of the pattern begins with something optional.
func (p *nfaProg) startIsolated() bool {
	inStart := make([]bool, len(p.op))
	stack := []int32{p.start}
	for len(stack) > 0 {
		x := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if inStart[x] {
			continue
		}
		inStart[x] = true
		if p.op[x] == opSplit {
			stack = append(stack, p.edges[p.out[x]:p.out[x]+p.n[x]]...)
		}
	}
	// Everything reachable after one byte.
	seen := make([]bool, len(p.op))
	for x, op := range p.op {
		if op == opByte && inStart[x] {
			stack = append(stack, p.out[x])
		}
	}
	for len(stack) > 0 {
		x := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[x] {
			continue
		}
		seen[x] = true
		if inStart[x] {
			return false
		}
		switch p.op[x] {
		case opByte:
			stack = append(stack, p.out[x])
		case opSplit:
			stack = append(stack, p.edges[p.out[x]:p.out[x]+p.n[x]]...)
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// Lazy DFA.
// ---------------------------------------------------------------------------

const (
	dfaDead  int32 = 0 // no thread left (anchored mode only)
	dfaStart int32 = 1 // nothing consumed / no partial match live
)

// dfaEpoch hands out a process-wide unique number for every table reset, so a
// saved state id can be checked against the exact table it came from, whichever
// cache that was.
var dfaEpoch atomic.Uint64

// lazyDFA is the subset construction of an nfaProg, built on demand. In
// unanchored mode a fresh thread starts at every position, so the state is the
// set of all partial matches live at once and dfaStart means "none".
//
// The threads that start fresh are the same at every position (a few hundred
// NFA states: the first byte of every spelling of every form), and no start
// state is entered again later (startIsolated). An unanchored state therefore
// stores only the threads that have already consumed something; the start set
// is implied. That makes a state a dozen entries instead of several hundred,
// which is what lets a useful number of them fit a small budget.
//
// All storage is flat and capped: maxStates bounds every per-state slice and
// maxArena the state sets, both derived from one byte budget (see limit). A
// state that does not fit drops the whole table.
type lazyDFA struct {
	prog       *nfaProg
	unanchored bool
	budget     int // bytes this table may own
	avgSet     int // set entries per state the caps are laid out for
	maxStates  int
	maxArena   int

	trans  []int32  // state*ncls + class -> state, -1 = not built yet
	accept []int32  // pattern whose match ends exactly here (lowest id), -1 = none
	live   []bool   // some thread can still consume a byte
	idle   []bool   // no thread but the ones starting right here (unanchored)
	setOff []int32  // state s owns arena[setOff[s]:setOff[s+1]]
	arena  []int32  // sorted opByte states of every DFA state, back to back (unanchored: without the start set)
	hash   []uint32 // hash of each state's (set, accept)
	index  []int32  // open addressing over hash: state+1, 0 = empty
	epoch  uint64   // changes on every reset; invalidates saved state ids
	resets int

	startSet []int32
}

// dfaStateOverhead is what one state costs besides its transition row and its
// set: accept (4), live+idle (2), setOff (4), hash (4) and up to four index
// slots (16; the index is kept at most half full and doubles).
const dfaStateOverhead = 30

// limit splits the byte budget between the per-state tables and the sets,
// assuming avgSet entries per state. A floor keeps the automaton workable when
// the budget is smaller than a handful of states (tests force that; the default
// budget is three orders of magnitude above it).
func (d *lazyDFA) limit(avgSet int) {
	p := d.prog
	d.avgSet = avgSet
	perState := 4*p.ncls + dfaStateOverhead
	d.maxStates = d.budget / (perState + 4*avgSet)
	if d.maxStates < 8 {
		d.maxStates = 8
	}
	d.maxArena = (d.budget - d.maxStates*perState) / 4
	if floor := len(d.startSet) + 2*p.nbyte; d.maxArena < floor {
		d.maxArena = floor
	}
}

// rebalance runs when a full table is dropped: how large the sets were decides
// how the budget is split for the next one. Values that resemble themselves
// (aaaa...) keep many partial matches alive at once and need most of the room
// for sets; ordinary ones need nearly all of it for transitions. A slice that
// is larger than its new cap is released, so the total stays inside the budget.
// The split only moves when the sets have changed by more than a quarter:
// otherwise every reset would release and reallocate the tables, and the
// garbage would cost more heap than the tables themselves.
func (d *lazyDFA) rebalance() {
	n := d.states()
	if n < 64 {
		return
	}
	avg := len(d.arena)/n + 1
	want := avg + avg/4
	if want*4 <= d.avgSet*5 && want*4 >= d.avgSet*3 {
		return
	}
	d.limit(want)
	ncls := d.prog.ncls
	if cap(d.trans) > d.maxStates*ncls {
		d.trans = nil
	}
	if cap(d.accept) > d.maxStates {
		d.accept, d.live, d.idle, d.hash, d.setOff, d.index = nil, nil, nil, nil, nil, nil
	}
	if cap(d.arena) > d.maxArena {
		d.arena = nil
	}
}

// memBytes is the heap the table currently owns, by capacity.
func (d *lazyDFA) memBytes() int {
	return 4*cap(d.trans) + 4*cap(d.accept) + cap(d.live) + cap(d.idle) +
		4*cap(d.setOff) + 4*cap(d.arena) + 4*cap(d.hash) + 4*cap(d.index)
}

// extend grows s by n elements. Capacity doubles but never exceeds limit, so a
// table's footprint stays inside its budget instead of overshooting it by
// append's growth factor. The caller guarantees len(s)+n <= limit.
func extend[T any](s []T, n, limit int) []T {
	need := len(s) + n
	if need <= cap(s) {
		return s[:need]
	}
	c := 2 * cap(s)
	if c < 64 {
		c = 64
	}
	if c < need {
		c = need
	}
	if c > limit && limit >= need {
		c = limit
	}
	t := make([]T, need, c)
	copy(t, s)
	return t
}

func (d *lazyDFA) states() int { return len(d.accept) }

func (d *lazyDFA) set(s int32) []int32 { return d.arena[d.setOff[s]:d.setOff[s+1]] }

func (d *lazyDFA) reset() {
	d.rebalance()
	d.trans = d.trans[:0]
	d.accept = d.accept[:0]
	d.live = d.live[:0]
	d.idle = d.idle[:0]
	d.setOff = append(d.setOff[:0], 0)
	d.arena = d.arena[:0]
	d.hash = d.hash[:0]
	clear(d.index)
	d.epoch = dfaEpoch.Add(1)
	d.resets++
	if d.unanchored {
		// Never reached, and its (empty) set is the start state's: keep it out
		// of the index.
		d.insert(nil, -1, hashSet(nil, -1), false) // dfaDead
		d.insert(nil, -1, hashSet(nil, -1), true)  // dfaStart
		return
	}
	d.insert(nil, -1, hashSet(nil, -1), true)               // dfaDead
	d.insert(d.startSet, -1, hashSet(d.startSet, -1), true) // dfaStart
}

func hashSet(set []int32, acc int32) uint32 {
	h := uint32(2166136261) ^ uint32(acc)
	h *= 16777619
	for _, x := range set {
		h ^= uint32(x)
		h *= 16777619
	}
	return h
}

// lookup returns the state with exactly this set and accept id, or -1.
func (d *lazyDFA) lookup(set []int32, acc int32, h uint32) int32 {
	if len(d.index) == 0 {
		return -1
	}
	mask := uint32(len(d.index) - 1)
	for i := h & mask; ; i = (i + 1) & mask {
		e := d.index[i]
		if e == 0 {
			return -1
		}
		id := e - 1
		if d.hash[id] == h && d.accept[id] == acc && slices.Equal(d.set(id), set) {
			return id
		}
	}
}

func (d *lazyDFA) indexPut(id int32, h uint32) {
	mask := uint32(len(d.index) - 1)
	i := h & mask
	for d.index[i] != 0 {
		i = (i + 1) & mask
	}
	d.index[i] = id + 1
}

// fits reports whether one more state with a set of n entries stays inside the
// caps.
func (d *lazyDFA) fits(n int) bool {
	return d.states() < d.maxStates && len(d.arena)+n <= d.maxArena
}

func (d *lazyDFA) insert(set []int32, acc int32, h uint32, indexed bool) int32 {
	id := int32(d.states())
	ncls := d.prog.ncls
	d.trans = extend(d.trans, ncls, d.maxStates*ncls)
	row := d.trans[len(d.trans)-ncls:]
	for i := range row {
		row[i] = -1
	}
	d.accept = extend(d.accept, 1, d.maxStates)
	d.accept[id] = acc
	d.live = extend(d.live, 1, d.maxStates)
	d.live[id] = len(set) > 0
	d.idle = extend(d.idle, 1, d.maxStates)
	d.idle[id] = d.unanchored && len(set) == 0
	d.hash = extend(d.hash, 1, d.maxStates)
	d.hash[id] = h
	d.arena = extend(d.arena, len(set), d.maxArena)
	copy(d.arena[len(d.arena)-len(set):], set)
	d.setOff = extend(d.setOff, 1, d.maxStates+1)
	d.setOff[id+1] = int32(len(d.arena))

	if 2*(int(id)+1) > len(d.index) { // keep the index at most half full
		n := 2 * len(d.index)
		if n < 64 {
			n = 64
		}
		d.index = make([]int32, n)
		for s := int32(0); s < id; s++ {
			if d.unanchored && s == dfaDead {
				continue
			}
			d.indexPut(s, d.hash[s])
		}
	}
	if indexed {
		d.indexPut(id, h)
	}
	return id
}

// matchCache is the mutable half of a matcher: both DFAs plus scratch space. It
// is used by one scan at a time and comes from cachePool.
type matchCache struct {
	prog *nfaProg
	find lazyDFA // unanchored: where does a match end, is anything still live
	at   lazyDFA // anchored: longest match starting exactly here

	mark  []uint32
	gen   uint32
	stack []int32
	tmp   []int32
	bits  []uint64 // one bit per NFA state, all zero between calls (sortTmp)

	// What the start set turns into on each byte class, precomputed: the states
	// startNext[startOff[cls]:startOff[cls+1]] and the pattern accepted, if any.
	startNext []int32
	startOff  []int32
	startAcc  []int32
}

// newMatchCache builds a cache for prog whose two tables together stay within
// budget bytes.
func newMatchCache(prog *nfaProg, budget int) *matchCache {
	c := &matchCache{prog: prog, mark: make([]uint32, len(prog.op)), bits: make([]uint64, len(prog.op)/64+1)}
	// The unanchored table carries every partial match at once and needs the
	// larger share.
	c.find = lazyDFA{prog: prog, unanchored: true, budget: budget / 8 * 5}
	c.at = lazyDFA{prog: prog, budget: budget / 8 * 3}

	// Closure of the start state, shared by both DFAs.
	c.gen++
	c.closure(prog.start)
	slices.Sort(c.tmp)
	start := slices.Clone(c.tmp)
	c.find.startSet, c.at.startSet = start, start
	c.startOff = make([]int32, 1, prog.ncls+1)
	c.startAcc = make([]int32, prog.ncls)
	for cls := 0; cls < prog.ncls; cls++ {
		c.gen++
		c.tmp = c.tmp[:0]
		c.startAcc[cls] = c.advance(start, uint16(cls))
		slices.Sort(c.tmp)
		c.startNext = append(c.startNext, c.tmp...)
		c.startOff = append(c.startOff, int32(len(c.startNext)))
	}
	c.find.limit(16)
	c.at.limit(4)
	c.find.reset()
	c.at.reset()
	return c
}

// memBytes is the heap the cache owns besides the shared, immutable program.
func (c *matchCache) memBytes() int {
	return c.find.memBytes() + c.at.memBytes() + 4*cap(c.mark) + 4*cap(c.stack) + 4*cap(c.tmp) +
		4*cap(c.find.startSet) + 4*cap(c.startNext) + 4*cap(c.startOff) + 4*cap(c.startAcc) + 8*cap(c.bits)
}

// sortTmp sorts c.tmp, whose entries are distinct. A large set is sorted by
// marking its members in a bitmap and reading them back in order, which is
// several times cheaper than a comparison sort and matters when content keeps
// producing new states.
func (c *matchCache) sortTmp() {
	if len(c.tmp) < 48 {
		slices.Sort(c.tmp)
		return
	}
	lo, hi := c.tmp[0], c.tmp[0]
	for _, x := range c.tmp {
		c.bits[x>>6] |= 1 << (uint(x) & 63)
		if x < lo {
			lo = x
		}
		if x > hi {
			hi = x
		}
	}
	c.tmp = c.tmp[:0]
	for w := lo >> 6; w <= hi>>6; w++ {
		for word := c.bits[w]; word != 0; word &= word - 1 {
			c.tmp = append(c.tmp, w<<6|int32(bits.TrailingZeros64(word)))
		}
		c.bits[w] = 0
	}
}

// advance adds to c.tmp the states the threads in set reach on class cls and
// returns the lowest pattern id accepted on the way, or -1.
func (c *matchCache) advance(set []int32, cls uint16) int32 {
	acc := int32(-1)
	if cls == 0 {
		return acc
	}
	p := c.prog
	b := p.classRep[cls]
	for _, x := range set {
		if p.b[x] != b {
			continue
		}
		if a := c.closure(p.out[x]); a >= 0 && (acc < 0 || a < acc) {
			acc = a
		}
	}
	return acc
}

// closure adds the byte-consuming states reachable from s through epsilon edges
// to c.tmp and returns the lowest pattern id whose accepting state is among
// them, or -1.
func (c *matchCache) closure(s int32) int32 {
	p := c.prog
	acc := int32(-1)
	c.stack = append(c.stack[:0], s)
	for len(c.stack) > 0 {
		x := c.stack[len(c.stack)-1]
		c.stack = c.stack[:len(c.stack)-1]
		if c.mark[x] == c.gen {
			continue
		}
		c.mark[x] = c.gen
		switch p.op[x] {
		case opMatch:
			if id := p.out[x]; acc < 0 || id < acc {
				acc = id
			}
		case opByte:
			c.tmp = append(c.tmp, x)
		case opSplit:
			c.stack = append(c.stack, p.edges[p.out[x]:p.out[x]+p.n[x]]...)
		}
	}
	return acc
}

// step builds (or finds) the state reached from s on class cls and records the
// transition. The returned id is valid even when the table was reset.
func (c *matchCache) step(d *lazyDFA, s int32, cls uint16) int32 {
	p := c.prog
	c.gen++
	if c.gen == 0 { // wrapped: stale marks could alias the new generation
		clear(c.mark)
		c.gen = 1
	}
	c.tmp = c.tmp[:0]
	acc := c.advance(d.set(s), cls)
	if d.unanchored {
		// The threads that started at this byte; the ones starting at the next
		// are implied by the state.
		if a := c.startAcc[cls]; a >= 0 && (acc < 0 || a < acc) {
			acc = a
		}
		for _, x := range c.startNext[c.startOff[cls]:c.startOff[cls+1]] {
			if c.mark[x] != c.gen {
				c.mark[x] = c.gen
				c.tmp = append(c.tmp, x)
			}
		}
	}
	c.sortTmp()
	h := hashSet(c.tmp, acc)
	if id := d.lookup(c.tmp, acc, h); id >= 0 {
		d.trans[int(s)*p.ncls+int(cls)] = id
		return id
	}
	if !d.fits(len(c.tmp)) {
		d.reset() // s is gone with the table; only the target survives
		if id := d.lookup(c.tmp, acc, h); id >= 0 {
			return id
		}
		return d.insert(c.tmp, acc, h, true)
	}
	id := d.insert(c.tmp, acc, h, true)
	d.trans[int(s)*p.ncls+int(cls)] = id
	return id
}

// runFind advances the unanchored DFA over buf[i:] from state s. It stops right
// after the first byte that completes a match (hit) or at the end of buf. last
// tracks the latest index at which no partial match was live: every thread that
// is live afterwards started at or after it.
func (c *matchCache) runFind(buf []byte, i int, s int32, last int) (int, int32, int, bool) {
	d := &c.find
	classOf := &c.prog.classOf
	ncls := c.prog.ncls
	for i < len(buf) {
		cls := classOf[buf[i]]
		nx := d.trans[int(s)*ncls+int(cls)]
		if nx < 0 {
			nx = c.step(d, s, cls)
		}
		s = nx
		i++
		if s == dfaStart {
			last = i
			continue
		}
		if d.accept[s] >= 0 {
			return i, s, last, true
		}
	}
	return i, s, last, false
}

// replayFind returns the unanchored state after buf, read from the start state.
// A scanner uses it to get its position back when the table it was using has
// been reset or handed to someone else in the meantime.
func (c *matchCache) replayFind(buf []byte) int32 {
	d := &c.find
	s := dfaStart
	for _, b := range buf {
		cls := c.prog.classOf[b]
		nx := d.trans[int(s)*c.prog.ncls+int(cls)]
		if nx < 0 {
			nx = c.step(d, s, cls)
		}
		s = nx
	}
	return s
}

// ---------------------------------------------------------------------------
// Cache pool: the hard bound on matcher memory for the whole process.
// ---------------------------------------------------------------------------

const (
	// maskCacheSlots is how many scans may run at the same time, process-wide.
	maskCacheSlots = 4
	// maskCacheBudget caps what one cache's two tables may own, in bytes. It is
	// a ceiling, not a reservation: tables grow with the states the content
	// actually reaches, and ordinary responses stay in the tens of kilobytes.
	// 24 MiB holds about 34,000 + 20,000 states, enough that even content built
	// to reach as many states as possible is scanned without dropping tables
	// all the time (measured: a 64-character all-punctuation password needs
	// about 28,000 + 22,000).
	maskCacheBudget = 24 << 20
)

// cachePool owns a fixed number of match caches. A scan borrows one for the
// time it spends on the CPU -- one Read's worth of bytes, one buffered body, one
// header value -- and never while it waits for the network, so a slow or
// never-ending response cannot keep others from being masked. When every cache
// is busy a scan waits; it never proceeds unmasked. Total table memory is at
// most slots * budget however many responses, hosts or sandboxes are active.
//
// Waiters are served first come, first served: a released cache is handed
// straight to the oldest waiter, so a scan that keeps coming back for more
// cannot overtake one that has been waiting. A long scan gives its cache back
// between slices of work while others wait (see scanner.yield), so the wait is
// bounded by a few slices, not by the longest body in the queue.
//
// A free cache is chosen by affinity: the one already warm for the program,
// else the one used least recently. Two programs taking turns then keep a
// cache each instead of rebuilding a shared one on every Read.
type cachePool struct {
	slots  []cacheSlot
	budget int
	clock  atomic.Uint64 // use counter for least-recently-used choice

	mu     sync.Mutex
	queue  []chan int // waiters, oldest first; each receives a slot index
	nwait  atomic.Int32
	builds atomic.Int64 // caches built, for tests
}

type cacheSlot struct {
	busy    atomic.Bool
	owner   atomic.Pointer[nfaProg] // program the cache is warm for; advisory
	lastUse atomic.Uint64           // pool clock at the last acquire
	c       *matchCache             // touched only while busy is held
}

func newCachePool(slots, budget int) *cachePool {
	return &cachePool{slots: make([]cacheSlot, slots), budget: budget}
}

// maskPool is the process-wide pool. A variable so tests can run against a
// pool of their own size.
var maskPool = newCachePool(maskCacheSlots, maskCacheBudget)

// tryPick claims a free slot, preferring the hinted one (the slot the caller
// used last) and any other slot warm for prog, then the least recently used.
// It returns -1 when every slot is busy.
func (p *cachePool) tryPick(prog *nfaProg, hint int) int {
	if hint >= 0 && hint < len(p.slots) && p.slots[hint].owner.Load() == prog &&
		p.slots[hint].busy.CompareAndSwap(false, true) {
		return hint
	}
	for i := range p.slots {
		sl := &p.slots[i]
		if sl.owner.Load() == prog && sl.busy.CompareAndSwap(false, true) {
			return i
		}
	}
	for {
		best := -1
		var bestUse uint64
		for i := range p.slots {
			sl := &p.slots[i]
			if sl.busy.Load() {
				continue
			}
			if u := sl.lastUse.Load(); best < 0 || u < bestUse {
				best, bestUse = i, u
			}
		}
		if best < 0 {
			return -1
		}
		if p.slots[best].busy.CompareAndSwap(false, true) {
			return best
		}
	}
}

// acquire borrows a cache bound to prog, waiting for one if all are in use.
// hint is the slot the caller used last (or -1).
func (p *cachePool) acquire(prog *nfaProg, hint int) (*matchCache, int) {
	i := -1
	if p.nwait.Load() == 0 {
		i = p.tryPick(prog, hint)
	}
	if i < 0 {
		p.mu.Lock()
		if len(p.queue) == 0 {
			i = p.tryPick(prog, hint)
		}
		if i < 0 {
			ch := make(chan int, 1)
			p.queue = append(p.queue, ch)
			p.nwait.Add(1)
			p.mu.Unlock()
			i = <-ch
		} else {
			p.mu.Unlock()
		}
	}
	sl := &p.slots[i]
	sl.lastUse.Store(p.clock.Add(1))
	if sl.c == nil || sl.c.prog != prog {
		sl.c = nil // drop the old tables before building new ones
		sl.c = newMatchCache(prog, p.budget)
		sl.owner.Store(prog)
		p.builds.Add(1)
	}
	return sl.c, i
}

// release returns slot i: to the oldest waiter if there is one (the slot stays
// busy and changes hands), otherwise to the free slots. Both happen under mu,
// so a scan that has just found every slot busy and queued up cannot miss it.
func (p *cachePool) release(i int) {
	p.mu.Lock()
	if len(p.queue) > 0 {
		ch := p.queue[0]
		p.queue[0] = nil
		p.queue = p.queue[1:]
		p.nwait.Add(-1)
		p.mu.Unlock()
		ch <- i
		return
	}
	p.slots[i].busy.Store(false)
	p.mu.Unlock()
}

// contended reports whether a scan is waiting for a cache.
func (p *cachePool) contended() bool { return p.nwait.Load() > 0 }

// queued is the number of scans waiting for a cache.
func (p *cachePool) queued() int { return int(p.nwait.Load()) }

// memBytes sums what the pool's caches own. Only meaningful while no scan runs.
func (p *cachePool) memBytes() int {
	total := 0
	for i := range p.slots {
		if c := p.slots[i].c; c != nil {
			total += c.memBytes()
		}
	}
	return total
}
