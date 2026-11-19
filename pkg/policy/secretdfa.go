package policy

import (
	"encoding/binary"
	"slices"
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
// hostile body degrades to NFA speed instead of exhausting memory).
//
// The same automaton also answers the streaming question exactly: the DFA state
// after the last byte says whether any suffix of the data can still grow into a
// match, so the reader holds back precisely that suffix and nothing else.

// ---------------------------------------------------------------------------
// Byte NFA.
// ---------------------------------------------------------------------------

const (
	opMatch uint8 = iota // accepting state
	opByte               // consume byte b, continue at out
	opSplit              // epsilon to edges[out : out+n]
)

// nfaProg is a Thompson-style NFA over bytes. State 0 is the single accepting
// state. It is immutable once built and shared by every scan of a matcher.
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

// compileNFA builds the automaton for root and its byte classes: every byte some
// state consumes gets its own class, all others share class 0. That keeps a DFA
// row as wide as the pattern's alphabet rather than 256 entries.
func compileNFA(root *mnode) *nfaProg {
	p := &nfaProg{}
	p.add(opMatch, 0, 0, 0)
	p.start = p.compile(root, 0)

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

// dfaTableBudget caps one DFA's transition table in bytes. Past it the table is
// dropped and rebuilt from the states the input reaches next. A variable only so
// a test can force resets.
var dfaTableBudget = 8 << 20

// lazyDFA is the subset construction of an nfaProg, built on demand. In
// unanchored mode a fresh thread starts at every position, so the state is the
// set of all partial matches live at once and dfaStart means "none".
type lazyDFA struct {
	prog       *nfaProg
	unanchored bool
	maxStates  int

	trans  []int32   // state*ncls + class -> state, -1 = not built yet
	accept []bool    // a match ends exactly here
	live   []bool    // some thread can still consume a byte
	sets   [][]int32 // sorted opByte states of each DFA state
	index  map[string]int32
	epoch  int // bumped on every table reset; invalidates saved state ids

	startSet []int32
}

// matchCache is the mutable half of a matcher: both DFAs plus scratch space. It
// is used by one scan at a time and pooled per matcher, so the hot path takes no
// lock and a warm table is reused by the next response.
type matchCache struct {
	prog *nfaProg
	find lazyDFA // unanchored: where does a match end, is anything still live
	at   lazyDFA // anchored: longest match starting exactly here

	mark  []uint32
	gen   uint32
	stack []int32
	tmp   []int32
	key   []byte
}

func newMatchCache(prog *nfaProg) *matchCache {
	c := &matchCache{prog: prog, mark: make([]uint32, len(prog.op))}
	maxStates := dfaTableBudget / (4 * prog.ncls)
	if maxStates < 8 {
		maxStates = 8
	}
	c.find = lazyDFA{prog: prog, unanchored: true, maxStates: maxStates}
	c.at = lazyDFA{prog: prog, maxStates: maxStates}

	// Closure of the start state, shared by both DFAs.
	c.gen++
	c.tmp = c.tmp[:0]
	c.closure(prog.start)
	slices.Sort(c.tmp)
	start := slices.Clone(c.tmp)
	c.find.startSet, c.at.startSet = start, start
	c.find.reset()
	c.at.reset()
	return c
}

// closure adds the byte-consuming states reachable from s through epsilon edges
// to c.tmp and reports whether the accepting state is among them.
func (c *matchCache) closure(s int32) (matched bool) {
	p := c.prog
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
			matched = true
		case opByte:
			c.tmp = append(c.tmp, x)
		case opSplit:
			c.stack = append(c.stack, p.edges[p.out[x]:p.out[x]+p.n[x]]...)
		}
	}
	return matched
}

func (d *lazyDFA) reset() {
	d.trans = d.trans[:0]
	d.accept = d.accept[:0]
	d.live = d.live[:0]
	d.sets = d.sets[:0]
	d.index = make(map[string]int32)
	d.epoch++
	d.insert(nil, nil, false)        // dfaDead
	d.insert(nil, d.startSet, false) // dfaStart
}

func setKey(dst []byte, set []int32, accept bool) []byte {
	dst = dst[:0]
	if accept {
		dst = append(dst, 1)
	} else {
		dst = append(dst, 0)
	}
	for _, s := range set {
		dst = binary.LittleEndian.AppendUint32(dst, uint32(s))
	}
	return dst
}

func (d *lazyDFA) insert(key []byte, set []int32, accept bool) int32 {
	id := int32(len(d.sets))
	d.sets = append(d.sets, slices.Clone(set))
	d.accept = append(d.accept, accept)
	d.live = append(d.live, len(set) > 0)
	for i := 0; i < d.prog.ncls; i++ {
		d.trans = append(d.trans, -1)
	}
	if key == nil {
		key = setKey(nil, set, accept)
	}
	d.index[string(key)] = id
	return id
}

// step builds (or finds) the state reached from s on class cls and records the
// transition. The returned id is valid even when the table was reset.
func (c *matchCache) step(d *lazyDFA, s int32, cls uint16) int32 {
	p := c.prog
	c.gen++
	c.tmp = c.tmp[:0]
	matched := false
	if cls != 0 {
		b := p.classRep[cls]
		for _, x := range d.sets[s] {
			if p.b[x] == b && c.closure(p.out[x]) {
				matched = true
			}
		}
	}
	if d.unanchored {
		for _, x := range d.startSet {
			if c.mark[x] != c.gen {
				c.mark[x] = c.gen
				c.tmp = append(c.tmp, x)
			}
		}
	}
	slices.Sort(c.tmp)
	c.key = setKey(c.key, c.tmp, matched)
	if id, ok := d.index[string(c.key)]; ok {
		d.trans[int(s)*p.ncls+int(cls)] = id
		return id
	}
	if len(d.sets) >= d.maxStates {
		d.reset() // s is gone with the table; only the target survives
		if id, ok := d.index[string(c.key)]; ok {
			return id
		}
		return d.insert(c.key, c.tmp, matched)
	}
	id := d.insert(c.key, c.tmp, matched)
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
		if d.accept[s] {
			return i, s, last, true
		}
	}
	return i, s, last, false
}

// runAt continues the anchored DFA from state s over b. It returns the length of
// the longest match that ends within b (-1 if none ended there), the state after
// the last byte it consumed and whether that state can still extend.
func (c *matchCache) runAt(s int32, b []byte) (matchLen int, end int32, alive bool) {
	d := &c.at
	classOf := &c.prog.classOf
	ncls := c.prog.ncls
	matchLen = -1
	for i := 0; i < len(b); i++ {
		cls := classOf[b[i]]
		nx := d.trans[int(s)*ncls+int(cls)]
		if nx < 0 {
			nx = c.step(d, s, cls)
		}
		s = nx
		if d.accept[s] {
			matchLen = i + 1
		}
		if !d.live[s] {
			return matchLen, s, false
		}
	}
	return matchLen, s, d.live[s]
}
