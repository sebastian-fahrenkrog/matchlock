package policy

import (
	"bufio"
	"encoding/binary"
	"io"
	"unicode/utf8"

	"github.com/jingkaihe/matchlock/internal/errx"
	"github.com/jingkaihe/matchlock/pkg/api"
)

// WebSocket frame layout (RFC 6455 section 5.2).
const (
	wsOpContinuation = 0x0
	wsOpText         = 0x1
	wsOpBinary       = 0x2
	wsOpClose        = 0x8

	wsMaxControlPayload = 125
	// wsChunk is how much of a data frame's payload is read, masked and passed
	// on at a time. A frame up to this size leaves as one frame; a larger one
	// leaves as several fragments of the same message, which RFC 6455 section
	// 5.4 allows an intermediary to do when no extension is negotiated.
	wsChunk = 64 * 1024
)

// wsMaskingReader masks reflected secrets in the server->guest half of a
// WebSocket tunnel. Replacing a value changes the payload length, so the raw
// stream cannot simply be run through maskingReader: the frame header would
// still announce the old length and the client would lose frame sync. Instead
// the frames are parsed, the payload of the data frames is masked, and every
// frame is written out again with a header that fits.
//
//   - The payloads of a message's fragments are one stream to the scanner, so a
//     value split across fragments is masked whole. Bytes that may be the
//     beginning of a value are held until the next fragment decides.
//   - At the end of a message nothing is held back (the client is waiting for
//     it), but the scanner keeps its context: a value that starts in one
//     message and ends in the next has its second part masked. The first part
//     has left by then; that is the one case where a piece of a value passes.
//   - Control frames (ping, pong, close) pass in place, also between the
//     fragments of a message; their payload is masked on its own and cut to the
//     125 bytes a control frame may carry.
//   - Server frames must be unmasked and, because the upgrade request had its
//     extensions stripped, must not set a reserved bit. Anything else -- a
//     masked frame, a compressed one, an unknown opcode, a continuation without
//     a message -- ends the tunnel rather than passing unchecked.
type wsMaskingReader struct {
	src *bufio.Reader
	m   *secretMatcher
	sc  scanner

	out    []byte
	outOff int
	err    error
	rbuf   []byte

	inMessage bool  // a data message is open (its final fragment not yet read)
	msgOpcode byte  // opcode of the open message
	started   bool  // a frame of the open message has been written
	remaining int64 // payload bytes of the current data frame still to read
	frameFin  bool  // the current data frame is the message's last
	inFrame   bool
}

func newWSMaskingReader(src io.Reader, m *secretMatcher) *wsMaskingReader {
	br, ok := src.(*bufio.Reader)
	if !ok {
		br = bufio.NewReader(src)
	}
	return &wsMaskingReader{src: br, m: m, sc: newScanner(m)}
}

func (r *wsMaskingReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for r.outOff == len(r.out) {
		if r.err != nil {
			return 0, r.err
		}
		r.out, r.outOff = r.out[:0], 0
		r.err = r.step()
	}
	n := copy(p, r.out[r.outOff:])
	r.outOff += n
	return n, nil
}

func wsProtocolError(format string, args ...any) error {
	return errx.With(api.ErrResponseMask, ": websocket: "+format, args...)
}

// appendWSFrameHeader writes the header of an unmasked frame.
func appendWSFrameHeader(dst []byte, fin bool, opcode byte, n int) []byte {
	b0 := opcode
	if fin {
		b0 |= 0x80
	}
	switch {
	case n <= 125:
		return append(dst, b0, byte(n))
	case n <= 0xFFFF:
		return append(dst, b0, 126, byte(n>>8), byte(n))
	default:
		dst = append(dst, b0, 127)
		return binary.BigEndian.AppendUint64(dst, uint64(n))
	}
}

// step reads one frame header, or one chunk of the current data frame, and
// appends the frames to send for it to r.out.
func (r *wsMaskingReader) step() error {
	if !r.inFrame {
		return r.readHeader()
	}
	return r.readPayload()
}

func (r *wsMaskingReader) readHeader() error {
	var h [2]byte
	if _, err := io.ReadFull(r.src, h[:]); err != nil {
		return err
	}
	fin := h[0]&0x80 != 0
	opcode := h[0] & 0x0F
	if h[0]&0x70 != 0 {
		return wsProtocolError("frame uses a reserved bit (compression or another extension), which cannot be masked")
	}
	if h[1]&0x80 != 0 {
		return wsProtocolError("masked frame from the server")
	}
	length := int64(h[1] & 0x7F)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r.src, ext[:]); err != nil {
			return err
		}
		length = int64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r.src, ext[:]); err != nil {
			return err
		}
		v := binary.BigEndian.Uint64(ext[:])
		if v>>63 != 0 {
			return wsProtocolError("frame length out of range")
		}
		length = int64(v)
	}

	switch {
	case opcode >= wsOpClose:
		if opcode > 0xA {
			return wsProtocolError("unknown control opcode %#x", opcode)
		}
		if !fin || length > wsMaxControlPayload {
			return wsProtocolError("fragmented or oversized control frame")
		}
		return r.control(opcode, int(length))
	case opcode == wsOpContinuation:
		if !r.inMessage {
			return wsProtocolError("continuation frame without a message")
		}
	case opcode == wsOpText || opcode == wsOpBinary:
		if r.inMessage {
			return wsProtocolError("new message before the previous one ended")
		}
		r.inMessage, r.msgOpcode, r.started = true, opcode, false
	default:
		return wsProtocolError("unknown opcode %#x", opcode)
	}
	r.inFrame, r.remaining, r.frameFin = true, length, fin
	if length == 0 {
		return r.readPayload()
	}
	return nil
}

// control passes one control frame on, its payload masked on its own.
func (r *wsMaskingReader) control(opcode byte, n int) error {
	payload := make([]byte, n)
	if _, err := io.ReadFull(r.src, payload); err != nil {
		return err
	}
	payload = r.m.maskAll(payload)
	if len(payload) > wsMaxControlPayload {
		payload = payload[:wsMaxControlPayload]
		// A close reason must stay valid UTF-8 after the cut.
		for opcode == wsOpClose && len(payload) > 2 && !utf8.Valid(payload[2:]) {
			payload = payload[:len(payload)-1]
		}
	}
	r.out = appendWSFrameHeader(r.out, true, opcode, len(payload))
	r.out = append(r.out, payload...)
	return nil
}

// readPayload reads the next chunk of the current data frame, masks it and
// writes what is decided as one frame of the message.
func (r *wsMaskingReader) readPayload() error {
	if r.rbuf == nil {
		r.rbuf = make([]byte, wsChunk)
	}
	n := len(r.rbuf)
	if int64(n) > r.remaining {
		n = int(r.remaining)
	}
	if _, err := io.ReadFull(r.src, r.rbuf[:n]); err != nil {
		return err
	}
	r.remaining -= int64(n)
	last := r.remaining == 0 && r.frameFin
	mode := scanMore
	if last {
		mode = scanBoundary
	}
	r.sc.out = r.sc.out[:0]
	r.sc.feed(r.rbuf[:n], mode)
	payload := r.sc.out

	if r.remaining == 0 {
		r.inFrame = false
	}
	if len(payload) == 0 && !last {
		return nil // everything is held; it leaves with a later fragment
	}
	opcode := byte(wsOpContinuation)
	if !r.started {
		opcode = r.msgOpcode
	}
	r.out = appendWSFrameHeader(r.out, last, opcode, len(payload))
	r.out = append(r.out, payload...)
	r.started = true
	if last {
		r.inMessage = false
	}
	return nil
}
