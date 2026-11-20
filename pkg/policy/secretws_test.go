package policy

import (
	"bytes"
	"encoding/binary"
	"io"
	"strings"
	"testing"

	"github.com/jingkaihe/matchlock/pkg/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type wsTestFrame struct {
	fin     bool
	opcode  byte
	payload string
}

// wsEncode writes unmasked frames the way a server does.
func wsEncode(frames ...wsTestFrame) []byte {
	var out []byte
	for _, f := range frames {
		out = appendWSFrameHeader(out, f.fin, f.opcode, len(f.payload))
		out = append(out, f.payload...)
	}
	return out
}

// wsDecode parses a frame stream strictly, the way a client does: a wrong
// length header shows up as a broken or leftover frame.
func wsDecode(t *testing.T, wire []byte) []wsTestFrame {
	t.Helper()
	var frames []wsTestFrame
	for len(wire) > 0 {
		require.GreaterOrEqual(t, len(wire), 2, "truncated frame header")
		require.Zero(t, wire[0]&0x70, "reserved bits")
		require.Zero(t, wire[1]&0x80, "mask bit")
		f := wsTestFrame{fin: wire[0]&0x80 != 0, opcode: wire[0] & 0x0F}
		n := int(wire[1] & 0x7F)
		wire = wire[2:]
		switch n {
		case 126:
			n = int(binary.BigEndian.Uint16(wire))
			wire = wire[2:]
		case 127:
			n = int(binary.BigEndian.Uint64(wire))
			wire = wire[8:]
		}
		require.GreaterOrEqual(t, len(wire), n, "frame announces more payload than follows")
		f.payload = string(wire[:n])
		wire = wire[n:]
		frames = append(frames, f)
	}
	return frames
}

// wsMessages reassembles data messages and lists control frames in place.
func wsMessages(t *testing.T, frames []wsTestFrame) []wsTestFrame {
	t.Helper()
	var out []wsTestFrame
	open := false
	var cur wsTestFrame
	for _, f := range frames {
		switch {
		case f.opcode >= wsOpClose:
			require.True(t, f.fin, "control frames are never fragmented")
			require.LessOrEqual(t, len(f.payload), wsMaxControlPayload)
			out = append(out, f)
		case f.opcode == wsOpContinuation:
			require.True(t, open, "continuation without a message")
			cur.payload += f.payload
		default:
			require.False(t, open, "message started inside another")
			cur, open = wsTestFrame{opcode: f.opcode}, true
			cur.payload = f.payload
		}
		if f.opcode < wsOpClose && f.fin {
			cur.fin = true
			out = append(out, cur)
			open = false
		}
	}
	require.False(t, open, "last message not finished")
	return out
}

const wsSecret = "geheim-wert-1234"

func wsMasker(t *testing.T) (func(io.Reader) io.Reader, string) {
	t.Helper()
	e, ph := bodySecretEngine(t, wsSecret, "POST /post")
	mask := e.WebSocketFrameMasker("app.guestoo.de:443")
	require.NotNil(t, mask)
	return mask, ph
}

func wsRun(t *testing.T, mask func(io.Reader) io.Reader, wire []byte, readSize int) []byte {
	t.Helper()
	got, err := io.ReadAll(mask(&chunkReader{data: wire, size: readSize}))
	require.NoError(t, err)
	return got
}

var wsReadSizes = []int{1, 7, 13, 4096}

// A masked value changes the payload length; the frame header must say so.
// Before, the stream was masked as raw bytes: header 27, payload 58.
func TestWebSocketMask_FrameLengthFollowsThePayload(t *testing.T) {
	mask, ph := wsMasker(t)
	msg := `{"echo":"` + wsSecret + `"}`
	want := `{"echo":"` + ph + `"}`
	for _, size := range wsReadSizes {
		frames := wsDecode(t, wsRun(t, mask, wsEncode(wsTestFrame{true, wsOpText, msg}), size))
		require.Len(t, frames, 1, "read=%d", size)
		assert.Equal(t, wsTestFrame{true, wsOpText, want}, frames[0], "read=%d", size)
	}
	// Long enough for the 16-bit and the 64-bit length form.
	for _, pad := range []int{200, 70_000, 200_000} {
		msg := strings.Repeat("x", pad) + wsSecret + strings.Repeat("y", pad) + wsSecret
		want := strings.Repeat("x", pad) + ph + strings.Repeat("y", pad) + ph
		for _, size := range []int{7, 4096} {
			msgs := wsMessages(t, wsDecode(t, wsRun(t, mask, wsEncode(wsTestFrame{true, wsOpBinary, msg}), size)))
			require.Len(t, msgs, 1)
			assert.Equal(t, wsOpBinary, int(msgs[0].opcode))
			assert.Equal(t, want, msgs[0].payload, "pad=%d read=%d", pad, size)
		}
	}
}

// Traffic without a value passes byte for byte, frame boundaries included.
func TestWebSocketMask_UnrelatedTrafficIsUntouched(t *testing.T) {
	mask, _ := wsMasker(t)
	wire := wsEncode(
		wsTestFrame{true, wsOpText, `{"type":"hello"}`},
		wsTestFrame{true, 0x9, "ping-1"},
		wsTestFrame{true, wsOpBinary, string([]byte{0, 1, 2, 0xFF, 0xFE, 0x81, 0x7E})},
		wsTestFrame{true, wsOpText, ""},
		wsTestFrame{false, wsOpText, "first half, "},
		wsTestFrame{true, 0xA, ""},
		wsTestFrame{true, wsOpContinuation, "second half"},
		wsTestFrame{true, wsOpText, strings.Repeat("lorem ipsum ", 3000)},
		wsTestFrame{true, wsOpClose, "\x03\xe8bye"},
	)
	for _, size := range wsReadSizes {
		assert.True(t, bytes.Equal(wire, wsRun(t, mask, wire, size)), "read=%d", size)
	}
}

// A value split across the fragments of one message is masked whole, a control
// frame between the fragments stays where it is, and FIN/opcodes still form one
// valid message.
func TestWebSocketMask_ValueAcrossFragments(t *testing.T) {
	mask, ph := wsMasker(t)
	msg := `{"echo":"` + wsSecret + `","n":1}`
	want := `{"echo":"` + ph + `","n":1}`
	for cut := 1; cut < len(msg); cut++ {
		wire := wsEncode(
			wsTestFrame{false, wsOpText, msg[:cut]},
			wsTestFrame{true, 0x9, "keepalive"},
			wsTestFrame{true, wsOpContinuation, msg[cut:]},
		)
		for _, size := range []int{1, 4096} {
			got := wsRun(t, mask, wire, size)
			require.NotContains(t, string(got), wsSecret)
			msgs := wsMessages(t, wsDecode(t, got))
			require.Len(t, msgs, 2, "cut=%d", cut)
			text, ping := msgs[1], msgs[0]
			if msgs[0].opcode == wsOpText {
				text, ping = msgs[0], msgs[1]
			}
			assert.Equal(t, wsTestFrame{true, 0x9, "keepalive"}, ping, "cut=%d", cut)
			assert.Equal(t, wsTestFrame{true, wsOpText, want}, text, "cut=%d read=%d", cut, size)
		}
	}
	// Three fragments, the value spread over all of them.
	wire := wsEncode(
		wsTestFrame{false, wsOpText, "a " + wsSecret[:5]},
		wsTestFrame{false, wsOpContinuation, wsSecret[5:11]},
		wsTestFrame{true, wsOpContinuation, wsSecret[11:] + " z"},
	)
	msgs := wsMessages(t, wsDecode(t, wsRun(t, mask, wire, 3)))
	require.Len(t, msgs, 1)
	assert.Equal(t, "a "+ph+" z", msgs[0].payload)
}

// A message is delivered when it ends -- nothing may wait for a next message
// that perhaps never comes. A value that begins in one message and ends in the
// next therefore loses its second part to the placeholder; the complete value
// never reaches the guest.
func TestWebSocketMask_ValueAcrossMessages(t *testing.T) {
	mask, ph := wsMasker(t)
	for cut := 1; cut < len(wsSecret); cut++ {
		first, second := "x="+wsSecret[:cut], wsSecret[cut:]+";"
		wire := wsEncode(wsTestFrame{true, wsOpText, first}, wsTestFrame{true, wsOpText, second})
		for _, size := range []int{1, 4096} {
			got := wsRun(t, mask, wire, size)
			msgs := wsMessages(t, wsDecode(t, got))
			require.Len(t, msgs, 2)
			assert.Equal(t, first, msgs[0].payload, "the first message has left before the value was complete")
			assert.Equal(t, ph+";", msgs[1].payload, "cut=%d read=%d", cut, size)
			assert.NotContains(t, msgs[0].payload+msgs[1].payload, wsSecret)
		}
	}
	// The first message is not held back while the second is outstanding.
	pr, pw := io.Pipe()
	r := mask(pr)
	go func() { _, _ = pw.Write(wsEncode(wsTestFrame{true, wsOpText, "x=" + wsSecret[:9]})) }()
	buf := make([]byte, 256)
	n, err := io.ReadAtLeast(r, buf, 2+2+9)
	require.NoError(t, err)
	assert.Equal(t, []wsTestFrame{{true, wsOpText, "x=" + wsSecret[:9]}}, wsDecode(t, buf[:n]))
	_ = pw.Close()
}

func TestWebSocketMask_ControlFramePayload(t *testing.T) {
	mask, ph := wsMasker(t)
	frames := wsDecode(t, wsRun(t, mask, wsEncode(wsTestFrame{true, 0x9, "p:" + wsSecret}), 4096))
	require.Len(t, frames, 1)
	assert.Equal(t, wsTestFrame{true, 0x9, "p:" + ph}, frames[0])

	// A close reason that would grow past 125 bytes is cut, and stays UTF-8.
	reason := "\x03\xe8" + strings.Repeat("ä", 45) + wsSecret + "ö"
	require.LessOrEqual(t, len(reason), wsMaxControlPayload)
	frames = wsDecode(t, wsRun(t, mask, wsEncode(wsTestFrame{true, wsOpClose, reason}), 4096))
	require.Len(t, frames, 1)
	assert.LessOrEqual(t, len(frames[0].payload), wsMaxControlPayload)
	assert.Equal(t, "\x03\xe8", frames[0].payload[:2])
	assert.NotContains(t, frames[0].payload, wsSecret)
	assert.True(t, strings.HasPrefix(frames[0].payload[2:], strings.Repeat("ä", 45)))
	assert.Truef(t, strings.ToValidUTF8(frames[0].payload[2:], "") == frames[0].payload[2:], "close reason %q", frames[0].payload[2:])
}

// What cannot be read cannot be masked: the tunnel ends instead of passing it.
func TestWebSocketMask_UnreadableFramesEndTheTunnel(t *testing.T) {
	mask, _ := wsMasker(t)
	cases := map[string][]byte{
		"compressed (RSV1)":            {0xC1, 0x03, 'a', 'b', 'c'},
		"masked server frame":          {0x81, 0x83, 1, 2, 3, 4, 'a', 'b', 'c'},
		"unknown data opcode":          {0x83, 0x01, 'a'},
		"unknown control opcode":       {0x8B, 0x00},
		"fragmented control frame":     {0x09, 0x00},
		"oversized control frame":      append([]byte{0x89, 126, 0, 126}, make([]byte, 126)...),
		"continuation without message": {0x80, 0x01, 'a'},
		"message inside a message":     append(wsEncode(wsTestFrame{false, wsOpText, "a"}), wsEncode(wsTestFrame{true, wsOpText, "b"})...),
		"64-bit length with top bit":   {0x82, 127, 0x80, 0, 0, 0, 0, 0, 0, 1},
	}
	for name, wire := range cases {
		good := wsEncode(wsTestFrame{true, wsOpText, "ok"})
		if name == "message inside a message" {
			good = nil
		}
		got, err := io.ReadAll(mask(bytes.NewReader(append(append([]byte{}, good...), wire...))))
		require.Error(t, err, name)
		assert.ErrorIs(t, err, api.ErrResponseMask, name)
		if good != nil {
			assert.Equal(t, good, got, "%s: frames before the bad one still pass", name)
		}
	}
	// A stream that just stops is an ordinary end, not a masking failure.
	_, err := io.ReadAll(mask(bytes.NewReader([]byte{0x81, 0x05, 'a'})))
	assert.ErrorIs(t, err, io.ErrUnexpectedEOF)
	_, err = io.ReadAll(mask(bytes.NewReader(nil)))
	assert.NoError(t, err)
}

func TestWebSocketFrameMasker_OnlyForBodySecretHosts(t *testing.T) {
	e, _ := bodySecretEngine(t, wsSecret, "POST /post")
	assert.Nil(t, e.WebSocketFrameMasker("other.com"))
	assert.NotNil(t, e.WebSocketFrameMasker("app.guestoo.de"))
}
