package sandbox

import (
	"sync"

	"github.com/jingkaihe/matchlock/pkg/api"
)

// eventBufferSize matches the buffer the sandbox used before the bus existed.
const eventBufferSize = 100

// eventBus decouples event producers from the channel handed to consumers.
//
// Producers (HTTP/TLS interceptor, transparent proxy, gVisor stack, VFS hooks)
// run in goroutines that Close does not wait for, so an in-flight handler may
// still emit an event after shutdown. Closing the producer channel would make
// that send panic ("send on closed channel"). The bus therefore never closes
// the producer channel; it only closes the consumer channel, and only from
// the single forwarding goroutine, after it has stopped reading. Producers use
// non-blocking sends, so once the forwarder is gone their events are dropped
// when the buffer is full instead of blocking or panicking.
type eventBus struct {
	in      chan api.Event
	out     chan api.Event
	stop    chan struct{}
	done    chan struct{}
	once    sync.Once
	started bool
}

func newEventBus() *eventBus {
	b := &eventBus{
		in:   make(chan api.Event, eventBufferSize),
		out:  make(chan api.Event, eventBufferSize),
		stop: make(chan struct{}),
		done: make(chan struct{}),
	}
	return b
}

// Start launches the forwarding goroutine. It is called once the sandbox is
// fully constructed, so failed constructions do not leak the goroutine.
func (b *eventBus) Start() {
	if b.started {
		return
	}
	b.started = true
	go b.forward()
}

// Producer returns the channel event producers send to. It is never closed.
func (b *eventBus) Producer() chan api.Event {
	return b.in
}

// Consumer returns the channel consumers read from. It is closed by Close.
func (b *eventBus) Consumer() <-chan api.Event {
	return b.out
}

// Close stops forwarding, hands over events still buffered at that moment
// (as far as the consumer buffer allows) and closes the consumer channel.
// It is safe to call more than once.
func (b *eventBus) Close() {
	b.once.Do(func() {
		close(b.stop)
		if !b.started {
			// Nothing forwards yet: hand over what is buffered and close here.
			b.drain()
			close(b.out)
			close(b.done)
		}
	})
	<-b.done
}

func (b *eventBus) forward() {
	defer close(b.done)
	defer close(b.out)
	for {
		select {
		case evt := <-b.in:
			// Prefer delivery; only give up on the event when the consumer
			// buffer is full and the bus is shutting down.
			select {
			case b.out <- evt:
				continue
			default:
			}
			select {
			case b.out <- evt:
			case <-b.stop:
				b.drain()
				return
			}
		case <-b.stop:
			b.drain()
			return
		}
	}
}

// drain moves events buffered at shutdown to the consumer without blocking.
// It is bounded by the buffer length at entry, so producers that keep
// emitting during shutdown cannot keep it (and therefore Close) running.
func (b *eventBus) drain() {
	for n := len(b.in); n > 0; n-- {
		select {
		case evt := <-b.in:
			select {
			case b.out <- evt:
			default:
				return
			}
		default:
			return
		}
	}
}
