package sandbox

import (
	"sync"
	"testing"
	"time"

	"github.com/jingkaihe/matchlock/pkg/api"
)

// emitNonBlocking mirrors how every producer (HTTP interceptor, proxy, gVisor
// stack, VFS hooks) sends events: a select with a default branch.
func emitNonBlocking(ch chan api.Event, evt api.Event) {
	select {
	case ch <- evt:
	default:
	}
}

// TestEventBusCloseWithInFlightProducers reproduces the shutdown race seen as
// "panic: send on closed channel": handler goroutines keep emitting events
// while and after the sandbox closes its event channel.
func TestEventBusCloseWithInFlightProducers(t *testing.T) {
	for round := 0; round < 50; round++ {
		bus := newEventBus()
		bus.Start()
		producer := bus.Producer()

		go func() {
			for range bus.Consumer() {
			}
		}()

		start := make(chan struct{})
		stop := make(chan struct{})
		var wg sync.WaitGroup
		for p := 0; p < 8; p++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for {
					select {
					case <-stop:
						return
					default:
						emitNonBlocking(producer, api.Event{Type: "network"})
					}
				}
			}()
		}

		close(start)
		time.Sleep(time.Millisecond)
		bus.Close()
		// Producers outlive Close, exactly like un-awaited handler goroutines.
		time.Sleep(time.Millisecond)
		close(stop)
		wg.Wait()
	}
}

func TestEventBusForwardsAndClosesConsumer(t *testing.T) {
	bus := newEventBus()
	bus.Start()
	emitNonBlocking(bus.Producer(), api.Event{Type: "file"})

	select {
	case evt := <-bus.Consumer():
		if evt.Type != "file" {
			t.Fatalf("got event type %q, want %q", evt.Type, "file")
		}
	case <-time.After(time.Second):
		t.Fatal("event was not forwarded")
	}

	bus.Close()
	bus.Close() // idempotent
	if _, ok := <-bus.Consumer(); ok {
		t.Fatal("consumer channel still open after Close")
	}
	// A late send must neither panic nor block.
	emitNonBlocking(bus.Producer(), api.Event{Type: "network"})
}

func TestEventBusCloseKeepsBufferedEvents(t *testing.T) {
	for _, started := range []bool{false, true} {
		bus := newEventBus()
		if started {
			bus.Start()
		}
		for i := 0; i < 3; i++ {
			emitNonBlocking(bus.Producer(), api.Event{Type: "network"})
		}
		if started {
			// Give the forwarder a chance to move the events.
			time.Sleep(10 * time.Millisecond)
		}
		bus.Close()

		n := 0
		for range bus.Consumer() {
			n++
		}
		if n != 3 {
			t.Fatalf("started=%v: got %d events after Close, want 3", started, n)
		}
	}
}
