package engine

import (
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestHubPublishDropsOldest(t *testing.T) {
	hub := NewHub()
	ch, cancel := hub.Subscribe(2)
	if got := hub.Subscribers(); got != 1 {
		t.Fatalf("Subscribers=%d, se esperaba 1", got)
	}
	hub.Publish("e1", 1)
	hub.Publish("e2", 2)
	hub.Publish("e3", 3)

	ev := expectEvent(t, ch, time.Second)
	if ev.Name != "e2" || ev.Data != 2 {
		t.Fatalf("primer evento pendiente=%+v, se esperaba e2/2", ev)
	}
	ev = expectEvent(t, ch, time.Second)
	if ev.Name != "e3" || ev.Data != 3 {
		t.Fatalf("segundo evento pendiente=%+v, se esperaba e3/3", ev)
	}
	select {
	case extra, ok := <-ch:
		t.Fatalf("evento extra inesperado: %+v (ok=%v)", extra, ok)
	default:
	}

	cancel()
	if got := hub.Subscribers(); got != 0 {
		t.Fatalf("Subscribers tras cancel=%d", got)
	}
	if _, ok := <-ch; ok {
		t.Fatal("el canal debería estar cerrado tras cancel")
	}
	cancel() // idempotente
	hub.Publish("e4", 4)
}

func TestHubDefaultBuffer(t *testing.T) {
	hub := NewHub()
	ch, cancel := hub.Subscribe(0)
	defer cancel()
	if got := cap(ch); got != defaultHubBuffer {
		t.Fatalf("buffer por defecto=%d, se esperaba %d", got, defaultHubBuffer)
	}
	chNeg, cancelNeg := hub.Subscribe(-5)
	defer cancelNeg()
	if got := cap(chNeg); got != defaultHubBuffer {
		t.Fatalf("buffer por defecto (negativo)=%d", got)
	}
}

func TestHubClose(t *testing.T) {
	hub := NewHub()
	ch1, c1 := hub.Subscribe(4)
	ch2, c2 := hub.Subscribe(4)
	hub.Publish("x", "y")
	hub.Close()
	if got := hub.Subscribers(); got != 0 {
		t.Fatalf("Subscribers tras Close=%d", got)
	}
	ev := expectEvent(t, ch1, time.Second)
	if ev.Name != "x" || ev.Data != "y" {
		t.Fatalf("evento pendiente perdido: %+v", ev)
	}
	if _, ok := <-ch1; ok {
		t.Fatal("ch1 debería estar cerrado")
	}
	ev = expectEvent(t, ch2, time.Second)
	if ev.Name != "x" || ev.Data != "y" {
		t.Fatalf("ch2 no recibió el evento pendiente: %+v", ev)
	}
	if _, ok := <-ch2; ok {
		t.Fatal("ch2 debería estar cerrado")
	}
	c1()
	c2()
	hub.Close() // idempotente
	hub.Publish("z", "w")

	ch3, c3 := hub.Subscribe(8)
	if _, ok := <-ch3; ok {
		t.Fatal("Subscribe tras Close debería devolver un canal cerrado")
	}
	c3()
	if got := hub.Subscribers(); got != 0 {
		t.Fatalf("Subscribers tras Subscribe en hub cerrado=%d", got)
	}
}

func TestHubPublishNonBlocking(t *testing.T) {
	hub := NewHub()
	ch, cancel := hub.Subscribe(1)
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 5000; i++ {
			hub.Publish("tick", i)
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Publish se bloqueó con el buffer del suscriptor lleno")
	}
	ev := expectEvent(t, ch, time.Second)
	if ev.Name != "tick" || ev.Data != 4999 {
		t.Fatalf("último evento=%+v, se esperaba tick/4999", ev)
	}
}

func TestHubConcurrentSubscribeCancelAndPublish(t *testing.T) {
	hub := NewHub()
	stop := make(chan struct{})
	publisherDone := make(chan struct{})
	go func() {
		defer close(publisherDone)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			hub.Publish("ev", i)
			if i%50 == 0 {
				runtime.Gosched()
			}
		}
	}()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				ch, cancel := hub.Subscribe(2)
				select {
				case <-ch:
				case <-time.After(2 * time.Millisecond):
				}
				cancel()
				cancel()
			}
		}()
	}
	finished := make(chan struct{})
	go func() {
		wg.Wait()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		close(stop)
		t.Fatal("suscriptores concurrentes no terminaron")
	}
	close(stop)
	<-publisherDone
	hub.Close()
	if got := hub.Subscribers(); got != 0 {
		t.Fatalf("Subscribers tras Close=%d", got)
	}
}
