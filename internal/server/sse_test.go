package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/config"
	"github.com/Alex-20KD/threatpanel/internal/engine"
	"github.com/Alex-20KD/threatpanel/internal/intel"
	"github.com/Alex-20KD/threatpanel/internal/store"
)

type sseFrame struct {
	ID       string
	Event    string
	Data     string
	Retry    string
	Comments []string
	Raw      []string
}

type sseStream struct {
	t      *testing.T
	resp   *http.Response
	cancel context.CancelFunc
	frames chan sseFrame
	done   chan struct{}
}

// openSSE connects to an SSE endpoint with a client without overall timeout.
func openSSE(t *testing.T, h *httpEnv, path string) *sseStream {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.base+path, nil)
	if err != nil {
		cancel()
		t.Fatalf("crear petición SSE: %v", err)
	}
	resp, err := h.streamClient().Do(req)
	if err != nil {
		cancel()
		t.Fatalf("abrir stream SSE: %v", err)
	}
	s := &sseStream{
		t:      t,
		resp:   resp,
		cancel: cancel,
		frames: make(chan sseFrame, 32),
		done:   make(chan struct{}),
	}
	go s.pump(ctx)
	t.Cleanup(func() { s.close() })
	return s
}

func (s *sseStream) pump(ctx context.Context) {
	defer close(s.done)
	defer s.resp.Body.Close()
	sc := bufio.NewScanner(s.resp.Body)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	var cur sseFrame
	emit := func(f sseFrame) bool {
		select {
		case s.frames <- f:
			return true
		case <-ctx.Done():
			return false
		}
	}
	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if line == "" {
			if len(cur.Raw) > 0 {
				if !emit(cur) {
					return
				}
				cur = sseFrame{}
			}
			continue
		}
		cur.Raw = append(cur.Raw, line)
		if strings.HasPrefix(line, ":") {
			cur.Comments = append(cur.Comments, line)
			continue
		}
		field, val, _ := strings.Cut(line, ":")
		val = strings.TrimPrefix(val, " ")
		switch field {
		case "event":
			cur.Event = val
		case "data":
			cur.Data = val
		case "retry":
			cur.Retry = val
		case "id":
			cur.ID = val
		}
	}
}

func (s *sseStream) close() {
	s.cancel()
	_ = s.resp.Body.Close()
	select {
	case <-s.done:
	case <-time.After(2 * time.Second):
	}
}

// next returns the next SSE frame, draining already buffered frames before
// failing if the stream has ended.
func (s *sseStream) next(timeout time.Duration) sseFrame {
	s.t.Helper()
	select {
	case f := <-s.frames:
		return f
	default:
	}
	select {
	case f := <-s.frames:
		return f
	case <-s.done:
		select {
		case f := <-s.frames:
			return f
		default:
		}
		s.t.Fatalf("el stream SSE se cerró cuando se esperaba un frame")
		return sseFrame{}
	case <-time.After(timeout):
		s.t.Fatalf("timeout esperando frame SSE")
		return sseFrame{}
	}
}

func (s *sseStream) expectEvent(name string, timeout time.Duration) sseFrame {
	s.t.Helper()
	f := s.next(timeout)
	if f.Event != name {
		s.t.Fatalf("event=%q, se esperaba %q (frame=%+v)", f.Event, name, f)
	}
	if f.Data == "" {
		s.t.Fatalf("evento %q sin data: %+v", name, f)
	}
	return f
}

func (s *sseStream) expectReady() sseFrame {
	s.t.Helper()
	f := s.next(2 * time.Second)
	if f.Retry != "3000" || f.Event != "" || len(f.Raw) != 1 || f.Raw[0] != "retry: 3000" {
		s.t.Fatalf("frame retry inesperado: %+v", f)
	}
	return s.expectEvent("ready", 2*time.Second)
}

func (s *sseStream) waitDone(timeout time.Duration) {
	s.t.Helper()
	select {
	case <-s.done:
	case <-time.After(timeout):
		s.t.Fatalf("timeout esperando el cierre del stream SSE")
	}
}

func TestValidSSEEventName(t *testing.T) {
	valid := []string{"ready", "source", "items", "alerts", "catalog", "prune", "A-b_9", "a", strings.Repeat("x", 64)}
	for _, name := range valid {
		if !validSSEEventName(name) {
			t.Errorf("nombre válido %q rechazado", name)
		}
	}
	invalid := []string{"", strings.Repeat("x", 65), "a b", "a\nb", "a:b", "ready\r", "ñ", "a.b", "evento/1", " "}
	for _, name := range invalid {
		if validSSEEventName(name) {
			t.Errorf("nombre inválido %q aceptado", name)
		}
	}
}

func TestSSEStreamEvents(t *testing.T) {
	env := newTestEnv(t, nil)
	env.startEngine()
	h := env.startHTTP(t)

	s := openSSE(t, h, "/api/stream")
	if s.resp.StatusCode != http.StatusOK {
		t.Fatalf("status SSE=%d", s.resp.StatusCode)
	}
	hd := s.resp.Header
	if got := hd.Get("Content-Type"); got != "text/event-stream" {
		t.Fatalf("Content-Type=%q", got)
	}
	if got := hd.Get("Cache-Control"); got != "no-cache, no-transform" {
		t.Fatalf("Cache-Control=%q", got)
	}
	if got := hd.Get("X-Accel-Buffering"); got != "no" {
		t.Fatalf("X-Accel-Buffering=%q", got)
	}
	checkSecurityHeaders(t, hd)

	if got := env.eng.Hub().Subscribers(); got != 1 {
		t.Fatalf("suscriptores=%d, se esperaba 1", got)
	}

	// Primer frame: retry, seguido del evento ready.
	ready := s.expectReady()
	var rv sseReadyEvent
	if err := json.Unmarshal([]byte(ready.Data), &rv); err != nil {
		t.Fatalf("ready JSON inválido %q: %v", ready.Data, err)
	}
	if rv.Version != testVersion || !rv.Time.Equal(testNow) {
		t.Fatalf("ready=%+v", rv)
	}

	hub := env.eng.Hub()
	published := []struct {
		name string
		data any
	}{
		{engine.EventSource, intel.SourceState{SourceID: engine.SourceURLhaus, Status: "ok", Enabled: true, IntervalSeconds: 300}},
		{engine.EventItems, engine.ItemsEvent{SourceID: engine.SourceURLhaus, NewCount: 1, Items: []intel.Item{{ID: "urlhaus-1", Title: "nuevo"}}}},
		{engine.EventAlerts, engine.AlertsEvent{Count: 1, Unread: 3, New: []intel.Alert{{ID: "alert-1", RuleID: "rule-1"}}}},
		{engine.EventCatalog, engine.CatalogEvent{SourceID: engine.SourceCISAKEV, Catalog: engine.CatalogKEV, Count: 1500, Version: "2026.12.25"}},
		{engine.EventPrune, store.PruneResult{DeletedItems: 2, ClearedRaw: 1}},
	}
	for _, p := range published {
		hub.Publish(p.name, p.data)
	}
	for _, p := range published {
		frame := s.expectEvent(p.name, 2*time.Second)
		want, err := json.Marshal(p.data)
		if err != nil {
			t.Fatalf("marshal esperado %s: %v", p.name, err)
		}
		if frame.Data != string(want) {
			t.Fatalf("data de %s=%q, se esperaba %q", p.name, frame.Data, want)
		}
		if len(frame.Raw) != 2 || frame.Raw[0] != "event: "+p.name || frame.Raw[1] != "data: "+string(want) {
			t.Fatalf("formato SSE inesperado para %s: %v", p.name, frame.Raw)
		}
	}

	// Un nombre inválido y un payload no serializable se descartan sin cerrar
	// el stream; el siguiente evento válido llega.
	hub.Publish("nombre con espacios", map[string]string{"x": "y"})
	hub.Publish("malo\nevent: fake", map[string]string{"x": "y"})
	hub.Publish(engine.EventSource, make(chan int))
	hub.Publish(engine.EventItems, engine.ItemsEvent{SourceID: engine.SourcePhishStats, NewCount: 7})
	frame := s.expectEvent(engine.EventItems, 2*time.Second)
	var ie engine.ItemsEvent
	if err := json.Unmarshal([]byte(frame.Data), &ie); err != nil || ie.SourceID != engine.SourcePhishStats || ie.NewCount != 7 {
		t.Fatalf("evento tras descartes=%q err=%v", frame.Data, err)
	}

	// Cerrar el servidor termina el stream y libera la suscripción.
	env.srv.Close()
	s.waitDone(2 * time.Second)
	waitFor(t, 2*time.Second, "hub sin suscriptores tras cerrar servidor", func() bool {
		return env.eng.Hub().Subscribers() == 0
	})
}

func TestSSECloseAndClientCancel(t *testing.T) {
	t.Run("cancelación del cliente", func(t *testing.T) {
		env := newTestEnv(t, nil)
		env.startEngine()
		h := env.startHTTP(t)

		s := openSSE(t, h, "/api/stream")
		s.expectReady()
		if got := env.eng.Hub().Subscribers(); got != 1 {
			t.Fatalf("suscriptores=%d", got)
		}
		s.cancel()
		s.waitDone(2 * time.Second)
		waitFor(t, 2*time.Second, "hub sin suscriptores tras cancelar cliente", func() bool {
			return env.eng.Hub().Subscribers() == 0
		})

		// El servidor sigue atendiendo peticiones normales.
		resp, body := h.get(t, "/api/health")
		expectStatus(t, resp, body, http.StatusOK)
	})

	t.Run("cierre del hub termina el stream", func(t *testing.T) {
		env := newTestEnv(t, nil)
		env.startEngine()
		h := env.startHTTP(t)

		s := openSSE(t, h, "/api/stream")
		s.expectReady()
		env.eng.Hub().Close()
		s.waitDone(2 * time.Second)
		waitFor(t, 2*time.Second, "hub sin suscriptores tras cerrar hub", func() bool {
			return env.eng.Hub().Subscribers() == 0
		})
	})

	t.Run("dos clientes reciben el mismo evento", func(t *testing.T) {
		env := newTestEnv(t, nil)
		env.startEngine()
		h := env.startHTTP(t)

		s1 := openSSE(t, h, "/api/stream")
		s2 := openSSE(t, h, "/api/stream")
		s1.expectReady()
		s2.expectReady()
		if got := env.eng.Hub().Subscribers(); got != 2 {
			t.Fatalf("suscriptores=%d, se esperaba 2", got)
		}
		env.eng.Hub().Publish(engine.EventPrune, store.PruneResult{DeletedItems: 5})
		want, _ := json.Marshal(store.PruneResult{DeletedItems: 5})
		for i, s := range []*sseStream{s1, s2} {
			f := s.expectEvent(engine.EventPrune, 2*time.Second)
			if f.Data != string(want) {
				t.Fatalf("cliente %d data=%q, se esperaba %q", i+1, f.Data, want)
			}
		}
	})
}

func TestSSEHeartbeatAndRetryOnlyOnce(t *testing.T) {
	env := newTestEnv(t, nil)
	env.startEngine()
	env.srv.sseHeartbeat = 15 * time.Millisecond
	h := env.startHTTP(t)

	s := openSSE(t, h, "/api/stream")
	s.expectReady()

	gotPing := false
	deadline := time.Now().Add(2 * time.Second)
	for !gotPing && time.Now().Before(deadline) {
		f := s.next(2 * time.Second)
		if f.Event != "" || len(f.Comments) == 0 {
			t.Fatalf("frame inesperado esperando heartbeat: %+v", f)
		}
		for _, c := range f.Comments {
			if c == ": ping" {
				gotPing = true
			}
		}
	}
	if !gotPing {
		t.Fatal("no se recibió ningún heartbeat ': ping'")
	}

	// Un evento sigue llegando tras los heartbeats y el frame de retry no se repite.
	env.eng.Hub().Publish(engine.EventSource, intel.SourceState{SourceID: engine.SourceNVD})
	deadline = time.Now().Add(2 * time.Second)
	for {
		f := s.next(time.Until(deadline))
		if f.Event == engine.EventSource {
			break
		}
		if f.Event == "ready" || f.Retry != "" {
			t.Fatalf("frame inesperado tras ready: %+v", f)
		}
	}
}

func TestSSERequiresAuth(t *testing.T) {
	env := newTestEnv(t, func(cfg *config.Config) {
		cfg.Auth.Password = "clave-stream"
	})
	env.startEngine()
	h := env.startHTTP(t)

	resp, body := h.get(t, "/api/stream")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status=%d, se esperaba 401 (cuerpo=%q)", resp.StatusCode, body)
	}
	expectAPIError(t, resp, body, http.StatusUnauthorized, "no autenticado")
	if got := env.eng.Hub().Subscribers(); got != 0 {
		t.Fatalf("un stream no autorizado no debe suscribirse: %d", got)
	}
}

type nonFlushWriter struct {
	header http.Header
	status int
	buf    bytes.Buffer
}

func (w *nonFlushWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *nonFlushWriter) WriteHeader(code int) { w.status = code }

func (w *nonFlushWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.buf.Write(p)
}

func TestSSEWithoutFlusher(t *testing.T) {
	env := newTestEnv(t, nil)
	env.startEngine()

	w := &nonFlushWriter{}
	req := httptest.NewRequest(http.MethodGet, "http://panel.example/api/stream", nil)
	env.srv.handleStream(w, req)

	if w.status != http.StatusInternalServerError {
		t.Fatalf("status=%d, se esperaba 500 (cuerpo=%q)", w.status, w.buf.String())
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type=%q", ct)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control=%q", cc)
	}
	var er errorResponse
	if err := json.Unmarshal(w.buf.Bytes(), &er); err != nil {
		t.Fatalf("error JSON inválido %q: %v", w.buf.String(), err)
	}
	if !strings.Contains(er.Error, "streaming no soportado") {
		t.Fatalf("error=%q", er.Error)
	}
	if got := env.eng.Hub().Subscribers(); got != 0 {
		t.Fatalf("no debería quedar ninguna suscripción: %d", got)
	}
}
