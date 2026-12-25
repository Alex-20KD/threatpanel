package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

const (
	sseHeartbeatInterval = 25 * time.Second
	sseRetryMS           = 3000
	sseSubscriberBuffer  = 64
)

type sseReadyEvent struct {
	Time    time.Time `json:"time"`
	Version string    `json:"version"`
}

// validSSEEventName reports whether name can be written safely in an SSE
// "event:" field.
func validSSEEventName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for _, c := range name {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

// handleStream keeps an SSE connection open and forwards engine hub events.
// The subscription is registered before writing headers so no event between
// the request start and the first flush is missed.
func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming no soportado")
		return
	}

	events, cancel := s.engine.Hub().Subscribe(sseSubscriberBuffer)
	defer cancel()

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache, no-transform")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	if _, err := fmt.Fprintf(w, "retry: %d\n\n", sseRetryMS); err != nil {
		return
	}
	ready, err := json.Marshal(sseReadyEvent{Time: s.now().UTC(), Version: s.version})
	if err != nil {
		s.logger.Error("serializar evento SSE ready", "error", err)
		return
	}
	if _, err := fmt.Fprintf(w, "event: ready\ndata: %s\n\n", ready); err != nil {
		return
	}
	flusher.Flush()

	ticker := time.NewTicker(s.sseHeartbeat)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.done:
			return
		case ev, ok := <-events:
			if !ok {
				return
			}
			if !validSSEEventName(ev.Name) {
				s.logger.Warn("evento SSE con nombre inválido descartado", "event", ev.Name)
				continue
			}
			payload, err := json.Marshal(ev.Data)
			if err != nil {
				s.logger.Error("serializar evento SSE", "event", ev.Name, "error", err)
				continue
			}
			if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Name, payload); err != nil {
				return
			}
			flusher.Flush()
		case <-ticker.C:
			if _, err := io.WriteString(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}
