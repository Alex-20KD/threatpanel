package engine

import (
	"sync"

	"github.com/Alex-20KD/threatpanel/internal/intel"
)

// Event names published by the engine.
const (
	EventSource  = "source"
	EventItems   = "items"
	EventAlerts  = "alerts"
	EventCatalog = "catalog"
	EventPrune   = "prune"
)

// Catalog names used in CatalogEvent.
const (
	CatalogKEV    = "kev"
	CatalogEPSS   = "epss"
	CatalogAttack = "attack"
)

const defaultHubBuffer = 32

// Event is a message delivered to SSE subscribers.
type Event struct {
	Name string `json:"event"`
	Data any    `json:"data"`
}

// ItemsEvent summarizes the ingestion of one source. Items holds up to a few
// newly inserted items so the panel can update without an immediate refetch.
type ItemsEvent struct {
	SourceID       string       `json:"source_id"`
	NewCount       int          `json:"new_count"`
	UpdatedCount   int          `json:"updated_count"`
	UnchangedCount int          `json:"unchanged_count"`
	Backfill       bool         `json:"backfill"`
	Items          []intel.Item `json:"items"`
}

// AlertsEvent announces newly generated internal alerts and the unread total.
type AlertsEvent struct {
	New    []intel.Alert `json:"new"`
	Count  int           `json:"count"`
	Unread int64         `json:"unread"`
}

// CatalogEvent announces a KEV, EPSS or ATT&CK catalog refresh.
type CatalogEvent struct {
	SourceID     string `json:"source_id"`
	Catalog      string `json:"catalog"`
	Version      string `json:"version,omitempty"`
	Count        int    `json:"count"`
	TacticsCount int    `json:"tactics_count,omitempty"`
	ChangedItems int    `json:"changed_items,omitempty"`
}

// Hub fan-outs events to SSE subscribers. Publishing never blocks the engine:
// a subscriber with a full buffer loses its oldest pending event.
type Hub struct {
	mu     sync.Mutex
	subs   map[int]chan Event
	next   int
	closed bool
}

// NewHub returns an empty event hub.
func NewHub() *Hub {
	return &Hub{subs: make(map[int]chan Event)}
}

// Subscribe registers a subscriber with a buffered channel. The cancel func
// is idempotent and closes the channel after removing the subscription. On a
// closed hub the returned channel is already closed.
func (h *Hub) Subscribe(buffer int) (<-chan Event, func()) {
	if buffer <= 0 {
		buffer = defaultHubBuffer
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	ch := make(chan Event, buffer)
	if h.closed {
		close(ch)
		return ch, func() {}
	}
	id := h.next
	h.next++
	h.subs[id] = ch
	var once sync.Once
	cancel := func() {
		once.Do(func() {
			h.mu.Lock()
			defer h.mu.Unlock()
			if c, ok := h.subs[id]; ok {
				delete(h.subs, id)
				close(c)
			}
		})
	}
	return ch, cancel
}

// Publish delivers an event to every subscriber. It never blocks: when a
// subscriber buffer is full its oldest pending event is dropped to make room.
func (h *Hub) Publish(name string, data any) {
	ev := Event{Name: name, Data: data}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	for _, ch := range h.subs {
		select {
		case ch <- ev:
		default:
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- ev:
			default:
			}
		}
	}
}

// Subscribers returns the number of active subscriptions.
func (h *Hub) Subscribers() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}

// Close closes every subscriber channel and ignores later publishes.
func (h *Hub) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	h.closed = true
	for id, ch := range h.subs {
		delete(h.subs, id)
		close(ch)
	}
}
