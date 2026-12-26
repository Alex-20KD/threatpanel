// Package engine orchestrates source polling, persistence, watch rules and
// real-time events for ThreatPanel.
package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/config"
	"github.com/Alex-20KD/threatpanel/internal/connectors"
	"github.com/Alex-20KD/threatpanel/internal/intel"
	"github.com/Alex-20KD/threatpanel/internal/store"
)

// Engine errors returned by operational methods.
var (
	ErrUnknownSource  = errors.New("fuente desconocida")
	ErrSourceDisabled = errors.New("fuente deshabilitada")
	ErrAlreadyRunning = errors.New("la fuente ya se está sincronizando")
	ErrNotStarted     = errors.New("motor no iniciado")
	ErrStopped        = errors.New("motor detenido")
)

const (
	defaultScheduleInterval = time.Second
	defaultPruneInterval    = time.Hour
	defaultMaxConcurrent    = 4
	defaultPollTimeout      = 3 * time.Minute
	nvdPollTimeout          = 10 * time.Minute
	epssPollTimeout         = 5 * time.Minute
	attackPollTimeout       = 5 * time.Minute
	maxEventItems           = 10
)

// Registry resolves the available source connectors. *connectors.Set
// implements it; tests can supply fakes.
type Registry interface {
	All() []connectors.Connector
	ByID(id string) (connectors.Connector, bool)
}

// Options configures a new Engine. Zero values select sensible defaults.
type Options struct {
	Store            *store.Store
	Config           config.Config
	Connectors       Registry
	Now              func() time.Time
	PollTimeout      time.Duration
	ScheduleInterval time.Duration
	PruneInterval    time.Duration
	MaxConcurrent    int
}

// Engine owns the scheduler, source state transitions and the SSE hub.
type Engine struct {
	store            *store.Store
	cfg              config.Config
	reg              Registry
	hub              *Hub
	now              func() time.Time
	metas            map[string]intel.SourceMeta
	pollTimeout      time.Duration
	scheduleInterval time.Duration
	pruneInterval    time.Duration
	maxConcurrent    int

	mu      sync.Mutex
	running map[string]bool
	ctx     context.Context
	cancel  context.CancelFunc
	started bool
	stopped bool
	wg      sync.WaitGroup
}

// New validates the configuration, registers the source catalog and computes
// the initial static source states (disabled / needs_credentials / pending).
func New(opts Options) (*Engine, error) {
	if opts.Store == nil {
		return nil, errors.New("engine: se requiere un store")
	}
	cfg := opts.Config
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("configuración inválida: %w", err)
	}
	reg := opts.Connectors
	if reg == nil {
		reg = connectors.BuildSet(connectors.Config{
			Client:               connectors.NewClient(),
			NVDAPIKey:            cfg.Sources.NVD.APIKey,
			NVDInitialWindowDays: cfg.Sources.NVD.InitialWindowDays,
			AbuseCHAuthKey:       cfg.Sources.AbuseCH.AuthKey,
			OTXAPIKey:            cfg.Sources.OTX.APIKey,
			PhishStatsAPIKey:     cfg.Sources.PhishStats.APIKey,
			RansomwareLiveAPIKey: cfg.Sources.RansomwareLive.APIKey,
		})
	}
	metas := SourceMetas(cfg)
	byID := make(map[string]intel.SourceMeta, len(metas))
	var missing []string
	for _, m := range metas {
		byID[m.ID] = m
		c, ok := reg.ByID(m.ID)
		if !ok || c == nil {
			missing = append(missing, m.ID)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("engine: faltan conectores para: %s", strings.Join(missing, ", "))
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	e := &Engine{
		store:            opts.Store,
		cfg:              cfg,
		reg:              reg,
		hub:              NewHub(),
		now:              nowFn,
		metas:            byID,
		pollTimeout:      opts.PollTimeout,
		scheduleInterval: opts.ScheduleInterval,
		pruneInterval:    opts.PruneInterval,
		maxConcurrent:    opts.MaxConcurrent,
		running:          make(map[string]bool),
	}
	if e.scheduleInterval <= 0 {
		e.scheduleInterval = defaultScheduleInterval
	}
	if e.pruneInterval <= 0 {
		e.pruneInterval = defaultPruneInterval
	}
	if e.maxConcurrent <= 0 {
		e.maxConcurrent = defaultMaxConcurrent
	}
	now := e.now().UTC()
	if err := e.store.UpsertSources(metas, now); err != nil {
		return nil, fmt.Errorf("registrar fuentes: %w", err)
	}
	if err := e.syncStaticStates(now); err != nil {
		return nil, fmt.Errorf("sincronizar estado inicial de fuentes: %w", err)
	}
	return e, nil
}

func (e *Engine) nowUTC() time.Time { return e.now().UTC() }

// Hub returns the event hub used by SSE endpoints.
func (e *Engine) Hub() *Hub { return e.hub }

// hasCredentials reports whether a source has all the credentials it needs.
// Sources that do not require a key always report true.
func (e *Engine) hasCredentials(id string) bool {
	meta, ok := e.metas[id]
	if !ok {
		return false
	}
	if !meta.RequiresKey {
		return true
	}
	c, ok := e.reg.ByID(id)
	if !ok || c == nil {
		return false
	}
	cred, ok := c.(connectors.Credentialed)
	return ok && cred.HasCredentials()
}

// Sources lists every source with its persisted state and counters, filling
// CredentialsConfigured without exposing secrets.
func (e *Engine) Sources() ([]intel.SourceState, error) {
	states, err := e.store.ListSourceStates(e.nowUTC())
	if err != nil {
		return nil, err
	}
	for i := range states {
		states[i].CredentialsConfigured = e.hasCredentials(states[i].SourceID)
	}
	return states, nil
}

// Stats returns the dashboard summary computed from persisted data.
func (e *Engine) Stats() (store.Stats, error) {
	return e.store.Stats(e.nowUTC())
}

// Geo returns the country-level summary computed from persisted items.
func (e *Engine) Geo() (store.GeoSummary, error) {
	return e.store.GeoSummary(e.nowUTC())
}

func credentialMessage(st intel.SourceState) string {
	env := strings.TrimSpace(st.CredentialEnv)
	if env == "" {
		return fmt.Sprintf("Falta la credencial de API para activar %s", st.Name)
	}
	return fmt.Sprintf("Falta la credencial %s para activar %s", env, st.Name)
}

// syncStaticStates reconciles persisted state with enabled flags and
// credentials: disabled sources become "disabled", enabled sources missing a
// required key become "needs_credentials", and newly available sources are
// scheduled immediately as "pending".
func (e *Engine) syncStaticStates(now time.Time) error {
	states, err := e.store.ListSourceStates(now)
	if err != nil {
		return err
	}
	for _, st := range states {
		creds := e.hasCredentials(st.SourceID)
		changed := false
		switch {
		case !st.Enabled:
			if st.Status != "disabled" || st.ErrorCode != "" || st.LastError != "" || st.NextPollAt != nil || st.ConsecutiveFailures != 0 {
				st.Status = "disabled"
				st.ErrorCode = ""
				st.LastError = ""
				st.NextPollAt = nil
				st.ConsecutiveFailures = 0
				changed = true
			}
		case st.RequiresKey && !creds:
			msg := credentialMessage(st)
			if st.Status != "needs_credentials" || st.ErrorCode != "missing_credentials" || st.LastError != msg || st.NextPollAt != nil || st.ConsecutiveFailures != 0 {
				st.Status = "needs_credentials"
				st.ErrorCode = "missing_credentials"
				st.LastError = msg
				st.NextPollAt = nil
				st.ConsecutiveFailures = 0
				changed = true
			}
		default:
			switch st.Status {
			case "disabled", "needs_credentials", "auth_error":
				st.Status = "pending"
				st.ErrorCode = ""
				st.LastError = ""
				st.ConsecutiveFailures = 0
				next := now
				st.NextPollAt = &next
				changed = true
			case "pending":
				if st.NextPollAt == nil {
					next := now
					st.NextPollAt = &next
					changed = true
				}
			}
		}
		if !changed {
			continue
		}
		if err := e.store.SaveSourceState(st, now); err != nil {
			return err
		}
		e.publishSourceState(st.SourceID, now)
	}
	return nil
}

// publishSourceState reloads a source state, fills CredentialsConfigured,
// publishes it to the hub and returns it.
func (e *Engine) publishSourceState(id string, now time.Time) (intel.SourceState, bool) {
	st, found, err := e.store.GetSourceState(id, now)
	if err != nil || !found {
		return intel.SourceState{}, false
	}
	st.CredentialsConfigured = e.hasCredentials(id)
	e.hub.Publish(EventSource, st)
	return st, true
}

// Start launches the scheduler. It is idempotent while running.
func (e *Engine) Start() error {
	e.mu.Lock()
	if e.stopped {
		e.mu.Unlock()
		return ErrStopped
	}
	if e.started {
		e.mu.Unlock()
		return nil
	}
	e.ctx, e.cancel = context.WithCancel(context.Background())
	e.started = true
	e.wg.Add(1)
	e.mu.Unlock()

	if err := e.syncStaticStates(e.nowUTC()); err != nil {
		e.mu.Lock()
		e.started = false
		if e.cancel != nil {
			e.cancel()
		}
		e.mu.Unlock()
		e.wg.Done()
		return err
	}
	go e.scheduler()
	return nil
}

// Stop cancels in-flight polls, waits for background goroutines and closes the
// hub. Cancellations caused by a stop are never recorded as source failures.
func (e *Engine) Stop() {
	e.mu.Lock()
	e.stopped = true
	cancel := e.cancel
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	e.wg.Wait()
	e.hub.Close()
}

// acquire reserves a poll slot for a source (per-source mutex) and tracks the
// goroutine in the wait group. It is used by PollOnce.
func (e *Engine) acquire(id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.stopped {
		return ErrStopped
	}
	if e.running[id] {
		return ErrAlreadyRunning
	}
	e.running[id] = true
	e.wg.Add(1)
	return nil
}

func (e *Engine) release(id string) {
	e.mu.Lock()
	delete(e.running, id)
	e.mu.Unlock()
	e.wg.Done()
}

// PollOnce runs one synchronous fetch for a source, even if the engine has not
// been started. It returns ErrAlreadyRunning if that source is being polled by
// the scheduler, a manual trigger or another caller. Fetch errors are persisted
// in the source state and also returned to the caller.
func (e *Engine) PollOnce(ctx context.Context, id string, force bool) (intel.SourceState, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := e.metas[id]; !ok {
		return intel.SourceState{}, ErrUnknownSource
	}
	if err := e.acquire(id); err != nil {
		return intel.SourceState{}, err
	}
	defer e.release(id)
	return e.doPoll(ctx, id, force)
}

// Trigger starts an asynchronous poll for a source. It returns immediately;
// duplicate concurrent polls of the same source are rejected with
// ErrAlreadyRunning.
func (e *Engine) Trigger(id string) error {
	now := e.nowUTC()
	st, found, err := e.store.GetSourceState(id, now)
	if err != nil {
		return err
	}
	if !found {
		return ErrUnknownSource
	}
	if !st.Enabled {
		return ErrSourceDisabled
	}
	if st.RequiresKey && !e.hasCredentials(id) {
		return fmt.Errorf("%w: %s", connectors.ErrMissingCredentials, credentialMessage(st))
	}

	e.mu.Lock()
	if e.stopped {
		e.mu.Unlock()
		return ErrStopped
	}
	if e.ctx == nil {
		e.mu.Unlock()
		return ErrNotStarted
	}
	if e.running[id] {
		e.mu.Unlock()
		return ErrAlreadyRunning
	}
	e.running[id] = true
	e.wg.Add(1)
	parent := e.ctx
	e.mu.Unlock()

	go func() {
		defer e.release(id)
		_, _ = e.doPoll(parent, id, false)
	}()
	return nil
}

// PruneNow applies retention immediately and publishes a prune event when
// anything was removed or anonymized.
func (e *Engine) PruneNow() (store.PruneResult, error) {
	return e.pruneAt(e.nowUTC())
}
