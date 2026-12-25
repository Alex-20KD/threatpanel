package engine

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/config"
	"github.com/Alex-20KD/threatpanel/internal/connectors"
	"github.com/Alex-20KD/threatpanel/internal/intel"
	"github.com/Alex-20KD/threatpanel/internal/store"
)

var fixedNow = time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

// allSourceIDs lists the eleven built-in sources in canonical order.
var allSourceIDs = []string{
	SourceCISAKEV,
	SourceNVD,
	SourceMITREAttack,
	SourceEPSS,
	SourceOTX,
	SourceThreatFox,
	SourceURLhaus,
	SourceMalwareBazaar,
	SourcePhishStats,
	SourceRansomwareLive,
	SourceCISAAdvisories,
}

// keyedSourceIDs are the sources whose connector requires a credential.
var keyedSourceIDs = map[string]bool{
	SourceOTX:            true,
	SourceThreatFox:      true,
	SourceURLhaus:        true,
	SourceMalwareBazaar:  true,
	SourceRansomwareLive: true,
}

// fakeClock is a concurrency-safe mutable clock.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(t time.Time) *fakeClock { return &fakeClock{now: t} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	c.now = t
	c.mu.Unlock()
}

type fetchFunc func(ctx context.Context, req connectors.Request) (connectors.Result, error)

// fakeConnector is a configurable in-memory connector for a single source.
type fakeConnector struct {
	id string

	mu    sync.Mutex
	creds bool
	fetch fetchFunc
	calls int
	reqs  []connectors.Request
}

func (f *fakeConnector) ID() string { return f.id }

func (f *fakeConnector) HasCredentials() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.creds
}

func (f *fakeConnector) setCreds(v bool) {
	f.mu.Lock()
	f.creds = v
	f.mu.Unlock()
}

func (f *fakeConnector) setFetch(fn fetchFunc) {
	f.mu.Lock()
	f.fetch = fn
	f.mu.Unlock()
}

func (f *fakeConnector) Fetch(ctx context.Context, req connectors.Request) (connectors.Result, error) {
	f.mu.Lock()
	f.calls++
	f.reqs = append(f.reqs, req)
	fn := f.fetch
	f.mu.Unlock()
	if fn == nil {
		return connectors.Result{}, nil
	}
	return fn(ctx, req)
}

func (f *fakeConnector) Calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeConnector) LastRequest() connectors.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.reqs) == 0 {
		return connectors.Request{}
	}
	return f.reqs[len(f.reqs)-1]
}

// fakeRegistry resolves fake connectors by source ID.
type fakeRegistry struct {
	byID  map[string]*fakeConnector
	order []string
}

func (r *fakeRegistry) All() []connectors.Connector {
	out := make([]connectors.Connector, 0, len(r.order))
	for _, id := range r.order {
		out = append(out, r.byID[id])
	}
	return out
}

func (r *fakeRegistry) ByID(id string) (connectors.Connector, bool) {
	c, ok := r.byID[id]
	if !ok || c == nil {
		return nil, false
	}
	return c, true
}

// testEnv bundles a store, fake clock, fake connectors and an engine.
type testEnv struct {
	t     *testing.T
	st    *store.Store
	clock *fakeClock
	cfg   config.Config
	reg   *fakeRegistry
	eng   *Engine
}

func newEnv(t *testing.T) *testEnv {
	return newEnvWithStoreOpts(t, store.Options{RetentionDays: 90, RawRetentionDays: 14})
}

func newEnvWithStoreOpts(t *testing.T, stOpts store.Options) *testEnv {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "tp.db"), stOpts)
	if err != nil {
		t.Fatalf("abrir store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	e := &testEnv{
		t:     t,
		st:    st,
		clock: newFakeClock(fixedNow),
		cfg:   config.Default(),
		reg:   &fakeRegistry{byID: map[string]*fakeConnector{}, order: append([]string{}, allSourceIDs...)},
	}
	for _, id := range allSourceIDs {
		e.reg.byID[id] = &fakeConnector{id: id}
	}
	e.newEngine(nil)
	return e
}

// newEngine builds a fresh Engine over the same store, clock and connectors,
// replacing env.eng. It is used to apply new config or new credentials.
func (e *testEnv) newEngine(mod func(*Options)) *Engine {
	e.t.Helper()
	opts := Options{
		Store:      e.st,
		Config:     e.cfg,
		Connectors: e.reg,
		Now:        e.clock.Now,
	}
	if mod != nil {
		mod(&opts)
	}
	eng, err := New(opts)
	if err != nil {
		e.t.Fatalf("crear motor: %v", err)
	}
	e.eng = eng
	return eng
}

func (e *testEnv) fake(id string) *fakeConnector {
	e.t.Helper()
	f, ok := e.reg.byID[id]
	if !ok {
		e.t.Fatalf("conector falso desconocido %q", id)
	}
	return f
}

func (e *testEnv) setFetch(id string, fn fetchFunc) {
	e.fake(id).setFetch(fn)
}

func (e *testEnv) setCreds(id string, v bool) {
	e.fake(id).setCreds(v)
}

func (e *testEnv) setAllCreds(v bool) {
	for _, id := range allSourceIDs {
		e.fake(id).setCreds(v)
	}
}

func (e *testEnv) state(id string) intel.SourceState {
	e.t.Helper()
	st, found, err := e.st.GetSourceState(id, e.clock.Now())
	if err != nil {
		e.t.Fatalf("leer estado de %s: %v", id, err)
	}
	if !found {
		e.t.Fatalf("fuente %s no registrada", id)
	}
	return st
}

func (e *testEnv) sources() map[string]intel.SourceState {
	e.t.Helper()
	list, err := e.eng.Sources()
	if err != nil {
		e.t.Fatalf("listar fuentes: %v", err)
	}
	out := make(map[string]intel.SourceState, len(list))
	for _, st := range list {
		out[st.SourceID] = st
	}
	return out
}

func (e *testEnv) stats() store.Stats {
	e.t.Helper()
	st, err := e.eng.Stats()
	if err != nil {
		e.t.Fatalf("stats: %v", err)
	}
	return st
}

// disableAllExcept disables every configured source whose ID is not kept.
func disableAllExcept(cfg *config.Config, keep ...string) {
	allow := make(map[string]bool, len(keep))
	for _, id := range keep {
		allow[id] = true
	}
	no := false
	toggles := map[string]**bool{
		SourceCISAKEV:        &cfg.Sources.CISAKEV.Enabled,
		SourceNVD:            &cfg.Sources.NVD.Enabled,
		SourceMITREAttack:    &cfg.Sources.MITREAttack.Enabled,
		SourceEPSS:           &cfg.Sources.EPSS.Enabled,
		SourceOTX:            &cfg.Sources.OTX.Enabled,
		SourceThreatFox:      &cfg.Sources.ThreatFox.Enabled,
		SourceURLhaus:        &cfg.Sources.URLhaus.Enabled,
		SourceMalwareBazaar:  &cfg.Sources.MalwareBazaar.Enabled,
		SourcePhishStats:     &cfg.Sources.PhishStats.Enabled,
		SourceRansomwareLive: &cfg.Sources.RansomwareLive.Enabled,
		SourceCISAAdvisories: &cfg.Sources.CISAAdvisories.Enabled,
	}
	for id, ptr := range toggles {
		if !allow[id] {
			v := no
			*ptr = &v
		}
	}
}

func boolPtr(v bool) *bool { return &v }

// --- wait and event helpers -------------------------------------------------

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timeout esperando: %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func waitChan(t *testing.T, ch <-chan struct{}, timeout time.Duration, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(timeout):
		t.Fatalf("timeout esperando: %s", what)
	}
}

func expectEvent(t *testing.T, ch <-chan Event, timeout time.Duration) Event {
	t.Helper()
	select {
	case ev, ok := <-ch:
		if !ok {
			t.Fatalf("canal de eventos cerrado mientras se esperaba un evento")
		}
		return ev
	case <-time.After(timeout):
		t.Fatalf("timeout esperando evento")
	}
	return Event{}
}

func expectNoEvent(t *testing.T, ch <-chan Event, wait time.Duration) {
	t.Helper()
	select {
	case ev, ok := <-ch:
		if !ok {
			t.Fatalf("canal de eventos cerrado inesperadamente (evento %q)", ev.Name)
		}
		t.Fatalf("evento inesperado: %s %#v", ev.Name, ev.Data)
	case <-time.After(wait):
	}
}

func eventSource(t *testing.T, ev Event) intel.SourceState {
	t.Helper()
	if ev.Name != EventSource {
		t.Fatalf("se esperaba evento %q, llegó %q (%#v)", EventSource, ev.Name, ev.Data)
	}
	st, ok := ev.Data.(intel.SourceState)
	if !ok {
		t.Fatalf("payload de %s con tipo %T", EventSource, ev.Data)
	}
	return st
}

func eventItems(t *testing.T, ev Event) ItemsEvent {
	t.Helper()
	if ev.Name != EventItems {
		t.Fatalf("se esperaba evento %q, llegó %q (%#v)", EventItems, ev.Name, ev.Data)
	}
	data, ok := ev.Data.(ItemsEvent)
	if !ok {
		t.Fatalf("payload de %s con tipo %T", EventItems, ev.Data)
	}
	return data
}

func eventAlerts(t *testing.T, ev Event) AlertsEvent {
	t.Helper()
	if ev.Name != EventAlerts {
		t.Fatalf("se esperaba evento %q, llegó %q (%#v)", EventAlerts, ev.Name, ev.Data)
	}
	data, ok := ev.Data.(AlertsEvent)
	if !ok {
		t.Fatalf("payload de %s con tipo %T", EventAlerts, ev.Data)
	}
	return data
}

func eventCatalog(t *testing.T, ev Event) CatalogEvent {
	t.Helper()
	if ev.Name != EventCatalog {
		t.Fatalf("se esperaba evento %q, llegó %q (%#v)", EventCatalog, ev.Name, ev.Data)
	}
	data, ok := ev.Data.(CatalogEvent)
	if !ok {
		t.Fatalf("payload de %s con tipo %T", EventCatalog, ev.Data)
	}
	return data
}

func eventPrune(t *testing.T, ev Event) store.PruneResult {
	t.Helper()
	if ev.Name != EventPrune {
		t.Fatalf("se esperaba evento %q, llegó %q (%#v)", EventPrune, ev.Name, ev.Data)
	}
	data, ok := ev.Data.(store.PruneResult)
	if !ok {
		t.Fatalf("payload de %s con tipo %T", EventPrune, ev.Data)
	}
	return data
}

// --- item builders ----------------------------------------------------------

func phishingItem(extID, title string, published time.Time) intel.Item {
	return intel.Item{
		Type:        intel.TypePhishing,
		ExternalID:  extID,
		Title:       title,
		Summary:     "robo de credenciales",
		URL:         "https://evil.example/" + extID,
		PublishedAt: published,
		Severity:    intel.SeverityHigh,
		BaseScore:   72,
		Priority:    72,
		Confidence:  80,
		Tags:        []string{"phishing", "banco"},
	}
}

func nvdItem(cve string, base int) intel.Item {
	return intel.Item{
		Type:        intel.TypeVulnerability,
		ExternalID:  cve,
		Title:       cve + " en producto X",
		Summary:     "vulnerabilidad de prueba",
		URL:         "https://nvd.nist.gov/vuln/detail/" + cve,
		PublishedAt: fixedNow.Add(-time.Hour),
		Severity:    intel.SeverityHigh,
		BaseScore:   base,
		Priority:    base,
		Confidence:  90,
		CVEs:        []string{cve},
		Tags:        []string{"cve"},
	}
}

// findItem returns the single item matching filter, failing otherwise.
func findItem(t *testing.T, st *store.Store, filter store.ItemFilter) intel.Item {
	t.Helper()
	page, err := st.ListItems(filter)
	if err != nil {
		t.Fatalf("listar items: %v", err)
	}
	if page.Total != 1 || len(page.Items) != 1 {
		t.Fatalf("se esperaba 1 item, total=%d len=%d", page.Total, len(page.Items))
	}
	return page.Items[0]
}
