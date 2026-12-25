package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/config"
	"github.com/Alex-20KD/threatpanel/internal/connectors"
	"github.com/Alex-20KD/threatpanel/internal/engine"
	"github.com/Alex-20KD/threatpanel/internal/intel"
	"github.com/Alex-20KD/threatpanel/internal/store"
)

var testNow = time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

const testVersion = "test-version"

var allSourceIDs = []string{
	engine.SourceCISAKEV,
	engine.SourceNVD,
	engine.SourceMITREAttack,
	engine.SourceEPSS,
	engine.SourceOTX,
	engine.SourceThreatFox,
	engine.SourceURLhaus,
	engine.SourceMalwareBazaar,
	engine.SourcePhishStats,
	engine.SourceRansomwareLive,
	engine.SourceCISAAdvisories,
}

// ---------------------------------------------------------------------------
// fake clock, connectors and registry

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type fetchFunc func(ctx context.Context, req connectors.Request) (connectors.Result, error)

type fakeConnector struct {
	id string

	mu    sync.Mutex
	creds bool
	calls int
	fetch fetchFunc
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

type fakeRegistry struct {
	byID  map[string]*fakeConnector
	order []string
}

func newFakeRegistry(creds bool) *fakeRegistry {
	r := &fakeRegistry{byID: make(map[string]*fakeConnector, len(allSourceIDs))}
	for _, id := range allSourceIDs {
		r.byID[id] = &fakeConnector{id: id, creds: creds}
		r.order = append(r.order, id)
	}
	return r
}

func (r *fakeRegistry) All() []connectors.Connector {
	out := make([]connectors.Connector, 0, len(r.order))
	for _, id := range r.order {
		out = append(out, r.byID[id])
	}
	return out
}

func (r *fakeRegistry) ByID(id string) (connectors.Connector, bool) {
	f, ok := r.byID[id]
	if !ok || f == nil {
		return nil, false
	}
	return f, true
}

func (r *fakeRegistry) setAllCreds(v bool) {
	for _, f := range r.byID {
		f.setCreds(v)
	}
}

// ---------------------------------------------------------------------------
// test environment

type testEnv struct {
	t      *testing.T
	cfg    config.Config
	st     *store.Store
	clock  *testClock
	reg    *fakeRegistry
	webFS  fstest.MapFS
	eng    *engine.Engine
	srv    *Server
	logger *slog.Logger
}

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func defaultWebFS() fstest.MapFS {
	return fstest.MapFS{
		"index.html":           &fstest.MapFile{Data: []byte("<!doctype html><html><body><div id=\"root\">ThreatPanel SPA</div></body></html>"), ModTime: testNow},
		"assets/app-abc123.js": &fstest.MapFile{Data: []byte("console.log('threatpanel');\n"), ModTime: testNow},
		"assets/app-abc123.css": &fstest.MapFile{
			Data: []byte("body{margin:0}\n"), ModTime: testNow,
		},
		"favicon.svg": &fstest.MapFile{Data: []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`), ModTime: testNow},
	}
}

func newTestEnv(t *testing.T, mod func(*config.Config)) *testEnv {
	t.Helper()
	cfg := config.Default()
	if mod != nil {
		mod(&cfg)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "tp.db"), store.Options{
		RetentionDays:    cfg.Storage.RetentionDays,
		RawRetentionDays: cfg.Storage.RawRetentionDays,
	})
	if err != nil {
		t.Fatalf("abrir store: %v", err)
	}
	e := &testEnv{
		t:      t,
		cfg:    cfg,
		st:     st,
		clock:  &testClock{now: testNow},
		reg:    newFakeRegistry(true),
		webFS:  defaultWebFS(),
		logger: quietLogger(),
	}
	e.rebuild(t)
	t.Cleanup(func() { e.close() })
	return e
}

func newTestEnvNoCreds(t *testing.T, mod func(*config.Config)) *testEnv {
	t.Helper()
	cfg := config.Default()
	if mod != nil {
		mod(&cfg)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "tp.db"), store.Options{
		RetentionDays:    cfg.Storage.RetentionDays,
		RawRetentionDays: cfg.Storage.RawRetentionDays,
	})
	if err != nil {
		t.Fatalf("abrir store: %v", err)
	}
	e := &testEnv{
		t:      t,
		cfg:    cfg,
		st:     st,
		clock:  &testClock{now: testNow},
		reg:    newFakeRegistry(false),
		webFS:  defaultWebFS(),
		logger: quietLogger(),
	}
	e.rebuild(t)
	t.Cleanup(func() { e.close() })
	return e
}

func (e *testEnv) rebuild(t *testing.T) {
	t.Helper()
	if e.srv != nil {
		e.srv.Close()
		e.srv = nil
	}
	if e.eng != nil {
		e.eng.Stop()
		e.eng = nil
	}
	eng, err := engine.New(engine.Options{
		Store:      e.st,
		Config:     e.cfg,
		Connectors: e.reg,
		Now:        e.clock.Now,
	})
	if err != nil {
		t.Fatalf("crear motor: %v", err)
	}
	srv, err := New(Options{
		Store:   e.st,
		Engine:  eng,
		Config:  e.cfg,
		Version: testVersion,
		WebFS:   e.webFS,
		Logger:  e.logger,
		Now:     e.clock.Now,
	})
	if err != nil {
		t.Fatalf("crear servidor: %v", err)
	}
	e.eng, e.srv = eng, srv
}

func (e *testEnv) close() {
	if e.srv != nil {
		e.srv.Close()
		e.srv = nil
	}
	if e.eng != nil {
		e.eng.Stop()
		e.eng = nil
	}
	if e.st != nil {
		_ = e.st.Close()
		e.st = nil
	}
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

// deferScheduledPolls pushes NextPollAt of every pending source into the
// future so starting the engine does not dispatch automatic polls.
func (e *testEnv) deferScheduledPolls() {
	e.t.Helper()
	now := e.clock.Now()
	states, err := e.st.ListSourceStates(now)
	if err != nil {
		e.t.Fatalf("listar estados: %v", err)
	}
	future := now.Add(24 * time.Hour)
	for _, st := range states {
		if st.Status != "pending" {
			continue
		}
		st.NextPollAt = &future
		if err := e.st.SaveSourceState(st, now); err != nil {
			e.t.Fatalf("guardar estado de %s: %v", st.SourceID, err)
		}
	}
}

func (e *testEnv) startEngine() {
	e.t.Helper()
	e.deferScheduledPolls()
	if err := e.eng.Start(); err != nil {
		e.t.Fatalf("iniciar motor: %v", err)
	}
}

func (e *testEnv) seedItem(source string, it intel.Item) intel.Item {
	e.t.Helper()
	res, err := e.st.UpsertItems(source, []intel.Item{it}, e.clock.Now())
	if err != nil {
		e.t.Fatalf("insertar item: %v", err)
	}
	if res.NewCount != 1 || len(res.New) != 1 {
		e.t.Fatalf("se esperaba un item nuevo, resultado=%+v", res)
	}
	return res.New[0]
}

// ---------------------------------------------------------------------------
// HTTP helpers

type httpEnv struct {
	e      *testEnv
	ts     *httptest.Server
	client *http.Client
	base   string
}

func (e *testEnv) startHTTP(t *testing.T) *httpEnv {
	t.Helper()
	ts := httptest.NewServer(e.srv.Handler())
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("crear cookie jar: %v", err)
	}
	h := &httpEnv{
		e:      e,
		ts:     ts,
		client: &http.Client{Jar: jar, Timeout: 10 * time.Second},
		base:   ts.URL,
	}
	t.Cleanup(func() {
		if e.srv != nil {
			e.srv.Close()
		}
		ts.CloseClientConnections()
		ts.Close()
	})
	return h
}

// streamClient returns a client with the same cookie jar but no overall
// request timeout, suitable for long-lived SSE connections.
func (h *httpEnv) streamClient() *http.Client {
	return &http.Client{Jar: h.client.Jar}
}

func (h *httpEnv) raw(t *testing.T, method, path, body string, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, h.base+path, rd)
	if err != nil {
		t.Fatalf("crear petición %s %s: %v", method, path, err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("leer respuesta %s %s: %v", method, path, err)
	}
	return resp, data
}

func (h *httpEnv) get(t *testing.T, path string) (*http.Response, []byte) {
	t.Helper()
	return h.raw(t, http.MethodGet, path, "", nil)
}

func (h *httpEnv) post(t *testing.T, path string) (*http.Response, []byte) {
	t.Helper()
	return h.raw(t, http.MethodPost, path, "", nil)
}

func (h *httpEnv) sendJSON(t *testing.T, method, path string, v any, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("serializar cuerpo: %v", err)
	}
	hdrs := map[string]string{"Content-Type": "application/json"}
	for k, val := range headers {
		hdrs[k] = val
	}
	return h.raw(t, method, path, string(b), hdrs)
}

func decodeJSONBody[T any](t *testing.T, body []byte) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatalf("respuesta JSON inválida %q: %v", body, err)
	}
	return v
}

// expectAPIError asserts status, JSON content type, no-store and an error
// message containing wantSubstr (if not empty).
func expectAPIError(t *testing.T, resp *http.Response, body []byte, status int, wantSubstr string) {
	t.Helper()
	if resp.StatusCode != status {
		t.Fatalf("status=%d, se esperaba %d (cuerpo=%q)", resp.StatusCode, status, body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type=%q, se esperaba JSON", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control=%q, se esperaba no-store", cc)
	}
	var er errorResponse
	if err := json.Unmarshal(body, &er); err != nil {
		t.Fatalf("error JSON inválido %q: %v", body, err)
	}
	if er.Error == "" {
		t.Fatalf("error vacío en %q", body)
	}
	if wantSubstr != "" && !strings.Contains(er.Error, wantSubstr) {
		t.Fatalf("error=%q, se esperaba que contuviera %q", er.Error, wantSubstr)
	}
}

func expectStatus(t *testing.T, resp *http.Response, body []byte, status int) {
	t.Helper()
	if resp.StatusCode != status {
		t.Fatalf("status=%d, se esperaba %d (cuerpo=%q)", resp.StatusCode, status, body)
	}
}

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

func boolPtr(v bool) *bool { return &v }

// ---------------------------------------------------------------------------
// item builders

func sampleItem(source, ext, title, typ, url, severity string, priority int, published time.Time, tags []string, iocs []intel.IOC, cves []string) intel.Item {
	return intel.Item{
		SourceID:    source,
		ExternalID:  ext,
		Type:        typ,
		Title:       title,
		Summary:     title + " — resumen de prueba",
		URL:         url,
		PublishedAt: published,
		Severity:    severity,
		BaseScore:   priority,
		Priority:    priority,
		Confidence:  80,
		Tags:        tags,
		IOCs:        iocs,
		CVEs:        cves,
	}
}

func nvdSample(cve string) intel.Item {
	it := sampleItem(
		engine.SourceNVD, cve, cve+" en Widget", intel.TypeVulnerability,
		"https://nvd.nist.gov/vuln/detail/"+cve, intel.SeverityHigh, 45,
		testNow.Add(-2*time.Hour), []string{"cve", "rce"}, nil, []string{cve},
	)
	it.Raw = map[string]any{"cve": cve, "cvss": 7.5}
	return it
}
