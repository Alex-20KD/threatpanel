package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/config"
	"github.com/Alex-20KD/threatpanel/internal/connectors"
	"github.com/Alex-20KD/threatpanel/internal/engine"
	"github.com/Alex-20KD/threatpanel/internal/intel"
	"github.com/Alex-20KD/threatpanel/internal/store"
)

type seededData struct {
	phish    intel.Item
	urlhaus  intel.Item
	cve      intel.Item
	advisory intel.Item
}

func seedAPIData(t *testing.T, env *testEnv) seededData {
	t.Helper()

	phish := sampleItem(
		engine.SourcePhishStats, "phish-1", "Login falso de banco", intel.TypePhishing,
		"https://phishing.example/login-banco", intel.SeverityHigh, 72, testNow.Add(-time.Hour),
		[]string{"phishing", "banco"},
		[]intel.IOC{{Value: "https://Evil.Example:443/login", Kind: "url"}},
		nil,
	)
	phish.Summary = "Robo de credenciales bancarias mediante página clonada"
	phish.Details = map[string]any{"ip": "203.0.113.5"}
	phish.Raw = map[string]any{"id": 123, "screenshot": "x"}
	seededPhish := env.seedItem(engine.SourcePhishStats, phish)

	urlhaus := sampleItem(
		engine.SourceURLhaus, "uh-1", "Descarga de malware desde dominio comprometido", intel.TypeMaliciousURL,
		"https://urlhaus.example/2", intel.SeverityCritical, 88, testNow.Add(-3*time.Hour),
		[]string{"malware", "dropper"},
		[]intel.IOC{{Value: "evil.example", Kind: "domain"}, {Value: "198.51.100.7", Kind: "ip"}},
		nil,
	)
	seededURLhaus := env.seedItem(engine.SourceURLhaus, urlhaus)

	seededCVE := env.seedItem(engine.SourceNVD, nvdSample("CVE-2026-4242"))

	advisory := sampleItem(
		engine.SourceCISAAdvisories, "adv-1", "CISA publica aviso ICS", intel.TypeAdvisory,
		"https://www.cisa.gov/news-events/cybersecurity-advisories/icsa-26-001", intel.SeverityMedium, 40, testNow.Add(-30*time.Minute),
		[]string{"ics", "advisory"}, nil, nil,
	)
	seededAdvisory := env.seedItem(engine.SourceCISAAdvisories, advisory)

	return seededData{phish: seededPhish, urlhaus: seededURLhaus, cve: seededCVE, advisory: seededAdvisory}
}

func qesc(s string) string { return url.QueryEscape(s) }

func TestStatsAndSourcesEndpoints(t *testing.T) {
	env := newTestEnv(t, nil)
	h := env.startHTTP(t)

	// Stats vacías: 11 fuentes pendientes y contadores a cero.
	resp, body := h.get(t, "/api/stats")
	expectStatus(t, resp, body, http.StatusOK)
	stats := decodeJSONBody[store.Stats](t, body)
	if !stats.GeneratedAt.Equal(testNow) {
		t.Fatalf("GeneratedAt=%v, se esperaba %v", stats.GeneratedAt, testNow)
	}
	if stats.SourcesTotal != 11 || stats.SourcesPending != 11 || stats.SourcesOK != 0 ||
		stats.SourcesError != 0 || stats.SourcesNeedsCredentials != 0 || stats.SourcesDisabled != 0 {
		t.Fatalf("stats de fuentes iniciales inesperadas: %+v", stats)
	}
	if stats.ItemsTotal != 0 || stats.AlertsTotal != 0 || stats.RulesTotal != 0 {
		t.Fatalf("contadores iniciales inesperados: %+v", stats)
	}
	if stats.BySeverity == nil || stats.ByType == nil || stats.Triage == nil {
		t.Fatalf("mapas de stats no deben ser null: %+v", stats)
	}

	// Sources: 11 fuentes en orden canónico, sin secretos.
	resp, body = h.get(t, "/api/sources")
	expectStatus(t, resp, body, http.StatusOK)
	sl := decodeJSONBody[sourceListResponse](t, body)
	if sl.Total != 11 || len(sl.Items) != 11 {
		t.Fatalf("sources total=%d len=%d", sl.Total, len(sl.Items))
	}
	keyed := map[string]bool{
		engine.SourceOTX: true, engine.SourceThreatFox: true, engine.SourceURLhaus: true,
		engine.SourceMalwareBazaar: true, engine.SourceRansomwareLive: true,
	}
	for i, st := range sl.Items {
		if st.SourceID != allSourceIDs[i] {
			t.Fatalf("fuente %d=%q, se esperaba %q", i, st.SourceID, allSourceIDs[i])
		}
		if st.SortOrder != i+1 || !st.Enabled || st.Status != "pending" || !st.CredentialsConfigured {
			t.Fatalf("%s: estado inesperado %+v", st.SourceID, st)
		}
		if st.RequiresKey != keyed[st.SourceID] {
			t.Fatalf("%s: requires_key=%v", st.SourceID, st.RequiresKey)
		}
		if st.Name == "" || st.Category == "" || st.Description == "" || st.DocsURL == "" || st.IntervalSeconds <= 0 {
			t.Fatalf("%s: metadatos incompletos: %+v", st.SourceID, st)
		}
		if st.NextPollAt == nil || !st.NextPollAt.Equal(testNow) {
			t.Fatalf("%s: NextPollAt=%v, se esperaba %v", st.SourceID, st.NextPollAt, testNow)
		}
		if st.LastError != "" || st.ErrorCode != "" || st.ConsecutiveFailures != 0 {
			t.Fatalf("%s: no debería tener error inicial: %+v", st.SourceID, st)
		}
		if st.RequiresKey && st.CredentialEnv == "" {
			t.Fatalf("%s: requiere clave pero no declara credential_env", st.SourceID)
		}
	}

	// Con datos sembrados, stats reflejanitems, catálogos, reglas y alertas.
	seedAPIData(t, env)
	if err := env.st.ReplaceKEV([]intel.KEVRecord{{CVEID: "CVE-2026-4242", Vendor: "Acme", Product: "Widget", Name: "Widget bug", DateAdded: "2026-12-20"}}, testNow); err != nil {
		t.Fatalf("ReplaceKEV: %v", err)
	}
	if _, err := env.st.CreateRule(intel.WatchRule{Name: "Todo", Enabled: true}, testNow); err != nil {
		t.Fatalf("CreateRule: %v", err)
	}
	resp, body = h.get(t, "/api/stats")
	expectStatus(t, resp, body, http.StatusOK)
	stats = decodeJSONBody[store.Stats](t, body)
	if stats.ItemsTotal != 4 || stats.Items24h != 4 || stats.Items7d != 4 {
		t.Fatalf("stats de items inesperadas: %+v", stats)
	}
	if stats.ByType[intel.TypePhishing] != 1 || stats.ByType[intel.TypeAdvisory] != 1 || stats.ByType[intel.TypeMaliciousURL] != 1 || stats.ByType[intel.TypeVulnerability] != 1 {
		t.Fatalf("ByType inesperado: %+v", stats.ByType)
	}
	if stats.BySeverity[intel.SeverityCritical] != 1 || stats.BySeverity[intel.SeverityHigh] != 2 || stats.BySeverity[intel.SeverityMedium] != 1 {
		t.Fatalf("BySeverity inesperado: %+v", stats.BySeverity)
	}
	if stats.BySource[engine.SourcePhishStats] != 1 || stats.BySource[engine.SourceURLhaus] != 1 ||
		stats.BySource[engine.SourceNVD] != 1 || stats.BySource[engine.SourceCISAAdvisories] != 1 {
		t.Fatalf("BySource inesperado: %+v", stats.BySource)
	}
	if stats.Triage[intel.TriageNew] != 4 {
		t.Fatalf("Triage inesperado: %+v", stats.Triage)
	}
	if stats.KEVCount != 1 || stats.RulesTotal != 1 || stats.AlertsTotal != 0 || stats.AlertsUnread != 0 {
		t.Fatalf("stats de catálogos/reglas inesperadas: %+v", stats)
	}
	if stats.LastItemAt == nil || !stats.LastItemAt.Equal(testNow) {
		t.Fatalf("LastItemAt=%v, se esperaba %v", stats.LastItemAt, testNow)
	}
}

func TestSourcesNeedsCredentialsVisible(t *testing.T) {
	env := newTestEnvNoCreds(t, nil)
	h := env.startHTTP(t)

	resp, body := h.get(t, "/api/stats")
	expectStatus(t, resp, body, http.StatusOK)
	stats := decodeJSONBody[store.Stats](t, body)
	if stats.SourcesNeedsCredentials != 5 || stats.SourcesPending != 6 || stats.SourcesTotal != 11 {
		t.Fatalf("stats sin credenciales: %+v", stats)
	}

	resp, body = h.get(t, "/api/sources")
	expectStatus(t, resp, body, http.StatusOK)
	sl := decodeJSONBody[sourceListResponse](t, body)
	byID := map[string]intel.SourceState{}
	for _, st := range sl.Items {
		byID[st.SourceID] = st
	}
	for _, id := range []string{engine.SourceOTX, engine.SourceThreatFox, engine.SourceURLhaus, engine.SourceMalwareBazaar, engine.SourceRansomwareLive} {
		st := byID[id]
		if st.Status != "needs_credentials" || st.CredentialsConfigured || st.ErrorCode != "missing_credentials" {
			t.Fatalf("%s: estado sin credenciales inesperado: %+v", id, st)
		}
		if !strings.Contains(st.LastError, st.CredentialEnv) || !strings.Contains(st.LastError, st.Name) {
			t.Fatalf("%s: LastError=%q debería mencionar credencial y nombre", id, st.LastError)
		}
		if st.NextPollAt != nil {
			t.Fatalf("%s: NextPollAt debería ser nil, es %v", id, st.NextPollAt)
		}
	}
	if st := byID[engine.SourceNVD]; st.Status != "pending" || !st.CredentialsConfigured {
		t.Fatalf("NVD sin clave opcional debería estar pending: %+v", st)
	}
	if st := byID[engine.SourcePhishStats]; st.Status != "pending" || !st.CredentialsConfigured {
		t.Fatalf("PhishStats sin clave opcional debería estar pending: %+v", st)
	}
}

func TestSourcePollEndpoint(t *testing.T) {
	t.Run("fuente desconocida", func(t *testing.T) {
		env := newTestEnv(t, nil)
		h := env.startHTTP(t)
		resp, body := h.post(t, "/api/sources/no-existe/poll")
		expectAPIError(t, resp, body, http.StatusNotFound, "fuente desconocida")
	})

	t.Run("sin credenciales", func(t *testing.T) {
		env := newTestEnvNoCreds(t, nil)
		h := env.startHTTP(t)
		resp, body := h.post(t, "/api/sources/otx/poll")
		expectAPIError(t, resp, body, http.StatusConflict, "THREATPANEL_OTX_API_KEY")
		if env.fake(engine.SourceOTX).Calls() != 0 {
			t.Fatal("no debería llamarse al conector sin credenciales")
		}
	})

	t.Run("fuente deshabilitada", func(t *testing.T) {
		env := newTestEnv(t, func(cfg *config.Config) {
			disabled := false
			cfg.Sources.CISAKEV.Enabled = &disabled
		})
		h := env.startHTTP(t)
		resp, body := h.post(t, "/api/sources/cisa_kev/poll")
		expectAPIError(t, resp, body, http.StatusConflict, "deshabilitada")
	})

	t.Run("motor no iniciado", func(t *testing.T) {
		env := newTestEnv(t, nil)
		h := env.startHTTP(t)
		resp, body := h.post(t, "/api/sources/phishstats/poll")
		expectAPIError(t, resp, body, http.StatusServiceUnavailable, "no está disponible")
		if env.fake(engine.SourcePhishStats).Calls() != 0 {
			t.Fatal("no debería consultarse la fuente con el motor parado")
		}
	})

	t.Run("encola, rechaza duplicado y detiene", func(t *testing.T) {
		env := newTestEnv(t, nil)
		env.startEngine()
		h := env.startHTTP(t)

		started := make(chan struct{})
		release := make(chan struct{})
		var once bool
		env.setFetch(engine.SourcePhishStats, func(ctx context.Context, req connectors.Request) (connectors.Result, error) {
			if !once {
				once = true
				close(started)
			}
			select {
			case <-release:
				return connectors.Result{Cursor: "manual-ok"}, nil
			case <-ctx.Done():
				return connectors.Result{}, ctx.Err()
			}
		})

		resp, body := h.post(t, "/api/sources/phishstats/poll")
		expectStatus(t, resp, body, http.StatusAccepted)
		tr := decodeJSONBody[triggerResponse](t, body)
		if tr.Status != "queued" || tr.SourceID != engine.SourcePhishStats {
			t.Fatalf("respuesta de trigger inesperada: %+v", tr)
		}
		if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("Cache-Control=%q", cc)
		}
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("timeout esperando el inicio del poll manual")
		}

		resp, body = h.post(t, "/api/sources/phishstats/poll")
		expectAPIError(t, resp, body, http.StatusConflict, "ya se está sincronizando")

		close(release)
		waitFor(t, 2*time.Second, "estado ok tras poll manual", func() bool {
			states, err := env.eng.Sources()
			if err != nil {
				return false
			}
			for _, st := range states {
				if st.SourceID == engine.SourcePhishStats {
					return st.Status == "ok" && st.LastSuccessAt != nil && st.LastSuccessAt.Equal(testNow) &&
						st.NextPollAt != nil && st.NextPollAt.Equal(testNow.Add(90*time.Minute))
				}
			}
			return false
		})
		if got := env.fake(engine.SourcePhishStats).Calls(); got != 1 {
			t.Fatalf("llamadas al conector=%d, se esperaba 1", got)
		}

		// GET /api/sources refleja el estado actualizado.
		resp, body = h.get(t, "/api/sources")
		expectStatus(t, resp, body, http.StatusOK)
		sl := decodeJSONBody[sourceListResponse](t, body)
		for _, st := range sl.Items {
			if st.SourceID == engine.SourcePhishStats {
				if st.Status != "ok" || st.LastSuccessAt == nil || st.NextPollAt == nil ||
					!st.NextPollAt.Equal(testNow.Add(90*time.Minute)) || st.ConsecutiveFailures != 0 {
					t.Fatalf("PhishStats tras poll: %+v", st)
				}
			}
		}

		env.eng.Stop()
		resp, body = h.post(t, "/api/sources/nvd/poll")
		expectAPIError(t, resp, body, http.StatusServiceUnavailable, "no está disponible")
	})
}

func TestItemsFiltersAndPagination(t *testing.T) {
	env := newTestEnv(t, nil)
	data := seedAPIData(t, env)
	h := env.startHTTP(t)

	type pageResp = store.ItemPage
	itemIDs := func(p pageResp) []string {
		out := make([]string, len(p.Items))
		for i, it := range p.Items {
			out[i] = it.ID
		}
		return out
	}
	eqIDs := func(a, b []string) bool {
		if len(a) != len(b) {
			return false
		}
		for i := range a {
			if a[i] != b[i] {
				return false
			}
		}
		return true
	}

	t.Run("listado por defecto", func(t *testing.T) {
		resp, body := h.get(t, "/api/items")
		expectStatus(t, resp, body, http.StatusOK)
		page := decodeJSONBody[pageResp](t, body)
		if page.Total != 4 || page.Limit != 50 || page.Offset != 0 || len(page.Items) != 4 {
			t.Fatalf("pagina por defecto=%+v", page)
		}
		want := []string{data.urlhaus.ID, data.phish.ID, data.cve.ID, data.advisory.ID}
		if !eqIDs(itemIDs(page), want) {
			t.Fatalf("orden por defecto=%v, se esperaba %v", itemIDs(page), want)
		}
		if page.Items[1].IOCs == nil || len(page.Items[1].IOCs) == 0 {
			t.Fatalf("los items del listado deben incluir IOCs: %+v", page.Items[1])
		}
		if page.Items[1].TriageStatus != intel.TriageNew {
			t.Fatalf("triage por defecto=%q", page.Items[1].TriageStatus)
		}
	})

	t.Run("paginación", func(t *testing.T) {
		resp, body := h.get(t, "/api/items?limit=2&offset=1")
		expectStatus(t, resp, body, http.StatusOK)
		page := decodeJSONBody[pageResp](t, body)
		if page.Total != 4 || page.Limit != 2 || page.Offset != 1 || len(page.Items) != 2 {
			t.Fatalf("pagina limit=2 offset=1=%+v", page)
		}
		if want := []string{data.phish.ID, data.cve.ID}; !eqIDs(itemIDs(page), want) {
			t.Fatalf("items=%v, se esperaba %v", itemIDs(page), want)
		}

		resp, body = h.get(t, "/api/items?limit=999")
		expectStatus(t, resp, body, http.StatusOK)
		page = decodeJSONBody[pageResp](t, body)
		if page.Limit != 200 || len(page.Items) != 4 {
			t.Fatalf("limit=999 debería limitarse a 200: %+v", page)
		}

		resp, body = h.get(t, "/api/items?limit=0")
		expectStatus(t, resp, body, http.StatusOK)
		page = decodeJSONBody[pageResp](t, body)
		if page.Limit != 50 || len(page.Items) != 4 {
			t.Fatalf("limit=0 debería usar 50: %+v", page)
		}

		resp, body = h.get(t, "/api/items?offset=10")
		expectStatus(t, resp, body, http.StatusOK)
		page = decodeJSONBody[pageResp](t, body)
		if page.Total != 4 || len(page.Items) != 0 || page.Offset != 10 {
			t.Fatalf("offset fuera de rango=%+v", page)
		}
		if !strings.Contains(string(body), `"items":[]`) {
			t.Fatalf("items vacío debe serializarse como []: %s", body)
		}
	})

	t.Run("orden por published", func(t *testing.T) {
		resp, body := h.get(t, "/api/items?sort=published")
		expectStatus(t, resp, body, http.StatusOK)
		page := decodeJSONBody[pageResp](t, body)
		want := []string{data.advisory.ID, data.phish.ID, data.cve.ID, data.urlhaus.ID}
		if !eqIDs(itemIDs(page), want) {
			t.Fatalf("orden published=%v, se esperaba %v", itemIDs(page), want)
		}
	})

	t.Run("orden por ingested", func(t *testing.T) {
		resp, body := h.get(t, "/api/items?sort=ingested")
		expectStatus(t, resp, body, http.StatusOK)
		page := decodeJSONBody[pageResp](t, body)
		if page.Total != 4 || len(page.Items) != 4 {
			t.Fatalf("sort=ingested=%+v", page)
		}
	})

	filters := []struct {
		name      string
		query     string
		wantTotal int
		wantIDs   []string
	}{
		{"tipo", "type=phishing", 1, []string{data.phish.ID}},
		{"fuente", "source_id=urlhaus", 1, []string{data.urlhaus.ID}},
		{"severidad", "severity=critical", 1, []string{data.urlhaus.ID}},
		{"severidad mayúsculas", "severity=HIGH", 2, []string{data.phish.ID, data.cve.ID}},
		{"etiqueta", "tag=banco", 1, []string{data.phish.ID}},
		{"etiqueta mayúsculas", "tag=BANCO", 1, []string{data.phish.ID}},
		{"etiqueta inexistente", "tag=nada", 0, nil},
		{"cve minúsculas", "cve=cve-2026-4242", 1, []string{data.cve.ID}},
		{"cve inexistente", "cve=CVE-2026-0000", 0, nil},
		{"ioc dominio", "ioc=" + qesc("EVIL.EXAMPLE"), 2, []string{data.urlhaus.ID, data.phish.ID}},
		{"ioc url", "ioc=" + qesc("https://evil.example:443/login"), 1, []string{data.phish.ID}},
		{"ioc ip", "ioc=" + qesc("198.51.100.7"), 1, []string{data.urlhaus.ID}},
		{"ioc inexistente", "ioc=" + qesc("no-existe.example"), 0, nil},
		{"texto título", "q=banco", 1, []string{data.phish.ID}},
		{"texto resumen", "q=" + qesc("credenciales bancarias"), 1, []string{data.phish.ID}},
		{"texto etiqueta", "q=ics", 1, []string{data.advisory.ID}},
		{"texto cve", "q=cve-2026-4242", 1, []string{data.cve.ID}},
		{"texto ioc", "q=evil.example", 2, []string{data.urlhaus.ID, data.phish.ID}},
		{"texto multi token", "q=" + qesc("login banco"), 1, []string{data.phish.ID}},
		{"texto sin resultados", "q=inexistente", 0, nil},
		{"prioridad mínima", "min_priority=70", 2, []string{data.urlhaus.ID, data.phish.ID}},
		{"prioridad exacta", "min_priority=88", 1, []string{data.urlhaus.ID}},
		{"since", "since=" + qesc(testNow.Add(-90*time.Minute).Format(time.RFC3339)), 2, []string{data.phish.ID, data.advisory.ID}},
		{"since futuro", "since=" + qesc(testNow.Add(24*time.Hour).Format(time.RFC3339)), 0, nil},
		{"combinado", "source_id=phishstats&type=phishing&severity=high&tag=banco&min_priority=70", 1, []string{data.phish.ID}},
	}
	for _, f := range filters {
		t.Run("filtro "+f.name, func(t *testing.T) {
			resp, body := h.get(t, "/api/items?"+f.query)
			expectStatus(t, resp, body, http.StatusOK)
			page := decodeJSONBody[pageResp](t, body)
			if page.Total != f.wantTotal || len(page.Items) != f.wantTotal {
				t.Fatalf("query %q: total=%d len=%d, se esperaba %d (items=%v)", f.query, page.Total, len(page.Items), f.wantTotal, itemIDs(page))
			}
			if len(f.wantIDs) > 0 && !eqIDs(itemIDs(page), f.wantIDs) {
				t.Fatalf("query %q: items=%v, se esperaba %v", f.query, itemIDs(page), f.wantIDs)
			}
		})
	}

	badQueries := []struct {
		query     string
		wantError string
	}{
		{"limit=abc", "limit"},
		{"limit=-1", "limit"},
		{"limit=1.5", "limit"},
		{"offset=abc", "offset"},
		{"offset=-5", "offset"},
		{"min_priority=abc", "min_priority"},
		{"min_priority=-1", "min_priority"},
		{"since=ayer", "since"},
		{"since=2026-12-25", "since"},
		{"cve=no-es-cve", "CVE"},
		{"ioc=no-es-un-ioc", "IOC"},
	}
	for _, bq := range badQueries {
		t.Run("error "+bq.query, func(t *testing.T) {
			resp, body := h.get(t, "/api/items?"+bq.query)
			expectAPIError(t, resp, body, http.StatusBadRequest, bq.wantError)
		})
	}

	// Item individual inexistente.
	resp, body := h.get(t, "/api/items/no-existe")
	expectAPIError(t, resp, body, http.StatusNotFound, "elemento no encontrado")
}

func TestItemDetailEnrichmentAndTriage(t *testing.T) {
	env := newTestEnv(t, nil)

	// Item CVE con raw.
	nvd := env.seedItem(engine.SourceNVD, nvdSample("CVE-2026-4242"))
	// Segundo origen con el mismo CVE → corroboración 2.
	corr := sampleItem(
		engine.SourceURLhaus, "corr-1", "Aviso relacionado con CVE-2026-4242", intel.TypeVulnerability,
		"https://example.org/aviso", intel.SeverityHigh, 45, testNow.Add(-90*time.Minute),
		[]string{"cve"}, nil, []string{"CVE-2026-4242"},
	)
	env.seedItem(engine.SourceURLhaus, corr)

	// Un item sin CVE, sin catálogo y sin raw.
	plain := env.seedItem(engine.SourceCISAAdvisories, sampleItem(
		engine.SourceCISAAdvisories, "adv-1", "CISA publica aviso ICS", intel.TypeAdvisory,
		"https://www.cisa.gov/news-events/cybersecurity-advisories/icsa-26-001", intel.SeverityMedium, 40, testNow.Add(-30*time.Minute),
		[]string{"ics", "advisory"}, nil, nil,
	))

	// Catálogos KEV + EPSS y recálculo.
	if err := env.st.ReplaceKEV([]intel.KEVRecord{{
		CVEID: "CVE-2026-4242", Vendor: "Acme", Product: "Widget", Name: "Widget RCE",
		DateAdded: "2026-12-20", DueDate: "2027-01-10", KnownRansomware: "Known", Ransomware: true,
		ShortDescription: "RCE", RequiredAction: "parchear", CWEs: []string{"CWE-79"}, CatalogVersion: "2026.12.25",
	}}, testNow); err != nil {
		t.Fatalf("ReplaceKEV: %v", err)
	}
	if err := env.st.ReplaceEPSS([]intel.EPSSRecord{{
		CVEID: "CVE-2026-4242", Score: 0.91, Percentile: 0.98, ScoredAt: "2026-12-25",
	}}, testNow); err != nil {
		t.Fatalf("ReplaceEPSS: %v", err)
	}
	if _, err := env.st.RecomputeCVEPriorities(testNow); err != nil {
		t.Fatalf("RecomputeCVEPriorities: %v", err)
	}

	h := env.startHTTP(t)

	// Detalle del item CVE enriquecido.
	resp, body := h.get(t, "/api/items/"+nvd.ID)
	expectStatus(t, resp, body, http.StatusOK)
	detail := decodeJSONBody[itemDetailResponse](t, body)
	if detail.Item.ID != nvd.ID || detail.Item.SourceID != engine.SourceNVD {
		t.Fatalf("item detalle inesperado: %+v", detail.Item)
	}
	if detail.Item.Priority != 90 || detail.Item.Severity != intel.SeverityCritical || !detail.Item.IsKEV || !detail.Item.KEVRansomware {
		t.Fatalf("enriquecimiento no reflejado: %+v", detail.Item)
	}
	if detail.Item.EPSSScore == nil || *detail.Item.EPSSScore != 0.91 || detail.Item.EPSSPercentile == nil || *detail.Item.EPSSPercentile != 0.98 {
		t.Fatalf("EPSS del item inesperado: %+v", detail.Item)
	}
	if len(detail.Item.CVEs) != 1 || detail.Item.CVEs[0] != "CVE-2026-4242" {
		t.Fatalf("CVEs del item: %v", detail.Item.CVEs)
	}
	if len(detail.KEV) != 1 || detail.KEV[0].CVEID != "CVE-2026-4242" || !detail.KEV[0].Ransomware || detail.KEV[0].Vendor != "Acme" {
		t.Fatalf("KEV del detalle inesperado: %+v", detail.KEV)
	}
	if len(detail.EPSS) != 1 || detail.EPSS[0].CVEID != "CVE-2026-4242" || detail.EPSS[0].Score != 0.91 || detail.EPSS[0].Percentile != 0.98 {
		t.Fatalf("EPSS del detalle inesperado: %+v", detail.EPSS)
	}
	if detail.Corroboration != 2 {
		t.Fatalf("corroboración=%d, se esperaba 2", detail.Corroboration)
	}
	rawMap := decodeJSONBody[map[string]json.RawMessage](t, body)
	if _, ok := rawMap["raw"]; !ok {
		t.Fatalf("el detalle debería incluir raw: %s", body)
	}
	rawPayload := decodeJSONBody[map[string]any](t, rawMap["raw"])
	if rawPayload["cve"] != "CVE-2026-4242" {
		t.Fatalf("raw inesperado: %v", rawPayload)
	}

	// Detalle sin enriquecimiento: se omiten raw/kev/epss.
	resp, body = h.get(t, "/api/items/"+plain.ID)
	expectStatus(t, resp, body, http.StatusOK)
	plainMap := decodeJSONBody[map[string]json.RawMessage](t, body)
	for _, key := range []string{"raw", "kev", "epss"} {
		if _, ok := plainMap[key]; ok {
			t.Fatalf("el detalle sin datos no debería incluir %q: %s", key, body)
		}
	}
	plainDetail := decodeJSONBody[itemDetailResponse](t, body)
	if plainDetail.Item.ID != plain.ID || plainDetail.Item.Priority != 40 || plainDetail.Corroboration != 1 {
		t.Fatalf("detalle plano inesperado: %+v", plainDetail)
	}
	if plainDetail.Item.TriageStatus != intel.TriageNew || plainDetail.Item.TriagedAt != nil {
		t.Fatalf("triage inicial inesperado: %+v", plainDetail.Item)
	}

	// Triage válido.
	resp, body = h.sendJSON(t, http.MethodPatch, "/api/items/"+plain.ID+"/triage",
		triageRequest{Status: intel.TriageReviewing, Note: "revisando con SOC"}, nil)
	expectStatus(t, resp, body, http.StatusOK)
	updated := decodeJSONBody[intel.Item](t, body)
	if updated.ID != plain.ID || updated.TriageStatus != intel.TriageReviewing || updated.TriageNote != "revisando con SOC" {
		t.Fatalf("item tras triage: %+v", updated)
	}
	if updated.TriagedAt == nil || !updated.TriagedAt.Equal(testNow) {
		t.Fatalf("TriagedAt=%v, se esperaba %v", updated.TriagedAt, testNow)
	}

	// Persistencia visible en detalle y filtros.
	resp, body = h.get(t, "/api/items/"+plain.ID)
	expectStatus(t, resp, body, http.StatusOK)
	plainDetail = decodeJSONBody[itemDetailResponse](t, body)
	if plainDetail.Item.TriageStatus != intel.TriageReviewing || plainDetail.Item.TriageNote != "revisando con SOC" {
		t.Fatalf("triage no persistido: %+v", plainDetail.Item)
	}
	resp, body = h.get(t, "/api/items?triage=reviewing")
	expectStatus(t, resp, body, http.StatusOK)
	page := decodeJSONBody[store.ItemPage](t, body)
	if page.Total != 1 || len(page.Items) != 1 || page.Items[0].ID != plain.ID {
		t.Fatalf("filtro triage=reviewing=%+v", page)
	}
	resp, body = h.get(t, "/api/items?triage=new")
	expectStatus(t, resp, body, http.StatusOK)
	page = decodeJSONBody[store.ItemPage](t, body)
	if page.Total != 2 {
		t.Fatalf("filtro triage=new total=%d, se esperaba 2", page.Total)
	}

	// Nota larga: se trunca a 1000 runas.
	longNote := strings.Repeat("ñ", 1100)
	resp, body = h.sendJSON(t, http.MethodPatch, "/api/items/"+plain.ID+"/triage",
		triageRequest{Status: intel.TriageRelevant, Note: longNote}, nil)
	expectStatus(t, resp, body, http.StatusOK)
	updated = decodeJSONBody[intel.Item](t, body)
	if got := len([]rune(updated.TriageNote)); got != 1000 {
		t.Fatalf("nota truncada a %d runas, se esperaban 1000", got)
	}
	if updated.TriageStatus != intel.TriageRelevant {
		t.Fatalf("estado de triage=%q", updated.TriageStatus)
	}

	// Errores de triage.
	badTriage := []struct {
		name       string
		path       string
		body       string
		wantStatus int
		wantErr    string
	}{
		{"estado inválido", "/api/items/" + plain.ID + "/triage", `{"status":"desconocido"}`, http.StatusBadRequest, "estado de triage"},
		{"estado vacío", "/api/items/" + plain.ID + "/triage", `{"note":"solo nota"}`, http.StatusBadRequest, "estado de triage"},
		{"campo desconocido", "/api/items/" + plain.ID + "/triage", `{"status":"reviewing","extra":true}`, http.StatusBadRequest, "JSON inválido"},
		{"json malformado", "/api/items/" + plain.ID + "/triage", `{"status":`, http.StatusBadRequest, "JSON inválido"},
		{"cuerpo vacío", "/api/items/" + plain.ID + "/triage", ``, http.StatusBadRequest, "cuerpo JSON vacío"},
		{"dos objetos", "/api/items/" + plain.ID + "/triage", `{"status":"reviewing"}{"status":"dismissed"}`, http.StatusBadRequest, "único objeto"},
		{"tipo incorrecto", "/api/items/" + plain.ID + "/triage", `{"status":1}`, http.StatusBadRequest, "JSON inválido"},
		{"cuerpo grande", "/api/items/" + plain.ID + "/triage", `{"status":"reviewing","note":"` + strings.Repeat("a", 20000) + `"}`, http.StatusRequestEntityTooLarge, "demasiado grande"},
		{"item inexistente", "/api/items/no-existe/triage", `{"status":"reviewing"}`, http.StatusNotFound, "elemento no encontrado"},
	}
	for _, tc := range badTriage {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := h.raw(t, http.MethodPatch, tc.path, tc.body, map[string]string{"Content-Type": "application/json"})
			expectAPIError(t, resp, body, tc.wantStatus, tc.wantErr)
		})
	}
}

func TestLookupEndpoint(t *testing.T) {
	env := newTestEnv(t, nil)
	data := seedAPIData(t, env)
	h := env.startHTTP(t)

	cases := []struct {
		name       string
		query      string
		wantKind   string
		wantNorm   string
		wantTotal  int
		wantItemID string
	}{
		{"cve", "CVE-2026-4242", "cve", "CVE-2026-4242", 1, data.cve.ID},
		{"cve minúsculas", "cve-2026-4242", "cve", "CVE-2026-4242", 1, data.cve.ID},
		{"url normalizada", "HTTPS://Evil.Example:443/login", "url", "https://evil.example/login", 1, data.phish.ID},
		{"dominio", "EVIL.EXAMPLE", "domain", "evil.example", 2, data.urlhaus.ID},
		{"ip", "198.51.100.7", "ip", "198.51.100.7", 1, data.urlhaus.ID},
		{"cve inexistente", "CVE-2026-0000", "cve", "CVE-2026-0000", 0, ""},
		{"dominio inexistente", "no-existe.example", "domain", "no-existe.example", 0, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := h.get(t, "/api/lookup?q="+qesc(tc.query))
			expectStatus(t, resp, body, http.StatusOK)
			got := decodeJSONBody[store.IOCLookup](t, body)
			if got.Input != tc.query || got.Kind != tc.wantKind || got.Normalized != tc.wantNorm || got.Total != tc.wantTotal {
				t.Fatalf("lookup %q=%+v", tc.query, got)
			}
			if got.Items == nil {
				t.Fatalf("items no debe ser null: %s", body)
			}
			if len(got.Items) != tc.wantTotal {
				t.Fatalf("items len=%d, se esperaba %d", len(got.Items), tc.wantTotal)
			}
			if tc.wantTotal == 0 && !strings.Contains(string(body), `"items":[]`) {
				t.Fatalf("items vacío debe ser []: %s", body)
			}
			if tc.wantItemID != "" && got.Items[0].ID != tc.wantItemID {
				t.Fatalf("primer item=%s, se esperaba %s", got.Items[0].ID, tc.wantItemID)
			}
		})
	}

	t.Run("límite", func(t *testing.T) {
		resp, body := h.get(t, "/api/lookup?q=evil.example&limit=1")
		expectStatus(t, resp, body, http.StatusOK)
		got := decodeJSONBody[store.IOCLookup](t, body)
		if got.Total != 2 || len(got.Items) != 1 {
			t.Fatalf("lookup con limit=1=%+v", got)
		}
	})

	bad := []struct {
		query     string
		wantError string
	}{
		{"", "falta el parámetro q"},
		{"?q=", "falta el parámetro q"},
		{"?q=" + qesc("   "), "falta el parámetro q"},
		{"?q=no-es-un-ioc", "no es un IOC reconocible"},
		{"?q=evil.example&limit=-1", "limit"},
		{"?q=evil.example&limit=abc", "limit"},
	}
	for _, tc := range bad {
		t.Run("error "+tc.query, func(t *testing.T) {
			resp, body := h.get(t, "/api/lookup"+tc.query)
			expectAPIError(t, resp, body, http.StatusBadRequest, tc.wantError)
		})
	}
}

func TestCatalogEndpoints(t *testing.T) {
	env := newTestEnv(t, nil)
	h := env.startHTTP(t)

	// Catálogos vacíos → listas [] no null.
	resp, body := h.get(t, "/api/kev")
	expectStatus(t, resp, body, http.StatusOK)
	if !strings.Contains(string(body), `"items":[]`) || !strings.Contains(string(body), `"total":0`) {
		t.Fatalf("KEV vacío inesperado: %s", body)
	}
	resp, body = h.get(t, "/api/attack/tactics")
	expectStatus(t, resp, body, http.StatusOK)
	if !strings.Contains(string(body), `"items":[]`) {
		t.Fatalf("tácticas vacías inesperadas: %s", body)
	}
	resp, body = h.get(t, "/api/attack/techniques")
	expectStatus(t, resp, body, http.StatusOK)
	if !strings.Contains(string(body), `"items":[]`) || !strings.Contains(string(body), `"total":0`) {
		t.Fatalf("técnicas vacías inesperadas: %s", body)
	}

	// Sembrar catálogos.
	kevs := []intel.KEVRecord{
		{CVEID: "CVE-2026-0001", Vendor: "Acme", Product: "Widget", Name: "Widget RCE", DateAdded: "2026-12-20", DueDate: "2027-01-10", KnownRansomware: "Known", Ransomware: true, ShortDescription: "RCE", RequiredAction: "parchear", CWEs: []string{"CWE-79"}, CatalogVersion: "2026.12.25"},
		{CVEID: "CVE-2026-0002", Vendor: "Beta", Product: "Router", Name: "Router bug", DateAdded: "2026-12-21", DueDate: "2027-01-11", ShortDescription: "bug", RequiredAction: "mitigar", CatalogVersion: "2026.12.25"},
		{CVEID: "CVE-2026-0003", Vendor: "Gamma", Product: "Gateway", Name: "Gateway flaw", DateAdded: "2026-12-22", DueDate: "2027-01-12", ShortDescription: "flaw", RequiredAction: "actualizar", CatalogVersion: "2026.12.25"},
	}
	if err := env.st.ReplaceKEV(kevs, testNow); err != nil {
		t.Fatalf("ReplaceKEV: %v", err)
	}
	tactics := []intel.Tactic{
		{ShortName: "initial-access", ExternalID: "TA0001", Name: "Initial Access", Description: "Acceso inicial", SortOrder: 1},
		{ShortName: "execution", ExternalID: "TA0002", Name: "Execution", Description: "Ejecución", SortOrder: 2},
		{ShortName: "defense-evasion", ExternalID: "TA0005", Name: "Defense Evasion", SortOrder: 3},
	}
	techniques := []intel.Technique{
		{ExternalID: "T1566.001", STIXID: "attack-pattern--1", Name: "Spearphishing Attachment", Description: "Adjunto", Tactics: []string{"initial-access"}, Platforms: []string{"Windows"}, IsSubtechnique: true, URL: "https://attack.mitre.org/techniques/T1566/001/"},
		{ExternalID: "T1059", STIXID: "attack-pattern--2", Name: "Command and Scripting Interpreter", Description: "Ejecuta comandos", Tactics: []string{"execution"}, Platforms: []string{"Linux", "Windows"}, URL: "https://attack.mitre.org/techniques/T1059/"},
		{ExternalID: "T1070", STIXID: "attack-pattern--3", Name: "Indicator Removal", Description: "Borra huellas", Tactics: []string{"defense-evasion"}, Deprecated: true, URL: "https://attack.mitre.org/techniques/T1070/"},
		{ExternalID: "T1566", STIXID: "attack-pattern--4", Name: "Phishing", Description: "Correo engañoso", Tactics: []string{"initial-access"}, Platforms: []string{"Windows", "macOS"}, URL: "https://attack.mitre.org/techniques/T1566/"},
	}
	if err := env.st.ReplaceAttack(tactics, techniques, testNow); err != nil {
		t.Fatalf("ReplaceAttack: %v", err)
	}

	t.Run("KEV", func(t *testing.T) {
		resp, body := h.get(t, "/api/kev")
		expectStatus(t, resp, body, http.StatusOK)
		got := decodeJSONBody[kevListResponse](t, body)
		if got.Total != 3 || len(got.Items) != 3 {
			t.Fatalf("kev=%+v", got)
		}
		if got.Items[0].CVEID != "CVE-2026-0003" || got.Items[1].CVEID != "CVE-2026-0002" || got.Items[2].CVEID != "CVE-2026-0001" {
			t.Fatalf("orden KEV inesperado: %v", []string{got.Items[0].CVEID, got.Items[1].CVEID, got.Items[2].CVEID})
		}
		if !got.Items[2].Ransomware || got.Items[2].KnownRansomware != "Known" || len(got.Items[2].CWEs) != 1 {
			t.Fatalf("campos KEV inesperados: %+v", got.Items[2])
		}

		filters := []struct {
			query     string
			wantTotal int
			wantCVE   string
		}{
			{"q=beta", 1, "CVE-2026-0002"},
			{"q=WIDGET", 1, "CVE-2026-0001"},
			{"q=router", 1, "CVE-2026-0002"},
			{"q=parchear", 1, "CVE-2026-0001"},
			{"q=inexistente", 0, ""},
			{"q=gamma&limit=1", 1, "CVE-2026-0003"},
		}
		for _, f := range filters {
			resp, body := h.get(t, "/api/kev?"+f.query)
			expectStatus(t, resp, body, http.StatusOK)
			got := decodeJSONBody[kevListResponse](t, body)
			if got.Total != f.wantTotal || len(got.Items) != f.wantTotal {
				t.Fatalf("kev?%s: total=%d len=%d, se esperaba %d", f.query, got.Total, len(got.Items), f.wantTotal)
			}
			if f.wantCVE != "" && got.Items[0].CVEID != f.wantCVE {
				t.Fatalf("kev?%s: primer CVE=%s, se esperaba %s", f.query, got.Items[0].CVEID, f.wantCVE)
			}
			if f.wantTotal == 0 && !strings.Contains(string(body), `"items":[]`) {
				t.Fatalf("kev vacío debe ser []: %s", body)
			}
		}

		resp, body = h.get(t, "/api/kev?limit=1")
		expectStatus(t, resp, body, http.StatusOK)
		got = decodeJSONBody[kevListResponse](t, body)
		if got.Total != 3 || len(got.Items) != 1 || got.Items[0].CVEID != "CVE-2026-0003" {
			t.Fatalf("kev limit=1: %+v", got)
		}
		resp, body = h.get(t, "/api/kev?limit=0")
		expectStatus(t, resp, body, http.StatusOK)
		got = decodeJSONBody[kevListResponse](t, body)
		if got.Total != 3 || len(got.Items) != 3 {
			t.Fatalf("kev limit=0 debería usar el default: %+v", got)
		}
		for _, q := range []string{"limit=abc", "limit=-1"} {
			resp, body := h.get(t, "/api/kev?"+q)
			expectAPIError(t, resp, body, http.StatusBadRequest, "limit")
		}
	})

	t.Run("tácticas", func(t *testing.T) {
		resp, body := h.get(t, "/api/attack/tactics")
		expectStatus(t, resp, body, http.StatusOK)
		got := decodeJSONBody[tacticListResponse](t, body)
		if len(got.Items) != 3 {
			t.Fatalf("tácticas=%+v", got)
		}
		want := []string{"initial-access", "execution", "defense-evasion"}
		for i, w := range want {
			if got.Items[i].ShortName != w {
				t.Fatalf("táctica %d=%q, se esperaba %q", i, got.Items[i].ShortName, w)
			}
		}
		if got.Items[0].Name != "Initial Access" || got.Items[0].ExternalID != "TA0001" || got.Items[0].SortOrder != 1 {
			t.Fatalf("táctica inicial inesperada: %+v", got.Items[0])
		}
	})

	t.Run("técnicas", func(t *testing.T) {
		resp, body := h.get(t, "/api/attack/techniques")
		expectStatus(t, resp, body, http.StatusOK)
		got := decodeJSONBody[techniqueListResponse](t, body)
		if got.Total != 4 || len(got.Items) != 4 {
			t.Fatalf("técnicas=%+v", got)
		}
		wantOrder := []string{"T1059", "T1070", "T1566", "T1566.001"}
		for i, w := range wantOrder {
			if got.Items[i].ExternalID != w {
				t.Fatalf("técnica %d=%q, se esperaba %q", i, got.Items[i].ExternalID, w)
			}
		}
		sub := got.Items[3]
		if !sub.IsSubtechnique || sub.Name != "Spearphishing Attachment" || len(sub.Tactics) != 1 || sub.Tactics[0] != "initial-access" || len(sub.Platforms) != 1 {
			t.Fatalf("subtécnica inesperada: %+v", sub)
		}
		if !got.Items[1].Deprecated {
			t.Fatalf("T1070 debería figurar como deprecated: %+v", got.Items[1])
		}

		filters := []struct {
			query     string
			wantTotal int
			wantFirst string
		}{
			{"q=phish", 2, "T1566"},
			{"q=spear", 1, "T1566.001"},
			{"q=t1059", 1, "T1059"},
			{"tactic=initial-access", 2, "T1566"},
			{"tactic=INITIAL-ACCESS", 2, "T1566"},
			{"tactic=execution", 1, "T1059"},
			{"q=indicator&tactic=defense-evasion", 1, "T1070"},
			{"q=inexistente", 0, ""},
			{"q=phish&limit=1", 2, "T1566"},
		}
		for _, f := range filters {
			resp, body := h.get(t, "/api/attack/techniques?"+f.query)
			expectStatus(t, resp, body, http.StatusOK)
			got := decodeJSONBody[techniqueListResponse](t, body)
			if got.Total != f.wantTotal || (f.wantTotal > 0 && got.Items[0].ExternalID != f.wantFirst) {
				t.Fatalf("techniques?%s: total=%d items=%v, se esperaba total=%d primero=%s", f.query, got.Total, got.Items, f.wantTotal, f.wantFirst)
			}
			if f.wantTotal == 0 && (!strings.Contains(string(body), `"items":[]`) || len(got.Items) != 0) {
				t.Fatalf("techniques vacío debe ser []: %s", body)
			}
			if f.query == "q=phish&limit=1" && len(got.Items) != 1 {
				t.Fatalf("limit=1 devolvió %d items", len(got.Items))
			}
		}

		resp, body = h.get(t, "/api/attack/techniques?limit=0")
		expectStatus(t, resp, body, http.StatusOK)
		if got := decodeJSONBody[techniqueListResponse](t, body); len(got.Items) != 4 || got.Total != 4 {
			t.Fatalf("limit=0 debería usar default: %+v", got)
		}
		for _, q := range []string{"limit=abc", "limit=-1"} {
			resp, body := h.get(t, "/api/attack/techniques?"+q)
			expectAPIError(t, resp, body, http.StatusBadRequest, "limit")
		}
	})
}

func TestAlertsEndpoints(t *testing.T) {
	env := newTestEnv(t, nil)
	h := env.startHTTP(t)

	// Crear reglas vía API: una de prioridad, una de phishing y una deshabilitada.
	createRule := func(req ruleRequest) intel.WatchRule {
		t.Helper()
		resp, body := h.sendJSON(t, http.MethodPost, "/api/rules", req, nil)
		expectStatus(t, resp, body, http.StatusCreated)
		return decodeJSONBody[intel.WatchRule](t, body)
	}
	rulePriority := createRule(ruleRequest{Name: "Todo crítico", MinPriority: 80})
	rulePhish := createRule(ruleRequest{Name: "Phishing bancario", Keyword: "banco", Type: intel.TypePhishing})
	disabled := false
	createRule(ruleRequest{Name: "Deshabilitada", Enabled: &disabled})

	data := seedAPIData(t, env)
	items := []intel.Item{data.phish, data.urlhaus, data.cve, data.advisory}
	created, err := env.st.EvaluateRules(items, testNow)
	if err != nil {
		t.Fatalf("EvaluateRules: %v", err)
	}
	if len(created) != 2 {
		t.Fatalf("alertas creadas=%d, se esperaban 2: %+v", len(created), created)
	}

	// Listado completo.
	resp, body := h.get(t, "/api/alerts")
	expectStatus(t, resp, body, http.StatusOK)
	al := decodeJSONBody[alertListResponse](t, body)
	if al.Total != 2 || al.Unread != 2 || len(al.Items) != 2 {
		t.Fatalf("alertas=%+v", al)
	}
	if al.Items[0].Priority != 88 || al.Items[0].ItemID != data.urlhaus.ID || al.Items[0].RuleID != rulePriority.ID {
		t.Fatalf("primera alerta inesperada: %+v", al.Items[0])
	}
	if al.Items[1].Priority != 72 || al.Items[1].ItemID != data.phish.ID || al.Items[1].RuleID != rulePhish.ID {
		t.Fatalf("segunda alerta inesperada: %+v", al.Items[1])
	}
	first := al.Items[0]
	if first.ID == "" || first.RuleName != "Todo crítico" || first.ItemTitle == "" || first.ItemType != intel.TypeMaliciousURL ||
		first.SourceID != engine.SourceURLhaus || first.SourceName == "" || first.Severity != intel.SeverityCritical ||
		first.ReadAt != nil || !first.CreatedAt.Equal(testNow) {
		t.Fatalf("campos de alerta inesperados: %+v", first)
	}

	// Paginación y filtro unread.
	resp, body = h.get(t, "/api/alerts?limit=1")
	expectStatus(t, resp, body, http.StatusOK)
	al = decodeJSONBody[alertListResponse](t, body)
	if al.Total != 2 || al.Unread != 2 || len(al.Items) != 1 || al.Items[0].ID != first.ID {
		t.Fatalf("alertas limit=1: %+v", al)
	}
	resp, body = h.get(t, "/api/alerts?limit=1&offset=1")
	expectStatus(t, resp, body, http.StatusOK)
	al = decodeJSONBody[alertListResponse](t, body)
	if len(al.Items) != 1 || al.Items[0].ItemID != data.phish.ID {
		t.Fatalf("alertas offset=1: %+v", al)
	}
	resp, body = h.get(t, "/api/alerts?unread=true")
	expectStatus(t, resp, body, http.StatusOK)
	al = decodeJSONBody[alertListResponse](t, body)
	if al.Total != 2 || al.Unread != 2 || len(al.Items) != 2 {
		t.Fatalf("alertas unread=true: %+v", al)
	}
	resp, body = h.get(t, "/api/alerts?unread=false")
	expectStatus(t, resp, body, http.StatusOK)
	al = decodeJSONBody[alertListResponse](t, body)
	if al.Total != 2 || len(al.Items) != 2 {
		t.Fatalf("alertas unread=false: %+v", al)
	}

	// Marcar una leída.
	resp, body = h.post(t, "/api/alerts/"+first.ID+"/read")
	expectStatus(t, resp, body, http.StatusOK)
	if okr := decodeJSONBody[okResponse](t, body); !okr.OK {
		t.Fatalf("marcar leída=%+v", okr)
	}
	resp, body = h.get(t, "/api/alerts")
	expectStatus(t, resp, body, http.StatusOK)
	al = decodeJSONBody[alertListResponse](t, body)
	if al.Total != 2 || al.Unread != 1 {
		t.Fatalf("tras marcar una: %+v", al)
	}
	readFound := false
	for _, a := range al.Items {
		if a.ID == first.ID {
			readFound = true
			if a.ReadAt == nil || !a.ReadAt.Equal(testNow) {
				t.Fatalf("ReadAt=%v, se esperaba %v", a.ReadAt, testNow)
			}
		}
	}
	if !readFound {
		t.Fatal("no se encontró la alerta marcada")
	}
	resp, body = h.get(t, "/api/alerts?unread=true")
	expectStatus(t, resp, body, http.StatusOK)
	al = decodeJSONBody[alertListResponse](t, body)
	if al.Total != 1 || len(al.Items) != 1 || al.Unread != 1 || al.Items[0].ItemID != data.phish.ID {
		t.Fatalf("alertas unread=true tras marcar una: %+v", al)
	}
	// Marcar de nuevo la misma alerta sigue siendo 200 (idempotente).
	resp, body = h.post(t, "/api/alerts/"+first.ID+"/read")
	expectStatus(t, resp, body, http.StatusOK)

	// Marcar todas como leídas.
	resp, body = h.post(t, "/api/alerts/read-all")
	expectStatus(t, resp, body, http.StatusOK)
	mar := decodeJSONBody[markAllAlertsResponse](t, body)
	if !mar.OK || mar.Updated != 1 {
		t.Fatalf("read-all=%+v, se esperaba updated=1", mar)
	}
	resp, body = h.get(t, "/api/alerts?unread=true")
	expectStatus(t, resp, body, http.StatusOK)
	al = decodeJSONBody[alertListResponse](t, body)
	if al.Total != 0 || al.Unread != 0 || len(al.Items) != 0 || !strings.Contains(string(body), `"items":[]`) {
		t.Fatalf("alertas unread tras read-all: %s", body)
	}
	resp, body = h.post(t, "/api/alerts/read-all")
	expectStatus(t, resp, body, http.StatusOK)
	if mar = decodeJSONBody[markAllAlertsResponse](t, body); mar.Updated != 0 {
		t.Fatalf("segundo read-all=%+v, se esperaba updated=0", mar)
	}

	// Errores.
	resp, body = h.post(t, "/api/alerts/no-existe/read")
	expectAPIError(t, resp, body, http.StatusNotFound, "alerta no encontrada")
	bad := []string{"limit=abc", "limit=-1", "offset=abc", "offset=-1", "unread=quizá", "unread=1"}
	for _, q := range bad {
		resp, body := h.get(t, "/api/alerts?"+q)
		expectAPIError(t, resp, body, http.StatusBadRequest, "")
	}

	// Borrar una regla elimina sus alertas en cascada.
	resp, body = h.raw(t, http.MethodDelete, "/api/rules/"+rulePhish.ID, "", nil)
	expectStatus(t, resp, body, http.StatusOK)
	resp, body = h.get(t, "/api/alerts")
	expectStatus(t, resp, body, http.StatusOK)
	al = decodeJSONBody[alertListResponse](t, body)
	if al.Total != 1 || len(al.Items) != 1 || al.Items[0].RuleID != rulePriority.ID {
		t.Fatalf("alertas tras borrar regla: %+v", al)
	}
}

func TestRulesCRUD(t *testing.T) {
	env := newTestEnv(t, nil)
	h := env.startHTTP(t)

	// Lista vacía → [] no null.
	resp, body := h.get(t, "/api/rules")
	expectStatus(t, resp, body, http.StatusOK)
	if !strings.Contains(string(body), `"items":[]`) || !strings.Contains(string(body), `"total":0`) {
		t.Fatalf("reglas vacías inesperadas: %s", body)
	}

	// Crear regla mínima: enabled por defecto true.
	resp, body = h.sendJSON(t, http.MethodPost, "/api/rules", map[string]any{"name": "Solo nombre"}, nil)
	expectStatus(t, resp, body, http.StatusCreated)
	minimal := decodeJSONBody[intel.WatchRule](t, body)
	if minimal.ID == "" || minimal.Name != "Solo nombre" || !minimal.Enabled || minimal.Keyword != "" ||
		minimal.Type != "" || minimal.SourceID != "" || minimal.MinPriority != 0 || !minimal.CreatedAt.Equal(testNow) {
		t.Fatalf("regla mínima inesperada: %+v", minimal)
	}
	if !strings.Contains(string(body), `"enabled":true`) {
		t.Fatalf("la respuesta debería incluir enabled=true: %s", body)
	}

	// Crear regla completa con enabled=false.
	fullReq := ruleRequest{
		Name: "Ransomware crítico", Keyword: "lockbit", Type: intel.TypeRansomware,
		SourceID: engine.SourceRansomwareLive, MinPriority: 70, Enabled: boolPtr(false),
	}
	resp, body = h.sendJSON(t, http.MethodPost, "/api/rules", fullReq, nil)
	expectStatus(t, resp, body, http.StatusCreated)
	full := decodeJSONBody[intel.WatchRule](t, body)
	if full.ID == "" || full.ID == minimal.ID || full.Name != fullReq.Name || full.Keyword != "lockbit" ||
		full.Type != intel.TypeRansomware || full.SourceID != engine.SourceRansomwareLive ||
		full.MinPriority != 70 || full.Enabled || !full.CreatedAt.Equal(testNow) {
		t.Fatalf("regla completa inesperada: %+v", full)
	}

	// Validaciones al crear.
	badCreate := []struct {
		name       string
		body       string
		wantStatus int
		wantErr    string
	}{
		{"sin nombre", `{}`, http.StatusBadRequest, "nombre"},
		{"nombre en blanco", `{"name":"   "}`, http.StatusBadRequest, "nombre"},
		{"tipo inválido", `{"name":"x","type":"inventado"}`, http.StatusBadRequest, "tipo de elemento"},
		{"prioridad alta", `{"name":"x","min_priority":101}`, http.StatusBadRequest, "min_priority"},
		{"prioridad negativa", `{"name":"x","min_priority":-1}`, http.StatusBadRequest, "min_priority"},
		{"source_id largo", `{"name":"x","source_id":"` + strings.Repeat("s", 65) + `"}`, http.StatusBadRequest, "source_id"},
		{"campo desconocido", `{"name":"x","extra":1}`, http.StatusBadRequest, "JSON inválido"},
		{"json malformado", `{"name":`, http.StatusBadRequest, "JSON inválido"},
		{"cuerpo vacío", ``, http.StatusBadRequest, "cuerpo JSON vacío"},
		{"dos objetos", `{"name":"a"}{"name":"b"}`, http.StatusBadRequest, "único objeto"},
		{"tipo incorrecto", `{"name":"x","min_priority":"alta"}`, http.StatusBadRequest, "JSON inválido"},
		{"cuerpo grande", `{"name":"` + strings.Repeat("a", 20000) + `"}`, http.StatusRequestEntityTooLarge, "demasiado grande"},
	}
	for _, tc := range badCreate {
		t.Run("crear "+tc.name, func(t *testing.T) {
			resp, body := h.raw(t, http.MethodPost, "/api/rules", tc.body, map[string]string{"Content-Type": "application/json"})
			expectAPIError(t, resp, body, tc.wantStatus, tc.wantErr)
		})
	}

	// Listar.
	resp, body = h.get(t, "/api/rules")
	expectStatus(t, resp, body, http.StatusOK)
	rl := decodeJSONBody[ruleListResponse](t, body)
	if rl.Total != 2 || len(rl.Items) != 2 {
		t.Fatalf("lista de reglas=%+v", rl)
	}

	// Actualizar la regla mínima.
	updateReq := ruleRequest{
		Name: "Actualizada", Keyword: "banco", Type: intel.TypePhishing,
		SourceID: engine.SourcePhishStats, MinPriority: 60, Enabled: boolPtr(false),
	}
	resp, body = h.sendJSON(t, http.MethodPut, "/api/rules/"+minimal.ID, updateReq, nil)
	expectStatus(t, resp, body, http.StatusOK)
	updated := decodeJSONBody[intel.WatchRule](t, body)
	if updated.ID != minimal.ID || updated.Name != "Actualizada" || updated.Keyword != "banco" ||
		updated.Type != intel.TypePhishing || updated.SourceID != engine.SourcePhishStats ||
		updated.MinPriority != 60 || updated.Enabled || !updated.CreatedAt.Equal(minimal.CreatedAt) {
		t.Fatalf("regla actualizada inesperada: %+v", updated)
	}

	// PUT con enabled omitido → true; campos omitidos se limpian.
	resp, body = h.sendJSON(t, http.MethodPut, "/api/rules/"+full.ID, map[string]any{"name": "Reactivada", "min_priority": 10}, nil)
	expectStatus(t, resp, body, http.StatusOK)
	updated2 := decodeJSONBody[intel.WatchRule](t, body)
	if updated2.ID != full.ID || updated2.Name != "Reactivada" || !updated2.Enabled || updated2.MinPriority != 10 ||
		updated2.Keyword != "" || updated2.Type != "" || updated2.SourceID != "" || !updated2.CreatedAt.Equal(full.CreatedAt) {
		t.Fatalf("segunda actualización inesperada: %+v", updated2)
	}

	// Errores al actualizar.
	badUpdate := []struct {
		name       string
		path       string
		body       string
		wantStatus int
		wantErr    string
	}{
		{"tipo inválido", "/api/rules/" + minimal.ID, `{"name":"x","type":"inventado"}`, http.StatusBadRequest, "tipo de elemento"},
		{"sin nombre", "/api/rules/" + minimal.ID, `{"name":""}`, http.StatusBadRequest, "nombre"},
		{"prioridad alta", "/api/rules/" + minimal.ID, `{"name":"x","min_priority":101}`, http.StatusBadRequest, "min_priority"},
		{"campo desconocido", "/api/rules/" + minimal.ID, `{"name":"x","extra":1}`, http.StatusBadRequest, "JSON inválido"},
		{"json malformado", "/api/rules/" + minimal.ID, `{`, http.StatusBadRequest, "JSON inválido"},
		{"cuerpo vacío", "/api/rules/" + minimal.ID, ``, http.StatusBadRequest, "cuerpo JSON vacío"},
		{"dos objetos", "/api/rules/" + minimal.ID, `{"name":"a"}{"name":"b"}`, http.StatusBadRequest, "único objeto"},
		{"cuerpo grande", "/api/rules/" + minimal.ID, `{"name":"` + strings.Repeat("a", 20000) + `"}`, http.StatusRequestEntityTooLarge, "demasiado grande"},
		{"regla inexistente", "/api/rules/no-existe", `{"name":"Válida"}`, http.StatusNotFound, "regla no encontrada"},
	}
	for _, tc := range badUpdate {
		t.Run("actualizar "+tc.name, func(t *testing.T) {
			resp, body := h.raw(t, http.MethodPut, tc.path, tc.body, map[string]string{"Content-Type": "application/json"})
			expectAPIError(t, resp, body, tc.wantStatus, tc.wantErr)
		})
	}

	// Confirmar persistencia de la actualización válida (los errores no la tocaron).
	resp, body = h.get(t, "/api/rules")
	expectStatus(t, resp, body, http.StatusOK)
	rl = decodeJSONBody[ruleListResponse](t, body)
	if rl.Total != 2 {
		t.Fatalf("reglas tras updates fallidos=%+v", rl)
	}
	for _, r := range rl.Items {
		if r.ID == minimal.ID && (r.Name != "Actualizada" || r.MinPriority != 60 || r.Enabled) {
			t.Fatalf("la regla cambió tras updates inválidos: %+v", r)
		}
	}

	// Borrar.
	resp, body = h.raw(t, http.MethodDelete, "/api/rules/"+minimal.ID, "", nil)
	expectStatus(t, resp, body, http.StatusOK)
	if okr := decodeJSONBody[okResponse](t, body); !okr.OK {
		t.Fatalf("delete=%+v", okr)
	}
	resp, body = h.raw(t, http.MethodDelete, "/api/rules/"+minimal.ID, "", nil)
	expectAPIError(t, resp, body, http.StatusNotFound, "regla no encontrada")
	resp, body = h.raw(t, http.MethodDelete, "/api/rules/no-existe", "", nil)
	expectAPIError(t, resp, body, http.StatusNotFound, "regla no encontrada")

	resp, body = h.get(t, "/api/rules")
	expectStatus(t, resp, body, http.StatusOK)
	rl = decodeJSONBody[ruleListResponse](t, body)
	if rl.Total != 1 || len(rl.Items) != 1 || rl.Items[0].ID != full.ID {
		t.Fatalf("reglas tras borrar=%+v", rl)
	}
}

func TestPruneEndpoint(t *testing.T) {
	env := newTestEnv(t, func(cfg *config.Config) {
		cfg.Storage.RetentionDays = 2
		cfg.Storage.RawRetentionDays = 1
	})

	// Item antiguo (se borra), item con raw caducado (se limpia el raw) y reciente.
	oldItem := sampleItem(engine.SourcePhishStats, "old-1", "Item antiguo", intel.TypePhishing,
		"https://old.example/1", intel.SeverityHigh, 60, testNow.Add(-80*time.Hour), nil, nil, nil)
	oldItem.Raw = map[string]any{"old": true}
	if res, err := env.st.UpsertItems(engine.SourcePhishStats, []intel.Item{oldItem}, testNow.Add(-80*time.Hour)); err != nil || res.NewCount != 1 {
		t.Fatalf("insertar antiguo: res=%+v err=%v", res, err)
	}

	rawStale := sampleItem(engine.SourcePhishStats, "stale-raw", "Raw caducado", intel.TypePhishing,
		"https://stale.example/2", intel.SeverityMedium, 50, testNow.Add(-40*time.Hour), nil, nil, nil)
	rawStale.Raw = map[string]any{"stale": true}
	staleRes, err := env.st.UpsertItems(engine.SourcePhishStats, []intel.Item{rawStale}, testNow.Add(-36*time.Hour))
	if err != nil || staleRes.NewCount != 1 {
		t.Fatalf("insertar raw caducado: res=%+v err=%v", staleRes, err)
	}
	staleID := staleRes.New[0].ID

	fresh := sampleItem(engine.SourcePhishStats, "fresh-1", "Item reciente", intel.TypePhishing,
		"https://fresh.example/3", intel.SeverityLow, 30, testNow.Add(-2*time.Hour), nil, nil, nil)
	fresh.Raw = map[string]any{"fresh": true}
	freshRes, err := env.st.UpsertItems(engine.SourcePhishStats, []intel.Item{fresh}, testNow.Add(-2*time.Hour))
	if err != nil || freshRes.NewCount != 1 {
		t.Fatalf("insertar reciente: res=%+v err=%v", freshRes, err)
	}
	freshID := freshRes.New[0].ID

	h := env.startHTTP(t)

	// GET no está permitido → catch-all 404 JSON.
	resp, body := h.get(t, "/api/prune")
	expectAPIError(t, resp, body, http.StatusNotFound, "endpoint no encontrado")

	// Primera poda manual.
	resp, body = h.post(t, "/api/prune")
	expectStatus(t, resp, body, http.StatusOK)
	pr := decodeJSONBody[store.PruneResult](t, body)
	if pr.DeletedItems != 1 || pr.ClearedRaw != 1 {
		t.Fatalf("poda=%+v, se esperaba deleted_items=1, cleared_raw=1", pr)
	}

	// Quedan 2 items; el raw caducado se limpió y el reciente se conserva.
	resp, body = h.get(t, "/api/items")
	expectStatus(t, resp, body, http.StatusOK)
	page := decodeJSONBody[store.ItemPage](t, body)
	if page.Total != 2 || len(page.Items) != 2 {
		t.Fatalf("items tras poda=%+v", page)
	}
	resp, body = h.get(t, "/api/items/"+staleID)
	expectStatus(t, resp, body, http.StatusOK)
	staleMap := decodeJSONBody[map[string]json.RawMessage](t, body)
	if _, ok := staleMap["raw"]; ok {
		t.Fatalf("el raw caducado debería haberse borrado: %s", body)
	}
	resp, body = h.get(t, "/api/items/"+freshID)
	expectStatus(t, resp, body, http.StatusOK)
	freshMap := decodeJSONBody[map[string]json.RawMessage](t, body)
	if _, ok := freshMap["raw"]; !ok {
		t.Fatalf("el raw reciente debería conservarse: %s", body)
	}

	// Segunda poda: nada que borrar.
	resp, body = h.post(t, "/api/prune")
	expectStatus(t, resp, body, http.StatusOK)
	if pr = decodeJSONBody[store.PruneResult](t, body); pr.DeletedItems != 0 || pr.ClearedRaw != 0 {
		t.Fatalf("segunda poda=%+v", pr)
	}

	// Stats coherentes.
	resp, body = h.get(t, "/api/stats")
	expectStatus(t, resp, body, http.StatusOK)
	stats := decodeJSONBody[store.Stats](t, body)
	if stats.ItemsTotal != 2 {
		t.Fatalf("ItemsTotal tras poda=%d", stats.ItemsTotal)
	}
}

func TestGeoEndpoint(t *testing.T) {
	t.Run("vacío", func(t *testing.T) {
		env := newTestEnv(t, nil)
		h := env.startHTTP(t)

		resp, body := h.get(t, "/api/geo")
		expectStatus(t, resp, body, http.StatusOK)
		geo := decodeJSONBody[store.GeoSummary](t, body)
		if !geo.GeneratedAt.Equal(testNow) || geo.Countries == nil || len(geo.Countries) != 0 {
			t.Fatalf("geo vacío inesperado: %+v", geo)
		}
		if geo.RecordsTotal != 0 || geo.RecordsWithCountry != 0 || geo.RecordsWithoutCountry != 0 ||
			geo.Ransomware != 0 || geo.Phishing != 0 {
			t.Fatalf("contadores vacíos inesperados: %+v", geo)
		}
	})

	t.Run("agregado real", func(t *testing.T) {
		env := newTestEnv(t, nil)
		h := env.startHTTP(t)

		seedGeo := func(source, ext, title string, at time.Time, details map[string]any) {
			t.Helper()
			it := sampleItem(source, ext, title, intel.TypeVulnerability, "", intel.SeverityHigh, 60, at, nil, nil, nil)
			it.Details = details
			env.seedItem(source, it)
		}
		recent := testNow.Add(-2 * time.Hour)
		old := testNow.Add(-50 * time.Hour)
		seedGeo(engine.SourceRansomwareLive, "rl-us", "Víctima US", recent, map[string]any{"country": "us"})
		seedGeo(engine.SourceRansomwareLive, "rl-old", "Víctima US antigua", old, map[string]any{"country": "US"})
		seedGeo(engine.SourceRansomwareLive, "rl-none", "Víctima sin país", recent, map[string]any{"country": ""})
		seedGeo(engine.SourcePhishStats, "ph-br", "Phishing BR", testNow.Add(-3*time.Hour), map[string]any{"countrycode": "BR", "countryname": "Brazil"})
		seedGeo(engine.SourcePhishStats, "ph-bad", "Phishing inválido", recent, map[string]any{"countrycode": "123"})

		resp, body := h.get(t, "/api/geo")
		expectStatus(t, resp, body, http.StatusOK)
		geo := decodeJSONBody[store.GeoSummary](t, body)
		if !geo.GeneratedAt.Equal(testNow) {
			t.Fatalf("GeneratedAt=%v, se esperaba %v", geo.GeneratedAt, testNow)
		}
		if geo.RecordsTotal != 5 || geo.RecordsWithCountry != 3 || geo.RecordsWithoutCountry != 2 {
			t.Fatalf("records total=%d with=%d without=%d", geo.RecordsTotal, geo.RecordsWithCountry, geo.RecordsWithoutCountry)
		}
		if geo.Ransomware != 2 || geo.Phishing != 1 || len(geo.Countries) != 2 {
			t.Fatalf("geo=%+v", geo)
		}
		if geo.Countries[0].Code != "US" || geo.Countries[0].Name != "Estados Unidos" ||
			geo.Countries[0].Ransomware != 2 || geo.Countries[0].Total != 2 || geo.Countries[0].Items24h != 1 {
			t.Fatalf("US=%+v", geo.Countries[0])
		}
		if geo.Countries[1].Code != "BR" || geo.Countries[1].Phishing != 1 || geo.Countries[1].Items24h != 1 {
			t.Fatalf("BR=%+v", geo.Countries[1])
		}
	})
}
