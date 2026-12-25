package engine

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/config"
	"github.com/Alex-20KD/threatpanel/internal/connectors"
)

func TestSourceMetas(t *testing.T) {
	cfg := config.Default()
	cfg.Sources.CISAKEV.Enabled = boolPtr(false)
	cfg.Sources.OTX.Interval = config.Duration(7 * time.Minute)

	metas := SourceMetas(cfg)
	if len(metas) != len(allSourceIDs) {
		t.Fatalf("se esperaban %d fuentes, hay %d", len(allSourceIDs), len(metas))
	}
	wantKinds := map[string]string{
		SourceCISAKEV:        FeedKindCatalog,
		SourceMITREAttack:    FeedKindCatalog,
		SourceEPSS:           FeedKindEnrichment,
		SourceNVD:            FeedKindStream,
		SourceOTX:            FeedKindStream,
		SourceThreatFox:      FeedKindStream,
		SourceURLhaus:        FeedKindStream,
		SourceMalwareBazaar:  FeedKindStream,
		SourcePhishStats:     FeedKindStream,
		SourceRansomwareLive: FeedKindStream,
		SourceCISAAdvisories: FeedKindStream,
	}
	wantIntervals := map[string]time.Duration{
		SourceCISAKEV:        5 * time.Minute,
		SourceNVD:            5 * time.Minute,
		SourceMITREAttack:    24 * time.Hour,
		SourceEPSS:           24 * time.Hour,
		SourceOTX:            7 * time.Minute,
		SourceThreatFox:      5 * time.Minute,
		SourceURLhaus:        5 * time.Minute,
		SourceMalwareBazaar:  5 * time.Minute,
		SourcePhishStats:     90 * time.Minute,
		SourceRansomwareLive: 30 * time.Minute,
		SourceCISAAdvisories: 15 * time.Minute,
	}
	byID := map[string]bool{}
	for i, m := range metas {
		byID[m.ID] = true
		if m.ID != allSourceIDs[i] {
			t.Fatalf("fuente %d: id %q, se esperaba %q", i, m.ID, allSourceIDs[i])
		}
		if m.SortOrder != i+1 {
			t.Fatalf("%s: sort_order %d, se esperaba %d", m.ID, m.SortOrder, i+1)
		}
		if m.FeedKind != wantKinds[m.ID] {
			t.Fatalf("%s: feed_kind %q, se esperaba %q", m.ID, m.FeedKind, wantKinds[m.ID])
		}
		if m.Interval != wantIntervals[m.ID] {
			t.Fatalf("%s: intervalo %s, se esperaba %s", m.ID, m.Interval, wantIntervals[m.ID])
		}
		if m.RequiresKey != keyedSourceIDs[m.ID] {
			t.Fatalf("%s: requires_key=%v, se esperaba %v", m.ID, m.RequiresKey, keyedSourceIDs[m.ID])
		}
		if m.RequiresKey && m.CredentialEnv == "" {
			t.Fatalf("%s requiere clave pero no declara credential_env", m.ID)
		}
		if m.CredentialEnv != "" && !strings.HasPrefix(m.CredentialEnv, "THREATPANEL_") {
			t.Fatalf("%s: credential_env inesperado %q", m.ID, m.CredentialEnv)
		}
		if m.Name == "" || m.Category == "" || m.Description == "" || m.DocsURL == "" {
			t.Fatalf("%s: metadatos incompletos: %+v", m.ID, m)
		}
		if m.Enabled != (m.ID != SourceCISAKEV) {
			t.Fatalf("%s: enabled=%v inesperado (solo cisa_kev se deshabilitó)", m.ID, m.Enabled)
		}
	}
	if len(byID) != len(allSourceIDs) {
		t.Fatalf("ids duplicados: %v", byID)
	}
	if metas[0].Enabled {
		t.Fatal("cisa_kev debería reflejar enabled=false")
	}
	if got := metas[1].InitialWindowDays; got != 30 {
		t.Fatalf("nvd initial_window_days=%d, se esperaba 30", got)
	}
	foundPhish := false
	for _, m := range metas {
		if m.ID == SourcePhishStats {
			foundPhish = true
			if m.RequiresKey {
				t.Fatal("phishstats tiene clave opcional, no debe exigir credencial")
			}
			if m.CredentialEnv != "THREATPANEL_PHISHSTATS_API_KEY" {
				t.Fatalf("phishstats credential_env=%q", m.CredentialEnv)
			}
		}
	}
	if !foundPhish {
		t.Fatal("falta phishstats")
	}
}

func TestNewValidation(t *testing.T) {
	env := newEnv(t)

	if _, err := New(Options{Config: config.Default()}); err == nil {
		t.Fatal("New sin store debería fallar")
	}

	// Registro al que le falta un conector.
	partial := &fakeRegistry{byID: map[string]*fakeConnector{}}
	for _, id := range allSourceIDs {
		if id == SourceOTX {
			continue
		}
		partial.byID[id] = &fakeConnector{id: id}
		partial.order = append(partial.order, id)
	}
	_, err := New(Options{Store: env.st, Config: config.Default(), Connectors: partial, Now: env.clock.Now})
	if err == nil || !strings.Contains(err.Error(), SourceOTX) {
		t.Fatalf("se esperaba error por conector faltante de %s, hubo: %v", SourceOTX, err)
	}

	bad := config.Default()
	bad.Server.Listen = "0.0.0.0:8787"
	bad.Auth.Password = ""
	if _, err := New(Options{Store: env.st, Config: bad, Connectors: env.reg, Now: env.clock.Now}); err == nil {
		t.Fatal("New con configuración inválida debería fallar")
	}
}

func TestNewInitialStates(t *testing.T) {
	env := newEnv(t)
	credEnv := map[string]string{
		SourceOTX:            "THREATPANEL_OTX_API_KEY",
		SourceThreatFox:      "THREATPANEL_ABUSECH_AUTH_KEY",
		SourceURLhaus:        "THREATPANEL_ABUSECH_AUTH_KEY",
		SourceMalwareBazaar:  "THREATPANEL_ABUSECH_AUTH_KEY",
		SourceRansomwareLive: "THREATPANEL_RANSOMWARE_LIVE_API_KEY",
	}

	list, err := env.eng.Sources()
	if err != nil {
		t.Fatalf("Sources: %v", err)
	}
	if len(list) != len(allSourceIDs) {
		t.Fatalf("Sources devolvió %d fuentes", len(list))
	}
	for i, st := range list {
		if st.SourceID != allSourceIDs[i] {
			t.Fatalf("posición %d: %s, se esperaba %s", i, st.SourceID, allSourceIDs[i])
		}
		if st.SortOrder != i+1 {
			t.Fatalf("%s: sort_order %d", st.SourceID, st.SortOrder)
		}
		if !st.Enabled {
			t.Fatalf("%s debería estar habilitada", st.SourceID)
		}
		if keyedSourceIDs[st.SourceID] {
			if st.Status != "needs_credentials" {
				t.Fatalf("%s: status=%q, se esperaba needs_credentials", st.SourceID, st.Status)
			}
			if st.CredentialsConfigured {
				t.Fatalf("%s no debería tener credenciales configuradas", st.SourceID)
			}
			if st.ErrorCode != "missing_credentials" {
				t.Fatalf("%s: error_code=%q", st.SourceID, st.ErrorCode)
			}
			if st.NextPollAt != nil {
				t.Fatalf("%s: NextPollAt debería ser nil, es %v", st.SourceID, st.NextPollAt)
			}
			if st.ConsecutiveFailures != 0 {
				t.Fatalf("%s: failures=%d", st.SourceID, st.ConsecutiveFailures)
			}
			if !strings.Contains(st.LastError, credEnv[st.SourceID]) {
				t.Fatalf("%s: LastError=%q debería mencionar %s", st.SourceID, st.LastError, credEnv[st.SourceID])
			}
			if !strings.Contains(st.LastError, st.Name) {
				t.Fatalf("%s: LastError=%q debería mencionar la fuente %q", st.SourceID, st.LastError, st.Name)
			}
			persisted := env.state(st.SourceID)
			if persisted.Status != "needs_credentials" || persisted.ErrorCode != "missing_credentials" {
				t.Fatalf("%s: estado persistido inesperado %+v", st.SourceID, persisted)
			}
		} else {
			if st.Status != "pending" {
				t.Fatalf("%s: status=%q, se esperaba pending", st.SourceID, st.Status)
			}
			if !st.CredentialsConfigured {
				t.Fatalf("%s no requiere clave y debe figurar con credenciales", st.SourceID)
			}
			if st.ErrorCode != "" || st.LastError != "" {
				t.Fatalf("%s: no debería tener error inicial: %q / %q", st.SourceID, st.ErrorCode, st.LastError)
			}
			if st.NextPollAt == nil || !st.NextPollAt.Equal(fixedNow) {
				t.Fatalf("%s: NextPollAt=%v, se esperaba %v", st.SourceID, st.NextPollAt, fixedNow)
			}
		}
	}

	stats := env.stats()
	if stats.SourcesTotal != 11 || stats.SourcesPending != 6 || stats.SourcesNeedsCredentials != 5 ||
		stats.SourcesOK != 0 || stats.SourcesError != 0 || stats.SourcesDisabled != 0 {
		t.Fatalf("stats iniciales inesperados: %+v", stats)
	}

	// Con credenciales presentes, las fuentes bloqueadas pasan a pending.
	env.setAllCreds(true)
	env.newEngine(nil)
	for _, st := range env.sources() {
		if st.Status != "pending" || !st.CredentialsConfigured {
			t.Fatalf("%s: status=%q creds=%v tras configurar credenciales", st.SourceID, st.Status, st.CredentialsConfigured)
		}
		if st.ErrorCode != "" || st.LastError != "" || st.ConsecutiveFailures != 0 {
			t.Fatalf("%s: estado residual tras configurar credenciales: %+v", st.SourceID, st)
		}
		if st.NextPollAt == nil || !st.NextPollAt.Equal(fixedNow) {
			t.Fatalf("%s: NextPollAt=%v tras configurar credenciales", st.SourceID, st.NextPollAt)
		}
	}
	if s := env.stats(); s.SourcesPending != 11 || s.SourcesNeedsCredentials != 0 {
		t.Fatalf("stats tras credenciales: %+v", s)
	}

	// Fuentes deshabilitadas quedan en disabled y rechazan disparos.
	env.cfg.Sources.CISAKEV.Enabled = boolPtr(false)
	env.cfg.Sources.OTX.Enabled = boolPtr(false)
	env.newEngine(nil)
	for _, id := range []string{SourceCISAKEV, SourceOTX} {
		st := env.state(id)
		if st.Status != "disabled" || st.NextPollAt != nil || st.ErrorCode != "" || st.LastError != "" || st.ConsecutiveFailures != 0 {
			t.Fatalf("%s: estado disabled inesperado: %+v", id, st)
		}
	}
	if s := env.stats(); s.SourcesDisabled != 2 || s.SourcesPending != 9 || s.SourcesNeedsCredentials != 0 {
		t.Fatalf("stats con deshabilitadas: %+v", s)
	}
	if err := env.eng.Trigger(SourceCISAKEV); !errors.Is(err, ErrSourceDisabled) {
		t.Fatalf("Trigger deshabilitada: %v", err)
	}
	if _, err := env.eng.PollOnce(context.Background(), SourceCISAKEV, false); !errors.Is(err, ErrSourceDisabled) {
		t.Fatalf("PollOnce deshabilitada: %v", err)
	}
	if err := env.eng.Trigger("inexistente"); !errors.Is(err, ErrUnknownSource) {
		t.Fatalf("Trigger desconocida: %v", err)
	}
	if _, err := env.eng.PollOnce(context.Background(), "inexistente", false); !errors.Is(err, ErrUnknownSource) {
		t.Fatalf("PollOnce desconocida: %v", err)
	}
	for _, id := range []string{SourceCISAKEV, SourceOTX} {
		if env.fake(id).Calls() != 0 {
			t.Fatalf("%s no debería haberse consultado estando deshabilitada", id)
		}
	}
}

func TestReenableAndRecoverTransitions(t *testing.T) {
	env := newEnv(t)
	env.setAllCreds(true)
	env.newEngine(nil)

	// Poll exitoso.
	env.setFetch(SourceCISAKEV, func(ctx context.Context, req connectors.Request) (connectors.Result, error) {
		return connectors.Result{Cursor: "k1"}, nil
	})
	ctx := context.Background()
	st, err := env.eng.PollOnce(ctx, SourceCISAKEV, false)
	if err != nil {
		t.Fatalf("PollOnce KEV: %v", err)
	}
	if st.Status != "ok" || st.Cursor != "k1" || st.NextPollAt == nil || !st.NextPollAt.Equal(fixedNow.Add(5*time.Minute)) {
		t.Fatalf("estado ok inesperado: %+v", st)
	}

	// Reconstruir el motor sin cambios preserva el estado ok.
	env.newEngine(nil)
	got := env.state(SourceCISAKEV)
	if got.Status != "ok" || got.Cursor != "k1" || got.LastSuccessAt == nil || !got.LastSuccessAt.Equal(fixedNow) {
		t.Fatalf("estado ok no preservado: %+v", got)
	}
	if got.NextPollAt == nil || !got.NextPollAt.Equal(fixedNow.Add(5*time.Minute)) {
		t.Fatalf("NextPollAt ok no preservado: %v", got.NextPollAt)
	}

	// Error de autenticación.
	env.setFetch(SourceCISAKEV, func(ctx context.Context, req connectors.Request) (connectors.Result, error) {
		return connectors.Result{}, &connectors.HTTPError{StatusCode: 401, URL: "https://example.test/kev", Body: "clave inválida", Code: "unauthorized"}
	})
	if _, err := env.eng.PollOnce(ctx, SourceCISAKEV, false); err == nil {
		t.Fatal("se esperaba error de autenticación")
	}
	got = env.state(SourceCISAKEV)
	if got.Status != "auth_error" || got.ErrorCode != "unauthorized" {
		t.Fatalf("estado auth_error inesperado: %+v", got)
	}

	// Reiniciar con el mismo store replanifica auth_error como pending.
	env.clock.Advance(time.Minute)
	afterAdvance := env.clock.Now()
	env.newEngine(nil)
	got = env.state(SourceCISAKEV)
	if got.Status != "pending" || got.ErrorCode != "" || got.LastError != "" || got.ConsecutiveFailures != 0 {
		t.Fatalf("auth_error no transitó a pending limpio: %+v", got)
	}
	if got.NextPollAt == nil || !got.NextPollAt.Equal(afterAdvance) {
		t.Fatalf("NextPollAt tras auth_error=%v, se esperaba %v", got.NextPollAt, afterAdvance)
	}

	// Deshabilitar y re-habilitar.
	env.cfg.Sources.CISAKEV.Enabled = boolPtr(false)
	env.cfg.Sources.OTX.Enabled = boolPtr(false)
	env.newEngine(nil)
	for _, id := range []string{SourceCISAKEV, SourceOTX} {
		st := env.state(id)
		if st.Status != "disabled" || st.NextPollAt != nil || st.ErrorCode != "" || st.LastError != "" || st.ConsecutiveFailures != 0 {
			t.Fatalf("%s: estado disabled inesperado: %+v", id, st)
		}
	}
	env.cfg.Sources.CISAKEV.Enabled = boolPtr(true)
	env.cfg.Sources.OTX.Enabled = boolPtr(true)
	env.clock.Advance(2 * time.Minute)
	reenabledAt := env.clock.Now()
	env.newEngine(nil)
	for _, id := range []string{SourceCISAKEV, SourceOTX} {
		st := env.state(id)
		if st.Status != "pending" || st.ErrorCode != "" || st.LastError != "" || st.ConsecutiveFailures != 0 {
			t.Fatalf("%s: estado re-habilitado inesperado: %+v", id, st)
		}
		if st.NextPollAt == nil || !st.NextPollAt.Equal(reenabledAt) {
			t.Fatalf("%s: NextPollAt=%v, se esperaba %v", id, st.NextPollAt, reenabledAt)
		}
	}
	for _, st := range env.sources() {
		if !st.CredentialsConfigured && st.Enabled {
			t.Fatalf("%s: debería tener credenciales tras setAllCreds(true)", st.SourceID)
		}
	}
}

func TestRequestCarriesCursorValidatorsAndWindow(t *testing.T) {
	env := newEnv(t)
	env.cfg.Sources.NVD.InitialWindowDays = 45
	env.newEngine(nil)

	var calls int
	env.setFetch(SourceNVD, func(ctx context.Context, req connectors.Request) (connectors.Result, error) {
		calls++
		if calls == 1 {
			return connectors.Result{Cursor: "cur-1", ETag: "etag-1", LastModified: "mod-1"}, nil
		}
		return connectors.Result{
			Cursor: "cur-2", ETag: "etag-2", LastModified: "mod-2",
			Note: "nota 2", NextInterval: 10 * time.Minute,
		}, nil
	})
	ctx := context.Background()

	st, err := env.eng.PollOnce(ctx, SourceNVD, false)
	if err != nil {
		t.Fatalf("primer PollOnce: %v", err)
	}
	req := env.fake(SourceNVD).LastRequest()
	if req.Cursor != "" || req.ETag != "" || req.LastModified != "" {
		t.Fatalf("primer request debería ir sin cursores: %+v", req)
	}
	if req.InitialWindowDays != 45 {
		t.Fatalf("InitialWindowDays=%d, se esperaba 45", req.InitialWindowDays)
	}
	if req.Force {
		t.Fatal("Force debería ser false")
	}
	if !req.Now.Equal(fixedNow) {
		t.Fatalf("req.Now=%v, se esperaba %v", req.Now, fixedNow)
	}
	if st.Status != "ok" || st.Cursor != "cur-1" || st.ETag != "etag-1" || st.LastModified != "mod-1" {
		t.Fatalf("estado tras primer poll: %+v", st)
	}
	if st.ItemsLastRun != 0 || st.LastItemAt != nil {
		t.Fatalf("sin items no debe haber LastItemAt: %+v", st)
	}
	if st.NextPollAt == nil || !st.NextPollAt.Equal(fixedNow.Add(5*time.Minute)) {
		t.Fatalf("NextPollAt=%v, se esperaba %v", st.NextPollAt, fixedNow.Add(5*time.Minute))
	}

	env.clock.Advance(5 * time.Minute)
	t1 := env.clock.Now()
	st, err = env.eng.PollOnce(ctx, SourceNVD, true)
	if err != nil {
		t.Fatalf("segundo PollOnce: %v", err)
	}
	req = env.fake(SourceNVD).LastRequest()
	if req.Cursor != "cur-1" || req.ETag != "etag-1" || req.LastModified != "mod-1" {
		t.Fatalf("segundo request debería llevar cursores persistidos: %+v", req)
	}
	if !req.Force {
		t.Fatal("Force debería ser true en el segundo request")
	}
	if req.InitialWindowDays != 45 {
		t.Fatalf("InitialWindowDays=%d en segundo request", req.InitialWindowDays)
	}
	if !req.Now.Equal(t1) {
		t.Fatalf("req.Now=%v, se esperaba %v", req.Now, t1)
	}
	if st.Cursor != "cur-2" || st.ETag != "etag-2" || st.LastModified != "mod-2" || st.Note != "nota 2" {
		t.Fatalf("estado tras segundo poll: %+v", st)
	}
	if st.NextPollAt == nil || !st.NextPollAt.Equal(t1.Add(10*time.Minute)) {
		t.Fatalf("NextPollAt=%v, se esperaba %v (NextInterval manda)", st.NextPollAt, t1.Add(10*time.Minute))
	}
	if st.LastItemAt != nil || st.ItemsLastRun != 0 {
		t.Fatalf("sin items LastItemAt debe seguir nil: %+v", st)
	}
}
