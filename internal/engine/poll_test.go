package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/connectors"
	"github.com/Alex-20KD/threatpanel/internal/intel"
	"github.com/Alex-20KD/threatpanel/internal/store"
)

func durPtr(d time.Duration) *time.Duration { return &d }

func TestPollBackfillAndLiveRules(t *testing.T) {
	env := newEnv(t)
	rule, err := env.st.CreateRule(intel.WatchRule{Name: "todos", Enabled: true}, fixedNow)
	if err != nil {
		t.Fatalf("crear regla: %v", err)
	}
	ch, cancel := env.eng.Hub().Subscribe(32)
	defer cancel()

	ctx := context.Background()
	published := fixedNow.Add(-30 * time.Minute)
	item1 := phishingItem("ext-1", "Phishing banco", published)
	env.setFetch(SourcePhishStats, func(ctx context.Context, req connectors.Request) (connectors.Result, error) {
		return connectors.Result{
			Cursor: "c1", ETag: "etag-1", LastModified: "lm-1", Note: "primera",
			Items: []intel.Item{item1},
		}, nil
	})

	// --- Primera sincronización: backfill, no genera alertas ---------------
	st, err := env.eng.PollOnce(ctx, SourcePhishStats, false)
	if err != nil {
		t.Fatalf("PollOnce backfill: %v", err)
	}
	if st.Status != "ok" || st.Cursor != "c1" || st.ETag != "etag-1" || st.LastModified != "lm-1" ||
		st.Note != "primera" || st.ItemsLastRun != 1 || st.ConsecutiveFailures != 0 ||
		st.LastError != "" || st.ErrorCode != "" || !st.CredentialsConfigured {
		t.Fatalf("estado tras backfill inesperado: %+v", st)
	}
	if st.LastSuccessAt == nil || !st.LastSuccessAt.Equal(fixedNow) {
		t.Fatalf("LastSuccessAt=%v", st.LastSuccessAt)
	}
	if st.LastAttemptAt == nil || !st.LastAttemptAt.Equal(fixedNow) {
		t.Fatalf("LastAttemptAt=%v", st.LastAttemptAt)
	}
	if st.LastItemAt == nil || !st.LastItemAt.Equal(fixedNow) {
		t.Fatalf("LastItemAt=%v", st.LastItemAt)
	}
	if st.DurationMS != 0 {
		t.Fatalf("DurationMS=%d con reloj estático", st.DurationMS)
	}
	if st.NextPollAt == nil || !st.NextPollAt.Equal(fixedNow.Add(90*time.Minute)) {
		t.Fatalf("NextPollAt=%v", st.NextPollAt)
	}
	if persisted := env.state(SourcePhishStats); persisted.Cursor != "c1" || persisted.Status != "ok" {
		t.Fatalf("estado persistido tras backfill: %+v", persisted)
	}

	srcEv := eventSource(t, expectEvent(t, ch, time.Second))
	if srcEv.SourceID != SourcePhishStats || srcEv.Status != "ok" || srcEv.Cursor != "c1" || !srcEv.CredentialsConfigured {
		t.Fatalf("evento source inesperado: %+v", srcEv)
	}
	itemsEv := eventItems(t, expectEvent(t, ch, time.Second))
	if !itemsEv.Backfill || itemsEv.NewCount != 1 || itemsEv.UpdatedCount != 0 || itemsEv.UnchangedCount != 0 ||
		itemsEv.SourceID != SourcePhishStats || len(itemsEv.Items) != 1 || itemsEv.Items[0].ExternalID != "ext-1" {
		t.Fatalf("evento items backfill inesperado: %+v", itemsEv)
	}
	expectNoEvent(t, ch, 20*time.Millisecond)

	_, total, err := env.st.ListAlerts(false, 10, 0)
	if err != nil || total != 0 {
		t.Fatalf("el backfill no debe generar alertas: total=%d err=%v", total, err)
	}
	stats := env.stats()
	if stats.SourcesOK != 1 || stats.SourcesPending != 5 || stats.SourcesNeedsCredentials != 5 {
		t.Fatalf("stats de fuentes tras backfill: %+v", stats)
	}
	if stats.ItemsTotal != 1 || stats.AlertsTotal != 0 || stats.RulesTotal != 1 || stats.ByType[intel.TypePhishing] != 1 {
		t.Fatalf("stats de datos tras backfill: %+v", stats)
	}

	// --- Segunda sincronización: item nuevo + item existente modificado -----
	env.clock.Advance(90 * time.Minute)
	t1 := env.clock.Now()
	item1Updated := item1
	item1Updated.Title = "Phishing banco actualizado"
	item1Updated.Summary = "nueva descripción"
	item2 := phishingItem("ext-2", "Phishing nómina", fixedNow.Add(-10*time.Minute))
	env.setFetch(SourcePhishStats, func(ctx context.Context, req connectors.Request) (connectors.Result, error) {
		return connectors.Result{Cursor: "c2", Items: []intel.Item{item1Updated, item2}}, nil
	})

	st, err = env.eng.PollOnce(ctx, SourcePhishStats, false)
	if err != nil {
		t.Fatalf("PollOnce live: %v", err)
	}
	if st.Status != "ok" || st.Cursor != "c2" || st.ItemsLastRun != 2 {
		t.Fatalf("estado tras live inesperado: %+v", st)
	}
	if st.ETag != "" || st.LastModified != "" || st.Note != "" {
		t.Fatalf("validadores/nota deberían limpiarse con el nuevo resultado: %+v", st)
	}
	if st.LastSuccessAt == nil || !st.LastSuccessAt.Equal(t1) || st.LastItemAt == nil || !st.LastItemAt.Equal(t1) {
		t.Fatalf("timestamps tras live: success=%v item=%v", st.LastSuccessAt, st.LastItemAt)
	}
	if st.NextPollAt == nil || !st.NextPollAt.Equal(t1.Add(90*time.Minute)) {
		t.Fatalf("NextPollAt tras live=%v", st.NextPollAt)
	}

	srcEv = eventSource(t, expectEvent(t, ch, time.Second))
	if srcEv.Status != "ok" || srcEv.Cursor != "c2" {
		t.Fatalf("evento source live: %+v", srcEv)
	}
	itemsEv = eventItems(t, expectEvent(t, ch, time.Second))
	if itemsEv.Backfill || itemsEv.NewCount != 1 || itemsEv.UpdatedCount != 1 || itemsEv.UnchangedCount != 0 ||
		itemsEv.SourceID != SourcePhishStats || len(itemsEv.Items) != 1 ||
		itemsEv.Items[0].ExternalID != "ext-2" || itemsEv.Items[0].Title != "Phishing nómina" {
		t.Fatalf("evento items live inesperado: %+v", itemsEv)
	}
	alertsEv := eventAlerts(t, expectEvent(t, ch, time.Second))
	if alertsEv.Count != 1 || alertsEv.Unread != 1 || len(alertsEv.New) != 1 {
		t.Fatalf("evento alerts inesperado: %+v", alertsEv)
	}
	alert := alertsEv.New[0]
	if alert.RuleID != rule.ID || alert.RuleName != "todos" || alert.ItemTitle != "Phishing nómina" ||
		alert.SourceID != SourcePhishStats || alert.ItemType != intel.TypePhishing ||
		alert.Severity != intel.SeverityHigh || alert.Priority != 72 || alert.ReadAt != nil ||
		alert.CreatedAt.Sub(t1) != 0 {
		t.Fatalf("alerta inesperada: %+v", alert)
	}
	expectNoEvent(t, ch, 20*time.Millisecond)

	alerts, total, err := env.st.ListAlerts(false, 10, 0)
	if err != nil || total != 1 || len(alerts) != 1 || alerts[0].ItemTitle != "Phishing nómina" {
		t.Fatalf("alertas persistidas: total=%d alerts=%+v err=%v", total, alerts, err)
	}
	stats = env.stats()
	if stats.ItemsTotal != 2 || stats.AlertsTotal != 1 || stats.AlertsUnread != 1 || stats.RulesTotal != 1 ||
		stats.ByType[intel.TypePhishing] != 2 || stats.BySeverity[intel.SeverityHigh] != 2 ||
		stats.SourcesOK != 1 || stats.SourcesPending != 5 || stats.SourcesNeedsCredentials != 5 {
		t.Fatalf("stats tras live: %+v", stats)
	}

	// --- Tercera sincronización: item sin cambios ---------------------------
	env.clock.Advance(90 * time.Minute)
	t2 := env.clock.Now()
	env.setFetch(SourcePhishStats, func(ctx context.Context, req connectors.Request) (connectors.Result, error) {
		return connectors.Result{Cursor: "c3", Items: []intel.Item{item2}}, nil
	})
	st, err = env.eng.PollOnce(ctx, SourcePhishStats, false)
	if err != nil {
		t.Fatalf("PollOnce sin cambios: %v", err)
	}
	if st.Status != "ok" || st.Cursor != "c3" || st.ItemsLastRun != 1 {
		t.Fatalf("estado tras poll sin cambios: %+v", st)
	}
	if st.LastSuccessAt == nil || !st.LastSuccessAt.Equal(t2) {
		t.Fatalf("LastSuccessAt=%v, se esperaba %v", st.LastSuccessAt, t2)
	}
	if st.LastItemAt == nil || !st.LastItemAt.Equal(t1) {
		t.Fatalf("LastItemAt no debe moverse sin items nuevos: %v", st.LastItemAt)
	}
	if st.NextPollAt == nil || !st.NextPollAt.Equal(t2.Add(90*time.Minute)) {
		t.Fatalf("NextPollAt tras sin cambios=%v", st.NextPollAt)
	}
	srcEv = eventSource(t, expectEvent(t, ch, time.Second))
	if srcEv.Status != "ok" || srcEv.Cursor != "c3" {
		t.Fatalf("evento source sin cambios: %+v", srcEv)
	}
	expectNoEvent(t, ch, 20*time.Millisecond)
	_, total, err = env.st.ListAlerts(false, 10, 0)
	if err != nil || total != 1 {
		t.Fatalf("un item sin cambios no debe alertar: total=%d err=%v", total, err)
	}
}

func TestCatalogEnrichment(t *testing.T) {
	env := newEnv(t)
	ctx := context.Background()

	// 1) NVD: item base con prioridad 45.
	env.setFetch(SourceNVD, func(ctx context.Context, req connectors.Request) (connectors.Result, error) {
		return connectors.Result{Cursor: "nvd-1", Items: []intel.Item{nvdItem("CVE-2026-9001", 45)}}, nil
	})
	st, err := env.eng.PollOnce(ctx, SourceNVD, false)
	if err != nil {
		t.Fatalf("PollOnce NVD: %v", err)
	}
	if st.Status != "ok" || st.Cursor != "nvd-1" || st.ItemsLastRun != 1 || st.LastItemAt == nil || !st.LastItemAt.Equal(fixedNow) {
		t.Fatalf("estado NVD inesperado: %+v", st)
	}
	item := findItem(t, env.st, store.ItemFilter{CVE: "CVE-2026-9001"})
	if item.Priority != 45 || item.BaseScore != 45 || item.Severity != intel.SeverityHigh ||
		item.IsKEV || item.KEVRansomware || item.EPSSScore != nil || item.EPSSPercentile != nil {
		t.Fatalf("item NVD inicial inesperado: %+v", item)
	}
	if s := env.stats(); s.ItemsTotal != 1 || s.KEVCount != 0 || s.EPSSCount != 0 {
		t.Fatalf("stats tras NVD: %+v", s)
	}

	ch, cancel := env.eng.Hub().Subscribe(32)
	defer cancel()

	// 2) KEV: catálogo con ransomware conocido.
	env.setFetch(SourceCISAKEV, func(ctx context.Context, req connectors.Request) (connectors.Result, error) {
		return connectors.Result{
			Cursor:     "kev-cursor",
			KEVVersion: "2026.12.25",
			KEV: []intel.KEVRecord{
				{CVEID: "CVE-2026-9001", Vendor: "Acme", Product: "Widget", Name: "Widget RCE",
					DateAdded: "2026-12-20", DueDate: "2027-01-10", KnownRansomware: "Known", Ransomware: true,
					ShortDescription: "RCE", RequiredAction: "parchear", CWEs: []string{"CWE-79"}},
				{CVEID: "CVE-2026-0002", Vendor: "Beta", Product: "Router", Name: "Router bug",
					DateAdded: "2026-12-21", DueDate: "2027-01-11", ShortDescription: "bug", RequiredAction: "mitigar"},
			},
		}, nil
	})
	st, err = env.eng.PollOnce(ctx, SourceCISAKEV, false)
	if err != nil {
		t.Fatalf("PollOnce KEV: %v", err)
	}
	if st.Status != "ok" || st.Cursor != "kev-cursor" || st.ItemsLastRun != 0 || st.LastItemAt != nil {
		t.Fatalf("estado KEV inesperado: %+v", st)
	}
	if st.NextPollAt == nil || !st.NextPollAt.Equal(fixedNow.Add(5*time.Minute)) {
		t.Fatalf("NextPollAt KEV=%v", st.NextPollAt)
	}
	if ev := eventSource(t, expectEvent(t, ch, time.Second)); ev.SourceID != SourceCISAKEV || ev.Status != "ok" {
		t.Fatalf("evento source KEV: %+v", ev)
	}
	cat := eventCatalog(t, expectEvent(t, ch, time.Second))
	if cat.SourceID != SourceCISAKEV || cat.Catalog != CatalogKEV || cat.Version != "2026.12.25" ||
		cat.Count != 2 || cat.ChangedItems != 1 || cat.TacticsCount != 0 {
		t.Fatalf("evento catálogo KEV inesperado: %+v", cat)
	}
	expectNoEvent(t, ch, 20*time.Millisecond)

	item = findItem(t, env.st, store.ItemFilter{CVE: "CVE-2026-9001"})
	if item.Priority != 78 || item.BaseScore != 45 || !item.IsKEV || !item.KEVRansomware ||
		item.Severity != intel.SeverityCritical || item.EPSSScore != nil || item.EPSSPercentile != nil {
		t.Fatalf("item tras KEV inesperado: %+v", item)
	}
	if s := env.stats(); s.KEVCount != 2 || s.EPSSCount != 0 || s.ItemsTotal != 1 {
		t.Fatalf("stats tras KEV: %+v", s)
	}

	// 3) EPSS: enriquecimiento con percentil 0.97 (+12).
	env.setFetch(SourceEPSS, func(ctx context.Context, req connectors.Request) (connectors.Result, error) {
		return connectors.Result{
			Cursor:       "epss-cursor",
			EPSSScoredAt: "2026-12-25",
			EPSS: []intel.EPSSRecord{
				{CVEID: "CVE-2026-9001", Score: 0.97, Percentile: 0.97, ScoredAt: "2026-12-25"},
				{CVEID: "CVE-2026-9999", Score: 0.10, Percentile: 0.20, ScoredAt: "2026-12-25"},
			},
		}, nil
	})
	st, err = env.eng.PollOnce(ctx, SourceEPSS, false)
	if err != nil {
		t.Fatalf("PollOnce EPSS: %v", err)
	}
	if st.Status != "ok" || st.Cursor != "epss-cursor" || st.ItemsLastRun != 0 || st.LastItemAt != nil {
		t.Fatalf("estado EPSS inesperado: %+v", st)
	}
	if st.NextPollAt == nil || !st.NextPollAt.Equal(fixedNow.Add(24*time.Hour)) {
		t.Fatalf("NextPollAt EPSS=%v", st.NextPollAt)
	}
	if ev := eventSource(t, expectEvent(t, ch, time.Second)); ev.SourceID != SourceEPSS || ev.Status != "ok" {
		t.Fatalf("evento source EPSS: %+v", ev)
	}
	cat = eventCatalog(t, expectEvent(t, ch, time.Second))
	if cat.SourceID != SourceEPSS || cat.Catalog != CatalogEPSS || cat.Version != "2026-12-25" ||
		cat.Count != 2 || cat.ChangedItems != 1 {
		t.Fatalf("evento catálogo EPSS inesperado: %+v", cat)
	}
	expectNoEvent(t, ch, 20*time.Millisecond)

	item = findItem(t, env.st, store.ItemFilter{CVE: "CVE-2026-9001"})
	if item.Priority != 90 || item.BaseScore != 45 || !item.IsKEV || !item.KEVRansomware ||
		item.Severity != intel.SeverityCritical {
		t.Fatalf("item tras EPSS inesperado: %+v", item)
	}
	if item.EPSSScore == nil || *item.EPSSScore != 0.97 || item.EPSSPercentile == nil || *item.EPSSPercentile != 0.97 {
		t.Fatalf("EPSS no aplicado: score=%v percentile=%v", item.EPSSScore, item.EPSSPercentile)
	}
	if s := env.stats(); s.KEVCount != 2 || s.EPSSCount != 2 || s.ItemsTotal != 1 {
		t.Fatalf("stats tras EPSS: %+v", s)
	}

	// 4) ATT&CK: catálogo de tácticas y técnicas.
	env.setFetch(SourceMITREAttack, func(ctx context.Context, req connectors.Request) (connectors.Result, error) {
		return connectors.Result{
			Cursor: "attack-19.0",
			Tactics: []intel.Tactic{
				{ShortName: "initial-access", ExternalID: "TA0001", Name: "Initial Access"},
				{ShortName: "execution", ExternalID: "TA0002", Name: "Execution"},
			},
			Techniques: []intel.Technique{
				{ExternalID: "T1566", STIXID: "attack-pattern--1", Name: "Phishing", Tactics: []string{"initial-access"}, Platforms: []string{"Windows"}},
				{ExternalID: "T1059", STIXID: "attack-pattern--2", Name: "Command and Scripting Interpreter", Tactics: []string{"execution"}},
				{ExternalID: "T1566.001", STIXID: "attack-pattern--3", Name: "Spearphishing Attachment", Tactics: []string{"initial-access"}, IsSubtechnique: true},
			},
		}, nil
	})
	st, err = env.eng.PollOnce(ctx, SourceMITREAttack, false)
	if err != nil {
		t.Fatalf("PollOnce ATT&CK: %v", err)
	}
	if st.Status != "ok" || st.Cursor != "attack-19.0" || st.ItemsLastRun != 0 || st.LastItemAt != nil {
		t.Fatalf("estado ATT&CK inesperado: %+v", st)
	}
	if st.NextPollAt == nil || !st.NextPollAt.Equal(fixedNow.Add(24*time.Hour)) {
		t.Fatalf("NextPollAt ATT&CK=%v", st.NextPollAt)
	}
	if ev := eventSource(t, expectEvent(t, ch, time.Second)); ev.SourceID != SourceMITREAttack || ev.Status != "ok" {
		t.Fatalf("evento source ATT&CK: %+v", ev)
	}
	cat = eventCatalog(t, expectEvent(t, ch, time.Second))
	if cat.SourceID != SourceMITREAttack || cat.Catalog != CatalogAttack || cat.Version != "attack-19.0" ||
		cat.Count != 3 || cat.TacticsCount != 2 || cat.ChangedItems != 0 {
		t.Fatalf("evento catálogo ATT&CK inesperado: %+v", cat)
	}
	expectNoEvent(t, ch, 20*time.Millisecond)
	if s := env.stats(); s.TechniquesCount != 3 || s.TacticsCount != 2 {
		t.Fatalf("stats de catálogo ATT&CK: %+v", s)
	}

	// 5) Resultados vacíos no borran catálogos ni eventos de catálogo.
	env.clock.Advance(time.Hour)
	for _, id := range []string{SourceCISAKEV, SourceEPSS, SourceMITREAttack} {
		id := id
		env.setFetch(id, func(ctx context.Context, req connectors.Request) (connectors.Result, error) {
			return connectors.Result{Cursor: id + "-empty"}, nil
		})
	}
	for _, id := range []string{SourceCISAKEV, SourceEPSS, SourceMITREAttack} {
		st, err := env.eng.PollOnce(ctx, id, false)
		if err != nil {
			t.Fatalf("PollOnce vacío %s: %v", id, err)
		}
		if st.Status != "ok" || st.Cursor != id+"-empty" || st.ItemsLastRun != 0 || st.LastItemAt != nil {
			t.Fatalf("%s: estado con resultado vacío inesperado: %+v", id, st)
		}
		ev := eventSource(t, expectEvent(t, ch, time.Second))
		if ev.SourceID != id || ev.Status != "ok" || ev.Cursor != id+"-empty" {
			t.Fatalf("%s: evento source vacío inesperado: %+v", id, ev)
		}
		expectNoEvent(t, ch, 20*time.Millisecond)
	}
	s := env.stats()
	if s.KEVCount != 2 || s.EPSSCount != 2 || s.TechniquesCount != 3 || s.TacticsCount != 2 || s.ItemsTotal != 1 {
		t.Fatalf("los resultados vacíos no deben borrar catálogos: %+v", s)
	}
	item = findItem(t, env.st, store.ItemFilter{CVE: "CVE-2026-9001"})
	if item.Priority != 90 || !item.IsKEV || !item.KEVRansomware || item.Severity != intel.SeverityCritical ||
		item.EPSSScore == nil || *item.EPSSScore != 0.97 || item.EPSSPercentile == nil || *item.EPSSPercentile != 0.97 {
		t.Fatalf("item tras resultados vacíos inesperado: %+v", item)
	}
}

func TestFailureClassification(t *testing.T) {
	type testCase struct {
		name            string
		source          string
		err             error
		wantStatus      string
		wantCode        string
		wantFailures    int
		wantDelay       *time.Duration
		wantErrContains string
		matchMissing    bool
	}
	cases := []testCase{
		{
			name: "rate_limited_retry_after", err: &connectors.HTTPError{StatusCode: 429, URL: "https://example.test/kev", Body: "slow down", RetryAfter: 37 * time.Minute},
			wantStatus: "rate_limited", wantCode: "rate_limited", wantFailures: 1, wantDelay: durPtr(37 * time.Minute),
		},
		{
			name: "rate_limited_default_backoff", err: &connectors.HTTPError{StatusCode: 429, URL: "https://example.test/kev", Body: "slow down"},
			wantStatus: "rate_limited", wantCode: "rate_limited", wantFailures: 1, wantDelay: durPtr(5 * time.Minute),
		},
		{
			name: "server_error", err: &connectors.HTTPError{StatusCode: 503, URL: "https://example.test/kev", Body: "down"},
			wantStatus: "backoff", wantCode: "server_error", wantFailures: 1, wantDelay: durPtr(5 * time.Minute),
		},
		{
			name: "server_error_retry_after", err: &connectors.HTTPError{StatusCode: 500, URL: "https://example.test/kev", RetryAfter: 12 * time.Minute},
			wantStatus: "backoff", wantCode: "server_error", wantFailures: 1, wantDelay: durPtr(12 * time.Minute),
		},
		{
			name: "unauthorized", err: &connectors.HTTPError{StatusCode: 401, URL: "https://example.test/kev", Body: "bad key", Code: "unauthorized"},
			wantStatus: "auth_error", wantCode: "unauthorized", wantFailures: 1, wantDelay: durPtr(5 * time.Minute),
		},
		{
			name: "forbidden", err: &connectors.HTTPError{StatusCode: 403, URL: "https://example.test/kev", Code: "forbidden"},
			wantStatus: "auth_error", wantCode: "forbidden", wantFailures: 1, wantDelay: durPtr(5 * time.Minute),
		},
		{
			name: "missing_credentials_http", source: SourceOTX,
			err:             &connectors.HTTPError{StatusCode: 401, URL: "https://example.test/otx", Code: "missing_credentials"},
			wantStatus:      "needs_credentials",
			wantCode:        "missing_credentials",
			wantFailures:    0,
			wantErrContains: "THREATPANEL_OTX_API_KEY",
			matchMissing:    true,
		},
		{
			name: "missing_credentials_sentinel", source: SourceThreatFox,
			err:             fmt.Errorf("sin clave: %w", connectors.ErrMissingCredentials),
			wantStatus:      "needs_credentials",
			wantCode:        "missing_credentials",
			wantFailures:    0,
			wantErrContains: "THREATPANEL_ABUSECH_AUTH_KEY",
			matchMissing:    true,
		},
		{
			name: "client_error", err: &connectors.HTTPError{StatusCode: 404, URL: "https://example.test/kev", Body: "not found"},
			wantStatus: "error", wantCode: "client_error", wantFailures: 1, wantDelay: durPtr(5 * time.Minute),
		},
		{
			name: "timeout", err: fmt.Errorf("fetch: %w", context.DeadlineExceeded),
			wantStatus: "backoff", wantCode: "timeout", wantFailures: 1, wantDelay: durPtr(5 * time.Minute),
		},
		{
			name: "network", err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")},
			wantStatus: "backoff", wantCode: "network", wantFailures: 1, wantDelay: durPtr(5 * time.Minute),
		},
		{
			name: "canceled_error", err: fmt.Errorf("fetch: %w", context.Canceled),
			wantStatus: "error", wantCode: "canceled", wantFailures: 1, wantDelay: durPtr(5 * time.Minute),
		},
		{
			name: "invalid_json", err: fmt.Errorf("parsear JSON: %w", errors.New("invalid character '<' looking for beginning of value")),
			wantStatus: "error", wantCode: "invalid_response", wantFailures: 1, wantDelay: durPtr(5 * time.Minute),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newEnv(t)
			env.setAllCreds(true)
			env.newEngine(nil)
			src := tc.source
			if src == "" {
				src = SourceCISAKEV
			}
			env.setFetch(src, func(ctx context.Context, req connectors.Request) (connectors.Result, error) {
				return connectors.Result{}, tc.err
			})
			ch, cancel := env.eng.Hub().Subscribe(8)
			defer cancel()

			st, err := env.eng.PollOnce(context.Background(), src, false)
			if err == nil {
				t.Fatalf("se esperaba error de fetch")
			}
			if !errors.Is(err, tc.err) {
				t.Fatalf("error devuelto %v, se esperaba %v", err, tc.err)
			}
			if tc.matchMissing && !errors.Is(err, connectors.ErrMissingCredentials) {
				t.Fatalf("el error debería envolver ErrMissingCredentials: %v", err)
			}
			if st.SourceID != src || st.Status != tc.wantStatus || st.ErrorCode != tc.wantCode ||
				st.ConsecutiveFailures != tc.wantFailures {
				t.Fatalf("estado devuelto inesperado: %+v", st)
			}

			persisted := env.state(src)
			if persisted.Status != tc.wantStatus || persisted.ErrorCode != tc.wantCode ||
				persisted.ConsecutiveFailures != tc.wantFailures {
				t.Fatalf("estado persistido inesperado: %+v", persisted)
			}
			if persisted.LastSuccessAt != nil {
				t.Fatalf("un fallo no debe fijar LastSuccessAt: %v", persisted.LastSuccessAt)
			}
			if persisted.LastAttemptAt == nil || !persisted.LastAttemptAt.Equal(fixedNow) {
				t.Fatalf("LastAttemptAt=%v", persisted.LastAttemptAt)
			}
			if persisted.ItemsLastRun != 0 || persisted.LastItemAt != nil {
				t.Fatalf("un fallo no debe tocar contadores de items: %+v", persisted)
			}
			if tc.wantDelay == nil {
				if persisted.NextPollAt != nil {
					t.Fatalf("NextPollAt debería ser nil, es %v", persisted.NextPollAt)
				}
			} else {
				want := fixedNow.Add(*tc.wantDelay)
				if persisted.NextPollAt == nil || !persisted.NextPollAt.Equal(want) {
					t.Fatalf("NextPollAt=%v, se esperaba %v", persisted.NextPollAt, want)
				}
				if persisted.LastError == "" {
					t.Fatal("LastError no debería estar vacío tras un fallo")
				}
			}
			if tc.wantErrContains != "" {
				if !strings.Contains(persisted.LastError, tc.wantErrContains) {
					t.Fatalf("LastError=%q debería mencionar %s", persisted.LastError, tc.wantErrContains)
				}
				if !strings.Contains(persisted.LastError, persisted.Name) {
					t.Fatalf("LastError=%q debería mencionar la fuente %q", persisted.LastError, persisted.Name)
				}
			}

			ev := eventSource(t, expectEvent(t, ch, time.Second))
			if ev.SourceID != src || ev.Status != tc.wantStatus || ev.ErrorCode != tc.wantCode ||
				ev.ConsecutiveFailures != tc.wantFailures {
				t.Fatalf("evento source inesperado: %+v", ev)
			}
			expectNoEvent(t, ch, 10*time.Millisecond)

			stats := env.stats()
			if tc.wantStatus == "needs_credentials" {
				if stats.SourcesNeedsCredentials != 1 || stats.SourcesError != 0 || stats.SourcesPending != 10 {
					t.Fatalf("stats para needs_credentials: %+v", stats)
				}
			} else if stats.SourcesError != 1 || stats.SourcesNeedsCredentials != 0 || stats.SourcesPending != 10 {
				t.Fatalf("stats para fallo: %+v", stats)
			}
			if env.fake(src).Calls() != 1 {
				t.Fatalf("se esperaba 1 llamada al conector, hubo %d", env.fake(src).Calls())
			}
		})
	}
}

func TestBackoffSequenceAndRecovery(t *testing.T) {
	env := newEnv(t)
	env.setAllCreds(true)
	env.newEngine(nil)
	ctx := context.Background()
	fetchErr := &connectors.HTTPError{StatusCode: 503, URL: "https://example.test/kev", Body: "upstream down"}
	env.setFetch(SourceCISAKEV, func(ctx context.Context, req connectors.Request) (connectors.Result, error) {
		return connectors.Result{}, fetchErr
	})

	delays := []time.Duration{5 * time.Minute, 10 * time.Minute, 20 * time.Minute, 30 * time.Minute, 30 * time.Minute}
	for i, wantDelay := range delays {
		before := env.clock.Now()
		st, err := env.eng.PollOnce(ctx, SourceCISAKEV, false)
		if err == nil || !errors.Is(err, fetchErr) {
			t.Fatalf("fallo %d: error inesperado %v", i+1, err)
		}
		if st.Status != "backoff" || st.ErrorCode != "server_error" {
			t.Fatalf("fallo %d: estado inesperado %+v", i+1, st)
		}
		if st.ConsecutiveFailures != i+1 {
			t.Fatalf("fallo %d: failures=%d", i+1, st.ConsecutiveFailures)
		}
		wantNext := before.Add(wantDelay)
		if st.NextPollAt == nil || !st.NextPollAt.Equal(wantNext) {
			t.Fatalf("fallo %d: NextPollAt=%v, se esperaba %v (delay %s)", i+1, st.NextPollAt, wantNext, wantDelay)
		}
		env.clock.Advance(wantDelay)
	}

	// Recuperación: vuelve a ok, limpia el error y reinicia el backoff.
	recoveredAt := env.clock.Now()
	env.setFetch(SourceCISAKEV, func(ctx context.Context, req connectors.Request) (connectors.Result, error) {
		return connectors.Result{Cursor: "recuperado"}, nil
	})
	ch, cancel := env.eng.Hub().Subscribe(8)
	defer cancel()
	st, err := env.eng.PollOnce(ctx, SourceCISAKEV, false)
	if err != nil {
		t.Fatalf("PollOnce recuperación: %v", err)
	}
	if st.Status != "ok" || st.ErrorCode != "" || st.LastError != "" || st.ConsecutiveFailures != 0 ||
		st.Cursor != "recuperado" || st.ItemsLastRun != 0 || st.LastItemAt != nil {
		t.Fatalf("estado tras recuperación inesperado: %+v", st)
	}
	if st.LastSuccessAt == nil || !st.LastSuccessAt.Equal(recoveredAt) {
		t.Fatalf("LastSuccessAt=%v, se esperaba %v", st.LastSuccessAt, recoveredAt)
	}
	if st.NextPollAt == nil || !st.NextPollAt.Equal(recoveredAt.Add(5*time.Minute)) {
		t.Fatalf("NextPollAt tras recuperación=%v", st.NextPollAt)
	}
	if ev := eventSource(t, expectEvent(t, ch, time.Second)); ev.Status != "ok" || ev.ConsecutiveFailures != 0 || ev.LastError != "" {
		t.Fatalf("evento source de recuperación inesperado: %+v", ev)
	}
	expectNoEvent(t, ch, 20*time.Millisecond)
	if s := env.stats(); s.SourcesOK != 1 || s.SourcesError != 0 || s.SourcesPending != 10 {
		t.Fatalf("stats tras recuperación: %+v", s)
	}
}

func TestPollTimeout(t *testing.T) {
	env := newEnv(t)
	env.setAllCreds(true)
	eng := env.newEngine(func(o *Options) { o.PollTimeout = 25 * time.Millisecond })

	env.setFetch(SourceCISAKEV, func(ctx context.Context, req connectors.Request) (connectors.Result, error) {
		<-ctx.Done()
		return connectors.Result{}, ctx.Err()
	})
	start := time.Now()
	st, err := eng.PollOnce(context.Background(), SourceCISAKEV, false)
	elapsed := time.Since(start)
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("se esperaba DeadlineExceeded, hubo %v", err)
	}
	if elapsed > time.Second {
		t.Fatalf("el timeout tardó demasiado: %s", elapsed)
	}
	if st.Status != "backoff" || st.ErrorCode != "timeout" || st.ConsecutiveFailures != 1 {
		t.Fatalf("estado tras timeout inesperado: %+v", st)
	}
	wantNext := fixedNow.Add(5 * time.Minute)
	if st.NextPollAt == nil || !st.NextPollAt.Equal(wantNext) {
		t.Fatalf("NextPollAt=%v, se esperaba %v", st.NextPollAt, wantNext)
	}
	if persisted := env.state(SourceCISAKEV); persisted.Status != "backoff" || persisted.ErrorCode != "timeout" {
		t.Fatalf("estado persistido tras timeout: %+v", persisted)
	}
}

func TestTimeoutForDefaults(t *testing.T) {
	env := newEnv(t)
	cases := map[string]time.Duration{
		SourceNVD:            10 * time.Minute,
		SourceEPSS:           5 * time.Minute,
		SourceMITREAttack:    5 * time.Minute,
		SourceCISAKEV:        3 * time.Minute,
		SourcePhishStats:     3 * time.Minute,
		SourceCISAAdvisories: 3 * time.Minute,
	}
	for id, want := range cases {
		if got := env.eng.timeoutFor(id); got != want {
			t.Fatalf("timeoutFor(%s)=%s, se esperaba %s", id, got, want)
		}
	}
	override := env.newEngine(func(o *Options) { o.PollTimeout = 42 * time.Second })
	for id := range cases {
		if got := override.timeoutFor(id); got != 42*time.Second {
			t.Fatalf("timeoutFor(%s) con override=%s", id, got)
		}
	}
}

func TestParentCancellationDoesNotRecordFailure(t *testing.T) {
	env := newEnv(t)
	env.setAllCreds(true)
	eng := env.newEngine(nil)

	started := make(chan struct{})
	var once sync.Once
	env.setFetch(SourceCISAKEV, func(ctx context.Context, req connectors.Request) (connectors.Result, error) {
		once.Do(func() { close(started) })
		<-ctx.Done()
		return connectors.Result{}, ctx.Err()
	})
	ch, cancel := eng.Hub().Subscribe(8)
	defer cancel()

	ctx, cancelPoll := context.WithCancel(context.Background())
	type pollResult struct {
		st  intel.SourceState
		err error
	}
	done := make(chan pollResult, 1)
	go func() {
		st, err := eng.PollOnce(ctx, SourceCISAKEV, false)
		done <- pollResult{st: st, err: err}
	}()
	waitChan(t, started, time.Second, "inicio del poll")
	cancelPoll()

	select {
	case res := <-done:
		if !errors.Is(res.err, context.Canceled) {
			t.Fatalf("error devuelto tras cancelar: %v", res.err)
		}
	case <-time.After(time.Second):
		t.Fatal("PollOnce no terminó tras cancelar")
	}

	persisted := env.state(SourceCISAKEV)
	if persisted.Status != "pending" || persisted.ConsecutiveFailures != 0 || persisted.LastError != "" ||
		persisted.ErrorCode != "" || persisted.LastAttemptAt != nil || persisted.LastSuccessAt != nil {
		t.Fatalf("la cancelación del padre no debe registrar fallo: %+v", persisted)
	}
	if persisted.NextPollAt == nil || !persisted.NextPollAt.Equal(fixedNow) {
		t.Fatalf("NextPollAt no debería cambiar tras cancelar: %v", persisted.NextPollAt)
	}
	expectNoEvent(t, ch, 20*time.Millisecond)

	// El slot quedó libre y la siguiente consulta funciona.
	env.setFetch(SourceCISAKEV, func(ctx context.Context, req connectors.Request) (connectors.Result, error) {
		return connectors.Result{Cursor: "tras-cancelar"}, nil
	})
	st, err := eng.PollOnce(context.Background(), SourceCISAKEV, false)
	if err != nil || st.Status != "ok" || st.Cursor != "tras-cancelar" {
		t.Fatalf("poll posterior a cancelación: st=%+v err=%v", st, err)
	}
}

func TestMissingCredentialsSourcesSkipFetch(t *testing.T) {
	env := newEnv(t)
	ctx := context.Background()
	for _, id := range []string{SourceOTX, SourceThreatFox, SourceURLhaus, SourceMalwareBazaar, SourceRansomwareLive} {
		ch, cancel := env.eng.Hub().Subscribe(4)
		st, err := env.eng.PollOnce(ctx, id, false)
		if !errors.Is(err, connectors.ErrMissingCredentials) {
			t.Fatalf("%s: PollOnce debería devolver ErrMissingCredentials, devolvió %v", id, err)
		}
		if st.Status != "needs_credentials" || st.ErrorCode != "missing_credentials" {
			t.Fatalf("%s: estado devuelto inesperado: %+v", id, st)
		}
		if env.fake(id).Calls() != 0 {
			t.Fatalf("%s: no debería llamarse al conector sin credenciales", id)
		}
		persisted := env.state(id)
		if persisted.Status != "needs_credentials" || persisted.ErrorCode != "missing_credentials" ||
			persisted.NextPollAt != nil || persisted.ConsecutiveFailures != 0 {
			t.Fatalf("%s: estado persistido inesperado: %+v", id, persisted)
		}
		expectNoEvent(t, ch, 10*time.Millisecond)
		cancel()
		if err := env.eng.Trigger(id); !errors.Is(err, connectors.ErrMissingCredentials) {
			t.Fatalf("%s: Trigger debería devolver ErrMissingCredentials, devolvió %v", id, err)
		}
		if env.fake(id).Calls() != 0 {
			t.Fatalf("%s: Trigger no debe consultar sin credenciales", id)
		}
	}
}
