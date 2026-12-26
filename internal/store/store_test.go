package store

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/intel"
)

var t0 = time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

func newTestStore(t *testing.T, opts ...Options) *Store {
	t.Helper()
	o := Options{RetentionDays: 90, RawRetentionDays: 14}
	if len(opts) > 0 {
		o = opts[0]
	}
	st, err := Open(t.TempDir()+"/tp.db", o)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	metas := []intel.SourceMeta{
		{ID: "cisa_kev", Name: "CISA KEV", Category: "vulnerabilities", FeedKind: "catalog", SortOrder: 1, Enabled: true, Interval: 5 * time.Minute},
		{ID: "nvd", Name: "NVD", Category: "vulnerabilities", FeedKind: "catalog", SortOrder: 2, Enabled: true, Interval: 5 * time.Minute, RequiresKey: false},
		{ID: "phishstats", Name: "PhishStats", Category: "phishing", FeedKind: "stream", SortOrder: 3, Enabled: true, Interval: 90 * time.Minute},
		{ID: "otx", Name: "AlienVault OTX", Category: "community", FeedKind: "stream", SortOrder: 4, Enabled: true, Interval: 2 * time.Minute, RequiresKey: true, CredentialEnv: "THREATPANEL_OTX_API_KEY"},
	}
	if err := st.UpsertSources(metas, t0); err != nil {
		t.Fatalf("upsert sources: %v", err)
	}
	return st
}

func TestUpsertItemsLifecycle(t *testing.T) {
	st := newTestStore(t)
	it := intel.Item{
		SourceID:    "phishstats",
		ExternalID:  "123",
		Type:        intel.TypePhishing,
		Title:       "Login falso de banco",
		Summary:     "Página que imita a un banco",
		URL:         "https://phishstats.info/1",
		PublishedAt: t0.Add(-time.Hour),
		Severity:    intel.SeverityMedium,
		BaseScore:   48,
		Priority:    48,
		Confidence:  70,
		Tags:        []string{"phishing", "banking"},
		IOCs:        []intel.IOC{{Value: "https://Evil.Example:443/login", Kind: "url"}},
		Details:     map[string]any{"ip": "203.0.113.5"},
		Raw:         map[string]any{"id": 123, "screenshot": "x"},
	}
	res, err := st.UpsertItems("phishstats", []intel.Item{it}, t0)
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if res.NewCount != 1 || res.UpdatedCount != 0 || len(res.New) != 1 {
		t.Fatalf("result=%+v", res)
	}
	got := res.New[0]
	if got.ID == "" || got.Fingerprint != "url:https://evil.example/login" {
		t.Fatalf("item=%+v", got)
	}
	if got.TriageStatus != intel.TriageNew {
		t.Fatalf("triage=%q", got.TriageStatus)
	}
	// Second identical upsert must be a no-op.
	res, err = st.UpsertItems("phishstats", []intel.Item{it}, t0.Add(time.Minute))
	if err != nil {
		t.Fatalf("upsert again: %v", err)
	}
	if res.NewCount != 0 || res.UpdatedCount != 0 || res.UnchangedCount != 1 {
		t.Fatalf("expected unchanged, got %+v", res)
	}
	// Triage then modify content: triage must survive the update.
	if _, err := st.TriageItem(got.ID, intel.TriageReviewing, "revisando con SOC", t0.Add(2*time.Minute)); err != nil {
		t.Fatalf("triage: %v", err)
	}
	it.Title = "Login falso de banco (actualizado)"
	it.Tags = []string{"phishing", "banking", "urgente"}
	res, err = st.UpsertItems("phishstats", []intel.Item{it}, t0.Add(3*time.Minute))
	if err != nil {
		t.Fatalf("upsert changed: %v", err)
	}
	if res.NewCount != 0 || res.UpdatedCount != 1 {
		t.Fatalf("expected update, got %+v", res)
	}
	full, found, err := st.GetItem(got.ID)
	if err != nil || !found {
		t.Fatalf("get: found=%v err=%v", found, err)
	}
	if full.TriageStatus != intel.TriageReviewing || full.TriageNote != "revisando con SOC" {
		t.Fatalf("triage lost: %+v", full)
	}
	if full.Title != it.Title {
		t.Fatalf("title not updated: %q", full.Title)
	}
	if full.Raw == nil {
		t.Fatal("expected raw payload to be retained")
	}
	if len(full.IOCs) != 2 || full.IOCs[1].Kind != "domain" || full.IOCs[1].Normalized != "evil.example" {
		t.Fatalf("iocs=%+v", full.IOCs)
	}
}

func TestCVEEnrichmentAndRecompute(t *testing.T) {
	st := newTestStore(t)
	base, sev := intel.InitialScoreNVD(7.5, true, "")
	nvdItem := intel.Item{
		SourceID:    "nvd",
		ExternalID:  "CVE-2026-4242",
		Type:        intel.TypeVulnerability,
		Title:       "CVE-2026-4242",
		PublishedAt: t0.Add(-48 * time.Hour),
		Severity:    sev,
		BaseScore:   base,
		Priority:    base,
		CVEs:        []string{"CVE-2026-4242"},
	}
	res, err := st.UpsertItems("nvd", []intel.Item{nvdItem}, t0)
	if err != nil {
		t.Fatalf("upsert nvd: %v", err)
	}
	id := res.New[0].ID
	if res.New[0].Priority != base || res.New[0].IsKEV {
		t.Fatalf("unexpected initial item=%+v", res.New[0])
	}

	if err := st.ReplaceKEV([]intel.KEVRecord{{
		CVEID: "CVE-2026-4242", Vendor: "Acme", Product: "Widget", Name: "Bug",
		DateAdded: "2026-12-20", DueDate: "2027-01-10", KnownRansomware: "Known",
		Ransomware: true, ShortDescription: "desc", RequiredAction: "patch", CatalogVersion: "2026.12.25",
	}}, t0); err != nil {
		t.Fatalf("replace kev: %v", err)
	}
	changed, err := st.RecomputeCVEPriorities(t0)
	if err != nil {
		t.Fatalf("recompute: %v", err)
	}
	if len(changed) != 1 || changed[0].ID != id {
		t.Fatalf("changed=%+v", changed)
	}
	if changed[0].Priority != base+25+8 || !changed[0].IsKEV || !changed[0].KEVRansomware || changed[0].Severity != intel.SeverityCritical {
		t.Fatalf("after kev item=%+v", changed[0])
	}

	if err := st.ReplaceEPSS([]intel.EPSSRecord{{CVEID: "CVE-2026-4242", Score: 0.91, Percentile: 0.97, ScoredAt: "2026-12-25"}}, t0); err != nil {
		t.Fatalf("replace epss: %v", err)
	}
	changed, err = st.RecomputeCVEPriorities(t0)
	if err != nil {
		t.Fatalf("recompute 2: %v", err)
	}
	if len(changed) != 1 || changed[0].Priority != base+25+8+12 {
		t.Fatalf("after epss item=%+v", changed)
	}
	if changed[0].EPSSScore == nil || *changed[0].EPSSScore != 0.91 || *changed[0].EPSSPercentile != 0.97 {
		t.Fatalf("epss fields=%+v", changed[0])
	}
	// Recompute again should be a no-op.
	changed, err = st.RecomputeCVEPriorities(t0)
	if err != nil {
		t.Fatalf("recompute 3: %v", err)
	}
	if len(changed) != 0 {
		t.Fatalf("expected no changes, got %d", len(changed))
	}
	// Re-ingesting the same NVD item must recognize it as unchanged with the
	// enriched priority/severity (computed from catalogs at ingest time).
	nvdItem.Title = "CVE-2026-4242"
	res, err = st.UpsertItems("nvd", []intel.Item{nvdItem}, t0.Add(time.Minute))
	if err != nil {
		t.Fatalf("re-upsert nvd: %v", err)
	}
	if res.UnchangedCount != 1 || res.UpdatedCount != 0 {
		t.Fatalf("expected unchanged after enrichment, got %+v", res)
	}
	kevRec, found, err := st.GetKEV("cve-2026-4242")
	if err != nil || !found || !kevRec.Ransomware || kevRec.Vendor != "Acme" {
		t.Fatalf("kev rec=%+v found=%v err=%v", kevRec, found, err)
	}
}

func TestLookupAndFilters(t *testing.T) {
	st := newTestStore(t)
	items := []intel.Item{
		{
			SourceID: "phishstats", ExternalID: "1", Type: intel.TypePhishing, Title: "Phishing banco",
			PublishedAt: t0.Add(-2 * time.Hour), Severity: intel.SeverityHigh, BaseScore: 64, Priority: 64,
			Tags: []string{"phishing", "banking"}, IOCs: []intel.IOC{{Value: "https://login.evil.example/verify", Kind: "url"}},
		},
		{
			SourceID: "nvd", ExternalID: "CVE-2026-9999", Type: intel.TypeVulnerability, Title: "CVE-2026-9999 desbordamiento",
			PublishedAt: t0.Add(-3 * time.Hour), Severity: intel.SeverityMedium, BaseScore: 36, Priority: 36,
			Tags: []string{"memory"}, CVEs: []string{"CVE-2026-9999"},
		},
		{
			SourceID: "otx", ExternalID: "pulse-9", Type: intel.TypeCampaign, Title: "Campaña contra banca",
			PublishedAt: t0.Add(-30 * time.Minute), Severity: intel.SeverityHigh, BaseScore: 68, Priority: 68,
			Tags: []string{"ransomware", "banking"}, IOCs: []intel.IOC{{Value: "203.0.113.9", Kind: "ip"}},
		},
	}
	for _, src := range []string{"phishstats", "nvd", "otx"} {
		var batch []intel.Item
		for _, it := range items {
			if it.SourceID == src {
				batch = append(batch, it)
			}
		}
		if _, err := st.UpsertItems(src, batch, t0); err != nil {
			t.Fatalf("upsert %s: %v", src, err)
		}
	}
	// Domain lookup finds the URL item through its derived host IOC.
	look, err := st.LookupIOC("LOGIN.EVIL.EXAMPLE.", 10)
	if err != nil {
		t.Fatalf("lookup domain: %v", err)
	}
	if look.Kind != "domain" || look.Normalized != "login.evil.example" || look.Total != 1 || look.Items[0].SourceID != "phishstats" {
		t.Fatalf("lookup=%+v", look)
	}
	look, err = st.LookupIOC("cve-2026-9999", 10)
	if err != nil || look.Kind != "cve" || look.Total != 1 {
		t.Fatalf("lookup cve=%+v err=%v", look, err)
	}
	if _, err := st.LookupIOC("no es un ioc", 10); err == nil {
		t.Fatal("expected invalid ioc error")
	}

	page, err := st.ListItems(ItemFilter{Query: "banking"})
	if err != nil {
		t.Fatalf("list query: %v", err)
	}
	if page.Total != 2 {
		t.Fatalf("query total=%d items=%v", page.Total, page.Items)
	}
	page, err = st.ListItems(ItemFilter{Query: "phishing banco"})
	if err != nil || page.Total != 1 || page.Items[0].SourceID != "phishstats" {
		t.Fatalf("multi-token query total=%d err=%v", page.Total, err)
	}
	page, err = st.ListItems(ItemFilter{Type: intel.TypeCampaign, MinPriority: 60})
	if err != nil || page.Total != 1 {
		t.Fatalf("type filter total=%d err=%v", page.Total, err)
	}
	page, err = st.ListItems(ItemFilter{Tag: "banking", Sort: "published"})
	if err != nil || page.Total != 2 {
		t.Fatalf("tag filter total=%d err=%v", page.Total, err)
	}
	page, err = st.ListItems(ItemFilter{IOC: "203.0.113.9"})
	if err != nil || page.Total != 1 || page.Items[0].SourceID != "otx" {
		t.Fatalf("ioc filter total=%d err=%v", page.Total, err)
	}
	page, err = st.ListItems(ItemFilter{CVE: "CVE-2026-9999"})
	if err != nil || page.Total != 1 {
		t.Fatalf("cve filter total=%d err=%v", page.Total, err)
	}
	page, err = st.ListItems(ItemFilter{Limit: 1, Offset: 1, Sort: "priority"})
	if err != nil || page.Total != 3 || len(page.Items) != 1 {
		t.Fatalf("pagination total=%d len=%d err=%v", page.Total, len(page.Items), err)
	}
	if page.Items[0].Priority != 64 {
		t.Fatalf("expected second by priority, got %+v", page.Items[0])
	}
	// Corroboration across sources via fingerprint.
	items2 := []intel.Item{{
		SourceID: "otx", ExternalID: "pulse-cve", Type: intel.TypeVulnerability, Title: "CVE-2026-9999 en OTX",
		PublishedAt: t0, Severity: intel.SeverityMedium, BaseScore: 36, Priority: 36, CVEs: []string{"CVE-2026-9999"},
	}}
	if _, err := st.UpsertItems("otx", items2, t0); err != nil {
		t.Fatalf("upsert otx cve: %v", err)
	}
	counts, err := st.CorroborationByFingerprint([]string{"cve:CVE-2026-9999", "url:https://login.evil.example/verify"})
	if err != nil {
		t.Fatalf("corroboration: %v", err)
	}
	if counts["cve:CVE-2026-9999"] != 2 || counts["url:https://login.evil.example/verify"] != 1 {
		t.Fatalf("counts=%v", counts)
	}
}

func TestCatalogsAndAttack(t *testing.T) {
	st := newTestStore(t)
	tactics := []intel.Tactic{
		{ShortName: "initial-access", ExternalID: "TA0001", Name: "Initial Access", SortOrder: 1},
		{ShortName: "execution", ExternalID: "TA0002", Name: "Execution", SortOrder: 2},
	}
	techniques := []intel.Technique{
		{ExternalID: "T1059", STIXID: "attack-pattern--1", Name: "Command and Scripting Interpreter", Description: "Ejecuta comandos", Tactics: []string{"execution"}, Platforms: []string{"Linux", "Windows"}, URL: "https://attack.mitre.org/techniques/T1059/"},
		{ExternalID: "T1566.001", STIXID: "attack-pattern--2", Name: "Spearphishing Attachment", Description: "Adjunto", Tactics: []string{"initial-access"}, Platforms: []string{"Windows"}, IsSubtechnique: true},
		{ExternalID: "T1070", STIXID: "attack-pattern--3", Name: "Indicator Removal", Tactics: []string{"defense-evasion"}, Deprecated: true},
	}
	if err := st.ReplaceAttack(tactics, techniques, t0); err != nil {
		t.Fatalf("replace attack: %v", err)
	}
	gotTactics, err := st.ListTactics()
	if err != nil || len(gotTactics) != 2 || gotTactics[0].ShortName != "initial-access" {
		t.Fatalf("tactics=%+v err=%v", gotTactics, err)
	}
	list, total, err := st.ListTechniques("spear", "", 10)
	if err != nil || total != 1 || list[0].ExternalID != "T1566.001" || !list[0].IsSubtechnique {
		t.Fatalf("techniques=%+v total=%d err=%v", list, total, err)
	}
	list, total, err = st.ListTechniques("", "execution", 10)
	if err != nil || total != 1 || list[0].ExternalID != "T1059" {
		t.Fatalf("tactic filter=%+v total=%d err=%v", list, total, err)
	}
	tech, found, err := st.GetTechnique("t1059")
	if err != nil || !found || len(tech.Tactics) != 1 || len(tech.Platforms) != 2 {
		t.Fatalf("get technique=%+v found=%v err=%v", tech, found, err)
	}
	if n, _ := st.CountTechniques(); n != 3 {
		t.Fatalf("count techniques=%d", n)
	}
	// Replace with an empty set must clear the catalog.
	if err := st.ReplaceAttack(nil, nil, t0); err != nil {
		t.Fatalf("clear attack: %v", err)
	}
	if n, _ := st.CountTechniques(); n != 0 {
		t.Fatalf("expected cleared techniques, got %d", n)
	}
	kevs, total, err := st.ListKEV("acme", 10)
	if err != nil || total != 0 || len(kevs) != 0 {
		t.Fatalf("empty kev list=%+v total=%d err=%v", kevs, total, err)
	}
}

func TestRulesAndAlerts(t *testing.T) {
	st := newTestStore(t)
	rule, err := st.CreateRule(intel.WatchRule{Name: "Ransomware en avisos", Keyword: "ransomware", Type: intel.TypeAdvisory, MinPriority: 60, Enabled: true}, t0)
	if err != nil {
		t.Fatalf("create rule: %v", err)
	}
	if rule.ID == "" {
		t.Fatal("rule without id")
	}
	if _, err := st.CreateRule(intel.WatchRule{Name: "x", Type: "inventado", Enabled: true}, t0); err == nil {
		t.Fatal("expected invalid type error")
	}
	disabled, err := st.CreateRule(intel.WatchRule{Name: "Deshabilitada", Keyword: "ransomware", Enabled: false}, t0)
	if err != nil {
		t.Fatalf("create disabled: %v", err)
	}
	items := []intel.Item{
		{
			SourceID: "nvd", ExternalID: "CVE-2026-1111", Type: intel.TypeAdvisory, Title: "CISA alerta de ransomware",
			PublishedAt: t0, Severity: intel.SeverityHigh, BaseScore: 70, Priority: 70,
		},
		{
			SourceID: "nvd", ExternalID: "CVE-2026-2222", Type: intel.TypeAdvisory, Title: "Aviso menor",
			PublishedAt: t0, Severity: intel.SeverityMedium, BaseScore: 40, Priority: 40,
		},
	}
	// Items must exist first because alerts reference them.
	for _, it := range items {
		src := "nvd"
		if _, err := st.UpsertItems(src, []intel.Item{it}, t0); err != nil {
			t.Fatalf("upsert item: %v", err)
		}
	}
	page, _ := st.ListItems(ItemFilter{})
	alerts, err := st.EvaluateRules(page.Items, t0)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if len(alerts) != 1 || alerts[0].RuleID != rule.ID || alerts[0].ItemTitle != "CISA alerta de ransomware" {
		t.Fatalf("alerts=%+v", alerts)
	}
	// Re-evaluating must not duplicate.
	alerts, err = st.EvaluateRules(page.Items, t0.Add(time.Minute))
	if err != nil || len(alerts) != 0 {
		t.Fatalf("expected no new alerts, got %+v err=%v", alerts, err)
	}
	unread, total, err := st.ListAlerts(true, 10, 0)
	if err != nil || total != 1 || len(unread) != 1 || unread[0].ReadAt != nil {
		t.Fatalf("unread=%+v total=%d err=%v", unread, total, err)
	}
	if err := st.MarkAlertRead(unread[0].ID, t0.Add(2*time.Minute)); err != nil {
		t.Fatalf("mark read: %v", err)
	}
	if _, total, _ := st.ListAlerts(true, 10, 0); total != 0 {
		t.Fatalf("expected 0 unread, got %d", total)
	}
	if _, total, _ := st.ListAlerts(false, 10, 0); total != 1 {
		t.Fatalf("expected 1 total, got %d", total)
	}
	// Enabling the second rule and evaluating again creates its alert for the
	// same item (unique per rule+item).
	disabled.Enabled = true
	if _, err := st.UpdateRule(disabled, t0); err != nil {
		t.Fatalf("update rule: %v", err)
	}
	alerts, err = st.EvaluateRules(page.Items, t0.Add(3*time.Minute))
	if err != nil || len(alerts) != 1 || alerts[0].RuleID != disabled.ID {
		t.Fatalf("second rule alerts=%+v err=%v", alerts, err)
	}
	if n, err := st.MarkAllAlertsRead(t0.Add(4 * time.Minute)); err != nil || n != 1 {
		t.Fatalf("mark all read n=%d err=%v", n, err)
	}
	if err := st.DeleteRule(rule.ID); err != nil {
		t.Fatalf("delete rule: %v", err)
	}
	if n, _ := st.CountUnreadAlerts(); n != 0 {
		t.Fatalf("unread=%d", n)
	}
	if _, total, _ := st.ListAlerts(false, 10, 0); total != 1 {
		t.Fatalf("deleting a rule should cascade its alerts, remaining total=%d", total)
	}
}

func TestRetentionPruneAndRawTruncation(t *testing.T) {
	st := newTestStore(t, Options{RetentionDays: 30, RawRetentionDays: 2, MaxRawBytes: 128})
	bigRaw := map[string]any{"blob": strings.Repeat("0123456789abcdef", 20)}
	res, err := st.UpsertItems("phishstats", []intel.Item{{
		ExternalID: "raw-1", Type: intel.TypePhishing, Title: "Raw grande", PublishedAt: t0,
		Severity: intel.SeverityMedium, BaseScore: 40, Priority: 40, Raw: bigRaw,
	}}, t0)
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}
	id := res.New[0].ID
	it, _, _ := st.GetItem(id)
	raw, ok := it.Raw.(json.RawMessage)
	if !ok {
		t.Fatalf("raw type=%T", it.Raw)
	}
	var wrapped map[string]any
	if err := json.Unmarshal(raw, &wrapped); err != nil {
		t.Fatalf("raw not valid json: %v (%s)", err, raw)
	}
	if wrapped["truncated"] != true {
		t.Fatalf("expected truncated raw, got %s", raw)
	}
	// After 3 days raw is gone but the item remains.
	pr, err := st.Prune(t0.Add(3 * 24 * time.Hour))
	if err != nil {
		t.Fatalf("prune raw: %v", err)
	}
	if pr.ClearedRaw != 1 || pr.DeletedItems != 0 {
		t.Fatalf("prune=%+v", pr)
	}
	it, found, _ := st.GetItem(id)
	if !found || it.Raw != nil {
		t.Fatalf("expected item without raw, found=%v raw=%v", found, it.Raw)
	}
	// After retention the item is deleted (cascading indexes).
	pr, err = st.Prune(t0.Add(31 * 24 * time.Hour))
	if err != nil {
		t.Fatalf("prune items: %v", err)
	}
	if pr.DeletedItems != 1 {
		t.Fatalf("expected 1 deleted, got %+v", pr)
	}
	if _, found, _ := st.GetItem(id); found {
		t.Fatal("item should have been deleted")
	}
	var iocCount int
	if err := st.DB().QueryRow(`SELECT COUNT(*) FROM item_iocs WHERE item_id = ?`, id).Scan(&iocCount); err != nil || iocCount != 0 {
		t.Fatalf("cascade iocs failed: count=%d err=%v", iocCount, err)
	}
	// Retention 0 disables raw storage entirely.
	st2 := newTestStore(t, Options{RetentionDays: 30, RawRetentionDays: 0})
	res, err = st2.UpsertItems("phishstats", []intel.Item{{
		ExternalID: "raw-0", Type: intel.TypePhishing, Title: "Sin raw", PublishedAt: t0,
		Severity: intel.SeverityMedium, BaseScore: 40, Priority: 40, Raw: map[string]any{"a": 1},
	}}, t0)
	if err != nil {
		t.Fatalf("upsert st2: %v", err)
	}
	it, _, _ = st2.GetItem(res.New[0].ID)
	if it.Raw != nil {
		t.Fatalf("expected no raw stored, got %v", it.Raw)
	}
}

func TestSourceStatesAndStats(t *testing.T) {
	st := newTestStore(t)
	states, err := st.ListSourceStates(t0)
	if err != nil || len(states) != 4 {
		t.Fatalf("states len=%d err=%v", len(states), err)
	}
	if states[0].SourceID != "cisa_kev" || states[0].Status != "pending" || !states[0].Enabled {
		t.Fatalf("state[0]=%+v", states[0])
	}
	_, err = st.UpsertItems("phishstats", []intel.Item{{
		ExternalID: "s1", Type: intel.TypePhishing, Title: "Phishing reciente", PublishedAt: t0.Add(-time.Hour),
		Severity: intel.SeverityHigh, BaseScore: 65, Priority: 65,
	}}, t0)
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}
	lastSuccess := t0
	next := t0.Add(90 * time.Minute)
	stt := intel.SourceState{
		SourceID: "phishstats", Status: "ok", LastAttemptAt: &lastSuccess, LastSuccessAt: &lastSuccess,
		NextPollAt: &next, ItemsLastRun: 1, DurationMS: 123, Cursor: "abc", ETag: `"v1"`,
	}
	if err := st.SaveSourceState(stt, t0); err != nil {
		t.Fatalf("save state: %v", err)
	}
	got, found, err := st.GetSourceState("phishstats", t0)
	if err != nil || !found {
		t.Fatalf("get state found=%v err=%v", found, err)
	}
	if got.Status != "ok" || got.ItemsLastRun != 1 || got.Cursor != "abc" || got.ETag != `"v1"` || got.TotalItems != 1 || got.Items24h != 1 {
		t.Fatalf("state=%+v", got)
	}
	if got.NextPollAt == nil || !got.NextPollAt.Equal(next) {
		t.Fatalf("next poll=%v", got.NextPollAt)
	}
	stats, err := st.Stats(t0)
	if err != nil {
		t.Fatalf("stats: %v", err)
	}
	if stats.ItemsTotal != 1 || stats.Items24h != 1 || stats.BySeverity["high"] != 1 || stats.ByType[intel.TypePhishing] != 1 || stats.BySource["phishstats"] != 1 {
		t.Fatalf("stats=%+v", stats)
	}
	if stats.SourcesTotal != 4 || stats.SourcesOK != 1 || stats.SourcesPending != 3 {
		t.Fatalf("source stats=%+v", stats)
	}
	if stats.LastItemAt == nil || !stats.LastItemAt.Equal(t0) {
		t.Fatalf("last item=%v", stats.LastItemAt)
	}
}

func TestGeoSummary(t *testing.T) {
	st := newTestStore(t)
	if err := st.UpsertSources([]intel.SourceMeta{{
		ID: "ransomware_live", Name: "Ransomware.live", Category: "ransomware",
		FeedKind: "stream", SortOrder: 5, Enabled: true, Interval: 30 * time.Minute,
	}}, t0); err != nil {
		t.Fatalf("registrar ransomware_live: %v", err)
	}
	seed := func(source, ext, title string, at time.Time, details map[string]any) {
		t.Helper()
		it := intel.Item{
			SourceID:    source,
			ExternalID:  ext,
			Type:        intel.TypeVulnerability,
			Title:       title,
			PublishedAt: at,
			Severity:    intel.SeverityMedium,
			BaseScore:   40,
			Priority:    40,
			Details:     details,
		}
		if _, err := st.UpsertItems(source, []intel.Item{it}, t0); err != nil {
			t.Fatalf("upsert %s/%s: %v", source, ext, err)
		}
	}
	recentUS := t0.Add(-1 * time.Hour)
	oldUS := t0.Add(-48 * time.Hour)
	recentBR := t0.Add(-2 * time.Hour)
	oldBR := t0.Add(-72 * time.Hour)

	seed("ransomware_live", "rl-1", "Víctima US reciente", recentUS, map[string]any{"country": " us "})
	seed("ransomware_live", "rl-2", "Víctima US antigua", oldUS, map[string]any{"country": "US"})
	seed("ransomware_live", "rl-3", "Víctima sin país", recentUS, map[string]any{"country": ""})
	seed("phishstats", "ph-1", "Phishing BR reciente", recentBR, map[string]any{"countrycode": "br", "countryname": "Brazil"})
	seed("phishstats", "ph-2", "Phishing BR antiguo", oldBR, map[string]any{"countrycode": "BR"})
	seed("phishstats", "ph-3", "Phishing país inválido", recentBR, map[string]any{"countrycode": "BRA"})
	// Otras fuentes no aportan país al mapa aunque tengan detalles.
	seed("nvd", "nvd-1", "CVE sin país", recentUS, map[string]any{"country": "US"})

	geo, err := st.GeoSummary(t0)
	if err != nil {
		t.Fatalf("geo summary: %v", err)
	}
	if !geo.GeneratedAt.Equal(t0) {
		t.Fatalf("GeneratedAt=%v", geo.GeneratedAt)
	}
	if geo.RecordsTotal != 6 || geo.RecordsWithCountry != 4 || geo.RecordsWithoutCountry != 2 {
		t.Fatalf("records=%d with=%d without=%d", geo.RecordsTotal, geo.RecordsWithCountry, geo.RecordsWithoutCountry)
	}
	if geo.Ransomware != 2 || geo.Phishing != 2 {
		t.Fatalf("ransomware=%d phishing=%d", geo.Ransomware, geo.Phishing)
	}
	if len(geo.Countries) != 2 {
		t.Fatalf("countries=%+v", geo.Countries)
	}
	us, br := geo.Countries[0], geo.Countries[1]
	if us.Code != "US" || us.Name != "Estados Unidos" || us.Ransomware != 2 || us.Phishing != 0 || us.Total != 2 || us.Items24h != 1 {
		t.Fatalf("US=%+v", us)
	}
	if us.LastAt == nil || !us.LastAt.Equal(recentUS) {
		t.Fatalf("US.LastAt=%v, se esperaba %v", us.LastAt, recentUS)
	}
	if br.Code != "BR" || br.Name != "Brasil" || br.Ransomware != 0 || br.Phishing != 2 || br.Total != 2 || br.Items24h != 1 {
		t.Fatalf("BR=%+v", br)
	}
	if br.LastAt == nil || !br.LastAt.Equal(recentBR) {
		t.Fatalf("BR.LastAt=%v, se esperaba %v", br.LastAt, recentBR)
	}

	// Sin registros: lista vacía (nunca nil) y contadores a cero.
	empty := newTestStore(t)
	geoEmpty, err := empty.GeoSummary(t0)
	if err != nil {
		t.Fatalf("geo vacío: %v", err)
	}
	if geoEmpty.Countries == nil || len(geoEmpty.Countries) != 0 || geoEmpty.RecordsTotal != 0 {
		t.Fatalf("geo vacío=%+v", geoEmpty)
	}
}
