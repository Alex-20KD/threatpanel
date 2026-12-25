package connectors

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/intel"
)

var testNow = time.Date(2026, 12, 25, 19, 0, 0, 0, time.UTC)

func newTestClient(t *testing.T, handler http.HandlerFunc) (*Client, *httptest.Server) {
	t.Helper()
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	return &Client{HTTP: ts.Client(), UserAgent: "ThreatPanelTest/1.0"}, ts
}

func TestKEVConnector(t *testing.T) {
	fixture := `{
	  "title": "CISA Catalog of Known Exploited Vulnerabilities",
	  "catalogVersion": "2026.12.23",
	  "dateReleased": "2026-12-23T17:48:01.4745Z",
	  "count": 2,
	  "vulnerabilities": [
	    {"cveID":"CVE-2026-156442","vendorProject":"Quantum","product":"CatDV","vulnerabilityName":"SQL Command Vulnerability","dateAdded":"2026-12-23","shortDescription":"Improper neutralization allows SQL injection.","requiredAction":"Apply mitigations.","dueDate":"2026-12-26","knownRansomwareCampaignUse":"Known","notes":"https://example.com/notes","cwes":["CWE-89"]},
	    {"cveID":"CVE-2025-0001","vendorProject":"Acme","product":"Widget","vulnerabilityName":"Old bug","dateAdded":"2025-01-02","shortDescription":"Old exploited bug.","requiredAction":"Patch.","dueDate":"2025-01-20","knownRansomwareCampaignUse":"Unknown","notes":"","cwes":[]}
	  ]
	}`
	var gotIfNoneMatch string
	client, ts := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "ThreatPanelTest/1.0" {
			t.Errorf("unexpected user agent %q", r.Header.Get("User-Agent"))
		}
		gotIfNoneMatch = r.Header.Get("If-None-Match")
		if gotIfNoneMatch == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("Last-Modified", "Wed, 23 Dec 2026 17:48:04 GMT")
		fmt.Fprint(w, fixture)
	})
	conn := NewKEV(client)
	conn.url = ts.URL

	res, err := conn.Fetch(context.Background(), Request{Now: testNow, InitialWindowDays: 30})
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if res.NotModified || res.Cursor != "2026.12.23" || res.KEVVersion != "2026.12.23" {
		t.Fatalf("result metadata=%+v", res)
	}
	if res.ETag != `"v1"` || res.LastModified == "" {
		t.Fatalf("validators not captured: %q %q", res.ETag, res.LastModified)
	}
	if len(res.KEV) != 2 || len(res.Items) != 2 {
		t.Fatalf("kev=%d items=%d", len(res.KEV), len(res.Items))
	}
	if !res.KEV[0].Ransomware || res.KEV[1].Ransomware {
		t.Fatalf("ransomware flags=%+v", res.KEV)
	}
	it := res.Items[0]
	if it.ExternalID != "CVE-2026-156442" || it.Type != intel.TypeExploitedVulnerability {
		t.Fatalf("item=%+v", it)
	}
	if it.BaseScore != 62 || it.Severity != intel.SeverityCritical || !it.IsKEV || !it.KEVRansomware {
		t.Fatalf("ransomware scoring=%+v", it)
	}
	if res.Items[1].Severity != intel.SeverityHigh || res.Items[1].BaseScore != 62 {
		t.Fatalf("non-ransomware scoring=%+v", res.Items[1])
	}
	if it.Title != "CVE-2026-156442 — Quantum CatDV" || it.Summary != "Improper neutralization allows SQL injection." {
		t.Fatalf("title/summary=%q / %q", it.Title, it.Summary)
	}
	if it.PublishedAt.Format("2006-01-02") != "2026-12-23" {
		t.Fatalf("published=%v", it.PublishedAt)
	}
	if it.Details["due_date"] != "2026-12-26" || it.Details["catalog_version"] != "2026.12.23" {
		t.Fatalf("details=%v", it.Details)
	}
	intel.FinalizeItem(&it, testNow)
	if it.Fingerprint != "cve:CVE-2026-156442" || it.URL != "https://nvd.nist.gov/vuln/detail/CVE-2026-156442" {
		t.Fatalf("finalized url/fp=%q / %q", it.URL, it.Fingerprint)
	}

	res, err = conn.Fetch(context.Background(), Request{Now: testNow, Cursor: res.Cursor, ETag: res.ETag, LastModified: res.LastModified})
	if err != nil {
		t.Fatalf("fetch 304: %v", err)
	}
	if !res.NotModified || gotIfNoneMatch != `"v1"` {
		t.Fatalf("expected 304, got %+v (header=%q)", res, gotIfNoneMatch)
	}

	// An empty catalog must be rejected instead of wiping the stored one.
	client2, ts2 := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"catalogVersion":"x","vulnerabilities":[]}`)
	})
	conn2 := NewKEV(client2)
	conn2.url = ts2.URL
	if _, err := conn2.Fetch(context.Background(), Request{Now: testNow}); err == nil {
		t.Fatal("expected error for empty KEV catalog")
	}
}

func TestNVDConnector(t *testing.T) {
	page1 := `{
	  "resultsPerPage": 2, "startIndex": 0, "totalResults": 3,
	  "vulnerabilities": [
	    {"cve": {
	      "id": "CVE-2026-1001", "sourceIdentifier": "nvd@nist.gov",
	      "published": "2026-12-20T10:00:00.000", "lastModified": "2026-12-25T09:00:00.000", "vulnStatus": "Analyzed",
	      "descriptions": [{"lang": "es", "value": "Desbordamiento"}, {"lang": "en", "value": "Buffer overflow in Foo Server allows remote code execution."}],
	      "metrics": {"cvssMetricV31": [
	        {"source": "cna@example.com", "type": "Secondary", "cvssData": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:H", "baseScore": 5.9, "baseSeverity": "MEDIUM"}},
	        {"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseScore": 9.8, "baseSeverity": "CRITICAL"}}
	      ]},
	      "weaknesses": [{"source": "nvd@nist.gov", "type": "Primary", "description": [{"lang": "en", "value": "CWE-120"}]}],
	      "configurations": [{"nodes": [{"operator": "OR", "negate": false, "cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:a:foo:server:*:*:*:*:*:*:*:*"}]}]}],
	      "references": [{"url": "https://example.com/advisory", "source": "x", "tags": ["Vendor Advisory"]}]
	    }},
	    {"cve": {
	      "id": "CVE-2026-1002", "sourceIdentifier": "cve@mitre.org",
	      "published": "2026-12-21T10:00:00.000", "lastModified": "2026-12-25T08:00:00.000", "vulnStatus": "Modified",
	      "descriptions": [{"lang": "en", "value": "Legacy issue in Bar."}],
	      "metrics": {"cvssMetricV2": [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"version": "2.0", "vectorString": "AV:N/AC:L", "baseScore": 7.5}, "baseSeverity": "HIGH"}]},
	      "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": false, "criteria": "cpe:2.3:o:bar:os:*:*:*:*:*:*:*:*"}]}]}]
	    }}
	  ]
	}`
	page2 := `{
	  "resultsPerPage": 2, "startIndex": 2, "totalResults": 3,
	  "vulnerabilities": [
	    {"cve": {
	      "id": "CVE-2026-1003", "sourceIdentifier": "cve@mitre.org",
	      "published": "2026-12-22T10:00:00.000", "lastModified": "2026-12-24T10:00:00.000", "vulnStatus": "Received",
	      "descriptions": [], "metrics": {}, "configurations": []
	    }}
	  ]
	}`
	var queries []string
	var starts, ends, indexes []string
	var apiKeys []string
	client, ts := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		queries = append(queries, q.Get("lastModStartDate")+"|"+q.Get("lastModEndDate")+"|"+q.Get("startIndex"))
		starts = append(starts, q.Get("lastModStartDate"))
		ends = append(ends, q.Get("lastModEndDate"))
		indexes = append(indexes, q.Get("startIndex"))
		apiKeys = append(apiKeys, r.Header.Get("apiKey"))
		if q.Get("resultsPerPage") != "2" {
			t.Errorf("unexpected resultsPerPage %q", q.Get("resultsPerPage"))
		}
		switch q.Get("startIndex") {
		case "0":
			fmt.Fprint(w, page1)
		case "2":
			fmt.Fprint(w, page2)
		default:
			t.Errorf("unexpected startIndex %q", q.Get("startIndex"))
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	conn := NewNVD(client, "nvd-key", 30)
	conn.url = ts.URL
	conn.pageSize = 2
	conn.delayWithKey = time.Millisecond
	conn.delayWithoutKey = time.Millisecond

	res, err := conn.Fetch(context.Background(), Request{Now: testNow})
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if len(res.Items) != 3 {
		t.Fatalf("items=%d", len(res.Items))
	}
	if len(queries) != 2 || len(apiKeys) != 2 || apiKeys[0] != "nvd-key" {
		t.Fatalf("queries=%v apiKeys=%v", queries, apiKeys)
	}
	if !strings.HasSuffix(res.Cursor, "+00:00") || res.Cursor != formatNVDTime(testNow) {
		t.Fatalf("cursor=%q", res.Cursor)
	}
	first, ok := parseCursorTime(starts[0])
	if !ok {
		t.Fatalf("bad start date in query %q", starts[0])
	}
	wantStart := testNow.Add(-30 * 24 * time.Hour)
	if !first.Equal(wantStart) {
		t.Fatalf("initial start=%v want %v", first, wantStart)
	}
	if len(ends) != 2 || ends[0] != formatNVDTime(testNow) || ends[1] != formatNVDTime(testNow) {
		t.Fatalf("pages should share window end: %v", ends)
	}
	if starts[1] != starts[0] || indexes[1] != "2" {
		t.Fatalf("unexpected page 2 query start=%q index=%q", starts[1], indexes[1])
	}

	it := res.Items[0]
	if it.ExternalID != "CVE-2026-1001" || it.BaseScore != 59 || it.Severity != intel.SeverityCritical {
		t.Fatalf("item 1=%+v", it)
	}
	if it.PublishedAt.Format("2006-01-02T15:04:05") != "2026-12-25T09:00:00" {
		t.Fatalf("published=%v", it.PublishedAt)
	}
	if !strings.HasPrefix(it.Title, "CVE-2026-1001 — Buffer overflow") {
		t.Fatalf("title=%q", it.Title)
	}
	cvss := it.Details["cvss"].(map[string]any)
	if cvss["source"] != "nvd@nist.gov" || cvss["score"] != 9.8 || cvss["version"] != "3.1" {
		t.Fatalf("cvss selected=%v", cvss)
	}
	if prods := it.Details["affected_products"].([]string); len(prods) != 1 {
		t.Fatalf("products=%v", prods)
	}
	if cwes := it.Details["cwes"].([]string); len(cwes) != 1 || cwes[0] != "CWE-120" {
		t.Fatalf("cwes=%v", cwes)
	}
	if refs := it.Details["references"].([]string); len(refs) != 1 || refs[0] != "https://example.com/advisory" {
		t.Fatalf("refs=%v", refs)
	}
	// Second CVE uses CVSS v2 with wrapper-level severity.
	if res.Items[1].BaseScore != 45 || res.Items[1].Severity != intel.SeverityHigh {
		t.Fatalf("item 2=%+v", res.Items[1])
	}
	// Vulnerable=false CPE entries are excluded.
	if _, has := res.Items[1].Details["affected_products"]; has {
		t.Fatalf("non-vulnerable CPE should be excluded: %v", res.Items[1].Details)
	}
	// Third CVE has no metrics/description.
	if res.Items[2].BaseScore != 20 || res.Items[2].Severity != intel.SeverityLow || res.Items[2].Title != "CVE-2026-1003" {
		t.Fatalf("item 3=%+v", res.Items[2])
	}

	// Incremental fetch with cursor: window starts 2 minutes before cursor.
	starts = nil
	_, err = conn.Fetch(context.Background(), Request{Now: testNow.Add(5 * time.Minute), Cursor: res.Cursor})
	if err != nil {
		t.Fatalf("incremental fetch: %v", err)
	}
	incStart, _ := parseCursorTime(starts[0])
	if !incStart.Equal(testNow.Add(-2 * time.Minute)) {
		t.Fatalf("incremental start=%v want %v", incStart, testNow.Add(-2*time.Minute))
	}
}

func TestNVDWithoutKeyAndErrors(t *testing.T) {
	var sawKey atomic.Bool
	client, ts := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("apiKey") != "" {
			sawKey.Store(true)
		}
		if r.URL.Query().Get("startIndex") == "0" {
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprint(w, `{"message":"rate limited"}`)
			return
		}
	})
	conn := NewNVD(client, "", 30)
	conn.url = ts.URL
	conn.delayWithoutKey = time.Millisecond
	_, err := conn.Fetch(context.Background(), Request{Now: testNow})
	var httpErr *HTTPError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusTooManyRequests || httpErr.RetryAfter != 7*time.Second {
		t.Fatalf("expected 429 with Retry-After, got %v", err)
	}
	if sawKey.Load() {
		t.Fatal("no apiKey header expected without key")
	}
}

func TestAttackConnector(t *testing.T) {
	discovery := `{"title":"MITRE ATT&CK TAXII 2.1","default":"/api/v21","api_roots":["/api/v21/attack-19.1","/api/v21/attack-20.2","/api/v21/attack-21.0-beta","/api/v21/attack-20.2-beta"]}`
	collections := `{"collections":[{"id":"x-mitre-collection--ics","title":"ICS ATT&CK"},{"id":"x-mitre-collection--ent","title":"Enterprise ATT&CK"}]}`
	objects := `{"objects":[
	  {"id":"x-mitre-tactic--1","type":"x-mitre-tactic","name":"Initial Access","description":"Entrar","x_mitre_shortname":"initial-access","external_references":[{"source_name":"mitre-attack","external_id":"TA0001","url":"https://attack.mitre.org/tactics/TA0001"}]},
	  {"id":"x-mitre-tactic--2","type":"x-mitre-tactic","name":"Execution","description":"Ejecutar","x_mitre_shortname":"execution","external_references":[{"source_name":"mitre-attack","external_id":"TA0002","url":"https://attack.mitre.org/tactics/TA0002"}]},
	  {"id":"attack-pattern--1","type":"attack-pattern","name":"Phishing","description":"Spearphishing.","modified":"2026-10-01T00:00:00Z","kill_chain_phases":[{"phase_name":"initial-access"}],"external_references":[{"source_name":"mitre-attack","external_id":"T1566","url":"https://attack.mitre.org/techniques/T1566/"}],"x_mitre_platforms":["Windows","Linux"],"x_mitre_is_subtechnique":false,"x_mitre_deprecated":false},
	  {"id":"attack-pattern--2","type":"attack-pattern","name":"Spearphishing Attachment","description":"Adjunto.","modified":"2026-10-02T00:00:00Z","kill_chain_phases":[{"phase_name":"initial-access"}],"external_references":[{"source_name":"mitre-attack","external_id":"T1566.001"}],"x_mitre_platforms":["Windows"],"x_mitre_is_subtechnique":true,"x_mitre_deprecated":false},
	  {"id":"attack-pattern--3","type":"attack-pattern","name":"Revoked Technique","revoked":true,"kill_chain_phases":[{"phase_name":"execution"}],"external_references":[{"source_name":"mitre-attack","external_id":"T9999"}]},
	  {"id":"attack-pattern--4","type":"attack-pattern","name":"Old Technique","description":"Legacy","x_mitre_deprecated":true,"kill_chain_phases":[{"phase_name":"execution"}],"external_references":[{"source_name":"mitre-attack","external_id":"T1000","url":"https://attack.mitre.org/techniques/T1000/"}]}
	]}`
	var objectHits atomic.Int32
	var sawMatch, sawAccept string
	client, ts := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/taxii2/":
			fmt.Fprint(w, discovery)
		case "/api/v21/collections/":
			fmt.Fprint(w, collections)
		case "/api/v21/collections/x-mitre-collection--ent/objects/":
			objectHits.Add(1)
			sawMatch = r.URL.Query().Get("match[type]")
			sawAccept = r.Header.Get("Accept")
			fmt.Fprint(w, objects)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
	conn := NewAttack(client)
	conn.discoveryURL = ts.URL + "/taxii2/"

	res, err := conn.Fetch(context.Background(), Request{Now: testNow})
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if res.NotModified || res.Cursor != "attack-20.2" {
		t.Fatalf("metadata=%+v", res)
	}
	if res.Cursor != "attack-20.2" || sawMatch != "attack-pattern,x-mitre-tactic" || sawAccept != attackAcceptHeader {
		t.Fatalf("cursor=%q match=%q accept=%q", res.Cursor, sawMatch, sawAccept)
	}
	if len(res.Tactics) != 2 || res.Tactics[0].ShortName != "initial-access" || res.Tactics[0].SortOrder > res.Tactics[1].SortOrder {
		t.Fatalf("tactics=%+v", res.Tactics)
	}
	if len(res.Techniques) != 3 {
		t.Fatalf("techniques=%+v", res.Techniques)
	}
	byID := map[string]intel.Technique{}
	for _, tech := range res.Techniques {
		byID[tech.ExternalID] = tech
	}
	if _, has := byID["T9999"]; has {
		t.Fatal("revoked technique should be skipped")
	}
	sub := byID["T1566.001"]
	if !sub.IsSubtechnique || len(sub.Tactics) != 1 || sub.Tactics[0] != "initial-access" {
		t.Fatalf("subtechnique=%+v", sub)
	}
	if sub.URL != "https://attack.mitre.org/techniques/T1566/001/" {
		t.Fatalf("derived url=%q", sub.URL)
	}
	if old := byID["T1000"]; !old.Deprecated {
		t.Fatalf("deprecated flag lost: %+v", old)
	}

	// Same release cursor: no objects download.
	res, err = conn.Fetch(context.Background(), Request{Now: testNow.Add(time.Hour), Cursor: "attack-20.2"})
	if err != nil {
		t.Fatalf("fetch cached: %v", err)
	}
	if !res.NotModified || objectHits.Load() != 1 {
		t.Fatalf("expected not modified, res=%+v hits=%d", res, objectHits.Load())
	}
	// Force refresh downloads again.
	res, err = conn.Fetch(context.Background(), Request{Now: testNow.Add(2 * time.Hour), Cursor: "attack-20.2", Force: true})
	if err != nil || res.NotModified || objectHits.Load() != 2 {
		t.Fatalf("force refresh res=%+v hits=%d err=%v", res, objectHits.Load(), err)
	}
}

func TestLatestAttackRelease(t *testing.T) {
	cases := []struct {
		roots []string
		want  string
	}{
		{[]string{"/api/v21", "/api/v21/attack-11.0-beta", "/api/v21/attack-11.2-beta", "/api/v21/attack-10.1"}, "attack-10.1"},
		{[]string{"/api/v21/attack-19.1", "/api/v21/attack-20.2", "/api/v21/attack-20.10"}, "attack-20.10"},
		{[]string{"/api/v21"}, ""},
		{nil, ""},
	}
	for _, tc := range cases {
		if got := latestRelease(tc.roots); got != tc.want {
			t.Errorf("latestRelease(%v)=%q want %q", tc.roots, got, tc.want)
		}
	}
}

func buildEPSSFixture(t *testing.T, count int, gzipped bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	var sink io.Writer = &buf
	var gz *gzip.Writer
	if gzipped {
		gz = gzip.NewWriter(&buf)
		sink = gz
	}
	fmt.Fprintln(sink, "#model_version:v2026.06.15,score_date:2026-12-25T12:00:20Z")
	fmt.Fprintln(sink, "cve,epss,percentile")
	for i := 1; i <= count; i++ {
		fmt.Fprintf(sink, "CVE-2026-%05d,0.10000,0.90000\n", i)
	}
	fmt.Fprintln(sink, "CVE-2026-9999,0.95000,0.99000")
	if gz != nil {
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func TestEPSSConnector(t *testing.T) {
	for _, gzipped := range []bool{true, false} {
		name := "plain"
		if gzipped {
			name = "gzip"
		}
		t.Run(name, func(t *testing.T) {
			payload := buildEPSSFixture(t, 1100, gzipped)
			client, ts := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				w.Write(payload)
			})
			conn := NewEPSS(client)
			conn.url = ts.URL
			res, err := conn.Fetch(context.Background(), Request{Now: testNow})
			if err != nil {
				t.Fatalf("fetch: %v", err)
			}
			if len(res.EPSS) != 1101 {
				t.Fatalf("records=%d", len(res.EPSS))
			}
			if res.EPSSScoredAt != "2026-12-25T12:00:20Z" || res.Cursor != res.EPSSScoredAt {
				t.Fatalf("scored at=%q cursor=%q", res.EPSSScoredAt, res.Cursor)
			}
			last := res.EPSS[len(res.EPSS)-1]
			if last.CVEID != "CVE-2026-9999" || last.Score != 0.95 || last.Percentile != 0.99 || last.ScoredAt != res.EPSSScoredAt {
				t.Fatalf("last record=%+v", last)
			}
		})
	}

	// A truncated snapshot must be rejected.
	client, ts := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write(buildEPSSFixture(t, 10, true))
	})
	conn := NewEPSS(client)
	conn.url = ts.URL
	if _, err := conn.Fetch(context.Background(), Request{Now: testNow}); err == nil {
		t.Fatal("expected error for suspiciously small EPSS snapshot")
	}
}
