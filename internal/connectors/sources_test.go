package connectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/intel"
)

// ---------------------------------------------------------------------------
// OTX

func TestOTXConnector(t *testing.T) {
	pages := map[string]string{
		"1": `{"count":3,"next":"https://otx.alienvault.com/api/v1/pulses/subscribed?page=2","results":[
		  {"id":"pulse-1","name":"Campaña ransomware","description":"","author_name":"analyst","created":"2026-12-20T10:00:00","modified":"2026-12-25T11:00:00","tlp":"white","tags":["ransomware","banking"],"adversary":"APT-Test","malware_families":["TestLocker"],"references":["https://example.com/report","javascript:alert(1)"],"attack_ids":[{"id":"T1566","name":"Phishing"}],
		   "indicators":[
		    {"type":"domain","indicator":"Evil.Example","title":"","created":""},
		    {"type":"IPv4","indicator":"203.0.113.10","title":"","created":""},
		    {"type":"CVE","indicator":"CVE-2026-12345","title":"","created":""},
		    {"type":"FileHash-SHA256","indicator":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","title":"","created":""},
		    {"type":"URI","indicator":"https://evil.example/x","title":"","created":""}
		   ]},
		  {"id":"pulse-2","name":"","description":"","created":"2026-12-24T09:00:00","tags":[],"indicators":[{"type":"domain","indicator":"two.example"}]}
		]}`,
		"2": `{"count":3,"next":"","results":[
		  {"id":"pulse-2","name":"duplicado","modified":"2026-12-25T11:00:00","indicators":[]},
		  {"id":"pulse-3","name":"Tercero","modified":"2026-12-25T10:00:00","indicators":[]}
		]}`,
	}
	var gotKey, gotPage string
	var calls atomic.Int32
	client, ts := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		gotKey = r.Header.Get("X-OTX-API-KEY")
		gotPage = r.URL.Query().Get("page")
		if r.URL.Query().Get("limit") != "2" {
			t.Errorf("unexpected limit %q", r.URL.Query().Get("limit"))
		}
		fmt.Fprint(w, pages[r.URL.Query().Get("page")])
	})
	conn := NewOTX(client, "otx-key")
	conn.url = ts.URL
	conn.pageSize = 2
	if !conn.HasCredentials() {
		t.Fatal("expected credentials")
	}
	res, err := conn.Fetch(context.Background(), Request{Now: testNow})
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if gotKey != "otx-key" || calls.Load() != 2 || gotPage != "2" {
		t.Fatalf("key=%q calls=%d page=%q", gotKey, calls.Load(), gotPage)
	}
	if len(res.Items) != 3 {
		t.Fatalf("expected 3 unique pulses, got %d: %+v", len(res.Items), res.Items)
	}
	first := res.Items[0]
	if first.ExternalID != "pulse-1" || first.Type != intel.TypeCampaign {
		t.Fatalf("first=%+v", first)
	}
	// 45 base + 8 adversary + 10 ransomware = 63 (medium, below 65).
	if first.BaseScore != 63 || first.Severity != intel.SeverityMedium {
		t.Fatalf("score=%d severity=%q", first.BaseScore, first.Severity)
	}
	if len(first.CVEs) != 1 || first.CVEs[0] != "CVE-2026-12345" {
		t.Fatalf("cves=%v", first.CVEs)
	}
	if len(first.IOCs) != 3 {
		t.Fatalf("expected 3 known IOC kinds, got %+v", first.IOCs)
	}
	byKind := map[string]string{}
	for _, ioc := range first.IOCs {
		byKind[ioc.Kind] = ioc.Value
	}
	if byKind["domain"] != "Evil.Example" || byKind["ip"] != "203.0.113.10" || byKind["sha256"] == "" {
		t.Fatalf("iocs=%+v", first.IOCs)
	}
	refs, _ := first.Details["references"].([]string)
	if len(refs) != 1 || refs[0] != "https://example.com/report" {
		t.Fatalf("references=%v", first.Details["references"])
	}
	if first.URL != "https://otx.alienvault.com/pulse/pulse-1" {
		t.Fatalf("url=%q", first.URL)
	}
	second := res.Items[1]
	if second.Title != "Pulso OTX pulse-2" || second.BaseScore != 45 {
		t.Fatalf("second=%+v", second)
	}
	// Page 2 duplicate must not replace the first version.
	if res.Items[2].ExternalID != "pulse-3" {
		t.Fatalf("third=%+v", res.Items[2])
	}
}

func TestOTXAttackIDsMixedFormats(t *testing.T) {
	fixture := `{"count":1,"next":"","results":[
	  {"id":"pulse-mixed","name":"Pulso mixto","modified":"2026-12-25T11:00:00",
	   "attack_ids":["T1566",{"id":"T1059","name":"Command and Scripting Interpreter"},"T1566",null,""],
	   "indicators":[]}
	]}`
	client, ts := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, fixture)
	})
	conn := NewOTX(client, "otx-key")
	conn.url = ts.URL
	res, err := conn.Fetch(context.Background(), Request{Now: testNow})
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if len(res.Items) != 1 {
		t.Fatalf("expected 1 pulse, got %d", len(res.Items))
	}
	attacks, _ := res.Items[0].Details["attack_ids"].([]string)
	if len(attacks) != 2 || attacks[0] != "T1566" || attacks[1] != "T1059" {
		t.Fatalf("attack_ids=%v", res.Items[0].Details["attack_ids"])
	}
}

func TestOTXMissingCredentials(t *testing.T) {
	conn := NewOTX(&Client{HTTP: http.DefaultClient}, "")
	if conn.HasCredentials() {
		t.Fatal("no credentials expected")
	}
	_, err := conn.Fetch(context.Background(), Request{Now: testNow})
	var he *HTTPError
	if !errors.As(err, &he) || !he.IsAuthError() {
		t.Fatalf("expected auth error, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// ThreatFox

func TestThreatFoxConnector(t *testing.T) {
	fixture := `{"query_status":"ok","data":[
	  {"id":"9001","ioc":"198.51.100.7:443","threat_type":"botnet_cc","threat_type_desc":"botnet C2","ioc_type":"ip:port","ioc_type_desc":"ip:port","malware":"win.test","malware_printable":"TestLoader","malware_alias":null,"malware_malpedia":"https://malpedia.caad.fkie.fraunhofer.de/details/win.test","confidence_level":75,"first_seen":"2026-12-25 10:15:00 UTC","last_seen":"2026-12-25 12:00:00 UTC","reporter":"reporter1","reference":"","tags":["c2","test"]},
	  {"id":"9002","ioc":"https://bad.example/payload.exe","threat_type":"payload_delivery","threat_type_desc":"payload delivery","ioc_type":"url","ioc_type_desc":"url","malware":"","malware_printable":"","confidence_level":50,"first_seen":"2026-12-25 09:00:00 UTC","last_seen":null,"reporter":"","reference":"https://example.com/analysis","tags":[]},
	  {"id":"9003","ioc":"","threat_type":"payload_delivery","ioc_type":"url"}
	]}`
	var gotKey, gotQuery, gotDays, gotMethod string
	client, ts := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotKey = r.Header.Get("Auth-Key")
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		gotQuery, _ = req["query"].(string)
		gotDays = fmt.Sprint(req["days"])
		fmt.Fprint(w, fixture)
	})
	conn := NewThreatFox(client, "abuse-key")
	conn.url = ts.URL
	res, err := conn.Fetch(context.Background(), Request{Now: testNow})
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if gotMethod != http.MethodPost || gotKey != "abuse-key" || gotQuery != "get_iocs" || gotDays != "1" {
		t.Fatalf("method=%q key=%q query=%q days=%q", gotMethod, gotKey, gotQuery, gotDays)
	}
	if len(res.Items) != 2 {
		t.Fatalf("items=%d: %+v", len(res.Items), res.Items)
	}
	c2 := res.Items[0]
	// 35 + 0.4*75 (30) + 8 = 73, high.
	if c2.Type != intel.TypeC2 || c2.BaseScore != 73 || c2.Severity != intel.SeverityHigh || c2.Confidence != 75 {
		t.Fatalf("c2=%+v", c2)
	}
	if c2.URL != "https://threatfox.abuse.ch/ioc/9001/" || !strings.Contains(c2.Title, "botnet_cc") {
		t.Fatalf("c2 url/title=%q / %q", c2.URL, c2.Title)
	}
	if len(c2.IOCs) != 1 || c2.IOCs[0].Kind != "ip:port" || c2.IOCs[0].Value != "198.51.100.7:443" {
		t.Fatalf("c2 iocs=%+v", c2.IOCs)
	}
	payload := res.Items[1]
	// 35 + 0.4*50 (20) = 55, medium.
	if payload.Type != intel.TypeMalware || payload.BaseScore != 55 || payload.Severity != intel.SeverityMedium {
		t.Fatalf("payload=%+v", payload)
	}
	if payload.URL != "https://example.com/analysis" {
		t.Fatalf("payload url=%q", payload.URL)
	}
	if payload.IOCs[0].Kind != "url" {
		t.Fatalf("payload iocs=%+v", payload.IOCs)
	}
	if payload.PublishedAt.Format("2006-01-02 15:04:05") != "2026-12-25 09:00:00" {
		t.Fatalf("published=%v", payload.PublishedAt)
	}
}

func TestThreatFoxNoResultsAndAuthStatus(t *testing.T) {
	var status atomic.Value
	client, ts := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"query_status":%q,"data":null}`, status.Load().(string))
	})
	conn := NewThreatFox(client, "k")
	conn.url = ts.URL
	status.Store("no_results")
	res, err := conn.Fetch(context.Background(), Request{Now: testNow})
	if err != nil || len(res.Items) != 0 {
		t.Fatalf("no_results: items=%v err=%v", res.Items, err)
	}
	status.Store("unauthorized")
	_, err = conn.Fetch(context.Background(), Request{Now: testNow})
	var he *HTTPError
	if !errors.As(err, &he) || !he.IsAuthError() {
		t.Fatalf("expected auth error from query_status, got %v", err)
	}
	status.Store("something_else")
	if _, err := conn.Fetch(context.Background(), Request{Now: testNow}); err == nil {
		t.Fatal("expected error for unknown query_status")
	}
}

// ---------------------------------------------------------------------------
// URLhaus

func TestURLhausConnector(t *testing.T) {
	fixture := `{"query_status":"ok","urls":[
	  {"id":"555","urlhaus_reference":"https://urlhaus.abuse.ch/url/555/","url":"https://malware.example/a.exe","url_status":"online","host":"malware.example","date_added":"2026-12-25 12:30:00 UTC","threat":"malware_download","blacklists":{"spamhaus":"listed"},"reporter":"abuse_reporter","larted":true,"tags":["exe","test"]},
	  {"id":"556","urlhaus_reference":"https://urlhaus.abuse.ch/url/556/","url":"http://203.0.113.20/shell.sh","url_status":"offline","host":"","date_added":"2026-12-25 08:00:00 UTC","threat":"","blacklists":{},"reporter":"","larted":false,"tags":[]}
	]}`
	var gotKey string
	client, ts := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("Auth-Key")
		fmt.Fprint(w, fixture)
	})
	conn := NewURLhaus(client, "abuse-key")
	conn.url = ts.URL
	res, err := conn.Fetch(context.Background(), Request{Now: testNow})
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if gotKey != "abuse-key" || len(res.Items) != 2 {
		t.Fatalf("key=%q items=%d", gotKey, len(res.Items))
	}
	for i := range res.Items {
		intel.FinalizeItem(&res.Items[i], testNow)
	}
	online := res.Items[0]
	if online.Type != intel.TypeMaliciousURL || online.BaseScore != 72 || online.Severity != intel.SeverityHigh || online.Confidence != 85 {
		t.Fatalf("online=%+v", online)
	}
	if online.Title != "malware.example — malware download" || online.URL != "https://urlhaus.abuse.ch/url/555/" {
		t.Fatalf("online title/url=%q / %q", online.Title, online.URL)
	}
	if len(online.IOCs) != 2 || online.IOCs[0].Kind != "url" || online.IOCs[1].Kind != "domain" {
		t.Fatalf("online iocs=%+v", online.IOCs)
	}
	offline := res.Items[1]
	if offline.BaseScore != 45 || offline.Severity != intel.SeverityMedium || offline.Confidence != 65 {
		t.Fatalf("offline=%+v", offline)
	}
	// Host is derived from the URL when the API leaves it empty.
	if offline.Details["host"] != "203.0.113.20" || !strings.Contains(offline.Title, "malware download") {
		t.Fatalf("offline details=%v title=%q", offline.Details, offline.Title)
	}
	if len(offline.IOCs) != 2 || offline.IOCs[1].Kind != "ip" || offline.IOCs[1].Value != "203.0.113.20" {
		t.Fatalf("offline iocs=%+v", offline.IOCs)
	}
}

// ---------------------------------------------------------------------------
// MalwareBazaar

func TestMalwareBazaarConnector(t *testing.T) {
	sha := strings.Repeat("ab", 32)
	md5 := strings.Repeat("cd", 16)
	sha1 := strings.Repeat("ef", 20)
	fixture := fmt.Sprintf(`{"query_status":"ok","data":[
	  {"sha256_hash":%q,"md5_hash":%q,"sha1_hash":%q,"first_seen":"2026-12-25 11:00:00","last_seen":"2026-12-25 12:00:00","file_name":"invoice.pdf.exe","file_type":"exe","file_size":123456,"signature":"LockBit","tags":["exe","test"],"reporter":"reporter","intelligence":{"downloads":3,"uploads":1},"imphash":"imp","tlsh":"tlsh","ssdeep":"ssdeep","clamav":["Win.Ransom"]},
	  {"sha256_hash":%q,"first_seen":"2026-12-25 10:00:00","file_name":"unknown.bin","file_type":"bin","signature":"","tags":[]},
	  {"sha256_hash":"","md5_hash":"","sha1_hash":""}
	]}`, sha, md5, sha1, strings.Repeat("12", 32))
	var gotQuery, gotKey, gotMethod string
	client, ts := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotKey = r.Header.Get("Auth-Key")
		_ = r.ParseForm()
		gotQuery = r.PostForm.Get("query")
		fmt.Fprint(w, fixture)
	})
	conn := NewMalwareBazaar(client, "abuse-key")
	conn.url = ts.URL
	res, err := conn.Fetch(context.Background(), Request{Now: testNow})
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if gotMethod != http.MethodPost || gotKey != "abuse-key" || gotQuery != "recent_detections" {
		t.Fatalf("method=%q key=%q query=%q", gotMethod, gotKey, gotQuery)
	}
	if len(res.Items) != 2 {
		t.Fatalf("items=%d", len(res.Items))
	}
	ransom := res.Items[0]
	// 55 + 4 signature + 12 ransomware = 71.
	if ransom.BaseScore != 71 || ransom.Severity != intel.SeverityHigh || ransom.Type != intel.TypeMalware {
		t.Fatalf("ransom=%+v", ransom)
	}
	if ransom.Title != "LockBit — exe" || ransom.URL != "https://bazaar.abuse.ch/sample/"+sha+"/" {
		t.Fatalf("title/url=%q / %q", ransom.Title, ransom.URL)
	}
	if len(ransom.IOCs) != 3 || ransom.IOCs[0].Kind != "sha256" || ransom.IOCs[1].Kind != "md5" || ransom.IOCs[2].Kind != "sha1" {
		t.Fatalf("iocs=%+v", ransom.IOCs)
	}
	if !strings.Contains(ransom.Summary, "3 descargas") {
		t.Fatalf("summary=%q", ransom.Summary)
	}
	unknown := res.Items[1]
	if unknown.BaseScore != 55 || unknown.Severity != intel.SeverityMedium || unknown.Title != "unknown.bin — bin" {
		t.Fatalf("unknown=%+v", unknown)
	}
}

// ---------------------------------------------------------------------------
// PhishStats

func TestPhishStatsConnector(t *testing.T) {
	fixture := `[
	  {"id":11939206,"url":"https://login.banco-ejemplo.example/verify","date":"2026-12-25T16:00:23.000Z","date_update":"2026-12-25T16:00:38.000Z","score":9,"host":"login.banco-ejemplo.example","domain":"banco-ejemplo","ip":"203.0.113.44","asn":"AS64500","countrycode":"ES","countryname":"Spain","tld":"example","title":"<b>Banco Ejemplo</b> - Verifica tu cuenta","tags":"phishing, banking, creds","isp":"Hosting Test","page_lang":"es","http_code":200,"http_server":"nginx","google_safebrowsing":false,"page_text":"TEXTO ENORME DE LA PAGINA","screenshot":"https://cdn.example/shot.png","abuse_ch_malware":"none"},
	  {"id":11939207,"url":"https://wallet-crypto.example/connect","date":"2026-12-25T15:00:00.000Z","score":4,"host":"wallet-crypto.example","title":"MetaMask Wallet","page_text":"x","screenshot":"y"},
	  {"id":1,"url":""}
	]`
	var gotSort, gotSize, gotKey string
	client, ts := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotSort = r.URL.Query().Get("_sort")
		gotSize = r.URL.Query().Get("_size")
		gotKey = r.Header.Get("X-API-Key")
		fmt.Fprint(w, fixture)
	})
	conn := NewPhishStats(client, "phish-key")
	conn.url = ts.URL
	res, err := conn.Fetch(context.Background(), Request{Now: testNow})
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if gotSort != "-date" || gotSize != "100" || gotKey != "phish-key" {
		t.Fatalf("sort=%q size=%q key=%q", gotSort, gotSize, gotKey)
	}
	if len(res.Items) != 2 {
		t.Fatalf("items=%d", len(res.Items))
	}
	first := res.Items[0]
	// 9 * 8 = 72, high.
	if first.BaseScore != 72 || first.Severity != intel.SeverityHigh || first.Type != intel.TypePhishing {
		t.Fatalf("first=%+v", first)
	}
	if first.ExternalID != "11939206" || first.Title != "login.banco-ejemplo.example — Banco Ejemplo - Verifica tu cuenta" {
		t.Fatalf("id/title=%q / %q", first.ExternalID, first.Title)
	}
	if strings.Contains(first.Title, "<b>") || strings.Contains(first.Summary, "<b>") {
		t.Fatalf("HTML leaked into title/summary: %q / %q", first.Title, first.Summary)
	}
	tags := strings.Join(first.Tags, ",")
	for _, want := range []string{"phishstats", "phishing", "banking", "credentials", "ES", "example"} {
		if !strings.Contains(tags, want) {
			t.Fatalf("missing tag %q in %v", want, first.Tags)
		}
	}
	if len(first.IOCs) != 3 {
		t.Fatalf("iocs=%+v", first.IOCs)
	}
	raw := first.Raw.(map[string]any)
	if _, has := raw["page_text"]; has {
		t.Fatalf("raw must drop page_text: %v", raw)
	}
	if _, has := raw["screenshot"]; has {
		t.Fatalf("raw must drop screenshot: %v", raw)
	}
	if first.Details["ip"] != "203.0.113.44" || first.Details["score"] != float64(9) {
		t.Fatalf("details=%v", first.Details)
	}
	second := res.Items[1]
	// 4 * 8 = 32, low.
	if second.BaseScore != 32 || second.Severity != intel.SeverityLow {
		t.Fatalf("second=%+v", second)
	}
	if tags := strings.Join(second.Tags, ","); !strings.Contains(tags, "crypto") {
		t.Fatalf("expected crypto tag, got %v", second.Tags)
	}

	// The API key is optional for PhishStats.
	conn2 := NewPhishStats(client, "")
	conn2.url = ts.URL
	if _, err := conn2.Fetch(context.Background(), Request{Now: testNow}); err != nil {
		t.Fatalf("fetch without key: %v", err)
	}
	if gotKey != "" {
		t.Fatalf("unexpected API key header %q", gotKey)
	}
}

// ---------------------------------------------------------------------------
// Ransomware.live

func TestRansomwareLiveConnector(t *testing.T) {
	fixture := `[
	  {"victim":"Acme Corp","group":"TestLocker","attackdate":"2026-12-20","discovered":"2026-12-25 11:30:00","country":"ES","activity":"Manufacturing","website":"acme.example","screenshot":"https://cdn.example/shot.png","infostealer":{"employee":"x"},"press":null,"id":"QWNtZUBUZXN0TG9ja2Vy","permalink":"https://www.ransomware.live/id/abc"},
	  {"victim":"","group":"","discovered":"2026-12-25 10:00:00"}
	]`
	var gotKey, gotOrder string
	client, ts := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("X-API-KEY")
		gotOrder = r.URL.Query().Get("order")
		fmt.Fprint(w, fixture)
	})
	conn := NewRansomwareLive(client, "rw-key")
	conn.url = ts.URL
	res, err := conn.Fetch(context.Background(), Request{Now: testNow})
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if gotKey != "rw-key" || gotOrder != "discovered" || len(res.Items) != 1 {
		t.Fatalf("key=%q order=%q items=%d", gotKey, gotOrder, len(res.Items))
	}
	it := res.Items[0]
	if it.Type != intel.TypeRansomware || it.BaseScore != 78 || it.Severity != intel.SeverityHigh {
		t.Fatalf("item=%+v", it)
	}
	if it.Title != "Acme Corp — TestLocker" || it.URL != "https://www.ransomware.live/id/abc" {
		t.Fatalf("title/url=%q / %q", it.Title, it.URL)
	}
	if it.PublishedAt.Format("2006-01-02 15:04:05") != "2026-12-25 11:30:00" {
		t.Fatalf("published=%v", it.PublishedAt)
	}
	if it.Details["attribution"] == "" || it.Details["source"] != "Ransomware.live" || it.Details["victim"] != "Acme Corp" {
		t.Fatalf("details=%v", it.Details)
	}
	raw := it.Raw.(map[string]any)
	if _, has := raw["screenshot"]; has {
		t.Fatalf("raw must not republish screenshot: %v", raw)
	}
	if len(it.IOCs) != 1 || it.IOCs[0].Value != "acme.example" {
		t.Fatalf("iocs=%+v", it.IOCs)
	}
	if !strings.Contains(it.Summary, "sector Manufacturing") || !strings.Contains(it.Summary, "país ES") {
		t.Fatalf("summary=%q", it.Summary)
	}
}

func TestDecodeVictimsWrappers(t *testing.T) {
	for _, in := range []string{
		`{"victims":[{"victim":"A","group":"G"}]}`,
		`{"data":[{"victim":"A","group":"G"}]}`,
	} {
		got, err := decodeVictims([]byte(in))
		if err != nil || len(got) != 1 || got[0].Victim != "A" {
			t.Fatalf("input %s: victory=%+v err=%v", in, got, err)
		}
	}
	for _, in := range []string{"", "  ", `"str"`, `{bad`} {
		if _, err := decodeVictims([]byte(in)); err == nil {
			t.Fatalf("expected error for %q", in)
		}
	}
}

// ---------------------------------------------------------------------------
// CISA Advisories

func TestCISAAdvisoriesConnector(t *testing.T) {
	feed := `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/">
<channel>
  <title>CISA Cybersecurity Advisories</title>
  <item>
    <title>Known Exploited Vulnerabilities Catalog Update</title>
    <link>https://www.cisa.gov/news-events/alerts/2026/12/23/kev-update</link>
    <description>&lt;p&gt;CISA added &lt;b&gt;new&lt;/b&gt; vulnerabilities to the catalog.&lt;/p&gt;&lt;script&gt;alert(1)&lt;/script&gt;</description>
    <pubDate>Wed, 23 Dec 2026 17:00:00 +0000</pubDate>
    <guid isPermaLink="false">https://www.cisa.gov/kev-update-2026-12-23</guid>
    <dc:creator>CISA</dc:creator>
    <category>Advisories</category>
  </item>
  <item>
    <title>Critical ICS Advisory for Water Systems</title>
    <link>https://www.cisa.gov/news-events/ics-advisories/icsa-26-001</link>
    <description>Critical vulnerabilities in energy and water utility controls.</description>
    <pubDate>Tue, 22 Dec 2026 15:00:00 GMT</pubDate>
    <guid isPermaLink="false">icsa-26-001-guid</guid>
  </item>
  <item>
    <title></title><link></link><description>sin contenido</description>
  </item>
</channel>
</rss>`
	client, ts := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rss+xml")
		fmt.Fprint(w, feed)
	})
	conn := NewCISAAdvisories(client)
	conn.url = ts.URL
	res, err := conn.Fetch(context.Background(), Request{Now: testNow})
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if len(res.Items) != 2 {
		t.Fatalf("items=%d", len(res.Items))
	}
	kev := res.Items[0]
	if kev.ExternalID != "https://www.cisa.gov/kev-update-2026-12-23" || kev.Type != intel.TypeAdvisory {
		t.Fatalf("kev=%+v", kev)
	}
	// "Known Exploited" advisory → 78, high.
	if kev.BaseScore != 78 || kev.Severity != intel.SeverityHigh {
		t.Fatalf("kev score=%d severity=%q", kev.BaseScore, kev.Severity)
	}
	if strings.Contains(kev.Summary, "alert(1)") || strings.Contains(kev.Summary, "<b>") {
		t.Fatalf("HTML/script not stripped from summary: %q", kev.Summary)
	}
	if kev.Summary != "CISA added new vulnerabilities to the catalog." {
		t.Fatalf("summary=%q", kev.Summary)
	}
	if kev.PublishedAt.Format("2006-01-02 15:04:05") != "2026-12-23 17:00:00" {
		t.Fatalf("published=%v", kev.PublishedAt)
	}
	if tags := strings.Join(kev.Tags, ","); !strings.Contains(tags, "kev") || !strings.Contains(tags, "vulnerability") {
		t.Fatalf("tags=%v", kev.Tags)
	}
	if kev.Details["creator"] != "CISA" {
		t.Fatalf("creator=%v", kev.Details["creator"])
	}
	ics := res.Items[1]
	// "Critical" without exploited wording → 68, high.
	if ics.BaseScore != 68 || ics.Severity != intel.SeverityHigh {
		t.Fatalf("ics=%+v", ics)
	}
	if tags := strings.Join(ics.Tags, ","); !strings.Contains(tags, "ics") || !strings.Contains(tags, "critical-infrastructure") {
		t.Fatalf("ics tags=%v", ics.Tags)
	}
	if ics.PublishedAt.Format("2006-01-02 15:04:05") != "2026-12-22 15:00:00" {
		t.Fatalf("ics published=%v", ics.PublishedAt)
	}
}

func TestCISAAdvisoriesEmptyFeed(t *testing.T) {
	client, ts := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<rss version="2.0"><channel><title>Vacío</title></channel></rss>`)
	})
	conn := NewCISAAdvisories(client)
	conn.url = ts.URL
	if _, err := conn.Fetch(context.Background(), Request{Now: testNow}); err == nil {
		t.Fatal("expected error for empty RSS feed")
	}
	client2, ts2 := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html>not rss</html>`)
	})
	conn2 := NewCISAAdvisories(client2)
	conn2.url = ts2.URL
	if _, err := conn2.Fetch(context.Background(), Request{Now: testNow}); err == nil {
		t.Fatal("expected error for malformed RSS")
	}
}

// ---------------------------------------------------------------------------
// HTTP client behavior

func TestClientHTTPBehavior(t *testing.T) {
	t.Run("304 not modified", func(t *testing.T) {
		client, ts := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("If-None-Match") == `"abc"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
		})
		status, _, data, err := client.do(context.Background(), "GET", ts.URL, map[string]string{"If-None-Match": `"abc"`}, nil, 1024)
		if err != nil || status != http.StatusNotModified || data != nil {
			t.Fatalf("status=%d data=%q err=%v", status, data, err)
		}
	})

	t.Run("auth errors", func(t *testing.T) {
		for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
			client, ts := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(code)
				fmt.Fprint(w, `{"message":"invalid api key"}`)
			})
			_, _, _, err := client.do(context.Background(), "GET", ts.URL, nil, nil, 1024)
			var he *HTTPError
			if !errors.As(err, &he) || !he.IsAuthError() || he.IsRateLimit() || he.StatusCode != code {
				t.Fatalf("code=%d err=%v", code, err)
			}
			if !strings.Contains(err.Error(), "invalid api key") {
				t.Fatalf("error message not extracted: %v", err)
			}
		}
	})

	t.Run("rate limit retry-after", func(t *testing.T) {
		client, ts := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprint(w, `{"detail":"slow down"}`)
		})
		_, _, _, err := client.do(context.Background(), "GET", ts.URL, nil, nil, 1024)
		var he *HTTPError
		if !errors.As(err, &he) || !he.IsRateLimit() || he.RetryAfter != 120*time.Second || he.IsAuthError() {
			t.Fatalf("err=%v", err)
		}
	})

	t.Run("max response size", func(t *testing.T) {
		client, ts := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, strings.Repeat("x", 2048))
		})
		_, _, _, err := client.do(context.Background(), "GET", ts.URL, nil, nil, 100)
		if err == nil || !strings.Contains(err.Error(), "excede el máximo") {
			t.Fatalf("expected size error, got %v", err)
		}
	})

	t.Run("context cancellation", func(t *testing.T) {
		client, ts := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(2 * time.Second):
			}
		})
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		if _, _, _, err := client.do(ctx, "GET", ts.URL, nil, nil, 1024); err == nil {
			t.Fatal("expected context error")
		}
	})

	t.Run("invalid json", func(t *testing.T) {
		client, ts := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `{"data":`)
		})
		conn := NewKEV(client)
		conn.url = ts.URL
		if _, err := conn.Fetch(context.Background(), Request{Now: testNow}); err == nil {
			t.Fatal("expected JSON error")
		}
	})
}

func TestParseRetryAfterHTTPDate(t *testing.T) {
	h := http.Header{}
	h.Set("Retry-After", time.Now().UTC().Add(30*time.Second).Format(http.TimeFormat))
	d := parseRetryAfter(h)
	if d <= 0 || d > 31*time.Second {
		t.Fatalf("unexpected retry-after duration %v", d)
	}
	if d := parseRetryAfter(http.Header{}); d != 0 {
		t.Fatalf("empty header should yield 0, got %v", d)
	}
}

// ---------------------------------------------------------------------------
// Set and registry

func TestBuildSet(t *testing.T) {
	cfg := Config{
		Client:               &Client{HTTP: http.DefaultClient},
		NVDAPIKey:            "nvd",
		NVDInitialWindowDays: 14,
		AbuseCHAuthKey:       "abuse",
		OTXAPIKey:            "otx",
		PhishStatsAPIKey:     "phish",
		RansomwareLiveAPIKey: "rw",
	}
	set := BuildSet(cfg)
	all := set.All()
	if len(all) != 11 {
		t.Fatalf("expected 11 connectors, got %d", len(all))
	}
	wantIDs := []string{
		"cisa_kev", "nvd", "mitre_attack", "epss", "otx", "threatfox", "urlhaus",
		"malwarebazaar", "phishstats", "ransomware_live", "cisa_advisories",
	}
	for i, id := range wantIDs {
		if all[i].ID() != id {
			t.Errorf("connector[%d]=%q want %q", i, all[i].ID(), id)
		}
		if c, ok := set.ByID(id); !ok || c.ID() != id {
			t.Errorf("ByID(%q) failed", id)
		}
	}
	if _, ok := set.ByID("nope"); ok {
		t.Fatal("unknown id should not resolve")
	}
	// Keyed connectors report credentials; the others do not implement Credentialed.
	keyed := map[string]bool{"otx": true, "threatfox": true, "urlhaus": true, "malwarebazaar": true, "ransomware_live": true}
	for _, c := range all {
		cred, ok := c.(Credentialed)
		if keyed[c.ID()] {
			if !ok || !cred.HasCredentials() {
				t.Errorf("%s should report credentials configured", c.ID())
			}
		} else if ok {
			t.Errorf("%s should not require credentials", c.ID())
		}
	}
	empty := BuildSet(Config{})
	if empty.OTX.HasCredentials() || empty.ThreatFox.HasCredentials() || empty.URLhaus.HasCredentials() ||
		empty.MalwareBazaar.HasCredentials() || empty.RansomwareLive.HasCredentials() {
		t.Fatal("expected missing credentials for keyed connectors")
	}
	if empty.NVD.initialWindowDays != 30 {
		t.Fatalf("default NVD window=%d", empty.NVD.initialWindowDays)
	}
}

func TestHelpers(t *testing.T) {
	if got := parseTimeAny("2026-12-25 16:00:23 UTC"); !got.Equal(time.Date(2026, 12, 25, 16, 0, 23, 0, time.UTC)) {
		t.Errorf("parseTimeAny UTC=%v", got)
	}
	if got := parseTimeAny("Sat, 25 Dec 2026 16:00:00 +0000"); !got.Equal(time.Date(2026, 12, 25, 16, 0, 0, 0, time.UTC)) {
		t.Errorf("parseTimeAny RFC1123Z=%v", got)
	}
	if got := parseTimeAny("basura"); !got.IsZero() {
		t.Errorf("parseTimeAny garbage=%v", got)
	}
	if got := anyToString(json.Number("42")); got != "42" {
		t.Errorf("anyToString json.Number=%q", got)
	}
	if got := anyToFloat("0.25"); got != 0.25 {
		t.Errorf("anyToFloat string=%v", got)
	}
	if !anyToBool("true") || anyToBool("false") {
		t.Errorf("anyToBool string")
	}
	if got := safeExternalID("", "abc"); len(got) == 0 || len(got) > 64 {
		t.Errorf("safeExternalID fallback=%q", got)
	}
	if got := safeExternalID("id", "abc"); got != "id" {
		t.Errorf("safeExternalID preferred=%q", got)
	}
}
