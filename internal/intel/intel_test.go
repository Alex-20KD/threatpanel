package intel

import (
	"reflect"
	"testing"
	"time"
)

func TestNormalizeIOC(t *testing.T) {
	tests := []struct {
		name   string
		value  string
		hint   string
		kind   string
		norm   string
		wantOK bool
	}{
		{"url scheme host case", "HTTPS://Example.COM:443/Login?x=1#frag", "url", "url", "https://example.com/Login?x=1", true},
		{"url empty path", "http://example.com", "url", "url", "http://example.com/", true},
		{"url default port stripped", "http://example.com:80/a", "url", "url", "http://example.com/a", true},
		{"domain trailing dot", "Example.COM.", "domain", "domain", "example.com", true},
		{"domain wildcard", "*.evil.example", "domain", "domain", "evil.example", true},
		{"ipv4", "8.8.8.8", "ip", "ip", "8.8.8.8", true},
		{"ipv4 mapped", "::ffff:8.8.8.8", "ip", "ip", "8.8.8.8", true},
		{"ipv6", "2001:0db8::1", "ip", "ip", "2001:db8::1", true},
		{"ip port", "1.2.3.4:443", "ip:port", "ip:port", "1.2.3.4:443", true},
		{"ip port fallback", "1.2.3.4", "ip:port", "ip", "1.2.3.4", true},
		{"sha256", "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855", "sha256_hash", "sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", true},
		{"bad hash length", "abcd", "sha256", "", "", false},
		{"inferred url", "https://evil.example/x", "", "url", "https://evil.example/x", true},
		{"inferred domain", "Evil.Example.", "", "domain", "evil.example", true},
		{"inferred sha1", "da39a3ee5e6b4b0d3255bfef95601890afd80709", "", "sha1", "da39a3ee5e6b4b0d3255bfef95601890afd80709", true},
		{"empty", "  ", "url", "", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ioc, ok := NormalizeIOC(tc.value, tc.hint)
			if ok != tc.wantOK {
				t.Fatalf("ok=%v want %v (%+v)", ok, tc.wantOK, ioc)
			}
			if !ok {
				return
			}
			if ioc.Kind != tc.kind || ioc.Normalized != tc.norm {
				t.Fatalf("got kind=%q norm=%q; want kind=%q norm=%q", ioc.Kind, ioc.Normalized, tc.kind, tc.norm)
			}
		})
	}
}

func TestStripHTML(t *testing.T) {
	in := `<div><script>alert(1)</script><p>Hello&nbsp;<b>World</b> &amp; friends</p></div>`
	got := StripHTML(in)
	want := "Hello World & friends"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestFinalizeItem(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	it := Item{
		SourceID:   "cisa_kev",
		ExternalID: "CVE-2024-1234",
		Type:       TypeExploitedVulnerability,
		Title:      "  <b>Thing</b>\n",
		Summary:    "desc",
		CVEs:       []string{"cve-2024-1234", "CVE-2024-1234", "bad"},
		IOCs: []IOC{
			{Value: "HTTPS://Evil.Example:443/a", Kind: "url"},
			{Value: "HTTPS://Evil.Example:443/a", Kind: "url"},
			{Value: "not valid", Kind: "sha256"},
		},
		Tags:      []string{"KEV", "kev", " Ransomware "},
		BaseScore: 200,
		Priority:  90,
		Severity:  "HIGH",
	}
	FinalizeItem(&it, now)
	if it.Title != "<b>Thing</b>" {
		t.Errorf("title got %q", it.Title)
	}
	if !reflect.DeepEqual(it.CVEs, []string{"CVE-2024-1234"}) {
		t.Errorf("cves=%v", it.CVEs)
	}
	if len(it.IOCs) != 2 {
		t.Fatalf("iocs=%+v, want url + derived domain (2)", it.IOCs)
	}
	if it.IOCs[0].Kind != "url" || it.IOCs[0].Normalized != "https://evil.example/a" {
		t.Errorf("first ioc=%+v", it.IOCs[0])
	}
	if it.IOCs[1].Kind != "domain" || it.IOCs[1].Normalized != "evil.example" {
		t.Errorf("derived ioc=%+v", it.IOCs[1])
	}
	if it.Fingerprint != "cve:CVE-2024-1234" {
		t.Errorf("fingerprint=%q", it.Fingerprint)
	}
	if it.Severity != SeverityHigh {
		t.Errorf("severity=%q", it.Severity)
	}
	if it.BaseScore != 100 || it.Priority != 100 {
		t.Errorf("scores base=%d priority=%d", it.BaseScore, it.Priority)
	}
	if it.IngestedAt.IsZero() || it.PublishedAt.IsZero() {
		t.Error("timestamps were not defaulted")
	}
	if !reflect.DeepEqual(it.Tags, []string{"KEV", "Ransomware"}) {
		t.Errorf("tags=%v", it.Tags)
	}
}

func TestFinalizeItemURLFingerprint(t *testing.T) {
	it := Item{
		SourceID: "phishstats", ExternalID: "1", Type: TypePhishing, Title: "x",
		IOCs: []IOC{{Value: "https://Evil.example/login", Kind: "url"}},
	}
	FinalizeItem(&it, time.Now())
	if it.Fingerprint != "url:https://evil.example/login" {
		t.Fatalf("fingerprint=%q", it.Fingerprint)
	}
}

func TestScores(t *testing.T) {
	base, sev := InitialScoreNVD(9.8, true, "CRITICAL")
	if base != 59 || sev != SeverityCritical {
		t.Fatalf("nvd base=%d sev=%s", base, sev)
	}
	prio, sev := RecomputeCVEPriority(base, TypeVulnerability, sev, true, true, true, 0.97)
	if prio != 100 || sev != SeverityCritical {
		t.Fatalf("kev recompute prio=%d sev=%s", prio, sev)
	}
	base, sev = InitialScoreNVD(5.0, true, "")
	prio, sev = RecomputeCVEPriority(base, TypeVulnerability, sev, true, false, false, 0)
	if prio != 55 || sev != SeverityHigh {
		t.Fatalf("nvd+kev prio=%d sev=%s", prio, sev)
	}
	base, sev = InitialScoreThreatFox(100, true)
	if base != 83 || sev != SeverityHigh {
		t.Fatalf("threatfox base=%d sev=%s", base, sev)
	}
	base, _ = InitialScoreOTX(true, true, 30)
	if base != 68 {
		t.Fatalf("otx base=%d", base)
	}
	prio, sev = RecomputeCVEPriority(62, TypeExploitedVulnerability, SeverityHigh, true, false, false, 0)
	if prio != 87 || sev != SeverityHigh {
		t.Fatalf("kev prio=%d sev=%s", prio, sev)
	}
}

func TestRuleMatches(t *testing.T) {
	rule := WatchRule{Name: "ransom", Enabled: true, Keyword: "ransomware", Type: TypeAdvisory, MinPriority: 60}
	it := Item{Title: "Ransomware campaign", Type: TypeAdvisory, Priority: 70}
	if !RuleMatches(rule, it) {
		t.Fatal("expected match")
	}
	it.Priority = 50
	if RuleMatches(rule, it) {
		t.Fatal("priority filter ignored")
	}
	it.Priority = 70
	it.Type = TypeC2
	if RuleMatches(rule, it) {
		t.Fatal("type filter ignored")
	}
}
