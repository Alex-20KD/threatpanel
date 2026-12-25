package connectors

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/intel"
)

const nvdDefaultURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

// NVD fetches recently modified CVEs from the NVD API 2.0.
type NVD struct {
	client            *Client
	url               string
	apiKey            string
	initialWindowDays int
	pageSize          int
	maxPages          int
	delayWithKey      time.Duration
	delayWithoutKey   time.Duration
}

// NewNVD builds the NVD CVE connector.
func NewNVD(client *Client, apiKey string, initialWindowDays int) *NVD {
	if initialWindowDays <= 0 {
		initialWindowDays = 30
	}
	return &NVD{
		client:            client,
		url:               nvdDefaultURL,
		apiKey:            strings.TrimSpace(apiKey),
		initialWindowDays: initialWindowDays,
		pageSize:          2000,
		maxPages:          25,
		delayWithKey:      700 * time.Millisecond,
		delayWithoutKey:   6200 * time.Millisecond,
	}
}

func (n *NVD) ID() string { return "nvd" }

func formatNVDTime(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000-07:00")
}

type nvdResponse struct {
	ResultsPerPage  int           `json:"resultsPerPage"`
	StartIndex      int           `json:"startIndex"`
	TotalResults    int           `json:"totalResults"`
	Vulnerabilities []nvdVulnWrap `json:"vulnerabilities"`
}

type nvdVulnWrap struct {
	CVE nvdCVE `json:"cve"`
}

type nvdCVE struct {
	ID                    string          `json:"id"`
	SourceIdentifier      string          `json:"sourceIdentifier"`
	Published             string          `json:"published"`
	LastModified          string          `json:"lastModified"`
	VulnStatus            string          `json:"vulnStatus"`
	Descriptions          []nvdLangString `json:"descriptions"`
	Metrics               nvdMetrics      `json:"metrics"`
	Weaknesses            []nvdWeakness   `json:"weaknesses"`
	Configurations        []nvdConfig     `json:"configurations"`
	References            []nvdReference  `json:"references"`
	CISAExploitAdd        string          `json:"cisaExploitAdd"`
	CISAActionDue         string          `json:"cisaActionDue"`
	CISARequiredAction    string          `json:"cisaRequiredAction"`
	CISAVulnerabilityName string          `json:"cisaVulnerabilityName"`
}

type nvdLangString struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type nvdWeakness struct {
	Source      string          `json:"source"`
	Type        string          `json:"type"`
	Description []nvdLangString `json:"description"`
}

type nvdMetrics struct {
	CVSSMetricV40 []nvdMetric `json:"cvssMetricV40"`
	CVSSMetricV31 []nvdMetric `json:"cvssMetricV31"`
	CVSSMetricV30 []nvdMetric `json:"cvssMetricV30"`
	CVSSMetricV2  []nvdMetric `json:"cvssMetricV2"`
}

type nvdMetric struct {
	Source       string      `json:"source"`
	Type         string      `json:"type"`
	CVSSData     nvdCVSSData `json:"cvssData"`
	BaseSeverity string      `json:"baseSeverity"`
}

type nvdCVSSData struct {
	Version      string  `json:"version"`
	VectorString string  `json:"vectorString"`
	BaseScore    float64 `json:"baseScore"`
	BaseSeverity string  `json:"baseSeverity"`
}

type nvdConfig struct {
	Nodes []nvdNode `json:"nodes"`
}

type nvdNode struct {
	Operator string        `json:"operator"`
	Negate   bool          `json:"negate"`
	CPEMatch []nvdCPEMatch `json:"cpeMatch"`
}

type nvdCPEMatch struct {
	Vulnerable bool   `json:"vulnerable"`
	Criteria   string `json:"criteria"`
}

type nvdReference struct {
	URL    string   `json:"url"`
	Source string   `json:"source"`
	Tags   []string `json:"tags"`
}

func pickCVSS(m nvdMetrics) (score float64, severity, vector, version, source string, ok bool) {
	groups := []struct {
		name    string
		metrics []nvdMetric
	}{
		{"4.0", m.CVSSMetricV40},
		{"3.1", m.CVSSMetricV31},
		{"3.0", m.CVSSMetricV30},
		{"2.0", m.CVSSMetricV2},
	}
	for _, g := range groups {
		if len(g.metrics) == 0 {
			continue
		}
		chosen := g.metrics[0]
		for _, mm := range g.metrics {
			if strings.EqualFold(mm.Type, "Primary") {
				chosen = mm
				break
			}
		}
		d := chosen.CVSSData
		sev := d.BaseSeverity
		if sev == "" {
			sev = chosen.BaseSeverity
		}
		ver := d.Version
		if ver == "" {
			ver = g.name
		}
		return d.BaseScore, sev, d.VectorString, ver, chosen.Source, true
	}
	return 0, "", "", "", "", false
}

func pickDescription(list []nvdLangString) string {
	for _, d := range list {
		if strings.EqualFold(d.Lang, "en") && strings.TrimSpace(d.Value) != "" {
			return d.Value
		}
	}
	for _, d := range list {
		if strings.TrimSpace(d.Value) != "" {
			return d.Value
		}
	}
	return ""
}

func (n *NVD) buildItem(wrap nvdVulnWrap, now time.Time) (intel.Item, bool) {
	c := wrap.CVE
	cve := intel.NormalizeCVE(c.ID)
	if cve == "" {
		return intel.Item{}, false
	}
	score, sevLabel, vector, version, metricSource, hasMetric := pickCVSS(c.Metrics)
	base, severity := intel.InitialScoreNVD(score, hasMetric, sevLabel)

	published := parseTimeAny(c.LastModified)
	if published.IsZero() {
		published = parseTimeAny(c.Published)
	}
	if published.IsZero() {
		published = now
	}

	desc := strings.TrimSpace(pickDescription(c.Descriptions))
	summary := desc
	if summary == "" {
		summary = "Sin descripción proporcionada por NVD."
	}
	title := cve
	shortDesc := intel.CleanText(desc, true)
	if shortDesc != "" {
		title = cve + " — " + intel.Truncate(shortDesc, 110)
	}

	cwes := make([]string, 0, 6)
	seenCWE := map[string]struct{}{}
	for _, w := range c.Weaknesses {
		for _, d := range w.Description {
			v := strings.ToUpper(strings.TrimSpace(d.Value))
			if !strings.HasPrefix(v, "CWE-") {
				continue
			}
			if _, ok := seenCWE[v]; ok {
				continue
			}
			seenCWE[v] = struct{}{}
			cwes = append(cwes, v)
			if len(cwes) >= 6 {
				break
			}
		}
	}
	products := make([]string, 0, 12)
	seenProduct := map[string]struct{}{}
	for _, cfg := range c.Configurations {
		for _, node := range cfg.Nodes {
			for _, match := range node.CPEMatch {
				if !match.Vulnerable || strings.TrimSpace(match.Criteria) == "" {
					continue
				}
				if _, ok := seenProduct[match.Criteria]; ok {
					continue
				}
				seenProduct[match.Criteria] = struct{}{}
				products = append(products, match.Criteria)
				if len(products) >= 12 {
					break
				}
			}
		}
	}
	refs := make([]string, 0, 5)
	for _, ref := range c.References {
		u := intel.SafeHTTPURL(ref.URL)
		if u == "" {
			continue
		}
		refs = append(refs, u)
		if len(refs) >= 5 {
			break
		}
	}

	tags := []string{"nvd"}
	tags = append(tags, cwes...)
	if c.CISAExploitAdd != "" {
		tags = append(tags, "kev")
	}
	details := map[string]any{
		"published":     c.Published,
		"last_modified": c.LastModified,
	}
	setIf(details, "vuln_status", c.VulnStatus)
	setIf(details, "source_identifier", c.SourceIdentifier)
	if hasMetric {
		details["cvss"] = map[string]any{
			"score":    score,
			"severity": sevLabel,
			"vector":   vector,
			"version":  version,
			"source":   metricSource,
		}
	}
	if len(cwes) > 0 {
		details["cwes"] = cwes
	}
	if len(products) > 0 {
		details["affected_products"] = products
	}
	if len(refs) > 0 {
		details["references"] = refs
	}
	setIf(details, "cisa_exploit_add", c.CISAExploitAdd)
	setIf(details, "cisa_action_due", c.CISAActionDue)
	setIf(details, "cisa_required_action", c.CISARequiredAction)
	setIf(details, "cisa_vulnerability_name", c.CISAVulnerabilityName)

	return intel.Item{
		SourceID:    "nvd",
		ExternalID:  cve,
		Type:        intel.TypeVulnerability,
		Title:       title,
		Summary:     summary,
		URL:         "https://nvd.nist.gov/vuln/detail/" + cve,
		PublishedAt: published,
		IngestedAt:  now,
		Severity:    severity,
		BaseScore:   base,
		Priority:    base,
		Confidence:  80,
		Tags:        tags,
		CVEs:        []string{cve},
		Details:     details,
		Raw:         c,
	}, true
}

// Fetch retrieves CVE changes in the window (cursor, now], paginating within
// NVD's limits and pacing requests according to whether an API key is set.
func (n *NVD) Fetch(ctx context.Context, req Request) (Result, error) {
	now := nowOr(req)
	windowEnd := now.UTC()

	var start time.Time
	if c, ok := parseCursorTime(req.Cursor); ok {
		start = c.Add(-2 * time.Minute) // small overlap avoids boundary misses
	} else {
		days := req.InitialWindowDays
		if days <= 0 {
			days = n.initialWindowDays
		}
		start = windowEnd.Add(-time.Duration(days) * 24 * time.Hour)
	}
	if windowEnd.Sub(start) > 120*24*time.Hour {
		start = windowEnd.Add(-120 * 24 * time.Hour)
	}
	if !windowEnd.After(start) {
		windowEnd = start.Add(2 * time.Minute)
	}

	delay := n.delayWithoutKey
	if n.apiKey != "" {
		delay = n.delayWithKey
	}
	res := Result{Items: []intel.Item{}}
	seen := map[string]struct{}{}
	startIndex := 0
	complete := false
	totalResults := 0
	for page := 0; page < n.maxPages; page++ {
		if page > 0 {
			if err := sleepCtx(ctx, delay); err != nil {
				return Result{}, err
			}
		}
		params := url.Values{}
		params.Set("lastModStartDate", formatNVDTime(start))
		params.Set("lastModEndDate", formatNVDTime(windowEnd))
		params.Set("resultsPerPage", strconv.Itoa(n.pageSize))
		params.Set("startIndex", strconv.Itoa(startIndex))
		headers := map[string]string{"Accept": "application/json"}
		if n.apiKey != "" {
			headers["apiKey"] = n.apiKey
		}
		_, _, data, err := n.client.do(ctx, "GET", n.url+"?"+params.Encode(), headers, nil, 96<<20)
		if err != nil {
			return Result{}, err
		}
		var pageResp nvdResponse
		if err := json.Unmarshal(data, &pageResp); err != nil {
			return Result{}, fmt.Errorf("NVD: JSON inválido: %w", err)
		}
		totalResults = pageResp.TotalResults
		for _, w := range pageResp.Vulnerabilities {
			if it, ok := n.buildItem(w, now); ok {
				if _, dup := seen[it.ExternalID]; !dup {
					seen[it.ExternalID] = struct{}{}
					res.Items = append(res.Items, it)
				}
			}
		}
		startIndex += len(pageResp.Vulnerabilities)
		if len(pageResp.Vulnerabilities) == 0 || startIndex >= pageResp.TotalResults {
			complete = true
			break
		}
	}
	if complete {
		res.Cursor = formatNVDTime(windowEnd)
		res.Note = fmt.Sprintf("%d CVE procesados de %d resultados (%s → %s)", len(res.Items), totalResults, formatNVDTime(start), formatNVDTime(windowEnd))
	} else {
		res.Cursor = req.Cursor
		res.Note = fmt.Sprintf("ventana truncada: %d CVE procesados de %d resultados; se reintentará la ventana", len(res.Items), totalResults)
	}
	return res, nil
}

func parseCursorTime(cursor string) (time.Time, bool) {
	cursor = strings.TrimSpace(cursor)
	if cursor == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.000-07:00", "2006-01-02T15:04:05.000Z07:00"} {
		if t, err := time.Parse(layout, cursor); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}
